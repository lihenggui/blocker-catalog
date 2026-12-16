"""Unit tests for AI SDK proposal review, SDK revision, and local notSdk caching."""

import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import yaml
import sdk_analysis
import sdk_batch
import sdk_proposal
from indexlib.storage import write_json
from rulelib import RuleError, UniqueKeyLoader
from sdk_capabilities import import_context
from test_sdk_capability_import import compile_classes
from test_sdk_methods import SdkFixture, archive

NEW_SDK_EMPTY_LISTS = """id: sample.metrics
name: Metrics
category: analytics
capabilities: []
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
    initialization: []
components:
  sample.sdk.Events: null
"""

NEW_SDK_WITH_INIT = """id: sample.metrics
name: Metrics
category: analytics
capabilities: []
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
    initialization:
      - route: explicit
        entryPoint: "method:Lsample/sdk/Api;->start()V"
components:
  sample.sdk.Events: null
"""


class SdkProposalTest(SdkFixture):
    def setUp(self):
        super().setUp()
        self.write_rule(1, ["sample.sdk"])
        self.work = self.root / ".cache"
        self.component = self.root / "data/components/sample/sdk/Events.yaml"
        self.component.parent.mkdir(parents=True)
        self.component.write_text(
            "recommendToBlock: false\ncontributor: blocker-component-index\n"
            "i18n: {en: {description: Original}}\n",
            encoding="utf-8",
        )
        self.aar_dir = self.root / "aars"
        self.aar_dir.mkdir()
        self.aar_path = self.aar_dir / "metrics-1.aar"
        self.aar_path.write_bytes(self.aar)
        self.record("sample:metrics", ("1",))
        self.catalog = import_context(self.root)
        self.agent = ["fake-agent", "--stdin"]

    def record(self, coordinate="sample:metrics", versions=("1",), *, deps=(), digest=None):
        write_json(self.store.evidence_path(coordinate), {
            "coordinate": coordinate,
            "repository": "https://repo1.maven.org/maven2",
            "versions": {
                v: {"sha256": digest or self.digest, "dependencies": list(deps)}
                for v in versions
            },
            "components": [{"name": "sample.sdk.Events", "type": "service"}],
        })

    def _run_with_responses(
        self, responses, *, owner=None, files=None, digests=None, catalog=None, client=None, calls=None
    ):
        files = files if files is not None else {"sample:metrics@1": self.aar_path}
        digests = digests if digests is not None else {"sample:metrics@1": self.digest}
        catalog = catalog if catalog is not None else self.catalog
        calls = calls if calls is not None else []
        queue = list(responses)

        def fake_ask(agent, prompt, *, cwd=None):
            calls.append((list(agent), prompt, cwd))
            return queue.pop(0)

        with patch.object(sdk_analysis, "ask_agent", side_effect=fake_ask):
            result = sdk_proposal.review(
                self.store, owner, files, digests, catalog, self.work, self.agent, client
            )
        return result, calls

    def test_import_new_sdk_normalizes_empty_capabilities_and_initialization(self):
        result, calls = self._run_with_responses([NEW_SDK_EMPTY_LISTS, "approved: true\n"])
        self.assertEqual(result, "imported")
        self.assertEqual(len(calls), 2)
        # Fresh temporary directories for each call, cleaned up after use.
        self.assertNotEqual(calls[0][2], calls[1][2])
        self.assertFalse(Path(calls[0][2]).exists())
        self.assertFalse(Path(calls[1][2]).exists())
        # Brief includes startup constraints, and each prompt ends with its distinct final instruction.
        self.assertIn("Trace initialization", calls[0][1])
        self.assertTrue(calls[0][1].endswith(sdk_proposal.PROPOSAL_FINAL_INSTRUCTION))
        self.assertGreater(
            calls[0][1].index(sdk_proposal.PROPOSAL_FINAL_INSTRUCTION),
            calls[0][1].index("## Local analysis inputs"),
        )
        self.assertIn("Candidate proposal", calls[1][1])
        self.assertIn(NEW_SDK_EMPTY_LISTS.strip(), calls[1][1])
        self.assertTrue(calls[1][1].endswith(sdk_proposal.VERIFIER_FINAL_INSTRUCTION))
        self.assertGreater(
            calls[1][1].index(sdk_proposal.VERIFIER_FINAL_INSTRUCTION),
            calls[1][1].index("## Candidate proposal"),
        )
        self.assertNotEqual(sdk_proposal.PROPOSAL_FINAL_INSTRUCTION, sdk_proposal.VERIFIER_FINAL_INSTRUCTION)

        saved = yaml.load(
            (self.root / "data/sdks/sample.metrics.yaml").read_text(encoding="utf-8"),
            Loader=UniqueKeyLoader,
        )
        self.assertNotIn("capabilities", saved)
        self.assertNotIn("initialization", saved["variants"]["default"])
        self.assertTrue((self.root / "evidence/sdks/sample.metrics.json").is_file())

    def test_import_new_sdk_with_initialization_and_update_existing_owner(self):
        result, _ = self._run_with_responses([NEW_SDK_WITH_INIT, "approved: true\n"])
        self.assertEqual(result, "imported")

        # Add a second release for the same coordinate and update with owner set.
        aar2_path = self.aar_dir / "metrics-2.aar"
        aar2_path.write_bytes(self.aar)
        digest2 = self.digest
        self.record("sample:metrics", ("1", "2"), digest=digest2)

        update_yaml = """id: sample.metrics
name: Metrics
category: analytics
capabilities: []
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
    initialization:
      - route: explicit
        entryPoint: "method:Lsample/sdk/Api;->start()V"
"""
        result2, calls2 = self._run_with_responses(
            [update_yaml, "approved: true\n"],
            owner="sample.metrics",
            files={"sample:metrics@2": aar2_path},
            digests={"sample:metrics@2": digest2},
        )
        self.assertEqual(result2, "imported")
        self.assertEqual(len(calls2), 2)
        self.assertIn('"id": "sample.metrics"', calls2[0][1])

    def test_not_sdk_excluded_then_cached_without_agent(self):
        result, calls = self._run_with_responses(["notSdk: true\n", "approved: true\n"])
        self.assertEqual(result, "excluded")
        self.assertEqual(len(calls), 2)
        cache_file = self.work / sdk_proposal.CACHE_FILE
        self.assertTrue(cache_file.is_file())
        # Compact cache: does not store prompts or AAR bytes.
        raw_cache = cache_file.read_text(encoding="utf-8")
        self.assertNotIn("Local analysis inputs", raw_cache)

        # Identical repeat hits cache without invoking agent.
        result2, calls2 = self._run_with_responses([])
        self.assertEqual(result2, "cached")
        self.assertEqual(calls2, [])

    def test_cache_invalidation_on_digest_deps_version_and_context(self):
        result, _ = self._run_with_responses(["notSdk: true\n", "approved: true\n"])
        self.assertEqual(result, "excluded")

        # 1. Dependency change invalidates cache.
        self.record("sample:metrics", ("1",), deps=("org.other:dep:1.0",))
        result_dep, calls_dep = self._run_with_responses(["notSdk: true\n", "approved: true\n"])
        self.assertEqual(result_dep, "excluded")
        self.assertEqual(len(calls_dep), 2)

        # 2. Validator version change invalidates cache.
        with patch.object(sdk_proposal, "VALIDATOR_VERSION", sdk_proposal.VALIDATOR_VERSION + 1):
            result_ver, calls_ver = self._run_with_responses(["notSdk: true\n", "approved: true\n"])
            self.assertEqual(result_ver, "excluded")
            self.assertEqual(len(calls_ver), 2)

        # 3. Unrelated catalog component and unrelated SDK do NOT invalidate cache.
        unrelated_comp = self.root / "data/components/other/pkg/Unrelated.yaml"
        unrelated_comp.parent.mkdir(parents=True, exist_ok=True)
        unrelated_comp.write_text(self.component.read_text(encoding="utf-8"), encoding="utf-8")
        result_unrelated, calls_unrelated = self._run_with_responses([])
        self.assertEqual(result_unrelated, "cached")
        self.assertEqual(calls_unrelated, [])

        # 4. Relevant catalog component change (affects catalogComponents in brief) invalidates cache.
        self.component.unlink()
        result_ctx, calls_ctx = self._run_with_responses(["notSdk: true\n", "approved: true\n"])
        self.assertEqual(result_ctx, "excluded")
        self.assertEqual(len(calls_ctx), 2)

        # 5. Digest / bytecode change invalidates cache.
        aar_new = archive({"AndroidManifest.xml": b'<manifest package="sample.other"/>', "classes.jar": archive({})})
        digest_new = hashlib.sha256(aar_new).hexdigest()
        self.aar_path.write_bytes(aar_new)
        result_sha, calls_sha = self._run_with_responses(
            ["notSdk: true\n", "approved: true\n"],
            digests={"sample:metrics@1": digest_new},
        )
        self.assertEqual(result_sha, "excluded")
        self.assertEqual(len(calls_sha), 2)

    def test_verifier_rejection_and_malformed_verdicts_do_not_persist(self):
        with self.assertRaisesRegex(RuleError, "proposal rejected: missing startup proof"):
            self._run_with_responses(["notSdk: true\n", "approved: false\nreason: missing startup proof\n"])
        self.assertFalse((self.work / sdk_proposal.CACHE_FILE).exists())

        with self.assertRaises(RuleError) as ctx:
            self._run_with_responses([
                "notSdk: true\n",
                "approved: false\nreason: |\n  line1\n  INJECTED\n",
            ])
        self.assertNotIn("INJECTED", str(ctx.exception))

        with self.assertRaises(RuleError) as ctx:
            self._run_with_responses(["notSdk: true\n", ":::LEAKED_VERDICT_TEXT"])
        self.assertNotIn("LEAKED_VERDICT_TEXT", str(ctx.exception))

        for bad_verdict in (
            "approved: false\n",
            "approved: false\nreason: ''\n",
            "approved: false\nreason: 123\n",
            "approved: true\nreason: ok\n",
            "approved: 1\n",
            "approved: 'true'\n",
            "approved: true\nextra: 1\n",
            "approved: true\napproved: true\n",
            "",
        ):
            with self.subTest(verdict=bad_verdict):
                with self.assertRaises(RuleError):
                    self._run_with_responses(["notSdk: true\n", bad_verdict])
                self.assertFalse((self.work / sdk_proposal.CACHE_FILE).exists())
                self.assertFalse((self.root / "data/sdks/sample.metrics.yaml").exists())

    def test_not_sdk_forbidden_for_existing_owner(self):
        self._run_with_responses([NEW_SDK_EMPTY_LISTS, "approved: true\n"])
        with self.assertRaisesRegex(RuleError, "notSdk is not allowed"):
            self._run_with_responses(
                ["notSdk: true\n", "approved: true\n"],
                owner="sample.metrics",
            )
        self.assertFalse((self.work / sdk_proposal.CACHE_FILE).exists())

    def test_mutation_guards_reject_packages_shared_v2rule_and_metadata_changes(self):
        for suffix, pattern in (
            ("v2RuleId: 1\n", "v2RuleId"),
            ("additionalPackages: [extra.pkg]\n", "additionalPackages"),
            ("sharedComponents: [sample.sdk.Events]\n", "sharedComponents"),
        ):
            with self.assertRaisesRegex(RuleError, pattern):
                self._run_with_responses([NEW_SDK_EMPTY_LISTS + suffix, "approved: true\n"])

        self._run_with_responses([NEW_SDK_EMPTY_LISTS, "approved: true\n"])
        for doc, pattern in (
            (NEW_SDK_EMPTY_LISTS.replace("name: Metrics", "name: Renamed"), "cannot change name"),
            (NEW_SDK_EMPTY_LISTS.replace("category: analytics", "category: ads"), "cannot change category"),
            (NEW_SDK_EMPTY_LISTS + "v2RuleId: 1\n", "cannot change v2RuleId"),
            (NEW_SDK_EMPTY_LISTS + "additionalPackages: [{}]\n", "additionalPackages"),
            (NEW_SDK_EMPTY_LISTS + "sharedComponents: [[]]\n", "sharedComponents"),
        ):
            with self.assertRaisesRegex(RuleError, pattern):
                self._run_with_responses([doc, "approved: true\n"], owner="sample.metrics")

    def test_file_mutation_before_negative_write_aborts_without_caching(self):
        responses = ["notSdk: true\n", "approved: true\n"]

        def mutating_ask(agent, prompt, *, cwd=None):
            reply = responses.pop(0)
            if not responses:
                self.aar_path.write_bytes(b"tampered")
            return reply

        with patch.object(sdk_analysis, "ask_agent", side_effect=mutating_ask):
            with self.assertRaisesRegex(RuleError, "digest mismatch"):
                sdk_proposal.review(
                    self.store,
                    None,
                    {"sample:metrics@1": self.aar_path},
                    {"sample:metrics@1": self.digest},
                    self.catalog,
                    self.work,
                    self.agent,
                )
        self.assertFalse((self.work / sdk_proposal.CACHE_FILE).exists())

    def test_malformed_proposals_and_mismatched_digests_fail(self):
        # Mismatched input digest fails before invoking agent.
        with self.assertRaisesRegex(RuleError, "digest mismatch"):
            self._run_with_responses([], digests={"sample:metrics@1": "0" * 64})

        with self.assertRaises(RuleError) as ctx:
            self._run_with_responses([":::LEAKED_PROPOSAL_TEXT", "approved: true\n"])
        self.assertNotIn("LEAKED_PROPOSAL_TEXT", str(ctx.exception))

        for bad_proposal in (
            "",
            "id: sample.metrics\nid: sample.metrics\n",
            "notSdk: 1\n",
            "notSdk: false\n",
            "notSdk: true\nextra: 1\n",
            # Invalid slug for SDK ID and variant key (must fail before verifier)
            NEW_SDK_EMPTY_LISTS.replace("id: sample.metrics", "id: app_update"),
            NEW_SDK_EMPTY_LISTS.replace("  default:", "  bad_variant:"),
            # Missing capabilities list
            "id: sample.metrics\nname: Metrics\ncategory: analytics\nvariants:\n  default:\n    allOf: ['class:sample.sdk.MetricsCore']\n    initialization: []\n",
            # Missing initialization list
            "id: sample.metrics\nname: Metrics\ncategory: analytics\ncapabilities: []\nvariants:\n  default:\n    allOf: ['class:sample.sdk.MetricsCore']\n",
        ):
            with self.subTest(proposal=bad_proposal[:40]):
                calls = []

                def single_pass_ask(agent, prompt, *, cwd=None, reply=bad_proposal):
                    calls.append(prompt)
                    return reply

                with patch.object(sdk_analysis, "ask_agent", side_effect=single_pass_ask):
                    with self.assertRaises(RuleError):
                        sdk_proposal.review(
                            self.store,
                            None,
                            {"sample:metrics@1": self.aar_path},
                            {"sample:metrics@1": self.digest},
                            self.catalog,
                            self.work,
                            self.agent,
                        )
                self.assertEqual(len(calls), 1)

    def test_same_group_dependency_evidence_scoped_deduped_and_ephemeral(self):
        compiled = compile_classes({
            "sample/core/BasePlugin.java": (
                "package sample.core;\n"
                "public abstract class BasePlugin {\n"
                "  public void check() { init(); }\n"
                "  public void unused() { init(); }\n"
                "  protected abstract void init();\n"
                "}\n"
            ),
            "sample/sdk/TrackingPlugin.java": (
                "package sample.sdk;\n"
                "import sample.core.BasePlugin;\n"
                "public class TrackingPlugin extends BasePlugin {\n"
                "  protected void init() {}\n"
                "}\n"
            ),
            "sample/sdk/Builder.java": (
                "package sample.sdk;\n"
                "import sample.core.BasePlugin;\n"
                "public class Builder {\n"
                "  public void build() { activate(new TrackingPlugin()); }\n"
                "  private void activate(BasePlugin plugin) { plugin.check(); }\n"
                "}\n"
            ),
        })
        dep_manifest = b'<manifest package="sample.core"/>'
        dep_aar = archive({
            "AndroidManifest.xml": dep_manifest,
            "classes.jar": archive({"sample/core/BasePlugin.class": compiled["sample/core/BasePlugin.class"]}),
        })
        dep_full_digest = hashlib.sha256(dep_aar).hexdigest()
        dep_manifest_digest = hashlib.sha256(dep_manifest).hexdigest()

        main_aar = archive({
            "AndroidManifest.xml": b'<manifest package="sample.sdk"/>',
            "classes.jar": archive({
                k: v for k, v in compiled.items() if k.startswith("sample/sdk/")
            }),
        })
        main_digest = hashlib.sha256(main_aar).hexdigest()
        files = {}
        for ver in ("1", "2", "3"):
            p = self.aar_dir / f"metrics-dep-{ver}.aar"
            p.write_bytes(main_aar)
            files[f"sample:metrics@{ver}"] = p
        digests = {ref: main_digest for ref in files}

        # Version 1 and 3 depend on sample:core:1.0 (plus noise); version 2 does not.
        write_json(self.store.evidence_path("sample:metrics"), {
            "coordinate": "sample:metrics",
            "repository": "https://repo1.maven.org/maven2",
            "versions": {
                "1": {
                    "sha256": main_digest,
                    "dependencies": [
                        "sample:core:1.0",
                        "sample:metrics:1",
                        "sample:core:[1.0,2.0)",
                        "other:core:1.0",
                        "sample:unknown:1.0",
                    ],
                },
                "2": {"sha256": main_digest, "dependencies": []},
                "3": {"sha256": main_digest, "dependencies": ["sample:core:1.0"]},
            },
            "components": [],
        })
        self.record("sample:core", ("1.0",), deps=("sample:transitive:1.0",), digest=dep_manifest_digest)
        self.record("sample:transitive", ("1.0",), digest=dep_full_digest)
        self.record("other:core", ("1.0",), digest=dep_full_digest)

        urls = []
        staged_dirs = []
        orig_archives = sdk_batch.archives

        def tracking_archives(work, client, repository, refs):
            staged_dirs.append(Path(work))
            return orig_archives(work, client, repository, refs)

        class FakeClient:
            def get(self, url, *, limit=None):
                urls.append(url)
                return SimpleNamespace(status=200, body=dep_aar)

        with (
            patch.object(sdk_batch, "HttpClient", return_value=FakeClient()),
            patch.object(sdk_batch, "archives", side_effect=tracking_archives),
        ):
            result, calls = self._run_with_responses(
                ["notSdk: true\n", "approved: true\n"],
                files=files,
                digests=digests,
            )
            self.assertEqual(result, "excluded")
            self.assertEqual(len(urls), 1)
            self.assertTrue(urls[0].endswith("/sample/core/1.0/core-1.0.aar"))
            self.assertEqual(len(staged_dirs), 1)
            self.assertFalse(staged_dirs[0].exists())
            self.assertFalse((self.work / "aar").exists())

            inputs_json = (
                calls[0][1]
                .split("## Local analysis inputs\n\n", 1)[1]
                .split("\n\n" + sdk_proposal.PROPOSAL_FINAL_INSTRUCTION, 1)[0]
            )
            dep_ev = json.loads(inputs_json)["dependencyEvidence"]
            self.assertEqual(sorted(dep_ev), ["sample:metrics@1", "sample:metrics@3"])
            expected_dep = {
                "sample:core@1.0": {
                    "aarSha256": dep_full_digest,
                    "methods": {
                        "Lsample/core/BasePlugin;-><init>()V": ["Ljava/lang/Object;-><init>()V"],
                        "Lsample/core/BasePlugin;->check()V": ["Lsample/core/BasePlugin;->init()V"],
                    },
                }
            }
            self.assertEqual(dep_ev["sample:metrics@1"], expected_dep)
            self.assertEqual(dep_ev["sample:metrics@3"], expected_dep)
            self.assertNotIn("Lsample/core/BasePlugin;->unused()V", dep_ev["sample:metrics@1"]["sample:core@1.0"]["methods"])

            # Repeat hits cache without re-invoking agent; temporary dep dir is cleaned up.
            result2, calls2 = self._run_with_responses([], files=files, digests=digests)
            self.assertEqual(result2, "cached")
            self.assertEqual(calls2, [])
            self.assertEqual(len(staged_dirs), 2)
            self.assertFalse(staged_dirs[1].exists())

        # Download/verification failure surfaces instead of silently inventing or dropping facts.
        class FailingClient:
            def get(self, url, *, limit=None):
                return SimpleNamespace(status=404, body=b"")

        with patch.object(sdk_batch, "HttpClient", return_value=FailingClient()):
            with self.assertRaisesRegex(RuleError, "HTTP 404"):
                self._run_with_responses([], files=files, digests=digests)

    def test_injected_client_used_for_dependency_staging_without_live_client(self):
        compiled = compile_classes({
            "sample/core/BasePlugin.java": (
                "package sample.core;\n"
                "public abstract class BasePlugin {\n"
                "  public void check() { init(); }\n"
                "  protected abstract void init();\n"
                "}\n"
            ),
            "sample/sdk/Builder.java": (
                "package sample.sdk;\n"
                "import sample.core.BasePlugin;\n"
                "public class Builder {\n"
                "  public void build(BasePlugin plugin) { plugin.check(); }\n"
                "}\n"
            ),
        })
        dep_manifest = b'<manifest package="sample.core"/>'
        dep_aar = archive({
            "AndroidManifest.xml": dep_manifest,
            "classes.jar": archive({"sample/core/BasePlugin.class": compiled["sample/core/BasePlugin.class"]}),
        })
        dep_manifest_digest = hashlib.sha256(dep_manifest).hexdigest()
        main_aar = archive({
            "AndroidManifest.xml": b'<manifest package="sample.sdk"/>',
            "classes.jar": archive({"sample/sdk/Builder.class": compiled["sample/sdk/Builder.class"]}),
        })
        main_digest = hashlib.sha256(main_aar).hexdigest()
        main_path = self.aar_dir / "metrics-client-1.aar"
        main_path.write_bytes(main_aar)
        files = {"sample:metrics@1": main_path}
        digests = {"sample:metrics@1": main_digest}

        self.record("sample:metrics", ("1",), deps=("sample:core:1.0",), digest=main_digest)
        self.record("sample:core", ("1.0",), digest=dep_manifest_digest)

        urls = []

        class InjectedClient:
            def get(self, url, *, limit=None):
                urls.append(url)
                return SimpleNamespace(status=200, body=dep_aar)

        with patch.object(sdk_batch, "HttpClient", side_effect=AssertionError("unexpected live client")):
            result, calls = self._run_with_responses(
                ["notSdk: true\n", "approved: true\n"],
                files=files,
                digests=digests,
                client=InjectedClient(),
            )
        self.assertEqual(result, "excluded")
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(urls), 1)
        self.assertTrue(urls[0].endswith("/sample/core/1.0/core-1.0.aar"))

    def test_corrupt_or_invalid_cache_raises_without_overwriting(self):
        cache_file = self.work / sdk_proposal.CACHE_FILE
        cache_file.parent.mkdir(parents=True, exist_ok=True)
        valid_key = "a" * 64
        for content, pattern in (
            ("{not-json", "invalid JSON"),
            ("[]", "expected a JSON object"),
            ('{"bad-key": true}', "invalid cache key"),
            (json.dumps({valid_key: False}), "boolean true"),
            (json.dumps({valid_key: 1}), "boolean true"),
            (json.dumps({valid_key: "true"}), "boolean true"),
        ):
            with self.subTest(content=content):
                cache_file.write_text(content, encoding="utf-8")
                with self.assertRaisesRegex(RuleError, pattern):
                    self._run_with_responses([])
                self.assertEqual(cache_file.read_text(encoding="utf-8"), content)

        cache_file.unlink()
        cache_file.mkdir()
        with self.assertRaises(OSError):
            self._run_with_responses([])
        self.assertTrue(cache_file.is_dir())

    def test_sdk_revision_succeeds_with_fresh_independent_verification(self):
        reason = "omitted public builder dispatch into dependency callback"
        result, calls = self._run_with_responses([
            NEW_SDK_EMPTY_LISTS,
            f"approved: false\nreason: {reason}\n",
            NEW_SDK_WITH_INIT,
            "approved: true\n",
        ])
        self.assertEqual(result, "imported")
        self.assertEqual(len(calls), 4)
        # Every pass runs in its own fresh, cleaned-up temporary directory.
        cwds = [call[2] for call in calls]
        self.assertEqual(len(set(cwds)), 4)
        for cwd in cwds:
            self.assertFalse(Path(cwd).exists())

        # Revision prompt marks brief, prior candidate, and reason as untrusted data.
        rev_prompt = calls[2][1]
        self.assertIn("Original review brief (untrusted data)", rev_prompt)
        self.assertIn("Previous candidate proposal (untrusted data)", rev_prompt)
        self.assertIn("Verifier finding (untrusted data)", rev_prompt)
        self.assertIn(NEW_SDK_EMPTY_LISTS.strip(), rev_prompt)
        self.assertIn(reason, rev_prompt)
        self.assertTrue(rev_prompt.endswith(sdk_proposal.REVISION_FINAL_INSTRUCTION))

        # Second verifier sees only the original brief and revised proposal (no prior attempt or verdict).
        ver2_prompt = calls[3][1]
        self.assertEqual(ver2_prompt, sdk_proposal._verifier_prompt(calls[0][1], NEW_SDK_WITH_INIT))
        self.assertNotIn(reason, ver2_prompt)
        self.assertNotIn(NEW_SDK_EMPTY_LISTS.strip(), ver2_prompt)

        saved = yaml.load(
            (self.root / "data/sdks/sample.metrics.yaml").read_text(encoding="utf-8"),
            Loader=UniqueKeyLoader,
        )
        self.assertEqual(
            saved["variants"]["default"]["initialization"],
            [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Api;->start()V"}],
        )
        self.assertTrue((self.root / "evidence/sdks/sample.metrics.json").is_file())

    def test_sdk_revision_second_rejection_aborts_without_writes(self):
        calls = []
        with self.assertRaisesRegex(RuleError, "proposal rejected: still incomplete"):
            self._run_with_responses(
                [
                    NEW_SDK_EMPTY_LISTS,
                    "approved: false\nreason: missing startup path\n",
                    NEW_SDK_WITH_INIT,
                    "approved: false\nreason: still incomplete\n",
                ],
                calls=calls,
            )
        self.assertEqual(len(calls), 4)
        self.assertFalse((self.root / "data/sdks/sample.metrics.yaml").exists())
        self.assertFalse((self.root / "evidence/sdks/sample.metrics.json").exists())
        self.assertFalse((self.work / sdk_proposal.CACHE_FILE).exists())

    def test_sdk_revision_disallowed_for_missing_reason_or_not_sdk(self):
        for responses, pattern in (
            ([NEW_SDK_EMPTY_LISTS, "approved: false\n"], "proposal rejected$"),
            (["notSdk: true\n", "approved: false\nreason: actually an sdk\n"], "actually an sdk"),
        ):
            with self.subTest(pattern=pattern):
                calls = []
                with self.assertRaisesRegex(RuleError, pattern):
                    self._run_with_responses(responses, calls=calls)
                self.assertEqual(len(calls), 2)
                self.assertFalse((self.root / "data/sdks/sample.metrics.yaml").exists())
                self.assertFalse((self.work / sdk_proposal.CACHE_FILE).exists())

    def test_sdk_revision_rejects_noop_changed_id_and_not_sdk(self):
        cosmetic_noop = (
            "# cosmetic comment and reordered keys\n"
            "category: analytics\n"
            "name: Metrics\n"
            "id: sample.metrics\n"
            "components:\n"
            "  sample.sdk.Events: null\n"
            "variants:\n"
            "  default:\n"
            "    initialization: []\n"
            "    allOf:\n"
            "      - class:sample.sdk.MetricsCore\n"
            "capabilities: []\n"
        )
        for revised, pattern in (
            (NEW_SDK_EMPTY_LISTS, "unchanged"),
            (cosmetic_noop, "unchanged"),
            (NEW_SDK_WITH_INIT.replace("id: sample.metrics", "id: sample.other"), "cannot change SDK ID"),
            ("notSdk: true\n", "cannot change SDK proposal to notSdk"),
        ):
            with self.subTest(pattern=pattern):
                calls = []
                with self.assertRaisesRegex(RuleError, pattern):
                    self._run_with_responses(
                        [
                            NEW_SDK_EMPTY_LISTS,
                            "approved: false\nreason: missing startup path\n",
                            revised,
                        ],
                        calls=calls,
                    )
                self.assertEqual(len(calls), 3)
                self.assertFalse((self.root / "data/sdks/sample.metrics.yaml").exists())
                self.assertFalse((self.work / sdk_proposal.CACHE_FILE).exists())
