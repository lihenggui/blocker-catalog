"""Exercise incremental SDK analysis with local archives and a fake Maven repository."""

import hashlib
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch
from zipfile import ZipFile

import yaml
from indexlib.storage import write_json
from sdk_batch import batch, pending
from sdk_rules import read_evidence
from test_sdk_methods import SdkFixture, archive
from test_support import FixtureClient, response

ANSWER = """id: sample.metrics
name: Metrics
category: analytics
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
components:
  sample.sdk.Events: null
"""


class SdkBatchTest(SdkFixture):
    def setUp(self):
        super().setUp()
        self.write_rule(1, ["sample.sdk"])
        self.work = self.root / ".local"
        self.client = FixtureClient(handler=lambda url, **kw: response(self.aar))
        self.component = self.root / "data/components/sample/sdk/Events.yaml"
        self.component.parent.mkdir(parents=True)
        self.component.write_text("recommendToBlock: false\ncontributor: blocker-component-index\n"
                                  "i18n: {en: {description: Original}}\n")
        self.source = self.root / "data/sdks/sample.metrics.yaml"
        self.proof = self.root / "evidence/sdks/sample.metrics.json"
        self.record()

    def record(self, coordinate="sample:metrics", versions=("1",), *, kind="service",
               name="sample.sdk.Events", digest=None, repository="https://repo1.maven.org/maven2"):
        write_json(self.store.evidence_path(coordinate), {
            "coordinate": coordinate, "repository": repository,
            "versions": {v: {"sha256": digest or self.digest, "dependencies": []} for v in versions},
            "components": [{"name": name, "type": kind}] if kind else [],
        })

    def execute(self, mode, selectors=(), **kwargs):
        self.messages = io.StringIO()
        with redirect_stdout(self.messages), redirect_stderr(self.messages):
            return batch(self.store, self.work, mode, selectors, client=self.client, **kwargs)

    def test_group_versions_and_rank_known_components_before_related_libraries(self):
        self.record("aaa:shared", kind="provider")
        self.record("sample:base", kind=None)
        self.record("zzz:other", kind=None)
        self.component.with_name("Auto.yaml").write_bytes(self.component.read_bytes())
        self.record("zzz:provider", ("1", "2", "<unknown>"), name="sample.sdk.Auto", kind="provider")
        self.record("abc:unrelated", kind=None)
        self.assertEqual(self.execute("list", include_all=True), 0)
        lines = self.messages.getvalue().splitlines()
        self.assertIn("Skipping unsupported release", self.messages.getvalue())
        self.assertEqual([line for line in lines if not line.startswith("Skipping")], [
            "zzz:provider@1 zzz:provider@2", "aaa:shared@1", "sample:metrics@1",
            "sample:base@1", "zzz:other@1", "abc:unrelated@1",
        ])
        self.assertEqual(self.client.calls, [])
        self.assertFalse(self.work.exists())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(len(list(pending(self.store, ()))), 3)
        with self.assertRaisesRegex(ValueError, "unknown versions"):
            list(pending(self.store, ["sample:metrics@3"]))

    def test_resume_saved_response_and_import_only_new_versions(self):
        before = self.component.read_bytes()
        self.record(versions=("1", "2"))
        self.assertEqual(self.execute("prepare"), 0)
        request, = self.work.rglob("brief.txt")
        inputs = json.loads(request.read_text().split("## Local analysis inputs\n\n")[1])
        group, = inputs["groups"]
        self.assertEqual(group["module"], "sample:metrics")
        self.assertEqual(group["catalogComponents"], ["sample.sdk.Events"])
        self.assertEqual(group["versions"], {"1": self.digest, "2": self.digest})
        self.assertEqual(self.execute("prepare"), 0)
        request.with_name("response.yaml").write_text(ANSWER)
        self.assertEqual(self.execute("apply"), 0, self.messages.getvalue())
        self.assertEqual(set(read_evidence(self.proof)), {"sample:metrics@1", "sample:metrics@2"})
        self.assertEqual(self.execute("run", agent=["must-not-run"]), 0)
        self.assertEqual(len(self.client.calls), 2)
        self.record(versions=("1", "2", "3"))
        agent = [sys.executable, "-c", "import sys; sys.stdin.read(); print(sys.argv[1])",
                 ANSWER.replace("null", "{recommendToBlock: true, i18n: {en: {description: Changed}}}")]
        self.assertEqual(self.execute("run", agent=agent), 0, self.messages.getvalue())
        latest, = set(self.work.rglob("brief.txt")) - {request}
        release, = json.loads(latest.read_text().split("## Local analysis inputs\n\n")[1])["groups"]
        self.assertEqual(release["versions"], {"3": self.digest})
        self.assertEqual(len(self.client.calls), 3)
        self.assertEqual(self.component.read_bytes(), before)
        module = yaml.safe_load(self.source.read_text())
        self.assertEqual(module["components"], {"sample.sdk.Events": None})
        self.assertEqual(module["variants"]["default"]["sources"], {"sample:metrics": ["1", "2", "3"]})

    def test_matching_declarations_with_different_dependencies_stay_separate_in_the_brief(self):
        self.record(versions=("1", "2"))
        path = self.store.evidence_path("sample:metrics")
        data = json.loads(path.read_text())
        data["versions"]["2"]["dependencies"] = ["sample:core"]
        write_json(path, data)
        self.assertEqual(self.execute("prepare"), 0)
        request, = self.work.rglob("brief.txt")
        groups = json.loads(request.read_text().split("## Local analysis inputs\n\n")[1])["groups"]
        self.assertEqual([(g["dependencies"], list(g["versions"])) for g in groups],
                         [([], ["1"]), (["sample:core"], ["2"])])

    def test_preparing_grouped_inputs_preserves_an_older_pending_response(self):
        key = json.dumps(["https://repo1.maven.org/maven2", {"sample:metrics@1": self.digest}], sort_keys=True)
        previous = self.work / "jobs/sample/metrics" / hashlib.sha256(key.encode()).hexdigest()
        previous.mkdir(parents=True)
        (previous / "brief.txt").write_text("Previous brief")
        (previous / "response.yaml").write_text(ANSWER)
        self.assertEqual(self.execute("prepare"), 0)
        current, = set(self.work.rglob("brief.txt")) - {previous / "brief.txt"}
        self.assertIn('"groups":', current.read_text())
        self.assertEqual((previous / "response.yaml").read_text(), ANSWER)
        self.assertEqual(self.execute("apply"), 0)
        self.assertFalse(self.proof.exists())

    def test_adding_a_release_to_a_long_history_keeps_one_group_and_one_variant(self):
        versions = [str(i) for i in range(65)]
        # The identity uses a class only. Avoid running javap twice for each copy of the fixture.
        with patch("sdk_batch.ask_agent", return_value=ANSWER), patch("indexlib.sdk._public_methods", return_value=[]):
            self.record(versions=versions[:-1])
            self.assertEqual(self.execute("run", agent=["fake"]), 0, self.messages.getvalue())
            self.record(versions=versions)
            self.assertEqual(self.execute("run", agent=["fake"]), 0, self.messages.getvalue())
        group, = json.loads(self.proof.read_text())["groups"]
        self.assertEqual(group["versions"], dict.fromkeys(versions, self.digest))
        self.assertEqual(list(pending(self.store, ())), [])

    def test_failing_module_does_not_block_others_or_repeat_without_a_retry(self):
        self.record("other:invalid", digest="a" * 64)
        self.assertEqual(self.execute("prepare"), 1)
        self.assertIn("does not match", self.messages.getvalue())
        self.assertEqual(len(list(self.work.rglob("brief.txt"))), 1)
        self.assertEqual(self.execute("prepare"), 0)
        self.assertEqual(len(self.client.calls), 2)
        self.assertEqual(self.execute("prepare", ["other:invalid"]), 1)
        self.assertEqual(len(self.client.calls), 3)
        self.assertFalse(list(self.work.rglob("*.part")))

    def test_manifest_only_crawl_hash_is_never_used_as_the_full_digest(self):
        with ZipFile(io.BytesIO(self.aar)) as source:
            manifest = source.read("AndroidManifest.xml")
        self.record(digest=hashlib.sha256(manifest).hexdigest())
        self.assertEqual(self.execute("prepare"), 0)
        request, = self.work.rglob("brief.txt")
        self.assertIn(self.digest, request.read_text())
        request.with_name("response.yaml").write_text(ANSWER)
        cached, = self.work.rglob("*.aar")
        cached.write_bytes(archive({"AndroidManifest.xml": manifest, "classes.jar": self.jar, "changed": "1"}))
        self.assertEqual(self.execute("apply"), 1)
        self.assertIn("inputs changed", self.messages.getvalue())
        self.assertFalse(self.source.exists())
        self.assertFalse(self.proof.exists())

    def test_changing_input_during_analysis_prevents_import(self):
        def change(*args, **kwargs):
            cached, = self.work.rglob("*.aar")
            cached.write_bytes(self.aar + b"changed")
            return ANSWER
        with patch("sdk_batch.ask_agent", side_effect=change):
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
        self.assertIn("AAR changed", self.messages.getvalue())
        self.assertFalse(self.source.exists())

    def test_wrong_module_id_cannot_replace_an_existing_rule(self):
        with patch("sdk_batch.ask_agent", return_value=ANSWER):
            self.assertEqual(self.execute("run", agent=["fake"]), 0)
            before = self.source.read_bytes(), self.proof.read_bytes()
            self.record("other:library")
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
            self.assertIn("unrelated SDK", self.messages.getvalue())
        self.record(versions=("1", "2"))
        with patch("sdk_batch.ask_agent", return_value=ANSWER.replace("id: sample.metrics", "id: another")):
            self.assertEqual(self.execute("run", ["sample:metrics"], agent=["fake"]), 1)
            self.assertIn("Expected SDK ID", self.messages.getvalue())
        self.assertEqual((self.source.read_bytes(), self.proof.read_bytes()), before)

    def test_invalid_model_output_can_be_corrected_offline(self):
        self.record("vendor:artifact", repository="https://vendor.example/")
        self.assertEqual(self.execute("prepare", ["vendor:artifact"]), 1)
        self.assertEqual(self.client.calls, [])
        with patch("sdk_batch.ask_agent", return_value="id: invalid"):
            self.assertEqual(self.execute("run", ["sample:metrics"], agent=["fake"]), 1)
        self.assertFalse(self.proof.exists())
        result, = self.work.rglob("response.yaml")
        result.write_text(ANSWER)
        self.assertEqual(self.execute("apply", ["sample:metrics"]), 0)
        self.assertTrue(self.source.exists())
        self.assertFalse(result.with_name("error.txt").exists())

    def test_explicit_retry_replaces_a_failed_response_and_reuses_the_archive(self):
        with patch("sdk_batch.ask_agent", side_effect=["", ANSWER]) as agent:
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
            self.assertEqual(self.execute("run", agent=["fake"]), 0)
            self.assertEqual(agent.call_count, 1)
            self.assertEqual(self.execute("run", ["sample:metrics"], agent=["fake"]), 0)
            self.assertEqual(agent.call_count, 2)
        self.assertEqual(len(self.client.calls), 1)
        self.assertTrue(self.source.exists())

    def test_one_failed_import_does_not_undo_other_jobs_or_mark_itself_complete(self):
        self.record("zzz:other")
        with patch("sdk_batch.ask_agent", side_effect=[ANSWER, ANSWER.replace("id: sample.metrics", "id: other")]):
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
        self.assertIn("Multiple SDK owners", self.messages.getvalue())
        self.assertTrue(self.source.exists())
        self.assertFalse(self.source.with_name("other.yaml").exists())
        self.assertEqual([job[0] for job in pending(self.store, ())], ["zzz:other"])

    def test_archived_releases_are_skipped_by_pending_while_newer_versions_stay_eligible(self):
        from sdk_batch import imported
        from sdk_rules import format_sdk_archive

        self.record("sample:metrics", versions=("1", "2"))
        (self.root / "config").mkdir(parents=True, exist_ok=True)
        (self.root / "config/sdk-archive.json").write_text(
            format_sdk_archive({"sample:metrics": ["1"]}),
            encoding="utf-8",
        )
        # imported() must NOT treat archived coordinates as existing catalog SDKs.
        self.assertEqual(imported(self.root), {})
        jobs = list(pending(self.store, (), include_all=True))
        self.assertEqual(len(jobs), 1)
        coord, owner, _repo, refs = jobs[0]
        self.assertEqual(coord, "sample:metrics")
        self.assertIsNone(owner)
        self.assertEqual(list(refs.keys()), ["sample:metrics@2"])

        # Archiving both versions removes the coordinate from pending completely.
        (self.root / "config/sdk-archive.json").write_text(
            format_sdk_archive({"sample:metrics": ["1", "2"]}),
            encoding="utf-8",
        )
        self.assertEqual(list(pending(self.store, (), include_all=True)), [])
