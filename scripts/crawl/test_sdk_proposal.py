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
capabilities:
  - kind: behavior-analytics
    allOf: ['class:sample.sdk.Api']
    paths:
      - ['Lsample/sdk/Api;->sharedInstance(Ljava/lang/String;)Lsample/sdk/Api;', 'Lsample/sdk/Api;-><init>()V']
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
capabilities:
  - kind: behavior-analytics
    allOf: ['class:sample.sdk.Api']
    paths:
      - ['Lsample/sdk/Api;->sharedInstance(Ljava/lang/String;)Lsample/sdk/Api;', 'Lsample/sdk/Api;-><init>()V']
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
        self.assertEqual(
            saved["capabilities"],
            [{"kind": "behavior-analytics", "allOf": ["class:sample.sdk.Api"]}],
        )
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
capabilities:
  - kind: behavior-analytics
    allOf: ['class:sample.sdk.Api']
    paths:
      - ['Lsample/sdk/Api;->sharedInstance(Ljava/lang/String;)Lsample/sdk/Api;', 'Lsample/sdk/Api;-><init>()V']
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

        # Omitting a capability path while the marker class is still present fails verification.
        omitted_cap_yaml = """id: sample.metrics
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
        aar3_path = self.aar_dir / "metrics-3.aar"
        aar3_path.write_bytes(self.aar)
        self.record("sample:metrics", ("1", "2", "3"), digest=self.digest)
        with self.assertRaisesRegex(RuleError, "missing reviewed capability path for behavior-analytics"):
            self._run_with_responses(
                [omitted_cap_yaml, "approved: true\n"],
                owner="sample.metrics",
                files={"sample:metrics@3": aar3_path},
                digests={"sample:metrics@3": self.digest},
            )

        # Removing the capability marker class in a later release allows capabilities: [] cleanly.
        compiled_min = compile_classes({
            "sample/sdk/MetricsCore.java": "package sample.sdk; public class MetricsCore {}",
        })
        aar4 = archive({
            "AndroidManifest.xml": b'<manifest package="sample.sdk"/>',
            "classes.jar": archive(compiled_min),
        })
        digest4 = hashlib.sha256(aar4).hexdigest()
        aar4_path = self.aar_dir / "metrics-4.aar"
        aar4_path.write_bytes(aar4)
        self.record("sample:metrics", ("1", "2", "4"), digest=digest4)
        removed_marker_yaml = """id: sample.metrics
name: Metrics
category: analytics
capabilities: []
variants:
  trimmed:
    allOf: ['class:sample.sdk.MetricsCore']
    initialization: []
"""
        result4, _ = self._run_with_responses(
            [removed_marker_yaml, "approved: true\n"],
            owner="sample.metrics",
            files={"sample:metrics@4": aar4_path},
            digests={"sample:metrics@4": digest4},
        )
        self.assertEqual(result4, "imported")

    def test_existing_capabilityless_sdk_auto_reverifies_history_when_acquiring_first_capability(self):
        compiled = compile_classes({
            "sample/push/PushClient.java": (
                "package sample.push;\n"
                "public class PushClient {\n"
                "  public static void registerToken(String token) { PushBridge.sendToken(token); }\n"
                "}\n"
            ),
            "sample/push/PushBridge.java": (
                "package sample.push;\n"
                "class PushBridge {\n"
                "  static void sendToken(String token) {}\n"
                "}\n"
            ),
        })
        push_aar = archive({
            "AndroidManifest.xml": b'<manifest package="sample.push"/>',
            "classes.jar": archive(compiled),
        })
        push_digest = hashlib.sha256(push_aar).hexdigest()

        # Seed an existing legacy SDK without capabilities and with historical release @1.
        src = self.root / "data/sdks/sample.push.yaml"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text(
            "id: sample.push\nname: Sample Push\ncategory: push-notifications\n"
            "variants:\n  default:\n    sources:\n      'sample:push': ['1']\n"
            "    allOf: ['class:sample.push.PushClient']\n",
            encoding="utf-8",
        )
        ev = self.root / "evidence/sdks/sample.push.json"
        ev.parent.mkdir(parents=True, exist_ok=True)
        ev.write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:push",
                    "namespace": "sample.push",
                    "declarations": ["class:sample.push.PushClient"],
                    "versions": {"1": push_digest},
                }]
            }),
            encoding="utf-8",
        )
        self.record("sample:push", ("1", "2"), digest=push_digest)
        self.catalog = import_context(self.root)

        aar2_path = self.aar_dir / "push-2.aar"
        aar2_path.write_bytes(push_aar)
        downloaded = []

        class HistoryClient:
            def get(self, url, *, limit=None):
                downloaded.append(url)
                return SimpleNamespace(status=200, body=push_aar)

        proposal_with_push = """id: sample.push
name: Sample Push
category: push-notifications
capabilities:
  - kind: push-messaging
    allOf: ['class:sample.push.PushClient']
    paths:
      - ['Lsample/push/PushClient;->registerToken(Ljava/lang/String;)V', 'Lsample/push/PushBridge;->sendToken(Ljava/lang/String;)V']
variants:
  default:
    allOf: ['class:sample.push.PushClient']
    initialization: []
"""
        result, _ = self._run_with_responses(
            [proposal_with_push, "approved: true\n"],
            owner="sample.push",
            files={"sample:push@2": aar2_path},
            digests={"sample:push@2": push_digest},
            client=HistoryClient(),
        )
        self.assertEqual(result, "imported")
        self.assertEqual(len(downloaded), 1)
        self.assertTrue(downloaded[0].endswith("/sample/push/1/push-1.aar"))
        saved = yaml.load(src.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
        self.assertEqual(saved["capabilities"], [{"kind": "push-messaging", "allOf": ["class:sample.push.PushClient"]}])
        saved_ev = json.loads(ev.read_text(encoding="utf-8"))
        self.assertEqual(saved_ev["groups"][0]["behavior"]["paths"][0]["kind"], "push-messaging")

    def test_historical_reverification_preserves_distinct_old_paths_and_rejects_current_unsupported_claims(self):
        compiled_v1 = compile_classes({
            "sample/evolve/Tracker.java": (
                "package sample.evolve;\n"
                "public class Tracker { public static void trackV1() { Events.send(); } }\n"
                "class Events { static void send() {} }\n"
            ),
        })
        compiled_v2 = compile_classes({
            "sample/evolve/Tracker.java": (
                "package sample.evolve;\n"
                "public class Tracker { public static void trackV2() { Events.send(); } }\n"
                "class Events { static void send() {} }\n"
            ),
            "sample/evolve/PushClient.java": (
                "package sample.evolve;\n"
                "public class PushClient { public static void register() { PushBridge.send(); } }\n"
                "class PushBridge { static void send() {} }\n"
            ),
        })
        aar_v1 = archive({"AndroidManifest.xml": b'<manifest package="sample.evolve"/>', "classes.jar": archive(compiled_v1)})
        aar_v2 = archive({"AndroidManifest.xml": b'<manifest package="sample.evolve"/>', "classes.jar": archive(compiled_v2)})
        sha_v1 = hashlib.sha256(aar_v1).hexdigest()
        sha_v2 = hashlib.sha256(aar_v2).hexdigest()
        tracker_v1_sha = hashlib.sha256(compiled_v1["sample/evolve/Tracker.class"]).hexdigest()

        # Seed @1 with reviewed analytics path (trackV1) and no PushClient.
        src = self.root / "data/sdks/sample.evolve.yaml"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text(
            "id: sample.evolve\nname: Evolve\ncategory: analytics\n"
            "capabilities:\n  - kind: behavior-analytics\n    allOf: ['class:sample.evolve.Tracker']\n"
            "variants:\n  default:\n    sources:\n      'sample:evolve': ['1']\n"
            "    allOf: ['class:sample.evolve.Tracker']\n",
            encoding="utf-8",
        )
        ev = self.root / "evidence/sdks/sample.evolve.json"
        ev.parent.mkdir(parents=True, exist_ok=True)
        ev.write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:evolve",
                    "namespace": "sample.evolve",
                    "declarations": ["class:sample.evolve.Tracker"],
                    "behavior": {
                        "classes": {"sample.evolve.Tracker": tracker_v1_sha},
                        "paths": [{
                            "kind": "behavior-analytics",
                            "path": ["Lsample/evolve/Tracker;->trackV1()V", "Lsample/evolve/Events;->send()V"],
                        }],
                    },
                    "versions": {"1": sha_v1},
                }]
            }),
            encoding="utf-8",
        )
        self.record("sample:evolve", ("1", "2"), digest=sha_v1)
        self.catalog = import_context(self.root)

        aar_v2_path = self.aar_dir / "evolve-2.aar"
        aar_v2_path.write_bytes(aar_v2)

        class HistoryClient:
            def get(self, url, *, limit=None):
                return SimpleNamespace(status=200, body=aar_v1)

        proposal_v2 = """id: sample.evolve
name: Evolve
category: analytics
capabilities:
  - kind: behavior-analytics
    allOf: ['class:sample.evolve.Tracker']
    paths:
      - ['Lsample/evolve/Tracker;->trackV2()V', 'Lsample/evolve/Events;->send()V']
  - kind: push-messaging
    allOf: ['class:sample.evolve.PushClient']
    paths:
      - ['Lsample/evolve/PushClient;->register()V', 'Lsample/evolve/PushBridge;->send()V']
variants:
  default:
    allOf: ['class:sample.evolve.Tracker']
    initialization: []
"""
        result, _ = self._run_with_responses(
            [proposal_v2, "approved: true\n"],
            owner="sample.evolve",
            files={"sample:evolve@2": aar_v2_path},
            digests={"sample:evolve@2": sha_v2},
            client=HistoryClient(),
        )
        self.assertEqual(result, "imported")
        saved_records = sdk_proposal.read_evidence(ev)
        self.assertEqual(
            saved_records["sample:evolve@1"]["behavior"]["paths"],
            [{"kind": "behavior-analytics", "path": ["Lsample/evolve/Tracker;->trackV1()V", "Lsample/evolve/Events;->send()V"]}],
        )
        self.assertIsNone(saved_records["sample:evolve@1"]["behavior"]["classes"]["sample.evolve.PushClient"])
        self.assertEqual(len(saved_records["sample:evolve@2"]["behavior"]["paths"]), 2)

        # Inverse case: a proposal claiming push-messaging on @3 where PushClient was removed
        # must fail verifier.finish() even though historical @2 contains PushClient.
        aar_v3_path = self.aar_dir / "evolve-3.aar"
        aar_v3_path.write_bytes(aar_v1)
        self.record("sample:evolve", ("1", "2", "3"), digest=sha_v1)

        class MultiHistoryClient:
            def get(self, url, *, limit=None):
                return SimpleNamespace(status=200, body=aar_v2 if url.endswith("/2/evolve-2.aar") else aar_v1)

        unsupported_v3 = """id: sample.evolve
name: Evolve
category: analytics
capabilities:
  - kind: behavior-analytics
    allOf: ['class:sample.evolve.Tracker']
    paths:
      - ['Lsample/evolve/Tracker;->trackV1()V', 'Lsample/evolve/Events;->send()V']
  - kind: push-messaging
    allOf: ['class:sample.evolve.PushClient']
    paths:
      - ['Lsample/evolve/PushClient;->register()V', 'Lsample/evolve/PushBridge;->send()V']
variants:
  default:
    allOf: ['class:sample.evolve.Tracker']
    initialization: []
"""
        with self.assertRaisesRegex(RuleError, "unused or unverified capability path for push-messaging"):
            self._run_with_responses(
                [unsupported_v3, "approved: true\n"],
                owner="sample.evolve",
                files={"sample:evolve@3": aar_v3_path},
                digests={"sample:evolve@3": sha_v1},
                client=MultiHistoryClient(),
            )

    def test_new_sdk_requires_verified_capability_and_deterministic_canonical_category(self):
        # Empty capabilities on a new module must be rejected before verifier.
        empty_caps = NEW_SDK_EMPTY_LISTS.replace(
            "capabilities:\n  - kind: behavior-analytics\n    allOf: ['class:sample.sdk.Api']\n"
            "    paths:\n      - ['Lsample/sdk/Api;->sharedInstance(Ljava/lang/String;)Lsample/sdk/Api;', 'Lsample/sdk/Api;-><init>()V']\n",
            "capabilities: []\n",
        )
        calls = []
        with self.assertRaisesRegex(RuleError, "new SDK requires at least one verified capability"):
            self._run_with_responses([empty_caps], calls=calls)
        self.assertEqual(len(calls), 1)

        # Category mismatch against deterministic primary capability category is rejected before verifier.
        for bad_category in ("privacy", "advertising", "push", "custom-free-text"):
            with self.subTest(category=bad_category):
                bad_calls = []
                with self.assertRaisesRegex(RuleError, "new SDK category must be 'analytics'"):
                    self._run_with_responses(
                        [NEW_SDK_EMPTY_LISTS.replace("category: analytics", f"category: {bad_category}")],
                        calls=bad_calls,
                    )
                self.assertEqual(len(bad_calls), 1)

        # Realistic bytecode fixtures for push, crash, geofencing, and 1-hop dependency ad delegation.
        compiled = compile_classes({
            "external/adcore/AdCore.java": (
                "package external.adcore;\n"
                "public class AdCore { public static void requestBanner(String unit) {} }\n"
            ),
            "sample/real/PushClient.java": (
                "package sample.real;\n"
                "public class PushClient { public static void registerToken(String t) { PushTransport.send(t); } }\n"
                "class PushTransport { static void send(String t) {} }\n"
            ),
            "sample/real/CrashCapture.java": (
                "package sample.real;\n"
                "public class CrashCapture { public static void report(Throwable t) { CrashUpload.enqueue(t); } }\n"
                "class CrashUpload { static void enqueue(Throwable t) {} }\n"
            ),
            "sample/real/GeoMonitor.java": (
                "package sample.real;\n"
                "public class GeoMonitor { public static void addGeofence(String id) { RegionStore.watch(id); } }\n"
                "class RegionStore { static void watch(String id) {} }\n"
            ),
            "sample/real/AdAdapter.java": (
                "package sample.real;\n"
                "import external.adcore.AdCore;\n"
                "public class AdAdapter {\n"
                "  public static void loadAd(String unit) { AdCore.requestBanner(unit); }\n"
                "  public static void trackClick(String id) { EventQueue.enqueue(id); }\n"
                "}\n"
                "class EventQueue { static void enqueue(String id) {} }\n"
            ),
        })
        real_aar = archive({
            "AndroidManifest.xml": b'<manifest package="sample.real"/>',
            "classes.jar": archive({k: v for k, v in compiled.items() if k.startswith("sample/real/")}),
        })
        real_digest = hashlib.sha256(real_aar).hexdigest()
        real_path = self.aar_dir / "real-1.aar"
        real_path.write_bytes(real_aar)
        self.record("sample:real", ("1",), digest=real_digest)

        for sdk_id, category, cap_block in (
            (
                "sample.push",
                "push",
                "  - kind: push-messaging\n    allOf: ['class:sample.real.PushClient']\n"
                "    paths:\n      - ['Lsample/real/PushClient;->registerToken(Ljava/lang/String;)V', 'Lsample/real/PushTransport;->send(Ljava/lang/String;)V']\n",
            ),
            (
                "sample.crash",
                "crash",
                "  - kind: crash-reporting\n    allOf: ['class:sample.real.CrashCapture']\n"
                "    paths:\n      - ['Lsample/real/CrashCapture;->report(Ljava/lang/Throwable;)V', 'Lsample/real/CrashUpload;->enqueue(Ljava/lang/Throwable;)V']\n",
            ),
            (
                "sample.geo",
                "location",
                "  - kind: geofencing-proximity\n    allOf: ['class:sample.real.GeoMonitor']\n"
                "    paths:\n      - ['Lsample/real/GeoMonitor;->addGeofence(Ljava/lang/String;)V', 'Lsample/real/RegionStore;->watch(Ljava/lang/String;)V']\n",
            ),
            (
                "sample.adbridge",
                "advertising",
                "  - kind: ad-mediation\n    allOf: ['class:sample.real.AdAdapter']\n"
                "    paths:\n      - ['Lsample/real/AdAdapter;->loadAd(Ljava/lang/String;)V', 'Lexternal/adcore/AdCore;->requestBanner(Ljava/lang/String;)V']\n"
                "  - kind: behavior-analytics\n    allOf: ['class:sample.real.AdAdapter']\n"
                "    paths:\n      - ['Lsample/real/AdAdapter;->trackClick(Ljava/lang/String;)V', 'Lsample/real/EventQueue;->enqueue(Ljava/lang/String;)V']\n",
            ),
        ):
            with self.subTest(sdk_id=sdk_id):
                yaml_doc = (
                    f"id: {sdk_id}\nname: {sdk_id}\ncategory: {category}\ncapabilities:\n{cap_block}"
                    "variants:\n  default:\n    allOf: ['class:sample.real.AdAdapter']\n    initialization: []\n"
                )
                result, _ = self._run_with_responses(
                    [yaml_doc, "approved: true\n"],
                    files={"sample:real@1": real_path},
                    digests={"sample:real@1": real_digest},
                )
                self.assertEqual(result, "imported")
                saved = yaml.load((self.root / f"data/sdks/{sdk_id}.yaml").read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
                self.assertEqual(saved["category"], category)
                (self.root / f"data/sdks/{sdk_id}.yaml").unlink()
                (self.root / f"evidence/sdks/{sdk_id}.json").unlink()
                self.catalog = import_context(self.root)

        # Multi-capability ad + analytics must deterministically use 'advertising', not 'analytics'.
        wrong_multi = (
            "id: sample.adbridge\nname: Bridge\ncategory: analytics\ncapabilities:\n"
            "  - kind: ad-mediation\n    allOf: ['class:sample.real.AdAdapter']\n"
            "    paths:\n      - ['Lsample/real/AdAdapter;->loadAd(Ljava/lang/String;)V', 'Lexternal/adcore/AdCore;->requestBanner(Ljava/lang/String;)V']\n"
            "  - kind: behavior-analytics\n    allOf: ['class:sample.real.AdAdapter']\n"
            "    paths:\n      - ['Lsample/real/AdAdapter;->trackClick(Ljava/lang/String;)V', 'Lsample/real/EventQueue;->enqueue(Ljava/lang/String;)V']\n"
            "variants:\n  default:\n    allOf: ['class:sample.real.AdAdapter']\n    initialization: []\n"
        )
        with self.assertRaisesRegex(RuleError, "new SDK category must be 'advertising'"):
            self._run_with_responses([wrong_multi], files={"sample:real@1": real_path}, digests={"sample:real@1": real_digest})

    def test_out_of_scope_typed_cache_and_bidirectional_revision_recovery(self):
        # Approved outOfScope is excluded and stored with typed reason in exclusions.json.
        result, calls = self._run_with_responses(["outOfScope: true\n", "approved: true\n"])
        self.assertEqual(result, "excluded")
        self.assertEqual(len(calls), 2)
        self.assertFalse((self.root / "data/sdks/sample.metrics.yaml").exists())
        cached_map = json.loads((self.work / sdk_proposal.CACHE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(list(cached_map.values()), ["out_of_scope"])
        result_cached, calls_cached = self._run_with_responses([])
        self.assertEqual(result_cached, "cached")
        self.assertEqual(calls_cached, [])

        # False-negative outOfScope rejected by verifier recovers into verified SDK via revision.
        (self.work / sdk_proposal.CACHE_FILE).unlink()
        reason = "missed behavior-analytics path in Api.sharedInstance"
        rev_calls = []
        result_rev, _ = self._run_with_responses(
            [
                "outOfScope: true\n",
                f"approved: false\nreason: {reason}\n",
                NEW_SDK_WITH_INIT,
                "approved: true\n",
            ],
            calls=rev_calls,
        )
        self.assertEqual(result_rev, "imported")
        self.assertEqual(len(rev_calls), 4)
        self.assertIn(reason, rev_calls[2][1])
        self.assertNotIn("Preserve the SDK identity", rev_calls[2][1])
        self.assertTrue((self.root / "data/sdks/sample.metrics.yaml").is_file())

        # Existing owner cannot return outOfScope directly or via revision.
        with self.assertRaisesRegex(RuleError, "outOfScope is not allowed"):
            self._run_with_responses(["outOfScope: true\n"], owner="sample.metrics")
        with self.assertRaisesRegex(RuleError, "outOfScope is not allowed"):
            self._run_with_responses(
                [
                    NEW_SDK_WITH_INIT,
                    "approved: false\nreason: missing init\n",
                    "outOfScope: true\n",
                ],
                owner="sample.metrics",
            )

        # False-positive new SDK proposal rejected by verifier can revise into verified outOfScope.
        (self.root / "data/sdks/sample.metrics.yaml").unlink()
        (self.root / "evidence/sdks/sample.metrics.json").unlink()
        self.catalog = import_context(self.root)
        fp_calls = []
        result_fp, _ = self._run_with_responses(
            [
                NEW_SDK_EMPTY_LISTS,
                "approved: false\nreason: functional library with no real analytics implementation\n",
                "outOfScope: true\n",
                "approved: true\n",
            ],
            calls=fp_calls,
        )
        self.assertEqual(result_fp, "excluded")
        self.assertEqual(len(fp_calls), 4)
        self.assertFalse((self.root / "data/sdks/sample.metrics.yaml").exists())
        cached_fp = json.loads((self.work / sdk_proposal.CACHE_FILE).read_text(encoding="utf-8"))
        self.assertEqual(list(cached_fp.values()), ["out_of_scope"])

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
            "outOfScope: 1\n",
            "outOfScope: false\n",
            "outOfScope: true\nextra: 1\n",
            # Unhashable YAML values must raise RuleError, never TypeError.
            NEW_SDK_EMPTY_LISTS.replace("category: analytics", "category: [analytics]"),
            NEW_SDK_EMPTY_LISTS.replace("kind: behavior-analytics", "kind: [behavior-analytics]"),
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
            ('{"bad-key": "not_sdk"}', "invalid cache key"),
            (json.dumps({valid_key: True}), "cache values must be one of"),
            (json.dumps({valid_key: False}), "cache values must be one of"),
            (json.dumps({valid_key: 1}), "cache values must be one of"),
            (json.dumps({valid_key: "true"}), "cache values must be one of"),
            (json.dumps({valid_key: "unknown"}), "cache values must be one of"),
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
            "capabilities:\n"
            "  - kind: behavior-analytics\n"
            "    allOf:\n"
            "      - class:sample.sdk.Api\n"
            "    paths:\n"
            "      - - 'Lsample/sdk/Api;->sharedInstance(Ljava/lang/String;)Lsample/sdk/Api;'\n"
            "        - 'Lsample/sdk/Api;-><init>()V'\n"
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
