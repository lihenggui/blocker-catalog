"""Fixture-only tests for SDK capability extraction, validation, ingestion and backfill."""

import hashlib
import json
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import yaml
from indexlib.storage import write_json
from sdk_analysis import import_context, ingest, ingest_capabilities, prepare_analysis
from test_support import FixtureTest

_RULES_DIR = str(Path(__file__).resolve().parents[1] / "rules")
if _RULES_DIR not in sys.path:
    sys.path.append(_RULES_DIR)
from rulelib import RuleError, write_text
from sdk_rules import compile_rules, read_evidence, read_module

TRACK_V1 = "Lsample/sdk/Tracker;->trackV1(Ljava/lang/String;)V"
TRACK_V2 = "Lsample/sdk/Tracker;->trackV2(Ljava/lang/String;)V"
TRACK_INIT = "Lsample/sdk/Tracker;-><init>(Ljava/lang/String;)V"
SEND = "Lsample/sdk/Uploader;->send(Ljava/lang/String;)V"
POST = "Lsample/sdk/Http;->post(Ljava/lang/String;)V"
POST_INT = "Lsample/sdk/Http;->post(I)V"
AD_LOAD = "Lsample/sdk/AdLoader;->load()V"
GET_PROP = "Ljava/lang/System;->getProperty(Ljava/lang/String;)Ljava/lang/String;"
EXTRA_SEND = "Lextra/pkg/ExtraTracker;->send(Ljava/lang/String;)V"
EXTRA_SEND_V2 = "Lextra/pkg/ExtraTracker;->sendV2(Ljava/lang/String;)V"
SUB_SEND = "Lextra/pkg/sub/SubTracker;->send(Ljava/lang/String;)V"
PLATFORM_LOAD = "Landroidx/ads/PlatformAd;->load(Ljava/lang/String;)V"
BUNDLED_LOAD = "Lthirdparty/lib/BundledAd;->load(Ljava/lang/String;)V"


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def archive(entries):
    buffer = BytesIO()
    with ZipFile(buffer, "w") as zipped:
        for name, data in entries.items():
            zipped.writestr(name, data)
    return buffer.getvalue()


def compile_classes(sources):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        files = []
        for rel, code in sources.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(code, encoding="utf-8")
            files.append(str(path))
        subprocess.run(["javac", "-proc:none", "-d", directory, *files], check=True)
        return {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in sorted(root.rglob("*.class"))
        }


def make_aar(package, class_entries, *, services=(".Events",), extra_entries=None):
    service_xml = "".join(f'<service android:name="{name}"/>' for name in services)
    manifest = (
        f'<manifest package="{package}" xmlns:android="http://schemas.android.com/apk/res/android">'
        f"<application>{service_xml}</application></manifest>"
    )
    entries = {"AndroidManifest.xml": manifest, "classes.jar": archive(class_entries)}
    if extra_entries:
        entries.update(extra_entries)
    return archive(entries)


def cap(kind, markers, *paths):
    if isinstance(markers, str):
        markers = [markers]
    return {"kind": kind, "allOf": [f"class:{m}" for m in markers], "paths": [list(p) for p in paths]}


class SdkCapabilitiesTest(FixtureTest):
    @classmethod
    def setUpClass(cls):
        cls.v1_classes = compile_classes({
            "sample/sdk/Http.java": "package sample.sdk; public class Http { public static void post(String b) {} public static void post(int c) {} }",
            "sample/sdk/Uploader.java": "package sample.sdk; public class Uploader { public static void send(String b) { Http.post(b); } }",
            "sample/sdk/Tracker.java": "package sample.sdk; public class Tracker { public Tracker(String k) { Uploader.send(k); } public static void trackV1(String e) { Uploader.send(e); } }",
            "sample/sdk/AdLoader.java": 'package sample.sdk; public class AdLoader { public static void load() { Http.post("ad"); } }',
            "sample/sdk/Stub.java": "package sample.sdk; public class Stub { public static void noop() {} }",
            "sample/sdk/Events.java": "package sample.sdk; public class Events {}",
        })
        cls.v2_classes = compile_classes({
            "sample/sdk/Http.java": "package sample.sdk; public class Http { public static void post(String b) {} }",
            "sample/sdk/Uploader.java": "package sample.sdk; public class Uploader { public static void send(String b) { Http.post(b); } }",
            "sample/sdk/Tracker.java": "package sample.sdk; public class Tracker { public static void trackV2(String e) { Uploader.send(e); } }",
            "sample/sdk/Events.java": "package sample.sdk; public class Events {}",
        })
        cls.stub_classes = compile_classes({
            "sample/sdk/Http.java": "package sample.sdk; public class Http { public static void post(String b) {} }",
            "sample/sdk/Uploader.java": "package sample.sdk; public class Uploader { public static void send(String b) {} }",
            "sample/sdk/Tracker.java": "package sample.sdk; public class Tracker { public static void trackV1(String e) {} }",
            "sample/sdk/Events.java": "package sample.sdk; public class Events {}",
        })
        compiled_extra = compile_classes({
            "sample/sdk/Tracker.java": "package sample.sdk; public class Tracker { public static void init() {} public static void track(String v) { System.getProperty(v); } }",
            "sample/sdk/AltTracker.java": "package sample.sdk; public class AltTracker { public static void track(String v) { System.getProperty(v); } }",
            "extra/pkg/ExtraTracker.java": "package extra.pkg; public class ExtraTracker { public static void send(String v) { System.getProperty(v); } public static void sendV2(String v) { System.getProperty(v); } }",
            "extra/pkg/sub/SubTracker.java": "package extra.pkg.sub; public class SubTracker { public static void send(String v) { System.getProperty(v); } }",
            "androidx/ads/PlatformAd.java": "package androidx.ads; public class PlatformAd { public static void load(String v) { System.getProperty(v); } }",
            "prior/pkg/InitApi.java": "package prior.pkg; public class InitApi { public static void start() {} }",
            "thirdparty/lib/BundledAd.java": "package thirdparty.lib; public class BundledAd { public static void load(String v) { System.getProperty(v); } }",
        })
        extra_classes = {p: d for p, d in compiled_extra.items() if not p.startswith("thirdparty/")}
        bundled_jar = archive({p: d for p, d in compiled_extra.items() if p.startswith("thirdparty/")})
        cls.aar_v1 = make_aar("sample.sdk", cls.v1_classes)
        cls.aar_v2 = make_aar("sample.sdk", cls.v2_classes)
        cls.aar_stub = make_aar("sample.sdk", cls.stub_classes)
        cls.aar_extra = make_aar("sample.sdk", extra_classes, services=(), extra_entries={"libs/thirdparty.jar": bundled_jar})
        cls.aar_extra_v2 = make_aar(
            "sample.sdk", extra_classes, services=(),
            extra_entries={"libs/thirdparty.jar": bundled_jar, "R.txt": "int id x 0x1\n"},
        )

    def setUp(self):
        super().setUp()
        self.write_rule(1, ["sample.sdk"])
        for attr, name, data in (
            ("p1", "v1.aar", self.aar_v1),
            ("p2", "v2.aar", self.aar_v2),
            ("p_stub", "stub.aar", self.aar_stub),
            ("p_extra", "extra.aar", self.aar_extra),
            ("p_extra_v2", "extra-v2.aar", self.aar_extra_v2),
        ):
            path = self.root / name
            path.write_bytes(data)
            setattr(self, attr, path)

    def _answer(self, capabilities=None, *, sdk_id="sample.metrics", variant="class:sample.sdk.Tracker",
                v2_rule_id=1, extra_packages=None):
        doc = {"id": sdk_id, "name": "Example Metrics", "category": "analytics"}
        if v2_rule_id is not None:
            doc["v2RuleId"] = v2_rule_id
        if capabilities is not None:
            doc["capabilities"] = capabilities
        if extra_packages is not None:
            doc["additionalPackages"] = list(extra_packages)
        doc["variants"] = {"standard": {"allOf": [variant]}}
        return yaml.safe_dump(doc, sort_keys=False)

    def _write_sdk(self, sdk_id, yaml_text, module, versions, *,
                   declarations=("class:sample.sdk.Tracker",), components=None):
        source = self.root / f"data/sdks/{sdk_id}.yaml"
        proof = self.root / f"evidence/sdks/{sdk_id}.json"
        write_text(source, yaml_text)
        group = {"module": module, "namespace": "sample.sdk", "declarations": list(declarations), "versions": versions}
        if components is not None:
            group["components"] = list(components)
        write_text(proof, json.dumps({"groups": [group]}, indent=2) + "\n")
        return source, proof

    def test_prepare_analysis_groups_equivalent_implementations_and_caches_identical_aars(self):
        write_json(self.store.evidence_path("sample:sdk"), {
            "coordinate": "sample:sdk",
            "repository": "https://repo1.maven.org/maven2",
            "versions": {
                "1.0": {"sha256": sha256(self.aar_v1), "dependencies": []},
                "1.1": {"sha256": sha256(self.aar_v1), "dependencies": ["sample:core"]},
                "2.0": {"sha256": sha256(self.aar_v2), "dependencies": []},
            },
            "components": [],
        })
        p1_copy = self.root / "v1-copy.aar"
        p1_copy.write_bytes(self.aar_v1)
        files = {"sample:sdk@1.0": self.p1, "sample:sdk@1.1": p1_copy, "sample:sdk@2.0": self.p2}
        with patch("sdk_analysis.inspect_aar", wraps=__import__("indexlib.sdk", fromlist=["inspect_aar"]).inspect_aar) as spy_aar, \
             patch("sdk_capabilities.inspect_behavior", wraps=__import__("indexlib.behavior", fromlist=["inspect_behavior"]).inspect_behavior) as spy_beh:
            prompt, digests = prepare_analysis(self.store, files)
        self.assertEqual((spy_aar.call_count, spy_beh.call_count), (2, 2))
        self.assertEqual(digests["sample:sdk@1.0"], sha256(self.aar_v1))
        self.assertEqual(digests["sample:sdk@2.0"], sha256(self.aar_v2))

        inputs = json.loads(prompt.split("## Local analysis inputs\n\n")[1])
        groups, implementations = inputs["groups"], inputs["implementations"]
        self.assertEqual((len(groups), len(implementations)), (3, 2))
        by_version = {next(iter(g["versions"])): g["implementation"] for g in groups}
        self.assertEqual(by_version["1.0"], by_version["1.1"])
        self.assertNotEqual(by_version["1.0"], by_version["2.0"])
        impl_v1 = implementations[by_version["1.0"]]
        self.assertIn(SEND, impl_v1["sample.sdk.Tracker"][TRACK_V1])
        self.assertIn(SEND, impl_v1["sample.sdk.Tracker"][TRACK_INIT])
        self.assertNotIn("Lsample/sdk/Stub;->noop()V", impl_v1.get("sample.sdk.Stub", {}))

        # classes.jar extra packages are visible; platform classes and bundled libs are excluded.
        extra_prompt, _ = prepare_analysis(self.store, {"sample:extra@1.0": self.p_extra})
        extra_impl = next(iter(json.loads(extra_prompt.split("## Local analysis inputs\n\n")[1])["implementations"].values()))
        self.assertIn("extra.pkg.ExtraTracker", extra_impl)
        self.assertNotIn("androidx.ads.PlatformAd", extra_impl)
        self.assertNotIn("thirdparty.lib.BundledAd", extra_impl)

    def test_ingest_normalizes_yaml_verifies_multi_release_and_multihop_paths_and_omits_behavior_without_capabilities(self):
        source_no_cap, proof_no_cap = ingest(self.root, self._answer(), {"sample:sdk@1.0": self.p1})
        self.assertNotIn("capabilities", yaml.safe_load((self.root / source_no_cap).read_text()))
        self.assertNotIn("behavior", read_evidence(self.root / proof_no_cap)["sample:sdk@1.0"])
        (self.root / source_no_cap).unlink()
        (self.root / proof_no_cap).unlink()

        caps = [
            cap("behavior-analytics", ["sample.sdk.Uploader", "sample.sdk.Tracker"],
                [TRACK_V1, SEND, POST], [TRACK_V2, SEND, POST]),
            cap("ad-serving", "sample.sdk.AdLoader", [AD_LOAD, POST]),
            cap("ad-measurement", "sample.sdk.Tracker", [TRACK_INIT, SEND], [TRACK_V2, SEND]),
        ]
        source, proof = ingest(self.root, self._answer(caps), {"sample:sdk@1.0": self.p1, "sample:sdk@2.0": self.p2})
        saved_doc = yaml.safe_load((self.root / source).read_text())
        self.assertEqual(saved_doc["capabilities"], [
            {"kind": "ad-measurement", "allOf": ["class:sample.sdk.Tracker"]},
            {"kind": "ad-serving", "allOf": ["class:sample.sdk.AdLoader"]},
            {"kind": "behavior-analytics", "allOf": ["class:sample.sdk.Tracker", "class:sample.sdk.Uploader"]},
        ])

        records = read_evidence(self.root / proof)
        b1, b2 = records["sample:sdk@1.0"]["behavior"], records["sample:sdk@2.0"]["behavior"]
        self.assertEqual(b1["classes"]["sample.sdk.Tracker"], sha256(self.v1_classes["sample/sdk/Tracker.class"]))
        self.assertEqual(b1["classes"]["sample.sdk.AdLoader"], sha256(self.v1_classes["sample/sdk/AdLoader.class"]))
        self.assertIsNone(b2["classes"]["sample.sdk.AdLoader"])
        self.assertEqual((len(b1["paths"]), len(b2["paths"])), (3, 2))

        compiled = compile_rules(self.root, {1})
        sdk, = json.loads(compiled.payload)["sdks"]
        self.assertEqual(sdk["id"], "rule-1")
        self.assertEqual(sdk["category"], "analytics")
        self.assertEqual(sdk["capabilities"], ["ad-measurement", "ad-serving", "behavior-analytics"])
        self.assertNotIn(b"AdLoader", compiled.payload)

    def test_ingest_rejects_forged_unused_cyclic_and_mismatched_owner_paths(self):
        cases = [
            ("wrong overload", [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, POST_INT])]),
            ("unused extra path", [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND], [TRACK_INIT, SEND])]),
            ("forged second path", [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND], ["Lsample/sdk/Tracker;->missing()V", SEND])]),
            ("caller owner mismatch", [cap("behavior-analytics", ["sample.sdk.Tracker", "sample.sdk.Uploader"], [TRACK_V1, SEND])]),
            ("cyclic path", [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, TRACK_V1])]),
            ("unknown kind", [cap("invented-kind", "sample.sdk.Tracker", [TRACK_V1, SEND])]),
            ("empty list", []),
        ]
        for label, caps in cases:
            with self.subTest(case=label), self.assertRaises(RuleError):
                ingest(self.root, self._answer(caps), {"sample:sdk@1.0": self.p1})
            self.assertFalse((self.root / "data/sdks/sample.metrics.yaml").exists())
            self.assertFalse((self.root / "evidence/sdks/sample.metrics.json").exists())

    def test_ingest_rejects_stubs_and_enforces_explicit_additional_packages(self):
        v1_cap = [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND])]
        extra_cap = [cap("ad-serving", "extra.pkg.ExtraTracker", [EXTRA_SEND, GET_PROP])]
        sub_cap = [cap("ad-serving", "extra.pkg.sub.SubTracker", [SUB_SEND, GET_PROP])]
        platform_cap = [cap("ad-serving", "androidx.ads.PlatformAd", [PLATFORM_LOAD, GET_PROP])]
        bundled_cap = [cap("ad-serving", "thirdparty.lib.BundledAd", [BUNDLED_LOAD, GET_PROP])]

        rejections = [
            ("stub only", self._answer(v1_cap), {"sample:sdk@1.0": self.p_stub}, RuleError, "verified in bytecode"),
            ("real plus stub", self._answer(v1_cap), {"sample:sdk@1.0": self.p1, "sample:sdk@2.0": self.p_stub}, RuleError, "verified in bytecode"),
            ("outside namespace", self._answer(extra_cap), {"sample:sdk@1.0": self.p_extra}, RuleError, "outside SDK namespace"),
            ("subpackage not exact", self._answer(sub_cap, extra_packages=["extra.pkg"]), {"sample:sdk@1.0": self.p_extra}, RuleError, "outside SDK namespace"),
            ("platform without extra", self._answer(platform_cap), {"sample:sdk@1.0": self.p_extra}, RuleError, "outside SDK namespace"),
            ("platform with extra", self._answer(platform_cap, extra_packages=["androidx.ads"]), {"sample:sdk@1.0": self.p_extra}, RuleError, "outside SDK namespace"),
            ("bundled lib", self._answer(bundled_cap, extra_packages=["thirdparty.lib"]), {"sample:sdk@1.0": self.p_extra}, ValueError, "bundled libs"),
            ("variant outside namespace", self._answer(variant="class:extra.pkg.ExtraTracker", extra_packages=["extra.pkg"]), {"sample:sdk@1.0": self.p_extra}, RuleError, "outside SDK namespace"),
        ]
        for label, answer, files, exc_type, pattern in rejections:
            with self.subTest(case=label), self.assertRaisesRegex(exc_type, pattern):
                ingest(self.root, answer, files)

        # Exact explicit additionalPackages allows a classes.jar capability owner and compiles cleanly.
        source, proof = ingest(self.root, self._answer(extra_cap, extra_packages=["extra.pkg"]), {"sample:sdk@1.0": self.p_extra})
        saved = read_module(self.root / source, {1})
        self.assertEqual(saved["additionalPackages"], ["extra.pkg"])
        self.assertEqual(saved["capabilities"], [{"kind": "ad-serving", "allOf": ["class:extra.pkg.ExtraTracker"]}])
        compiled = compile_rules(self.root, {1})
        sdk, = json.loads(compiled.payload)["sdks"]
        self.assertEqual(sdk["id"], "rule-1")
        self.assertEqual(sdk["capabilities"], ["ad-serving"])
        self.assertNotIn(b"additionalPackages", compiled.payload)
        self.assertNotIn(b"ExtraTracker", compiled.payload)

        # Incremental ingest merges prior additionalPackages before verification and preserves them.
        extra_v2_cap = [cap("ad-serving", "extra.pkg.ExtraTracker", [EXTRA_SEND_V2, GET_PROP])]
        ingest(self.root, self._answer(extra_v2_cap), {"sample:sdk@2.0": self.p_extra_v2})
        self.assertEqual(read_module(self.root / source, {1})["additionalPackages"], ["extra.pkg"])
        self.assertEqual(read_evidence(self.root / proof)["sample:sdk@2.0"]["behavior"]["paths"][0]["path"][0], EXTRA_SEND_V2)
        compile_rules(self.root, {1})

        # Old-style saved answer (list sources, no capabilities, additionalPackages for startup) still works.
        legacy_answer = (
            "id: sample.legacy\nname: Legacy SDK\ncategory: analytics\n"
            "additionalPackages: ['prior.pkg']\n"
            "variants:\n  standard:\n    sources: ['sample:legacy@1.0']\n    allOf: ['class:sample.sdk.AltTracker']\n"
            "    initialization:\n      - route: explicit\n        entryPoint: 'method:Lprior/pkg/InitApi;->start()V'\n"
        )
        legacy_src, legacy_proof = ingest(self.root, legacy_answer, {"sample:legacy@1.0": self.p_extra})
        self.assertEqual(read_module(self.root / legacy_src, {1})["additionalPackages"], ["prior.pkg"])
        self.assertNotIn("behavior", read_evidence(self.root / legacy_proof)["sample:legacy@1.0"])
        compile_rules(self.root, {1})

    def test_incremental_ingest_preserves_prior_capabilities_and_rejects_unreviewed_history(self):
        v1_caps = [
            cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND]),
            cap("ad-serving", "sample.sdk.AdLoader", [AD_LOAD, POST]),
        ]
        source, proof = ingest(self.root, self._answer(v1_caps), {"sample:sdk@1.0": self.p1})
        before = (self.root / source).read_bytes(), (self.root / proof).read_bytes()

        v2_cap = [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V2, SEND])]
        new_cap = v2_cap + [cap("attribution", "sample.sdk.Uploader", [SEND, POST])]
        for label, caps, pattern in (
            ("omitted prior capability", None, "missing reviewed capability path"),
            ("new marker without history", new_cap, "unreviewed historical release"),
        ):
            with self.subTest(case=label), self.assertRaisesRegex(RuleError, pattern):
                ingest(self.root, self._answer(caps), {"sample:sdk@2.0": self.p2})
            self.assertEqual(((self.root / source).read_bytes(), (self.root / proof).read_bytes()), before)

        # Verifying Tracker in v2 while AdLoader is absent in v2 preserves AdLoader.
        ingest(self.root, self._answer(v2_cap), {"sample:sdk@2.0": self.p2})
        module = read_module(self.root / source, {1})
        self.assertEqual(module["capabilities"], [
            {"kind": "ad-serving", "allOf": ["class:sample.sdk.AdLoader"]},
            {"kind": "behavior-analytics", "allOf": ["class:sample.sdk.Tracker"]},
        ])
        b2 = read_evidence(self.root / proof)["sample:sdk@2.0"]["behavior"]
        self.assertIsNone(b2["classes"]["sample.sdk.AdLoader"])
        self.assertEqual(b2["paths"], [{"kind": "behavior-analytics", "path": [TRACK_V2, SEND]}])
        compile_rules(self.root, {1})

        # AAR changing between prepare_analysis and ingest must fail cleanly.
        prompt, digests = prepare_analysis(self.store, {"sample:sdk@3.0": self.p2})
        existing = json.loads(prompt.split("## Existing module keys and variants\n\n")[1].split("\n## Local analysis inputs")[0])
        self.assertEqual(existing[0]["capabilities"], module["capabilities"])
        with self.assertRaisesRegex(RuleError, "AAR changed"):
            ingest(self.root, self._answer(v2_cap), {"sample:sdk@3.0": self.p1}, expected_digests=digests)

        # SDK with no prior capabilities cannot add a capability without re-verifying history.
        plain_src, plain_proof = ingest(self.root, self._answer(sdk_id="sample.plain", variant="class:sample.sdk.Http"), {"sample:plain@1.0": self.p1})
        plain_before = (self.root / plain_src).read_bytes(), (self.root / plain_proof).read_bytes()
        with self.assertRaisesRegex(RuleError, "unreviewed historical release"):
            ingest(self.root, self._answer(v2_cap, sdk_id="sample.plain", variant="class:sample.sdk.Http"), {"sample:plain@2.0": self.p2})
        self.assertEqual(((self.root / plain_src).read_bytes(), (self.root / plain_proof).read_bytes()), plain_before)

    def test_overlap_across_sdks_is_rejected(self):
        tracker_cap = [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND])]
        ingest(self.root, self._answer(tracker_cap, sdk_id="sample.first"), {"sample:first@1.0": self.p1})
        other = self._answer([cap("ad-serving", "sample.sdk.Tracker", [TRACK_V1, SEND])],
                             sdk_id="sample.second", variant="class:sample.sdk.AdLoader", v2_rule_id=None)
        with self.assertRaisesRegex(RuleError, "shared capability marker"):
            ingest(self.root, other, {"sample:second@1.0": self.p1})
        self.assertFalse((self.root / "data/sdks/sample.second.yaml").exists())

    def test_ingest_capabilities_backfill_preserves_formatting_and_verifies_all_releases(self):
        write_text(self.root / "data/components/sample/sdk/Events.yaml",
                   "recommendToBlock: false\ni18n: {en: {description: Events}}\n")
        hand_yaml = (
            "# Preserve this top comment\n"
            "id: sample.metrics\nname: 'Example Metrics'\ncategory: analytics # inline comment\nv2RuleId: 1\n"
            "components:\n  sample.sdk.Events: null\n"
            'variants:\n  legacy-custom:\n    sources: {"sample:sdk": ["1.0", "2.0"]}\n    allOf: ["class:sample.sdk.Tracker"]\n'
        )
        source, proof = self._write_sdk(
            "sample.metrics", hand_yaml, "sample:sdk",
            {"1.0": sha256(self.aar_v1), "2.0": sha256(self.aar_v2)},
            components=["component:service:sample.sdk.Events"],
        )
        files = {"sample:sdk@1.0": self.p1, "sample:sdk@2.0": self.p2}

        before_yaml, before_proof = source.read_text(), proof.read_text()
        ingest_capabilities(self.root, "sample.metrics", [], files)
        self.assertEqual((source.read_text(), proof.read_text()), (before_yaml, before_proof))
        self.assertNotIn("behavior", read_evidence(proof)["sample:sdk@1.0"])

        catalog = import_context(self.root)
        ingest_capabilities(self.root, "sample.metrics",
                            [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND], [TRACK_V2, SEND])],
                            files, catalog=catalog)
        expected_yaml = hand_yaml.replace(
            "v2RuleId: 1\n",
            "capabilities:\n- kind: behavior-analytics\n  allOf:\n  - class:sample.sdk.Tracker\nv2RuleId: 1\n",
        )
        self.assertEqual(source.read_text(), expected_yaml)
        records = read_evidence(proof)
        self.assertEqual(records["sample:sdk@1.0"]["components"], ["component:service:sample.sdk.Events"])
        self.assertEqual(records["sample:sdk@1.0"]["declarations"], ["class:sample.sdk.Tracker"])
        self.assertEqual(records["sample:sdk@1.0"]["behavior"]["classes"]["sample.sdk.Tracker"],
                         sha256(self.v1_classes["sample/sdk/Tracker.class"]))
        self.assertEqual(records["sample:sdk@2.0"]["behavior"]["classes"]["sample.sdk.Tracker"],
                         sha256(self.v2_classes["sample/sdk/Tracker.class"]))

        ingest_capabilities(self.root, "sample.metrics",
                            [cap("ad-serving", "sample.sdk.AdLoader", [AD_LOAD, POST])],
                            files, catalog=catalog)
        self.assertEqual(source.read_text(), expected_yaml.replace(
            "- kind: behavior-analytics\n",
            "- kind: ad-serving\n  allOf:\n  - class:sample.sdk.AdLoader\n- kind: behavior-analytics\n",
        ))
        self.assertIsNone(read_evidence(proof)["sample:sdk@2.0"]["behavior"]["classes"]["sample.sdk.AdLoader"])
        compile_rules(self.root, {1})

    def test_ingest_capabilities_approved_packages_backfill_and_rejections(self):
        hand_yaml = (
            "# Keep header\n"
            "id: sample.ads\nname: 'Sample Ads'\ncategory: advertising # keep inline\nv2RuleId: 1\n"
            'variants:\n  standard:\n    sources: {"sample:ads": ["1.0", "2.0"]}\n    allOf: ["class:sample.sdk.Tracker"]\n'
        )
        source, proof = self._write_sdk(
            "sample.ads", hand_yaml, "sample:ads",
            {"1.0": sha256(self.aar_extra), "2.0": sha256(self.aar_extra_v2)},
        )
        files = {"sample:ads@1.0": self.p_extra, "sample:ads@2.0": self.p_extra_v2}
        before = source.read_bytes(), proof.read_bytes()

        extra_prop = [cap("ad-serving", "extra.pkg.ExtraTracker", [EXTRA_SEND, GET_PROP])]
        sub_prop = [cap("ad-serving", "extra.pkg.sub.SubTracker", [SUB_SEND, GET_PROP])]
        manifest_prop = [cap("behavior-analytics", "sample.sdk.Tracker", ["Lsample/sdk/Tracker;->track(Ljava/lang/String;)V", GET_PROP])]
        bundled_prop = [cap("ad-serving", "thirdparty.lib.BundledAd", [BUNDLED_LOAD, GET_PROP])]

        bad_cases = [
            (extra_prop, (), RuleError, "outside SDK namespace"),
            (extra_prop, "extra.pkg", RuleError, "expected approved package names"),
            (extra_prop, ("androidx.ads",), RuleError, "platform package"),
            (extra_prop, ("extra.pkg", "extra.pkg"), RuleError, "duplicate approved package"),
            ([], ("extra.pkg",), RuleError, "unused approved packages"),
            (manifest_prop, ("extra.pkg",), RuleError, "unused approved packages"),
            (manifest_prop, ("sample.sdk",), RuleError, "unused approved packages"),
            (sub_prop, ("extra.pkg",), RuleError, "outside SDK namespace"),
            (bundled_prop, ("thirdparty.lib",), ValueError, "bundled libs"),
        ]
        for prop, approved, exc_type, pattern in bad_cases:
            with self.subTest(approved=approved, pattern=pattern), self.assertRaisesRegex(exc_type, pattern):
                ingest_capabilities(self.root, "sample.ads", prop, files, approved_packages=approved)
        self.assertEqual((source.read_bytes(), proof.read_bytes()), before)

        catalog = import_context(self.root)
        ingest_capabilities(self.root, "sample.ads", extra_prop, files, catalog=catalog, approved_packages=("extra.pkg",))
        self.assertEqual(source.read_text(), hand_yaml.replace(
            "v2RuleId: 1\n",
            "capabilities:\n- kind: ad-serving\n  allOf:\n  - class:extra.pkg.ExtraTracker\n"
            "additionalPackages:\n- extra.pkg\nv2RuleId: 1\n",
        ))
        compile_rules(self.root, {1})

        # Existing additionalPackages (startup API) merges minimally with newly approved package.
        merged_yaml = (
            "# Keep startup header\n"
            "id: sample.merged\nname: 'Merged Ads'\ncategory: advertising\nadditionalPackages: ['prior.pkg']\n"
            'variants:\n  standard:\n    sources: {"sample:merged": ["1.0"]}\n    allOf: ["class:sample.sdk.AltTracker"]\n'
            '    initialization:\n      - route: explicit\n        entryPoint: "method:Lprior/pkg/InitApi;->start()V"\n'
        )
        merged_src, _ = self._write_sdk(
            "sample.merged", merged_yaml, "sample:merged", {"1.0": sha256(self.aar_extra)},
            declarations=["class:sample.sdk.AltTracker", "method:Lprior/pkg/InitApi;->start()V"],
        )
        merged_files = {"sample:merged@1.0": self.p_extra}
        alt_prop = [cap("behavior-analytics", "sample.sdk.AltTracker", ["Lsample/sdk/AltTracker;->track(Ljava/lang/String;)V", GET_PROP])]
        with self.assertRaisesRegex(RuleError, "unused approved packages"):
            ingest_capabilities(self.root, "sample.merged", alt_prop, merged_files, approved_packages=("prior.pkg",))

        ingest_capabilities(self.root, "sample.merged", sub_prop, merged_files, approved_packages=("extra.pkg.sub",))
        expected_merged = merged_yaml.replace(
            "additionalPackages: ['prior.pkg']\n",
            "capabilities:\n- kind: ad-serving\n  allOf:\n  - class:extra.pkg.sub.SubTracker\n"
            "additionalPackages:\n- extra.pkg.sub\n- prior.pkg\n",
        )
        self.assertEqual(merged_src.read_text(), expected_merged)
        # Re-backfilling using already-listed additionalPackages leaves inline formatting untouched.
        write_text(merged_src, expected_merged.replace("additionalPackages:\n- extra.pkg.sub\n- prior.pkg\n",
                                                       "additionalPackages: ['extra.pkg.sub', 'prior.pkg']\n"))
        ingest_capabilities(self.root, "sample.merged", alt_prop, merged_files)
        self.assertIn("additionalPackages: ['extra.pkg.sub', 'prior.pkg']\n", merged_src.read_text())
        compile_rules(self.root, {1})

    def test_ingest_capabilities_rejects_mismatched_versions_shas_stubs_forged_and_overlap_before_writing(self):
        files = {"sample:sdk@1.0": self.p1, "sample:sdk@2.0": self.p2}
        source, proof = ingest(self.root, self._answer(), files)
        before = (self.root / source).read_bytes(), (self.root / proof).read_bytes()
        valid = [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND], [TRACK_V2, SEND])]
        v1_only = [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, SEND])]

        bad_calls = [
            ("unknown sdk", "sample.unknown", valid, {"sample:sdk@1.0": self.p1}, "Missing SDK definition"),
            ("none proposals", "sample.metrics", None, files, "expected capability conditions"),
            ("dict proposals", "sample.metrics", {}, files, "expected capability conditions"),
            ("str proposals", "sample.metrics", "bad", files, "expected capability conditions"),
            ("missing release", "sample.metrics", valid, {"sample:sdk@1.0": self.p1}, "all known releases"),
            ("extra release", "sample.metrics", valid, {**files, "sample:sdk@3.0": self.p2}, "all known releases"),
            ("wrong sha", "sample.metrics", valid, {"sample:sdk@1.0": self.p2, "sample:sdk@2.0": self.p1}, "digest does not match"),
            ("forged path", "sample.metrics", [cap("behavior-analytics", "sample.sdk.Tracker", [TRACK_V1, POST_INT])], files, "verified in bytecode"),
        ]
        for label, sdk_id, prop, call_files, pattern in bad_calls:
            with self.subTest(case=label), self.assertRaisesRegex(RuleError, pattern):
                ingest_capabilities(self.root, sdk_id, prop, call_files)
        self.assertEqual(((self.root / source).read_bytes(), (self.root / proof).read_bytes()), before)

        for label, sdk_id, variant, coord, aar, pattern in (
            ("stub release", "sample.stubbed", "class:sample.sdk.Http", "sample:stub@1.0", self.p_stub, "verified in bytecode"),
            ("cross-sdk overlap", "sample.other", "class:sample.sdk.AdLoader", "sample:other@1.0", self.p1, "shared capability marker"),
        ):
            src, prf = ingest(self.root, self._answer(sdk_id=sdk_id, variant=variant, v2_rule_id=None), {coord: aar})
            snap = (self.root / src).read_bytes(), (self.root / prf).read_bytes()
            with self.subTest(case=label), self.assertRaisesRegex(RuleError, pattern):
                ingest_capabilities(self.root, sdk_id, v1_only, {coord: aar})
            self.assertEqual(((self.root / src).read_bytes(), (self.root / prf).read_bytes()), snap)

    def test_ingest_accepts_single_segment_manifest_namespace(self):
        single_classes = compile_classes({
            "single/Tracker.java": "package single; public class Tracker { public static void track(String v) { System.getProperty(v); } }",
        })
        p_single = self.root / "single.aar"
        p_single.write_bytes(make_aar("single", single_classes, services=()))
        single_track = "Lsingle/Tracker;->track(Ljava/lang/String;)V"
        caps = [cap("behavior-analytics", "single.Tracker", [single_track, GET_PROP])]
        source, proof = ingest(
            self.root,
            self._answer(caps, sdk_id="sample.single", variant="class:single.Tracker", v2_rule_id=None),
            {"sample:single@1.0": p_single},
        )
        record = read_evidence(self.root / proof)["sample:single@1.0"]
        self.assertEqual(record["namespace"], "single")
        self.assertEqual(record["behavior"]["paths"], [{"kind": "behavior-analytics", "path": [single_track, GET_PROP]}])
        self.assertEqual(read_module(self.root / source, {1})["capabilities"], [
            {"kind": "behavior-analytics", "allOf": ["class:single.Tracker"]},
        ])
        compile_rules(self.root, {1})
