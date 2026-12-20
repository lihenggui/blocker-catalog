"""Exercise SDK capability declarations, behavior evidence, and client projection offline."""
import json
import tempfile
import unittest
from pathlib import Path

from rulelib import RuleError, json_text, write_text, yaml_text
from sdk_rules import CAPABILITY_FILTERS, call_markers, compile_rules, group_releases, read_evidence, read_module

SINK = "Ljava/net/URL;-><init>(Ljava/lang/String;)V"
UNSET = object()


def fq(name):
    return name if "." in name else f"sample.sdk.{name}"


def call(cls, method="load()V"):
    return f"L{fq(cls).replace('.', '/')};->{method}"


def cap(kind, *classes):
    return {"kind": kind, "allOf": [f"class:{fq(c)}" for c in classes]}


def path_entry(kind, *callers):
    return {"kind": kind, "path": [*callers, SINK]}


def behavior(classes, *paths):
    return {"classes": {fq(k): v for k, v in classes.items()}, "paths": list(paths)}


def entry(route, target):
    return {"route": route, "entryPoint": target}


class SdkCapabilityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        write_text(self.root / "data/rules/sample.yaml", "id: 10\nkeywords: [sample.sdk]\ni18n: {en: {name: Sample}}\n")

    def assert_compile_error(self, pattern):
        with self.assertRaisesRegex(RuleError, pattern):
            compile_rules(self.root, {10})

    def write_sdk(self, sdk_id="example.metrics", coord="sample:sdk", *, all_of=None, init=None,
                  capabilities=UNSET, components=None, shared=None, extra_packages=None,
                  behaviors=None, evidence_components=None):
        cls = "Api" if sdk_id == "example.metrics" else "Other"
        all_of = all_of or [f"class:{fq(cls)}"]
        init = [entry("explicit", f"method:{call(cls, 'init(I)V')}")] if init is None else init
        doc = {
            "id": sdk_id, "name": sdk_id, "category": "analytics", "v2RuleId": 10,
            "variants": {"standard": {"sources": {coord: ["1.0", "2.0"]}, "allOf": all_of, "initialization": init}},
            **({"capabilities": capabilities} if capabilities is not UNSET else {}),
            **({"components": components} if components is not None else {}),
            **({"sharedComponents": shared} if shared is not None else {}),
            **({"additionalPackages": extra_packages} if extra_packages is not None else {}),
        }
        rule_path = self.root / f"data/sdks/{sdk_id}.yaml"
        write_text(rule_path, yaml_text(doc))

        decls = set(all_of) | {item["entryPoint"] for item in init}
        decls.update("class:" + item["entryPoint"].rsplit(":", 1)[1] for item in init if item["route"] == "automatic")
        offset = 0 if sdk_id == "example.metrics" else 2
        records = {
            f"{coord}@{ver}": {
                "aarSha256": str(idx + offset) * 64, "namespace": "sample.sdk", "declarations": sorted(decls),
                **({"components": sorted(evidence_components)} if evidence_components else {}),
                **({"behavior": behaviors[ver]} if behaviors and ver in behaviors else {}),
            }
            for idx, ver in enumerate(("1.0", "2.0"), 1)
        }
        proof_path = self.root / f"evidence/sdks/{sdk_id}.json"
        write_text(proof_path, json_text(group_releases(records)))
        return rule_path, proof_path, records

    def test_capabilities_validate_evidence_and_omit_from_compiled_sdks(self):
        write_text(self.root / "data/components/sample/sdk/Shared.yaml", "i18n: {en: {description: Shared}}")
        def init_for(cls):
            return [entry("explicit", f"method:{call(cls, 'init(I)V')}"),
                    entry("deferred", f"instance:{call(cls, 'start()V')}")]
        shared = {"shared": ["sample.sdk.Shared"], "evidence_components": ["component:service:sample.sdk.Shared"]}
        self.write_sdk(init=init_for("Api"), **shared)
        self.write_sdk("other.metrics", "sample:other", init=init_for("Other"), **shared)
        before = compile_rules(self.root, {10})

        caps = [
            cap("ad-serving", "AdLoader"), cap("ad-mediation", "AdLoader"),
            cap("ad-mediation", "Mediation", "AdLoader"), cap("ad-measurement", "Measure"),
            cap("behavior-analytics", "Tracker"), cap("attribution", "Tracker"),
            cap("session-replay", "Replay"), cap("device-fingerprinting", "Fingerprint"),
            cap("audience-profiling", "Profile"),
            cap("push-messaging", "Push"), cap("crash-reporting", "Crash"),
            cap("geofencing-proximity", "Geo"),
        ]
        self.assertEqual({item["kind"] for item in caps}, set(CAPABILITY_FILTERS))
        names = ("AdLoader", "Crash", "Fingerprint", "Geo", "Measure", "Mediation", "Profile", "Push", "Replay", "Tracker")
        def present(digests):
            return {n: (digests[n] * 64 if n in digests else None) for n in names}
        behaviors = {
            "1.0": behavior(present({"AdLoader": "a", "Measure": "b", "Tracker": "c", "Push": "2"}), *(path_entry(*p) for p in (
                ("ad-serving", call("AdLoader"), call("AdLoader", "render()V")),
                ("ad-mediation", call("AdLoader", "mediate()V")), ("ad-measurement", call("Measure")),
                ("behavior-analytics", call("Tracker", "<clinit>()V")), ("attribution", call("Tracker", "attr()V")),
                ("push-messaging", call("Push", "register()V")),
            ))),
            "2.0": behavior(present({
                "AdLoader": "d", "Fingerprint": "e", "Mediation": "f", "Profile": "0",
                "Replay": "1", "Crash": "3", "Geo": "4",
            }), *(path_entry(*p) for p in (
                ("ad-serving", call("AdLoader")), ("ad-mediation", call("AdLoader", "mediate()V")),
                ("ad-mediation", call("AdLoader", "bid()V"), call("Mediation")), ("session-replay", call("Replay")),
                ("device-fingerprinting", call("Fingerprint", "<init>()V")), ("audience-profiling", call("Profile")),
                ("crash-reporting", call("Crash", "upload()V")), ("geofencing-proximity", call("Geo", "monitor()V")),
            ))),
        }
        _, proof, records = self.write_sdk(init=init_for("Api"), capabilities=caps, behaviors=behaviors, **shared)
        group, = json.loads(proof.read_text())["groups"]
        self.assertNotIn("behavior", group)
        self.assertEqual(set(group["behaviorByVersion"]), {"1.0", "2.0"})
        self.assertEqual(read_evidence(proof), records)

        after = compile_rules(self.root, {10})
        sdks = {row["id"]: row for row in json.loads(after.payload)["sdks"]}
        self.assertEqual(set(sdks), {"rule-10"})
        self.assertEqual(sdks["rule-10"]["capabilities"], sorted(CAPABILITY_FILTERS))
        self.assertEqual(sdks["rule-10"]["category"], "analytics")
        self.assertNotIn(b"AdLoader", after.payload)
        self.assertNotIn(b"Tracker", after.payload)
        self.assertEqual(sdks["rule-10"]["match"], json.loads(before.payload)["sdks"][0]["match"])

    def test_ad_measurement_requires_evidence_omits_filter_and_enforces_ownership(self):
        self.write_sdk()
        before = compile_rules(self.root, {10})
        self.write_sdk(capabilities=[cap("ad-measurement", "Measure")])
        self.assert_compile_error("expected a mapping")

        proof = behavior({"Measure": "a" * 64}, path_entry("ad-measurement", call("Measure")))
        self.write_sdk(capabilities=[cap("ad-measurement", "Measure")], behaviors={"1.0": proof, "2.0": proof})
        after = compile_rules(self.root, {10})
        self.assertIsNone(CAPABILITY_FILTERS["ad-measurement"])
        after_sdk = json.loads(after.payload)["sdks"][0]
        self.assertEqual(after_sdk["capabilities"], ["ad-measurement"])
        self.assertEqual(after_sdk["match"], json.loads(before.payload)["sdks"][0]["match"])
        self.assertNotIn(b"Measure", after.payload)

        self.write_sdk("other.metrics", "sample:other", all_of=["class:sample.sdk.Measure"],
                       init=[entry("explicit", f"method:{call('Measure', 'init(I)V')}")])
        self.assert_compile_error("shared capability marker")

    def test_capabilities_source_schema_rejects_invalid_entries(self):
        ad = "class:sample.sdk.Ad"
        cases = [
            ("empty list", [], "expected capability conditions"), ("null", None, "expected capability conditions"),
            ("scalar", "ad-serving", "expected capability conditions"), ("non-mapping", ["ad-serving"], "expected a mapping"),
            ("missing allOf", [{"kind": "ad-serving"}], "missing"), ("missing kind", [{"allOf": [ad]}], "missing"),
            ("extra key", [{"kind": "ad-serving", "allOf": [ad], "extra": True}], "unexpected"),
            *[(f"kind {k!r}", [{"kind": k, "allOf": [ad]}], "unknown capability") for k in ("ads", "tracking", "invented", 123)],
            ("empty allOf", [{"kind": "ad-serving", "allOf": []}], "expected nonempty list"),
            ("string allOf", [{"kind": "ad-serving", "allOf": ad}], "expected nonempty list"),
            ("duplicate marker", [{"kind": "ad-serving", "allOf": [ad, ad]}], "duplicate"),
            *[(f"marker {m}", [{"kind": "ad-serving", "allOf": [m]}], "expected implementation classes") for m in (
                "method:Lsample/sdk/Ad;->load()V", "instance:Lsample/sdk/Ad;->load()V",
                "component:service:sample.sdk.Ad", "initializer:sample.sdk.Ad", "class:Ad", "class:sample.bad-pkg.Ad",
            )],
            ("reordered duplicate", [cap("ad-serving", "B", "A"), cap("ad-serving", "A", "B")], "duplicate capability"),
        ]
        for label, value, pattern in cases:
            with self.subTest(case=label):
                rule_path, _, _ = self.write_sdk(capabilities=value)
                with self.assertRaisesRegex(RuleError, pattern):
                    read_module(rule_path, {10})

    def test_behavior_evidence_validates_releases_digests_paths_and_orphans(self):
        self.write_sdk(behaviors={"1.0": behavior({})})
        self.assert_compile_error("orphan capability evidence")

        ad_cap, ad_path = [cap("ad-serving", "Ad")], path_entry("ad-serving", call("Ad"))
        valid, absent = behavior({"Ad": "a" * 64}, ad_path), behavior({"Ad": None})
        cases = [
            ("unreviewed release", valid, None, "expected a mapping"),
            ("extra behavior field", valid, {**absent, "extra": 1}, "unexpected"),
            ("missing marker key", valid, behavior({}), "missing"),
            ("extra class key", valid, behavior({"Ad": None, "Extra": "b" * 64}), "unexpected"),
            *[(f"digest {d!r}", behavior({"Ad": d}, ad_path), absent, "invalid class digest")
              for d in ("A" * 64, "a" * 63, "a" * 65, "", False, 123, "g" * 64)],
            ("missing path", valid, behavior({"Ad": "b" * 64}), "missing capability path"),
            ("path for absent class", valid, behavior({"Ad": None}, ad_path), "unmatched or duplicate"),
            ("wrong kind", valid, behavior({"Ad": "b" * 64}, {**ad_path, "kind": "ad-mediation"}), "unmatched or duplicate"),
            ("extra caller", valid, behavior({"Ad": "b" * 64}, path_entry("ad-serving", call("Ad"), call("Other"))), "unmatched or duplicate"),
            ("duplicate path", behavior({"Ad": "a" * 64}, ad_path, path_entry("ad-serving", call("Ad", "alt()V"))), absent, "unmatched or duplicate"),
            ("extra path field", behavior({"Ad": "a" * 64}, {**ad_path, "extra": True}), absent, "unexpected"),
            ("non-list paths", {"classes": {fq("Ad"): "a" * 64}, "paths": {}}, absent, "expected capability paths"),
            ("non-str kind", behavior({"Ad": "a" * 64}, {"kind": None, "path": ad_path["path"]}), absent, "expected a capability kind"),
            ("unsupported everywhere", absent, absent, "unsupported capability"),
        ]
        for label, b1, b2, pattern in cases:
            with self.subTest(case=label):
                behaviors = {ver: item for ver, item in (("1.0", b1), ("2.0", b2)) if item is not None}
                self.write_sdk(capabilities=ad_cap, behaviors=behaviors)
                self.assert_compile_error(pattern)

    def test_call_markers_validates_jvm_descriptors_cycles_and_clinit(self):
        self.assertEqual(call_markers([call("Ad", "<clinit>()V"), call("Helper", "<init>(I)V"), SINK], "ref"),
                         ("class:sample.sdk.Ad", "class:sample.sdk.Helper"))
        self.assertEqual(call_markers([call("Ad$1", "run$sdk([[Ljava/lang/String;I)[Z"), call("Ad$1", "send()V")], "ref"),
                         ("class:sample.sdk.Ad$1",))
        a, b = call("Ad", "a()V"), call("Helper", "b()V")
        bad = [
            "method:" + a, "Lsample.sdk.Ad;->a()V", "LAd;->a()V", "Lsample/sdk/Ad;->a(V)V",
            "Lsample/sdk/Ad;->a([V)V", "Lsample/sdk/Ad;->a()VV", "Lsample/sdk/Ad;->a(Ljava/lang/String)V",
            "Lsample/sdk/Ad;->a(Q)V", f"Lsample/sdk/Ad;->a({'[' * 256}I)V", a + "\n",
            "Lsample/sdk/Ad;-><init>()I", "Lsample/sdk/Ad;-><clinit>(I)V", "Lsample/sdk/Ad;-><clinit>()I",
        ]
        invalid = [
            ("non-list", a, "expected a call path"), ("empty", [], "expected a call path"), ("single", [a], "expected a call path"),
            ("null entry", [a, None], "invalid call descriptor"),
            *[(f"descriptor {d!r}", [d, SINK], "invalid call descriptor") for d in bad],
            ("non-void init sink", [a, "Ljava/net/URL;-><init>(Ljava/lang/String;)Ljava/lang/Object;"], "invalid call descriptor"),
            ("clinit sink", [a, "Lsample/sdk/Other;-><clinit>()V"], "invalid call descriptor"),
            ("clinit after hop", [a, b, "Lsample/sdk/Other;-><clinit>()V"], "invalid call descriptor"),
            ("self cycle", [a, a], "cyclic call path"), ("indirect cycle", [a, b, a], "cyclic call path"),
        ]
        for label, bad_path, pattern in invalid:
            with self.subTest(case=label), self.assertRaisesRegex(RuleError, pattern):
                call_markers(bad_path, "sample:sdk@1.0")

    def test_absent_capability_class_rejects_contradictory_declared_owners(self):
        api_init = entry("explicit", f"method:{call('Api', 'init(I)V')}")
        cases = [
            ("identity class", "Api", {}),
            ("identity method", "Api", {"all_of": [f"method:{call('Api', 'init(I)V')}"]}),
            ("explicit startup", "Startup", {"init": [entry("explicit", f"method:{call('Startup', 'init(I)V')}")]}),
            ("deferred startup", "Runner", {"init": [api_init, entry("deferred", f"instance:{call('Runner', 'start()V')}")]}),
            ("automatic initializer", "Auto", {"init": [api_init, entry("automatic", "initializer:sample.sdk.Auto")]}),
            ("automatic provider", "InitProvider", {"init": [api_init, entry("automatic", "component:provider:sample.sdk.InitProvider")]}),
            ("manifest component", "AdService", {
                "components": {"sample.sdk.AdService": {"recommendToBlock": False, "i18n": {"en": {"description": "Ads"}}}},
                "evidence_components": ["component:service:sample.sdk.AdService"],
            }),
        ]
        for label, marker, kwargs in cases:
            with self.subTest(case=label):
                present = behavior({marker: "a" * 64}, path_entry("ad-serving", call(marker)))
                self.write_sdk(capabilities=[cap("ad-serving", marker)], behaviors={"1.0": behavior({marker: None}), "2.0": present}, **kwargs)
                self.assert_compile_error("contradictory class evidence")
                self.write_sdk(capabilities=[cap("ad-serving", marker)], behaviors={"1.0": present, "2.0": present}, **kwargs)
                self.assertEqual(json.loads(compile_rules(self.root, {10}).payload)["sdks"][0]["id"], "rule-10")

    def test_capability_namespace_and_exclusive_ownership(self):
        for bad_class, extra in (
            ("other.pkg.Ad", None), ("other.pkg.sub.Ad", ["other.pkg"]), ("other.pkg2.Ad", ["other.pkg"]),
            ("sample.sdk2.Ad", None), ("android.webkit.WebView", None), ("android.webkit.WebView", ["android.webkit"]),
            ("androidx.ads.Loader", None), ("androidx.ads.Loader", ["androidx.ads"]),
            ("kotlin.jvm.Ad", None), ("kotlin.jvm.Ad", ["kotlin.jvm"]),
        ):
            with self.subTest(bad_class=bad_class, extra=extra):
                proof = behavior({bad_class: "a" * 64}, path_entry("ad-serving", call(bad_class)))
                self.write_sdk(extra_packages=extra, capabilities=[cap("ad-serving", bad_class)], behaviors={"1.0": proof, "2.0": proof})
                self.assert_compile_error("capability outside SDK namespace")

        # Exact additionalPackages entry allows a non-platform capability marker and counts as used.
        extra_proof = behavior({"other.pkg.Ad": "a" * 64}, path_entry("ad-serving", call("other.pkg.Ad")))
        self.write_sdk(extra_packages=["other.pkg"], capabilities=[cap("ad-serving", "other.pkg.Ad")],
                       behaviors={"1.0": extra_proof, "2.0": extra_proof})
        compiled = compile_rules(self.root, {10})
        compiled_sdk = json.loads(compiled.payload)["sdks"][0]
        self.assertEqual(compiled_sdk["id"], "rule-10")
        self.assertEqual(compiled_sdk["capabilities"], ["ad-serving"])
        self.assertNotIn(b"additionalPackages", compiled.payload)
        self.assertNotIn(b"other.pkg.Ad", compiled.payload)

        ad_proof = behavior({"Ad": "a" * 64}, path_entry("ad-serving", call("Ad")))
        self.write_sdk(extra_packages=["other.pkg"], capabilities=[cap("ad-serving", "Ad")],
                       behaviors={"1.0": ad_proof, "2.0": ad_proof})
        self.assert_compile_error("unused additional packages")

        tr_proof = behavior({"Ad": "b" * 64}, path_entry("behavior-analytics", call("Ad", "track()V")))
        self.write_sdk(capabilities=[cap("ad-serving", "Ad")], behaviors={"1.0": ad_proof, "2.0": ad_proof})
        self.write_sdk("other.metrics", "sample:other", capabilities=[cap("behavior-analytics", "Ad")], behaviors={"1.0": tr_proof, "2.0": tr_proof})
        self.assert_compile_error("shared capability marker")

        write_text(self.root / "data/components/sample/sdk/Ad.yaml", "i18n: {en: {description: Shared Ad}}")
        shared = {"shared": ["sample.sdk.Ad"], "evidence_components": ["component:service:sample.sdk.Ad"]}
        self.write_sdk(capabilities=[cap("ad-serving", "Ad")], behaviors={"1.0": ad_proof, "2.0": ad_proof}, **shared)
        self.write_sdk("other.metrics", "sample:other", **shared)
        self.assert_compile_error("Shared component used as an exclusive declaration")

    def test_behavior_grouping_compacts_identical_and_roundtrips_differing_class_hashes(self):
        write_text(self.root / "data/components/sample/sdk/AdService.yaml", "i18n: {en: {description: Ad}}")
        components = {"sample.sdk.AdService": None}
        ev_components = ["component:service:sample.sdk.AdService"]
        ad_cap = [cap("ad-serving", "Ad")]
        ad_path = path_entry("ad-serving", call("Ad"))

        # No-behavior source keeps exact legacy shape with neither behavior field.
        _, plain_proof, plain_records = self.write_sdk(components=components, evidence_components=ev_components)
        plain_group, = json.loads(plain_proof.read_text())["groups"]
        self.assertEqual(list(plain_group), ["module", "namespace", "declarations", "components", "versions"])
        self.assertEqual(read_evidence(plain_proof), plain_records)

        # Identical proofs across versions use the single compact `behavior` form.
        same = behavior({"Ad": "a" * 64}, ad_path)
        _, same_proof, same_records = self.write_sdk(
            capabilities=ad_cap, components=components, evidence_components=ev_components,
            behaviors={"1.0": same, "2.0": same},
        )
        same_group, = json.loads(same_proof.read_text())["groups"]
        self.assertIn("behavior", same_group)
        self.assertNotIn("behaviorByVersion", same_group)
        self.assertEqual(read_evidence(same_proof), same_records)

        # Differing class hashes across versions share declarations/components via `behaviorByVersion`.
        diff_a = behavior({"Ad": "a" * 64}, ad_path)
        diff_b = behavior({"Ad": "b" * 64}, path_entry("ad-serving", call("Ad", "fetch()V")))
        diff_c = behavior({"Ad": None})
        rule_path, proof, _ = self.write_sdk(
            capabilities=ad_cap, components=components, evidence_components=ev_components,
            behaviors={"1.0": diff_a, "2.0": diff_b},
        )
        # Add a third release with a third behavior and a fourth in a separate component group.
        doc = {
            "id": "example.metrics", "name": "example.metrics", "category": "analytics", "v2RuleId": 10,
            "components": components, "capabilities": ad_cap,
            "variants": {"standard": {
                "sources": {"sample:sdk": ["1.0", "2.0", "3.0", "4.0"]},
                "allOf": ["class:sample.sdk.Api"],
                "initialization": [entry("explicit", f"method:{call('Api', 'init(I)V')}")],
            }},
        }
        write_text(rule_path, yaml_text(doc))
        decls = sorted(["class:sample.sdk.Api", f"method:{call('Api', 'init(I)V')}"])
        multi = {
            "sample:sdk@1.0": {"aarSha256": "1" * 64, "namespace": "sample.sdk", "declarations": decls,
                               "components": ev_components, "behavior": diff_a},
            "sample:sdk@2.0": {"aarSha256": "2" * 64, "namespace": "sample.sdk", "declarations": decls,
                               "components": ev_components, "behavior": diff_b},
            "sample:sdk@3.0": {"aarSha256": "3" * 64, "namespace": "sample.sdk", "declarations": decls,
                               "components": ev_components, "behavior": diff_c},
            "sample:sdk@4.0": {"aarSha256": "4" * 64, "namespace": "sample.sdk", "declarations": decls,
                               "behavior": diff_a},
        }
        grouped = group_releases(multi)
        self.assertEqual(len(grouped["groups"]), 2)
        g_with_comp, g_no_comp = grouped["groups"]
        self.assertEqual(g_with_comp["versions"], {"1.0": "1" * 64, "2.0": "2" * 64, "3.0": "3" * 64})
        self.assertEqual(g_with_comp["behaviorByVersion"], {"1.0": diff_a, "2.0": diff_b, "3.0": diff_c})
        self.assertNotIn("behavior", g_with_comp)
        self.assertEqual(g_no_comp["behavior"], diff_a)
        self.assertNotIn("behaviorByVersion", g_no_comp)
        self.assertEqual(json_text(grouped), json_text(group_releases(dict(reversed(multi.items())))))

        # Legacy uncompacted multi-group data is accepted and compiles to identical public payloads.
        legacy = {"groups": [
            {"module": "sample:sdk", **{k: v for k, v in rec.items() if k != "aarSha256"},
             "versions": {ref.split("@")[1]: rec["aarSha256"]}}
            for ref, rec in sorted(multi.items())
        ]}
        write_text(proof, json_text(legacy))
        self.assertEqual(read_evidence(proof), multi)
        legacy_compiled = compile_rules(self.root, {10})
        self.assertEqual(group_releases(read_evidence(proof)), grouped)

        write_text(proof, json_text(grouped))
        self.assertEqual(read_evidence(proof), multi)
        compact_compiled = compile_rules(self.root, {10})
        self.assertEqual(compact_compiled, legacy_compiled)

    def test_behavior_by_version_preserves_missing_and_rejects_collisions_and_bad_keys(self):
        ad_cap = [cap("ad-serving", "Ad")]
        valid = behavior({"Ad": "a" * 64}, path_entry("ad-serving", call("Ad")))

        # Mixed reviewed + unreviewed versions in one group preserve absent vs reviewed and fail verification.
        _, proof, records = self.write_sdk(capabilities=ad_cap, behaviors={"1.0": valid})
        group, = json.loads(proof.read_text())["groups"]
        self.assertNotIn("behavior", group)
        self.assertEqual(group["behaviorByVersion"], {"1.0": valid})
        self.assertEqual(read_evidence(proof), records)
        self.assertNotIn("behavior", read_evidence(proof)["sample:sdk@2.0"])
        self.assert_compile_error("expected a mapping")

        # Same mixed group without capabilities fails as orphan capability evidence.
        _, orphan_proof, orphan_records = self.write_sdk(behaviors={"1.0": valid})
        self.assertEqual(read_evidence(orphan_proof), orphan_records)
        self.assert_compile_error("orphan capability evidence")

        base = {k: v for k, v in group.items() if k != "behaviorByVersion"}
        other_group = {**base, "namespace": "other.sdk", "versions": {"3.0": "3" * 64}}
        bad_docs = [
            ("both behavior and behaviorByVersion",
             {"groups": [{**base, "behavior": valid, "behaviorByVersion": {"1.0": valid}}]},
             "cannot combine"),
            ("empty behaviorByVersion",
             {"groups": [{**base, "behaviorByVersion": {}}]},
             "versioned behavior"),
            ("null behaviorByVersion",
             {"groups": [{**base, "behaviorByVersion": None}]},
             "versioned behavior"),
            ("list behaviorByVersion",
             {"groups": [{**base, "behaviorByVersion": [valid]}]},
             "versioned behavior"),
            ("unknown version key",
             {"groups": [{**base, "behaviorByVersion": {"1.0": valid, "9.9": valid}}]},
             "unknown behavior version"),
            ("full artifact ref key",
             {"groups": [{**base, "behaviorByVersion": {"sample:sdk@1.0": valid}}]},
             "unknown behavior version"),
            ("version from sibling group",
             {"groups": [{**base, "behaviorByVersion": {"1.0": valid, "3.0": valid}}, other_group]},
             "unknown behavior version"),
            ("release collision across groups",
             {"groups": [{**base, "behaviorByVersion": {"1.0": valid}},
                         {**other_group, "versions": {"2.0": "3" * 64}, "behavior": valid}]},
             "duplicate release"),
            ("unexpected group key",
             {"groups": [{**base, "behaviorByVersion": {"1.0": valid}, "extra": True}]},
             "unexpected"),
        ]
        for label, doc, pattern in bad_docs:
            with self.subTest(case=label):
                write_text(proof, json_text(doc))
                with self.assertRaisesRegex(RuleError, pattern):
                    read_evidence(proof)

        # Duplicate version keys inside behaviorByVersion are rejected by the loader.
        dup_json = json_text({"groups": [{**base, "behaviorByVersion": {"1.0": valid, "2.0": valid}}]})
        write_text(proof, dup_json.replace('"2.0": {', '"1.0": {', 1))
        with self.assertRaisesRegex(RuleError, "duplicate"):
            read_evidence(proof)
