"""Exercise analyst input validation, publication, rollback and removal without network access."""
import json
import tempfile
import unittest
from pathlib import Path

from rulelib import RuleError, json_text, write_text
from sdk_rules import (
    VerifiedSdk,
    compile_catalog,
    compile_rules,
    group_releases,
    group_sources,
    read_evidence,
    read_module,
    source_refs,
)

RULE = """id: example.metrics
name: Metrics
category: analytics
v2RuleId: 10
variants:
  standard:
    sources: {"sample:sdk": ["2.0", "1.0"]}
    allOf: ["class:sample.sdk.Api"]
    initialization:
      - route: explicit
        entryPoint: "method:Lsample/sdk/Api;->init(I)V"
"""


class RuleCompilationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        write_text(self.root / "data/rules/sample.yaml", "id: 10\nkeywords: [sample.sdk]\ni18n: {en: {name: Sample}}\n")
        self.file = self.root / "data/sdks/example.metrics.yaml"
        write_text(self.file, RULE)
        self.proof = self.root / "evidence/sdks/example.metrics.json"
        self.evidence = {f"sample:sdk@{v}.0": {"aarSha256": str(v) * 64, "namespace": "sample.sdk", "declarations": [
            "class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V"]} for v in (1, 2)}
        write_text(self.proof, self.evidence_text())

    def evidence_text(self):
        return json_text(group_releases(self.evidence))

    def test_instance_entries_are_omitted_only_from_the_legacy_payload(self):
        previous = compile_rules(self.root, {10}).payload
        target = "instance:Lsample/sdk/Api;->start()V"
        self.file.write_text(RULE + f'      - route: deferred\n        entryPoint: "{target}"\n')
        for record in self.evidence.values():
            record["declarations"].insert(1, target)
        write_text(self.proof, self.evidence_text())
        compiled = compile_rules(self.root, {10})
        self.assertEqual(compiled.legacy_payload, previous)
        self.assertIn(target.encode(), compiled.payload)
        self.file.write_text(RULE.replace("method:", "instance:"))
        for record in self.evidence.values():
            record["declarations"][1:] = ["instance:Lsample/sdk/Api;->init(I)V"]
        write_text(self.proof, self.evidence_text())
        rule = json.loads(compile_rules(self.root, {10}).legacy_payload)["rules"][0]
        self.assertEqual(rule["variants"]["standard"], {"allOf": ["class:sample.sdk.Api"]})

    def test_instance_entries_cannot_change_identity_or_be_automatic(self):
        instance = RULE.replace("method:", "instance:")
        for invalid in (instance.replace("explicit", "automatic"),
                        instance.replace("class:sample.sdk.Api", "instance:Lsample/sdk/Api;->init(I)V")):
            self.file.write_text(invalid)
            with self.assertRaises(RuleError):
                read_module(self.file, {10})

    def test_constructor_entries_are_omitted_from_both_projections(self):
        previous = compile_rules(self.root, {10})
        ctor = "constructor:Lsample/sdk/Api;-><init>(Landroid/content/Context;)V"
        self.file.write_text(RULE + f'      - route: explicit\n        entryPoint: "{ctor}"\n')
        for record in self.evidence.values():
            record["declarations"] = sorted([*record["declarations"], ctor])
        write_text(self.proof, self.evidence_text())
        with_ctor = compile_rules(self.root, {10})
        self.assertEqual(with_ctor.payload, previous.payload)
        self.assertEqual(with_ctor.legacy_payload, previous.legacy_payload)

        inst = "instance:Lsample/sdk/Api;->start()V"
        self.file.write_text(
            RULE
            + f'      - route: deferred\n        entryPoint: "{ctor}"\n'
            + f'      - route: deferred\n        entryPoint: "{inst}"\n'
        )
        for record in self.evidence.values():
            record["declarations"] = sorted([*record["declarations"], inst])
        write_text(self.proof, self.evidence_text())
        compiled = compile_rules(self.root, {10})
        self.assertEqual(compiled.legacy_payload, previous.legacy_payload)
        self.assertNotIn(b"constructor:", compiled.payload)
        self.assertNotIn(b"constructor:", compiled.legacy_payload)
        self.assertIn(inst.encode(), compiled.payload)
        self.assertIn(b"method:Lsample/sdk/Api;->init(I)V", compiled.payload)

        # When constructor is the only startup entry, both projections retain identity and drop initialization.
        self.file.write_text(RULE.replace("method:Lsample/sdk/Api;->init(I)V", ctor))
        for record in self.evidence.values():
            record["declarations"] = ["class:sample.sdk.Api", ctor]
        write_text(self.proof, self.evidence_text())
        only_ctor = compile_rules(self.root, {10})
        for raw in (only_ctor.payload, only_ctor.legacy_payload):
            rule = json.loads(raw)["rules"][0]
            self.assertEqual(rule["variants"]["standard"], {"allOf": ["class:sample.sdk.Api"]})

    def test_constructor_entries_enforce_route_identity_descriptor_and_evidence_integrity(self):
        ctor = "constructor:Lsample/sdk/Api;-><init>(Landroid/content/Context;)V"
        for invalid in (
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", ctor).replace("explicit", "automatic"),
            RULE.replace("class:sample.sdk.Api", ctor),
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", "constructor:Lsample/sdk/Api;-><clinit>()V"),
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", "method:Lsample/sdk/Api;-><init>()V"),
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", "instance:Lsample/sdk/Api;-><init>()V"),
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", "constructor:Lsample/sdk/Api;->init()V"),
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", "constructor:Lsample/sdk/Api;-><init>()I"),
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", "constructor:Lsample/sdk/Api;-><init>()Lsample/sdk/Api;"),
            RULE.replace(
                "method:Lsample/sdk/Api;->init(I)V",
                "constructor:Lsample/sdk/Api;-><init>(Ljava/lang/String;ILkotlin/jvm/internal/DefaultConstructorMarker;)V",
            ),
        ):
            self.file.write_text(invalid)
            with self.subTest(invalid=invalid), self.assertRaises(RuleError):
                read_module(self.file, {10})

        # Evidence must match the declared constructor and respect SDK namespace ownership.
        self.file.write_text(RULE.replace("method:Lsample/sdk/Api;->init(I)V", ctor))
        with self.assertRaisesRegex(RuleError, "recheck"):
            compile_rules(self.root, {10})
        foreign = "constructor:Lother/pkg/Tracker;-><init>(Landroid/content/Context;)V"
        self.file.write_text(RULE.replace("method:Lsample/sdk/Api;->init(I)V", foreign))
        for record in self.evidence.values():
            record["declarations"] = sorted(["class:sample.sdk.Api", foreign])
        write_text(self.proof, self.evidence_text())
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

    def test_protected_entries_are_omitted_from_both_projections(self):
        previous = compile_rules(self.root, {10})
        prot = "protected:Lsample/sdk/Plugin;->onRegistered()V"
        self.file.write_text(RULE + f'      - route: deferred\n        entryPoint: "{prot}"\n')
        for record in self.evidence.values():
            record["declarations"] = sorted([*record["declarations"], prot])
        write_text(self.proof, self.evidence_text())
        with_prot = compile_rules(self.root, {10})
        self.assertEqual(with_prot.payload, previous.payload)
        self.assertEqual(with_prot.legacy_payload, previous.legacy_payload)
        self.assertNotIn(b"protected:", with_prot.payload)
        self.assertNotIn(b"protected:", with_prot.legacy_payload)

        # When protected is the only startup entry, both projections retain identity and drop initialization.
        self.file.write_text(
            RULE.replace("route: explicit", "route: deferred").replace("method:Lsample/sdk/Api;->init(I)V", prot)
        )
        for record in self.evidence.values():
            record["declarations"] = ["class:sample.sdk.Api", prot]
        write_text(self.proof, self.evidence_text())
        only_prot = compile_rules(self.root, {10})
        for raw in (only_prot.payload, only_prot.legacy_payload):
            rule = json.loads(raw)["rules"][0]
            self.assertEqual(rule["variants"]["standard"], {"allOf": ["class:sample.sdk.Api"]})

    def test_protected_entries_enforce_route_identity_descriptor_and_evidence_integrity(self):
        prot = "protected:Lsample/sdk/Plugin;->onRegistered()V"
        deferred_rule = RULE.replace("route: explicit", "route: deferred")
        for invalid in (
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", prot),  # explicit route rejected
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", prot).replace("explicit", "automatic"),
            RULE.replace("class:sample.sdk.Api", prot),
            RULE + f'capabilities:\n  - kind: behavior-analytics\n    allOf: ["{prot}"]\n',
            deferred_rule.replace("method:Lsample/sdk/Api;->init(I)V", "protected:Lsample/sdk/Plugin;-><init>()V"),
            deferred_rule.replace("method:Lsample/sdk/Api;->init(I)V", "protected:Lsample/sdk/Plugin;-><clinit>()V"),
            deferred_rule.replace("method:Lsample/sdk/Api;->init(I)V", "protected:Lsample/sdk/Plugin;->onRegistered(V)V"),
        ):
            self.file.write_text(invalid)
            with self.subTest(invalid=invalid), self.assertRaises(RuleError):
                read_module(self.file, {10})

        # Evidence must match the declared protected callback and respect SDK namespace ownership.
        self.file.write_text(deferred_rule.replace("method:Lsample/sdk/Api;->init(I)V", prot))
        with self.assertRaisesRegex(RuleError, "recheck"):
            compile_rules(self.root, {10})
        foreign = "protected:Lother/pkg/Plugin;->onRegistered()V"
        self.file.write_text(deferred_rule.replace("method:Lsample/sdk/Api;->init(I)V", foreign))
        for record in self.evidence.values():
            record["declarations"] = sorted(["class:sample.sdk.Api", foreign])
        write_text(self.proof, self.evidence_text())
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

    def test_registrar_entries_validate_and_omit_from_projections(self):
        previous = compile_rules(self.root, {10})
        direct = "registrar:host.pkg.RegistryService:host.pkg.Registrar:sample.sdk.Reg"
        prefixed = "registrar:host.pkg.RegistryService:host.pkg.Registrar:host.pkg.reg:sample.sdk.PrefixedReg"
        self.file.write_text(
            RULE + f'      - route: automatic\n        entryPoint: "{direct}"\n'
            + f'      - route: automatic\n        entryPoint: "{prefixed}"\n'
        )
        for record in self.evidence.values():
            record["declarations"] = sorted([*record["declarations"], "class:sample.sdk.PrefixedReg", "class:sample.sdk.Reg", direct, prefixed])
        write_text(self.proof, self.evidence_text())
        with_reg = compile_rules(self.root, {10})
        self.assertEqual((with_reg.payload, with_reg.legacy_payload), (previous.payload, previous.legacy_payload))

        auto_rule = RULE.replace("route: explicit", "route: automatic")
        self.file.write_text(auto_rule.replace("method:Lsample/sdk/Api;->init(I)V", prefixed))
        for record in self.evidence.values():
            record["declarations"] = sorted(["class:sample.sdk.Api", "class:sample.sdk.PrefixedReg", prefixed])
        write_text(self.proof, self.evidence_text())
        only_reg = compile_rules(self.root, {10})
        for raw in (only_reg.payload, only_reg.legacy_payload):
            self.assertEqual(json.loads(raw)["rules"][0]["variants"]["standard"], {"allOf": ["class:sample.sdk.Api"]})

        for invalid in (
            RULE.replace("method:Lsample/sdk/Api;->init(I)V", prefixed),
            RULE.replace("route: explicit", "route: deferred").replace("method:Lsample/sdk/Api;->init(I)V", prefixed),
            RULE.replace("class:sample.sdk.Api", prefixed),
            RULE + f'capabilities:\n  - kind: behavior-analytics\n    allOf: ["{prefixed}"]\n',
            *(auto_rule.replace("method:Lsample/sdk/Api;->init(I)V", bad) for bad in (
                "registrar:host.pkg.Svc:sample.sdk.Reg",
                "registrar:host.pkg.Svc:host.pkg.Iface:a.b:c.d:sample.sdk.Reg",
                "registrar:Svc:host.pkg.Iface:sample.sdk.Reg",
                "registrar:host.pkg.Svc:host.pkg.Iface:bad:sample.sdk.Reg",
            )),
        ):
            self.file.write_text(invalid)
            with self.subTest(invalid=invalid), self.assertRaises(RuleError):
                read_module(self.file, {10})

        self.file.write_text(auto_rule.replace("method:Lsample/sdk/Api;->init(I)V", prefixed))
        for record in self.evidence.values():
            record["declarations"] = sorted(["class:sample.sdk.Api", prefixed])
        write_text(self.proof, self.evidence_text())
        with self.assertRaisesRegex(RuleError, "recheck"):
            compile_rules(self.root, {10})

        for bad_owner in (
            "registrar:host.pkg.RegistryService:host.pkg.Registrar:android.app.Reg",
            "registrar:host.pkg.RegistryService:host.pkg.Registrar:host.pkg.reg:other.pkg.Reg",
        ):
            self.file.write_text(auto_rule.replace("method:Lsample/sdk/Api;->init(I)V", bad_owner))
            for record in self.evidence.values():
                record["declarations"] = sorted(["class:sample.sdk.Api", "class:" + bad_owner.rsplit(":", 1)[1], bad_owner])
            write_text(self.proof, self.evidence_text())
            with self.subTest(bad_owner=bad_owner), self.assertRaisesRegex(RuleError, "outside SDK namespace"):
                compile_rules(self.root, {10})

    def test_sources_keep_version_gaps_and_distinguish_modules_with_the_same_version(self):
        refs = ["sample:sdk@1.2", "other:sdk@1.0", "sample:sdk@1.0"]
        groups = group_sources(refs)
        self.assertEqual(groups, {"other:sdk": ["1.0"], "sample:sdk": ["1.0", "1.2"]})
        self.assertEqual(list(source_refs(groups)), sorted(refs))
        self.file.write_text(RULE.replace('{"sample:sdk": ["2.0", "1.0"]}', json.dumps(groups)))
        self.evidence["other:sdk@1.0"] = self.evidence.pop("sample:sdk@2.0")
        self.evidence["sample:sdk@1.2"] = self.evidence["sample:sdk@1.0"]
        self.proof.write_text(self.evidence_text())
        self.assertEqual(read_module(self.file, {10})["variants"]["standard"]["sources"], groups)
        self.assertNotIn(b"sources", compile_rules(self.root, {10}).payload)

    def test_invalid_sources_cannot_hide_missing_or_duplicate_versions(self):
        for sources in [
            '{}', '["sample:sdk@1.0"]', '{"sample:sdk": []}', '{"sample:sdk": "1.0"}',
            '{"sample:sdk": [1.0]}', '{"sample:sdk": ["1.0", "1.0"]}', '{"sample": ["1.0"]}',
            '{"sample:sdk@1": ["2"]}', '{"sample:sdk": ["1@2"]}', '{"sample:sdk": ["1"], "sample:sdk": ["2"]}',
        ]:
            self.file.write_text(RULE.replace('{"sample:sdk": ["2.0", "1.0"]}', sources))
            with self.subTest(sources=sources), self.assertRaises(RuleError):
                read_module(self.file, {10})

    def test_shared_declarations_preserve_every_digest_and_ignore_input_order(self):
        self.assertEqual(read_evidence(self.proof), self.evidence)
        group, = json.loads(self.proof.read_text())["groups"]
        self.assertEqual(group["module"], "sample:sdk")
        self.assertEqual(group["versions"], {"1.0": "1" * 64, "2.0": "2" * 64})
        self.assertEqual(group["declarations"], self.evidence["sample:sdk@1.0"]["declarations"])
        self.evidence = dict(reversed(self.evidence.items()))
        self.assertEqual(self.evidence_text(), self.proof.read_text())

    def test_grouping_keeps_distinct_modules_namespaces_and_component_sets_separate(self):
        sample = self.evidence["sample:sdk@1.0"]
        self.evidence.update({
            "other:sdk@1.0": sample,
            "sample:sdk@3.0": dict(sample, namespace="sample"),
            "sample:sdk@4.0": dict(sample, components=["component:service:sample.sdk.Events"]),
        })
        self.proof.write_text(self.evidence_text())
        self.assertEqual(len(json.loads(self.proof.read_text())["groups"]), 4)
        self.assertEqual(read_evidence(self.proof), self.evidence)

    def test_invalid_release_groups_cannot_hide_missing_or_conflicting_versions(self):
        group, = json.loads(self.proof.read_text())["groups"]
        for groups in [
            [], [group, group], [dict(group, versions={})], [dict(group, module="invalid")],
            [dict(group, versions={"1.0": "1" * 64})], [dict(group, versions={"1.0": "!", "2.0": "2" * 64})],
            [dict(group, versions={"1.0@2.0": "1" * 64})], [dict(group, extra=True)],
        ]:
            self.proof.write_text(json_text({"groups": groups}))
            with self.subTest(groups=groups), self.assertRaises(RuleError):
                compile_rules(self.root, {10})
        self.proof.write_text(self.evidence_text().replace('"2.0":', '"1.0":'))
        with self.assertRaisesRegex(RuleError, "duplicate"):
            read_evidence(self.proof)

    def test_large_catalog_keeps_every_module(self):
        catalog = {}
        for i in range(33_967):
            key = f"sample.sdk{i}"
            rule = {"id": key, "name": "Example", "category": "analytics",
                    "variants": {"main": {"allOf": [f"class:sample.sdk.Client{i}"]}}}
            catalog[key] = VerifiedSdk(rule, {}, {f"sample:sdk{i}"})

        payload = compile_catalog(catalog).payload
        self.assertGreater(len(payload), 4 * 1024 * 1024)
        rules = json.loads(payload)["rules"]
        self.assertEqual([rule["id"] for rule in rules], sorted(catalog))

    def test_large_rule_preserves_distinct_variants_declarations_and_components(self):
        prefix = "sample." + "a" * 100
        names = [f"sample.sdk.Service{i}" for i in range(1025)]
        classes = ["class:sample.sdk." + "A" * 512] + [f"class:sample.sdk.C{i}" for i in range(64)]
        entries = [{"route": "explicit", "entryPoint": f"method:Lsample/sdk/Api;->init{i}()V"} for i in range(65)]
        sources = {"sample:sdk": ["1"]}
        variants = {f"v{i}": {"sources": sources, "allOf": [f"class:sample.sdk.C{i}"]} for i in range(32)}
        variants["current"] = {"sources": sources, "allOf": classes, "initialization": entries}
        source = self.file.with_name(prefix + ".yaml")
        source.write_text(json_text({"id": prefix, "name": "A" * 257, "category": "analytics",
                                     "components": dict.fromkeys(names), "variants": variants}))
        rule = read_module(source, {10})
        self.assertEqual(len(rule["components"]), len(names))
        self.assertEqual(len(rule["variants"]), len(variants))
        self.assertEqual(rule["variants"]["current"]["allOf"], sorted(classes))
        self.assertEqual(len(rule["variants"]["current"]["initialization"]), len(entries))

    def test_given_new_module_when_rebuilt_and_removed_then_advances_once_per_payload(self):
        compiled = compile_rules(self.root, {10})
        variant = json.loads(compiled.payload)["rules"][0]["variants"]["standard"]
        self.assertNotIn("sources", variant)
        self.assertEqual(variant["allOf"], ["class:sample.sdk.Api"])
        self.assertEqual(variant["initialization"], [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Api;->init(I)V"}])
        self.file.write_text(RULE.replace('"2.0", "1.0"', '"1.0", "2.0"'))
        self.assertEqual(compile_rules(self.root, {10}), compiled)
        self.file.unlink()
        self.proof.unlink()
        self.assertEqual(json.loads(compile_rules(self.root, {10}).payload), {"rules": []})

    def test_given_component_collision_when_compiling_then_respects_manual_overrides_and_rejects_double_ownership(self):
        self.file.write_text(RULE + """
components:
  sample.sdk.Events:
    recommendToBlock: false
    i18n: {en: {description: New}}
""")
        for record in self.evidence.values():
            record["components"] = ["component:service:sample.sdk.Events"]
        self.proof.write_text(self.evidence_text())
        result = compile_rules(self.root, {10})
        manual = [(Path("sample/sdk/Events.yaml"), {"i18n": {"en": {"description": "Manual"}}})]
        self.assertEqual(result.merge_components(manual), manual)
        manual[0][1]["contributor"] = "blocker-component-index"
        self.assertEqual(result.merge_components(manual), manual)
        self.assertEqual(result.links, {"sample.sdk.Events": 10})
        write_text(self.file.with_name("other.metrics.yaml"), self.file.read_text().replace("example.metrics", "other.metrics"))
        write_text(self.proof.with_name("other.metrics.json"), self.proof.read_text())
        with self.assertRaisesRegex(RuleError, "Multiple SDK owners"):
            compile_rules(self.root, {10})

    def test_shared_components_need_independent_rules_and_matching_types(self):
        target = "component:service:sample.sdk.Events"
        source = RULE + "sharedComponents: [sample.sdk.Events]\n"
        self.file.write_text(source)
        for record in self.evidence.values():
            record["components"] = [target]
        self.proof.write_text(self.evidence_text())
        with self.assertRaisesRegex(RuleError, "missing component description"):
            compile_rules(self.root, {10})
        write_text(self.root / "data/components/sample/sdk/Events.yaml", "i18n: {en: {description: Events}}")
        with self.assertRaisesRegex(RuleError, "Unconfirmed shared component"):
            compile_rules(self.root, {10})

        def other(text):
            return text.replace("example.metrics", "other.metrics").replace("sample:sdk", "sample:other").replace("Api", "Other")

        second = self.file.with_name("other.metrics.yaml")
        proof = self.proof.with_name("other.metrics.json")
        second.write_text(other(source))
        proof.write_text(other(self.evidence_text()))
        result = compile_rules(self.root, {10})
        self.assertEqual(result.links, {})
        self.assertEqual(result.components, {})
        self.assertNotIn(b"sharedComponents", result.legacy_payload)
        for rule in json.loads(result.payload)["rules"]:
            self.assertEqual(rule["sharedComponents"], [target])
            self.assertNotIn("components", rule)
        proof.write_text(other(self.evidence_text()).replace("service:", "receiver:"))
        with self.assertRaisesRegex(RuleError, "Unconfirmed shared component"):
            compile_rules(self.root, {10})
        second.write_text(other(source).replace("Other", "Events"))
        proof.write_text(other(self.evidence_text()).replace("Other", "Events"))
        with self.assertRaisesRegex(RuleError, "exclusive declaration"):
            compile_rules(self.root, {10})

    def test_given_component_reference_when_description_is_missing_then_rejects_the_rule(self):
        self.file.write_text(RULE + "components: {sample.sdk.Events: null}\n")
        for record in self.evidence.values():
            record["components"] = ["component:service:sample.sdk.Events"]
        self.proof.write_text(self.evidence_text())
        with self.assertRaisesRegex(RuleError, "missing component description"):
            compile_rules(self.root, {10})

    def test_given_distinct_classes_when_two_sdk_ids_claim_one_maven_module_then_rejects_both(self):
        other = RULE.replace("example.metrics", "other.metrics").replace("sdk.Api", "sdk.Second")
        other = other.replace("sdk/Api", "sdk/Second")
        write_text(self.file.with_name("other.metrics.yaml"), other)
        evidence = self.evidence_text().replace("sdk.Api", "sdk.Second").replace("sdk/Api", "sdk/Second")
        write_text(self.proof.with_name("other.metrics.json"), evidence)
        with self.assertRaisesRegex(RuleError, "Multiple SDK IDs"):
            compile_rules(self.root, {10})

    def test_additional_package_is_exact_and_used_only_during_verification(self):
        rule = RULE.replace("sample/sdk/Api", "sample/client/Api")
        self.proof.write_text(self.evidence_text().replace("sample/sdk/Api", "sample/client/Api"))
        for packages in ("", "additionalPackages: [sample]", "additionalPackages: [sample.client, unused.api]"):
            self.file.write_text(rule + packages)
            with self.subTest(packages=packages), self.assertRaises(RuleError):
                compile_rules(self.root, {10})
        self.file.write_text(rule + "additionalPackages: [sample.client]")
        compiled = compile_rules(self.root, {10})
        self.assertIn(b"sample/client/Api", compiled.payload)
        self.assertNotIn(b"additionalPackages", compiled.payload)
        self.assertNotIn(b"additionalPackages", compiled.legacy_payload)

    def test_additional_packages_cannot_supply_identity_or_platform_classes(self):
        for package in ("other.api", "android.app"):
            rule = RULE.replace("sample/sdk/Api", package.replace(".", "/") + "/Api")
            evidence = self.evidence_text().replace("sample/sdk/Api", package.replace(".", "/") + "/Api")
            if package == "other.api":
                rule = rule.replace("sample.sdk.Api", "other.api.Api")
                evidence = evidence.replace("sample.sdk.Api", "other.api.Api")
            self.file.write_text(rule + f"additionalPackages: [{package}]")
            self.proof.write_text(evidence)
            with self.subTest(package=package), self.assertRaisesRegex(RuleError, "outside SDK namespace"):
                compile_rules(self.root, {10})

    def test_given_foreign_namespace_when_compiled_then_refuses_transitive_ownership(self):
        self.proof.write_text(self.proof.read_text().replace('"namespace": "sample.sdk"', '"namespace": "other.sdk"'))
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

    def test_given_untrusted_output_when_parsed_then_rejects_unknown_or_broader_targets(self):
        for old, new in [
            ("name: Metrics", "name: Metrics\nname: Duplicate"),
            ("standard:", "standard:\n    action: skip"),
            ("example.metrics", "example.renamed"),
            ("v2RuleId: 10", "v2RuleId: 99"),
            ("explicit", "automatic"),
            ("explicit", "unsupported"),
            ("explicit", "[]"),
            ("entryPoint:", "requiresAll: [invented]\n        entryPoint:"),
            ("entryPoint:", "wrong:"),
            ("initialization:", "startup:"),
            ("Lsample/sdk/Api;", "LApi;"),
            ("init(I)V", "init(V)V"),
            ("init(I)V", "init(I)VV"),
            ("method:Lsample/sdk/Api;->init(I)V", "class:sample.sdk.Api"),
            ("class:sample.sdk.Api", "prefix:sample.sdk"),
            ('"class:sample.sdk.Api"', '"class:sample.sdk.Api", "initializer:sample.sdk.Api"'),
            ('"class:sample.sdk.Api"', '"class:sample.sdk.Api", "component:provider:sample.sdk.Init"'),
        ]:
            self.file.write_text(RULE.replace(old, new))
            with self.subTest(text=new), self.assertRaises(RuleError):
                read_module(self.file, {10})

    def test_given_optional_automatic_routes_when_compiling_then_requires_both_class_and_manifest_per_source(self):
        for kind in ("initializer", "component:provider"):
            target = f"{kind}:sample.sdk.Auto"
            source = RULE + f"      - route: automatic\n        entryPoint: '{target}'\n"
            self.file.write_text(source)
            for record in self.evidence.values():
                record["declarations"] = sorted(["class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V", target])
            self.proof.write_text(self.evidence_text())
            with self.subTest(kind=kind), self.assertRaisesRegex(RuleError, "recheck"):
                compile_rules(self.root, {10})
            for record in self.evidence.values():
                record["declarations"] = sorted([*record["declarations"], "class:sample.sdk.Auto"])
            self.proof.write_text(self.evidence_text())
            compiled = json.loads(compile_rules(self.root, {10}).payload)["rules"][0]["variants"]["standard"]
            self.assertEqual(compiled["allOf"], ["class:sample.sdk.Api"])
            self.assertEqual(len(compiled["initialization"]), 2)
            self.file.write_text(source + f"      - route: automatic\n        entryPoint: '{target}'\n")
            with self.assertRaisesRegex(RuleError, "duplicate"):
                read_module(self.file, {10})

    def test_given_missing_or_wrong_evidence_when_compiling_then_rejects_each_release_individually(self):
        self.evidence["sample:sdk@1.0"]["declarations"].pop()
        self.proof.write_text(self.evidence_text())
        with self.assertRaisesRegex(RuleError, "recheck"):
            compile_rules(self.root, {10})
        self.proof.unlink()
        with self.assertRaisesRegex(RuleError, "Missing SDK"):
            compile_rules(self.root, {10})

    def test_given_shared_targets_when_compiling_then_rejects_even_with_a_unique_class(self):
        other = RULE.replace("example.metrics", "other.metrics").replace("class:sample.sdk.Api", "class:sample.sdk.Other")
        write_text(self.file.with_name("other.metrics.yaml"), other)
        write_text(self.proof.with_name("other.metrics.json"), self.evidence_text().replace("class:sample.sdk.Api", "class:sample.sdk.Other"))
        with self.assertRaisesRegex(RuleError, "shared entry point"):
            compile_rules(self.root, {10})

    def test_reviewed_identity_classes_validate_group_and_preserve_client_payload(self):
        adobe_rule = """id: example.metrics
name: Metrics
category: analytics
v2RuleId: 10
variants:
  standard:
    sources: {"sample:sdk": ["1.0", "2.0", "3.0"]}
    allOf: ["class:com.vendor.mobile.Analytics"]
"""
        self.file.write_text(adobe_rule)
        sha_a, sha_b = "a" * 64, "b" * 64
        self.evidence = {
            "sample:sdk@1.0": {
                "aarSha256": "1" * 64,
                "namespace": "com.vendor.mobile.analytics",
                "declarations": ["class:com.vendor.mobile.Analytics"],
                "identityClasses": {"com.vendor.mobile.Analytics": sha_a},
            },
            "sample:sdk@2.0": {
                "aarSha256": "2" * 64,
                "namespace": "com.vendor.mobile.analytics",
                "declarations": ["class:com.vendor.mobile.Analytics"],
                "identityClasses": {"com.vendor.mobile.Analytics": sha_a},
            },
            "sample:sdk@3.0": {
                "aarSha256": "3" * 64,
                "namespace": "com.vendor.mobile.analytics",
                "declarations": ["class:com.vendor.mobile.Analytics"],
                "identityClasses": {"com.vendor.mobile.Analytics": sha_b},
            },
        }
        write_text(self.proof, self.evidence_text())
        groups = json.loads(self.proof.read_text())["groups"]
        self.assertEqual([list(g["versions"]) for g in groups], [["1.0", "2.0"], ["3.0"]])
        self.assertEqual(read_evidence(self.proof), self.evidence)

        # Verified outside-namespace identity works with no additionalPackages and no client payload changes.
        compiled = compile_rules(self.root, {10})
        self.assertNotIn(b"identityClasses", compiled.payload)
        self.assertNotIn(b"identityClasses", compiled.legacy_payload)
        self.assertEqual(compiled.payload, compiled.legacy_payload)
        self.assertEqual(
            json.loads(compiled.payload),
            {"rules": [{
                "id": "example.metrics",
                "name": "Metrics",
                "category": "analytics",
                "v2RuleId": 10,
                "variants": {"standard": {"allOf": ["class:com.vendor.mobile.Analytics"]}},
            }]},
        )

        # Unused additionalPackages is rejected when only identity is outside namespace.
        self.file.write_text(adobe_rule + "additionalPackages: [com.vendor.mobile]\n")
        with self.assertRaisesRegex(RuleError, "unused additional packages"):
            compile_rules(self.root, {10})

        # Other outside facts (startup, capability, component) still require exact additionalPackages.
        with_startup = adobe_rule + (
            '    initialization:\n'
            '      - route: explicit\n'
            '        entryPoint: "method:Lcom/vendor/mobile/Analytics;->registerExtension()V"\n'
        )
        for rec in self.evidence.values():
            rec["declarations"] = sorted([
                "class:com.vendor.mobile.Analytics",
                "method:Lcom/vendor/mobile/Analytics;->registerExtension()V",
            ])
        write_text(self.proof, self.evidence_text())
        self.file.write_text(with_startup)
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

        self.file.write_text(with_startup + "additionalPackages: [com.vendor.mobile]\n")
        with_startup_compiled = compile_rules(self.root, {10})
        self.assertNotIn(b"identityClasses", with_startup_compiled.payload)
        self.assertNotIn(b"additionalPackages", with_startup_compiled.payload)

        # Even when the exact same method fact is both identity and startup, startup still needs additionalPackages.
        same_fact_rule = with_startup.replace(
            'allOf: ["class:com.vendor.mobile.Analytics"]',
            'allOf: ["method:Lcom/vendor/mobile/Analytics;->registerExtension()V"]',
        )
        for rec in self.evidence.values():
            rec["declarations"] = ["method:Lcom/vendor/mobile/Analytics;->registerExtension()V"]
        write_text(self.proof, self.evidence_text())
        self.file.write_text(same_fact_rule)
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})
        self.file.write_text(same_fact_rule + "additionalPackages: [com.vendor.mobile]\n")
        compile_rules(self.root, {10})

    def test_identity_classes_evidence_rejects_bad_hashes_extra_missing_generated_anonymous_and_platform(self):
        # Unexpected identityClasses when identity is already inside namespace.
        for extra in ({}, {"sample.sdk.Api": "a" * 64}):
            for rec in self.evidence.values():
                rec["identityClasses"] = extra
            write_text(self.proof, self.evidence_text())
            with self.subTest(extra=extra), self.assertRaisesRegex(RuleError, "unexpected identityClasses"):
                compile_rules(self.root, {10})

        def check_outside(cls_name, id_classes, pattern, *, extra_yaml=""):
            rule_text = f"""id: example.metrics
name: Metrics
category: analytics
v2RuleId: 10
{extra_yaml}variants:
  standard:
    sources: {{"sample:sdk": ["1.0"]}}
    allOf: ["class:{cls_name}"]
"""
            self.file.write_text(rule_text)
            record = {
                "aarSha256": "1" * 64,
                "namespace": "sample.sdk",
                "declarations": [f"class:{cls_name}"],
            }
            if id_classes is not None:
                record["identityClasses"] = id_classes
            write_text(self.proof, json_text(group_releases({"sample:sdk@1.0": record})))
            with self.assertRaisesRegex(RuleError, pattern):
                compile_rules(self.root, {10})

        good_sha = "a" * 64
        cases = [
            ("missing identityClasses", "other.pkg.Api", None, "outside SDK namespace", ""),
            ("additionalPackages alone", "other.pkg.Api", None, "outside SDK namespace", "additionalPackages: [other.pkg]\n"),
            ("empty dict", "other.pkg.Api", {}, "missing", ""),
            ("non-dict list", "other.pkg.Api", ["other.pkg.Api"], "expected a mapping", ""),
            ("extra class", "other.pkg.Api", {"other.pkg.Api": good_sha, "other.pkg.Extra": good_sha}, "unexpected", ""),
            ("in-ns extra class", "other.pkg.Api", {"other.pkg.Api": good_sha, "sample.sdk.Api": good_sha}, "unexpected", ""),
            ("uppercase hash", "other.pkg.Api", {"other.pkg.Api": "A" * 64}, "invalid identity class digest", ""),
            ("short hash", "other.pkg.Api", {"other.pkg.Api": "a" * 63}, "invalid identity class digest", ""),
            ("non-hex hash", "other.pkg.Api", {"other.pkg.Api": "z" * 64}, "invalid identity class digest", ""),
            ("null hash", "other.pkg.Api", {"other.pkg.Api": None}, "invalid identity class digest", ""),
            ("platform class", "android.app.Activity", {"android.app.Activity": good_sha}, "outside SDK namespace", ""),
            ("androidx class", "androidx.core.Api", {"androidx.core.Api": good_sha}, "outside SDK namespace", ""),
            ("kotlin class", "kotlin.jvm.Api", {"kotlin.jvm.Api": good_sha}, "outside SDK namespace", ""),
            ("BuildConfig", "other.pkg.BuildConfig", {"other.pkg.BuildConfig": good_sha}, "invalid identity class", ""),
            ("R class", "other.pkg.R", {"other.pkg.R": good_sha}, "invalid identity class", ""),
            ("R$id class", "other.pkg.R$id", {"other.pkg.R$id": good_sha}, "invalid identity class", ""),
            ("BR class", "other.pkg.BR", {"other.pkg.BR": good_sha}, "invalid identity class", ""),
            ("DataBinderMapperImpl", "other.pkg.DataBinderMapperImpl", {"other.pkg.DataBinderMapperImpl": good_sha}, "invalid identity class", ""),
            ("databinding pkg", "other.pkg.databinding.MainBinding", {"other.pkg.databinding.MainBinding": good_sha}, "invalid identity class", ""),
            ("viewbinding pkg", "other.pkg.viewbinding.BannerBinding", {"other.pkg.viewbinding.BannerBinding": good_sha}, "invalid identity class", ""),
            ("anonymous class", "other.pkg.Api$1", {"other.pkg.Api$1": good_sha}, "invalid identity class", ""),
            ("local class", "other.pkg.Api$1Local", {"other.pkg.Api$1Local": good_sha}, "invalid identity class", ""),
            ("double dollar", "other.pkg.Api$$Lambda", {"other.pkg.Api$$Lambda": good_sha}, "invalid identity class", ""),
            ("DefaultImpls", "other.pkg.Api$DefaultImpls", {"other.pkg.Api$DefaultImpls": good_sha}, "invalid identity class", ""),
        ]
        for label, cls_name, id_classes, pattern, extra_yaml in cases:
            with self.subTest(case=label):
                check_outside(cls_name, id_classes, pattern, extra_yaml=extra_yaml)

        # YAML cannot declare identityClasses directly.
        self.file.write_text(RULE + 'identityClasses: {"other.pkg.Api": "' + good_sha + '"}\n')
        with self.assertRaisesRegex(RuleError, "unexpected"):
            read_module(self.file, {10})

    def test_compile_catalog_rejects_cross_sdk_collisions_with_exceptional_identity_class(self):
        exc_cls = "other.pkg.Api"
        sha = "a" * 64
        self.file.write_text(f"""id: example.metrics
name: Metrics
category: analytics
variants:
  standard:
    sources: {{"sample:sdk": ["1.0"]}}
    allOf: ["class:{exc_cls}", "class:sample.sdk.UniqueA"]
""")
        write_text(self.proof, json_text(group_releases({
            "sample:sdk@1.0": {
                "aarSha256": "1" * 64,
                "namespace": "sample.sdk",
                "declarations": sorted([f"class:{exc_cls}", "class:sample.sdk.UniqueA"]),
                "identityClasses": {exc_cls: sha},
            }
        })))
        compile_rules(self.root, {10})

        peer_yaml = self.file.with_name("other.metrics.yaml")
        peer_json = self.proof.with_name("other.metrics.json")

        def write_peer(yaml_body, record):
            write_text(peer_yaml, yaml_body)
            write_text(peer_json, json_text(group_releases({"other:sdk@1.0": record})))

        # Single-peer collisions across identity class/method, startup, capability, and owned component.
        peer_cases = [
            ("identity class", "", f'allOf: ["class:{exc_cls}", "class:other.pkg.UniqueB"]', "",
             {"declarations": sorted([f"class:{exc_cls}", "class:other.pkg.UniqueB"])}, "shared identity class"),
            ("identity method", "", 'allOf: ["method:Lother/pkg/Api;->init()V"]', "",
             {"declarations": ["method:Lother/pkg/Api;->init()V"]}, "shared identity class"),
            ("startup", "", 'allOf: ["class:other.pkg.UniqueB"]',
             '    initialization:\n      - route: explicit\n        entryPoint: "method:Lother/pkg/Api;->init()V"\n',
             {"declarations": ["class:other.pkg.UniqueB", "method:Lother/pkg/Api;->init()V"]}, "shared (identity class|entry point)"),
            ("capability", f'capabilities:\n  - kind: behavior-analytics\n    allOf: ["class:{exc_cls}"]\n',
             'allOf: ["class:other.pkg.UniqueB"]', "",
             {"declarations": ["class:other.pkg.UniqueB"],
              "behavior": {"classes": {exc_cls: sha}, "paths": [
                  {"kind": "behavior-analytics", "path": ["Lother/pkg/Api;->track()V", "Ljava/net/URL;-><init>(Ljava/lang/String;)V"]}
              ]}}, "shared (identity class|capability marker)"),
            ("owned component", f"components:\n  {exc_cls}:\n    recommendToBlock: false\n    i18n: {{en: {{description: Service}}}}\n",
             'allOf: ["class:other.pkg.UniqueB"]', "",
             {"declarations": ["class:other.pkg.UniqueB"], "components": [f"component:service:{exc_cls}"]},
             "shared identity class|Shared SDK component"),
        ]
        for label, extra_top, all_of_line, init_block, extra_rec, pattern in peer_cases:
            write_peer(
                f"id: other.metrics\nname: Other\ncategory: analytics\n{extra_top}variants:\n  standard:\n"
                f'    sources: {{"other:sdk": ["1.0"]}}\n    {all_of_line}\n{init_block}',
                {"aarSha256": "2" * 64, "namespace": "other.pkg", **extra_rec},
            )
            with self.subTest(collision=label), self.assertRaisesRegex(RuleError, pattern):
                compile_rules(self.root, {10})

        # 6. Shared component collision (even with two other SDKs sharing it).
        write_text(self.root / "data/components/other/pkg/Api.yaml", "i18n: {en: {description: Shared}}")
        third_yaml = self.file.with_name("third.metrics.yaml")
        third_json = self.proof.with_name("third.metrics.json")
        for slug_id, coord, uniq, ypath, jpath, h in (
            ("other.metrics", "other:sdk", "UniqueB", peer_yaml, peer_json, "2"),
            ("third.metrics", "third:sdk", "UniqueC", third_yaml, third_json, "3"),
        ):
            write_text(ypath, f"""id: {slug_id}
name: {slug_id}
category: analytics
sharedComponents: [{exc_cls}]
variants:
  standard:
    sources: {{"{coord}": ["1.0"]}}
    allOf: ["class:other.pkg.{uniq}"]
""")
            write_text(jpath, json_text(group_releases({
                f"{coord}@1.0": {
                    "aarSha256": h * 64,
                    "namespace": "other.pkg",
                    "declarations": [f"class:other.pkg.{uniq}"],
                    "components": [f"component:service:{exc_cls}"],
                }
            })))
        with self.assertRaisesRegex(RuleError, "shared identity class|Shared component"):
            compile_rules(self.root, {10})

    def test_verify_capabilities_requires_matching_digest_for_identity_class(self):
        cls_name = "com.vendor.mobile.Analytics"
        sha_a, sha_b = "a" * 64, "b" * 64
        self.file.write_text(f"""id: example.metrics
name: Metrics
category: analytics
v2RuleId: 10
additionalPackages: [com.vendor.mobile]
capabilities:
  - kind: behavior-analytics
    allOf: ["class:{cls_name}"]
variants:
  standard:
    sources: {{"sample:sdk": ["1.0"]}}
    allOf: ["class:{cls_name}"]
""")
        record = {
            "aarSha256": "1" * 64,
            "namespace": "com.vendor.mobile.analytics",
            "declarations": [f"class:{cls_name}"],
            "identityClasses": {cls_name: sha_a},
            "behavior": {
                "classes": {cls_name: sha_a},
                "paths": [{
                    "kind": "behavior-analytics",
                    "path": [
                        "Lcom/vendor/mobile/Analytics;->track()V",
                        "Ljava/net/URL;-><init>(Ljava/lang/String;)V",
                    ],
                }],
            },
        }
        write_text(self.proof, json_text(group_releases({"sample:sdk@1.0": record})))
        compile_rules(self.root, {10})

        record["behavior"]["classes"][cls_name] = sha_b
        write_text(self.proof, json_text(group_releases({"sample:sdk@1.0": record})))
        with self.assertRaisesRegex(RuleError, "contradictory class evidence"):
            compile_rules(self.root, {10})
