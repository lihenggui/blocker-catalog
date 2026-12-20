"""Exercise analyst input validation, publication, rollback and removal without network access."""
import json
import tempfile
import unittest
from pathlib import Path

from rulelib import RuleError, json_text, write_text
from sdk_rules import (
    VerifiedSdk,
    approved_inspection_options,
    approved_roots_for,
    canonical_category,
    compile_catalog,
    compile_products,
    compile_rules,
    group_releases,
    group_sources,
    is_published_module,
    parse_approved_namespaces,
    read_evidence,
    read_module,
    repositories_for_coordinate,
    source_refs,
    verify_compiled_products,
    verify_evidence,
    verify_sdk,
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

    def test_instance_entries_are_preserved_in_compiled_clause(self):
        previous = compile_rules(self.root, {10}).payload
        target = "instance:Lsample/sdk/Api;->start()V"
        self.file.write_text(RULE + f'      - route: deferred\n        entryPoint: "{target}"\n')
        for record in self.evidence.values():
            record["declarations"].insert(1, target)
        write_text(self.proof, self.evidence_text())
        compiled = compile_rules(self.root, {10})
        self.assertNotEqual(compiled.payload, previous)
        self.assertIn(target.encode(), compiled.payload)
        self.file.write_text(RULE.replace("method:", "instance:"))
        for record in self.evidence.values():
            record["declarations"][1:] = ["instance:Lsample/sdk/Api;->init(I)V"]
        write_text(self.proof, self.evidence_text())
        sdk = json.loads(compile_rules(self.root, {10}).payload)["sdks"][0]
        self.assertEqual(sdk["match"], [{
            "allOf": ["class:sample.sdk.Api"],
            "initialization": [{"route": "explicit", "entryPoint": "instance:Lsample/sdk/Api;->init(I)V"}],
        }])

    def test_instance_entries_cannot_change_identity_or_be_automatic(self):
        instance = RULE.replace("method:", "instance:")
        for invalid in (instance.replace("explicit", "automatic"),
                        instance.replace("class:sample.sdk.Api", "instance:Lsample/sdk/Api;->init(I)V")):
            self.file.write_text(invalid)
            with self.assertRaises(RuleError):
                read_module(self.file, {10})

    def test_constructor_entries_are_omitted_from_compiled_payload(self):
        previous = compile_rules(self.root, {10})
        ctor = "constructor:Lsample/sdk/Api;-><init>(Landroid/content/Context;)V"
        self.file.write_text(RULE + f'      - route: explicit\n        entryPoint: "{ctor}"\n')
        for record in self.evidence.values():
            record["declarations"] = sorted([*record["declarations"], ctor])
        write_text(self.proof, self.evidence_text())
        with_ctor = compile_rules(self.root, {10})
        self.assertEqual(with_ctor.payload, previous.payload)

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
        self.assertNotIn(b"constructor:", compiled.payload)
        self.assertIn(inst.encode(), compiled.payload)
        self.assertIn(b"method:Lsample/sdk/Api;->init(I)V", compiled.payload)

        # When constructor is the only startup entry, compiled clause retains identity and omits initialization.
        self.file.write_text(RULE.replace("method:Lsample/sdk/Api;->init(I)V", ctor))
        for record in self.evidence.values():
            record["declarations"] = ["class:sample.sdk.Api", ctor]
        write_text(self.proof, self.evidence_text())
        only_ctor = compile_rules(self.root, {10})
        sdk = json.loads(only_ctor.payload)["sdks"][0]
        self.assertEqual(sdk["match"], [{"allOf": ["class:sample.sdk.Api"]}])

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

    def test_protected_entries_are_omitted_from_compiled_payload(self):
        previous = compile_rules(self.root, {10})
        prot = "protected:Lsample/sdk/Plugin;->onRegistered()V"
        self.file.write_text(RULE + f'      - route: deferred\n        entryPoint: "{prot}"\n')
        for record in self.evidence.values():
            record["declarations"] = sorted([*record["declarations"], prot])
        write_text(self.proof, self.evidence_text())
        with_prot = compile_rules(self.root, {10})
        self.assertEqual(with_prot.payload, previous.payload)
        self.assertNotIn(b"protected:", with_prot.payload)

        # When protected is the only startup entry, compiled clause retains identity and omits initialization.
        self.file.write_text(
            RULE.replace("route: explicit", "route: deferred").replace("method:Lsample/sdk/Api;->init(I)V", prot)
        )
        for record in self.evidence.values():
            record["declarations"] = ["class:sample.sdk.Api", prot]
        write_text(self.proof, self.evidence_text())
        only_prot = compile_rules(self.root, {10})
        sdk = json.loads(only_prot.payload)["sdks"][0]
        self.assertEqual(sdk["match"], [{"allOf": ["class:sample.sdk.Api"]}])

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

    def test_registrar_entries_validate_and_omit_from_compiled_payload(self):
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
        self.assertEqual(with_reg.payload, previous.payload)

        auto_rule = RULE.replace("route: explicit", "route: automatic")
        self.file.write_text(auto_rule.replace("method:Lsample/sdk/Api;->init(I)V", prefixed))
        for record in self.evidence.values():
            record["declarations"] = sorted(["class:sample.sdk.Api", "class:sample.sdk.PrefixedReg", prefixed])
        write_text(self.proof, self.evidence_text())
        only_reg = compile_rules(self.root, {10})
        self.assertEqual(json.loads(only_reg.payload)["sdks"][0]["match"], [{"allOf": ["class:sample.sdk.Api"]}])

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
        self.assertGreater(len(payload), 2 * 1024 * 1024)
        sdks = json.loads(payload)["sdks"]
        self.assertEqual([sdk["id"] for sdk in sdks], sorted(catalog))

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
        sdk = json.loads(compiled.payload)["sdks"][0]
        self.assertEqual(sdk["id"], "rule-10")
        self.assertEqual(sdk["ruleId"], 10)
        self.assertNotIn("name", sdk)
        self.assertEqual(sdk["match"], [{
            "allOf": ["class:sample.sdk.Api"],
            "initialization": [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Api;->init(I)V"}],
        }])
        self.file.write_text(RULE.replace('"2.0", "1.0"', '"1.0", "2.0"'))
        self.assertEqual(compile_rules(self.root, {10}), compiled)
        self.file.unlink()
        self.proof.unlink()
        self.assertEqual(json.loads(compile_rules(self.root, {10}).payload), {"sdks": []})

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

    def test_shared_components_promote_within_same_product_and_stay_shared_across_products(self):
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

        # Two modules under the SAME v2RuleId aggregate into one product, promoting the component to exclusive.
        second = self.file.with_name("other.metrics.yaml")
        proof = self.proof.with_name("other.metrics.json")
        second.write_text(other(source))
        proof.write_text(other(self.evidence_text()))
        same_product = compile_rules(self.root, {10})
        self.assertEqual(same_product.links, {"sample.sdk.Events": 10})
        self.assertEqual(same_product.shared_components, set())
        self.assertEqual(same_product.components, {})
        sdk, = json.loads(same_product.payload)["sdks"]
        self.assertEqual(sdk["id"], "rule-10")
        self.assertEqual(sdk["components"], [target])
        self.assertNotIn("sharedComponents", sdk)

        # Two modules in DIFFERENT products keep the component shared and unlinked in components.jsonl.
        second.write_text(other(source).replace("v2RuleId: 10\n", ""))
        cross_product = compile_rules(self.root, {10})
        self.assertEqual(cross_product.links, {})
        self.assertEqual(cross_product.shared_components, {"sample.sdk.Events"})
        for sdk in json.loads(cross_product.payload)["sdks"]:
            self.assertEqual(sdk["sharedComponents"], [target])
            self.assertNotIn("components", sdk)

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

    def test_namespace_change_accepts_anchored_class_identity_with_additional_package(self):
        for renamed in ("sample:sdk@2.0", "sample:sdk@1.0"):
            for ref, record in self.evidence.items():
                record["namespace"] = "sample.renamed" if ref == renamed else "sample.sdk"
            self.proof.write_text(self.evidence_text())
            self.file.write_text(RULE + "additionalPackages: [sample.sdk]\n")
            compiled = compile_rules(self.root, {10})
            self.assertNotIn(b"additionalPackages", compiled.payload)

        self.file.write_text(RULE)
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

        for record in self.evidence.values():
            record["namespace"] = "sample.renamed"
        self.proof.write_text(self.evidence_text())
        self.file.write_text(RULE + "additionalPackages: [sample.sdk]\n")
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

    def test_namespace_change_rejects_different_coordinate_identity_or_mixed_allof(self):
        self.file.write_text(
            RULE.replace('{"sample:sdk": ["2.0", "1.0"]}', '{"sample:sdk": ["1.0"], "other:sdk": ["2.0"]}')
            + "additionalPackages: [sample.sdk]\n"
        )
        self.evidence["other:sdk@2.0"] = dict(self.evidence.pop("sample:sdk@2.0"), namespace="other.sdk")
        self.proof.write_text(self.evidence_text())
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

        self.evidence = {
            "sample:sdk@1.0": {"aarSha256": "1" * 64, "namespace": "sample.sdk", "declarations": [
                "class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V"]},
            "sample:sdk@2.0": {"aarSha256": "2" * 64, "namespace": "sample.renamed", "declarations": [
                "class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V"]},
        }
        self.proof.write_text(self.evidence_text())
        self.file.write_text(
            RULE.replace('["class:sample.sdk.Api"]', '["class:sample.sdk.Api", "method:Lsample/sdk/Api;->init(I)V"]')
            + "additionalPackages: [sample.sdk]\n"
        )
        with self.assertRaisesRegex(RuleError, "outside SDK namespace"):
            compile_rules(self.root, {10})

        for v1_versions in ('["1.0"]', '["1.0", "2.0"]'):
            self.evidence["sample:sdk@2.0"]["declarations"] = [
                "class:sample.sdk.Api", "class:sample.sdk.Extra", "method:Lsample/sdk/Api;->init(I)V"
            ]
            self.proof.write_text(self.evidence_text())
            self.file.write_text(f"""id: example.metrics
name: Metrics
category: analytics
additionalPackages: [sample.sdk]
variants:
  v1:
    sources: {{"sample:sdk": {v1_versions}}}
    allOf: ["class:sample.sdk.Api"]
    initialization:
      - route: explicit
        entryPoint: "method:Lsample/sdk/Api;->init(I)V"
  v2:
    sources: {{"sample:sdk": ["2.0"]}}
    allOf: ["class:sample.sdk.Api", "class:sample.sdk.Extra"]
    initialization:
      - route: explicit
        entryPoint: "method:Lsample/sdk/Api;->init(I)V"
""")
            with self.subTest(v1_versions=v1_versions), self.assertRaisesRegex(RuleError, "outside SDK namespace"):
                compile_rules(self.root, {10})

    def test_maven_group_sibling_identity_requires_matching_group_exclusive_component_and_additional_package(self):
        def case(
            *,
            group="dev.example.sdk",
            namespace="dev.example.sdk.feature",
            all_of=("class:dev.example.sdk.Feature",),
            component="dev.example.sdk.feature.FeatureActivity",
            shared=False,
            additional=("dev.example.sdk",),
            extra_ref=False,
        ):
            coord = f"{group}:feature"
            versions = ["2.0", "3.0"] if extra_ref else ["3.0"]
            module = {
                "id": "example.metrics",
                "additionalPackages": list(additional),
                "variants": {"standard": {"sources": {coord: versions}, "allOf": list(all_of)}},
            }
            if component:
                module["sharedComponents" if shared else "components"] = [component] if shared else {component: None}
            decls = sorted(all_of)
            rec = {"aarSha256": "3" * 64, "namespace": namespace, "declarations": decls}
            if component:
                rec["components"] = [f"component:activity:{component}"]
            records = {f"{coord}@3.0": rec}
            if extra_ref:
                records[f"{coord}@2.0"] = {"aarSha256": "2" * 64, "namespace": namespace, "declarations": decls}
            return module, records

        self.assertEqual(verify_evidence(*case()), ["component:activity:dev.example.sdk.feature.FeatureActivity"])
        for label, kwargs in [
            ("unrelated_group", {"group": "dev.other.sdk"}),
            ("single_segment_group", {"group": "example"}),
            *(
                (f"generic_{group}", {
                    "group": group, "namespace": f"{group}.feature",
                    "all_of": (f"class:{group}.Feature",), "component": f"{group}.feature.FeatureActivity",
                    "additional": (group,),
                })
                for group in ("com.github", "io.github", "com.gitlab", "io.gitlab", "com.bitbucket", "io.bitbucket", "net.sf")
            ),
            ("prefix_namespace", {"namespace": "dev.example.sdk2.feature", "component": "dev.example.sdk2.feature.FeatureActivity"}),
            ("prefix_identity", {"all_of": ("class:dev.example.sdk2.Feature",), "additional": ("dev.example.sdk2",)}),
            ("no_component", {"component": None}),
            ("component_outside_group", {"component": "dev.other.sdk.FeatureActivity", "additional": ("dev.example.sdk", "dev.other.sdk")}),
            ("shared_component", {"shared": True}),
            ("component_is_marker", {"component": "dev.example.sdk.Feature"}),
            ("no_additional_package", {"additional": ()}),
            ("mixed_allof", {"all_of": ("class:dev.example.sdk.Feature", "method:Ldev/example/sdk/Feature;->start()V")}),
            ("other_ref_missing_component", {"extra_ref": True}),
        ]:
            with self.subTest(case=label), self.assertRaisesRegex(RuleError, "outside SDK namespace"):
                verify_evidence(*case(**kwargs))

    def test_manifest_namespace_allows_single_identifier_and_rejects_malformed_packages(self):
        for record in self.evidence.values():
            record["namespace"] = "sample"
        self.proof.write_text(self.evidence_text())
        self.assertIn(b"sample.sdk.Api", compile_rules(self.root, {10}).payload)

        for bad in ("", ".sample", "sample.", "sample..sdk", "sample.1bad"):
            for record in self.evidence.values():
                record["namespace"] = bad
            self.proof.write_text(self.evidence_text())
            with self.subTest(namespace=bad), self.assertRaisesRegex(RuleError, "invalid AAR namespace"):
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
            compiled = json.loads(compile_rules(self.root, {10}).payload)["sdks"][0]["match"][0]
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

    def test_given_free_text_categories_when_canonicalized_then_maps_to_stable_taxonomy(self):
        cases = [
            ("ad-mediation-adapter", (), "advertising"),
            ("mobile-advertising", (), "advertising"),
            ("behavior-analytics", (), "analytics"),
            ("customer-engagement", (), "analytics"),
            ("survey", (), "analytics"),
            ("push-notifications", (), "push"),
            ("crash-reporting", (), "crash"),
            ("crash-handling", (), "other"),
            ("native-crash-unwinding", (), "other"),
            ("location-geofencing", (), "location"),
            ("beacon-marketing", (), "location"),
            ("consent-management", (), "privacy"),
            ("device-intelligence", (), "privacy"),
            ("device-id", (), "privacy"),
            ("device-identifiers", (), "privacy"),
            ("profiling", (), "other"),
            ("camera-tracking", (), "other"),
            ("ui", (), "other"),
            ("networking", (), "other"),
            ("utilities", (), "other"),
            ("ui", [{"kind": "ad-serving", "allOf": ["class:sample.sdk.Ad"]}], "advertising"),
            ("ui", [{"kind": "ad-measurement", "allOf": ["class:sample.sdk.Measure"]}], "advertising"),
            ("utilities", [{"kind": "behavior-analytics", "allOf": ["class:sample.sdk.Track"]}], "analytics"),
            ("utilities", [{"kind": "push-messaging", "allOf": ["class:sample.sdk.Push"]}], "push"),
            ("utilities", [{"kind": "crash-reporting", "allOf": ["class:sample.sdk.Crash"]}], "crash"),
            ("utilities", [{"kind": "geofencing-proximity", "allOf": ["class:sample.sdk.Geo"]}], "location"),
            ("analytics", [{"kind": "ad-serving", "allOf": ["class:sample.sdk.Ad"]}], "analytics"),
        ]
        for raw, caps, expected in cases:
            with self.subTest(raw=raw, caps=caps):
                self.assertEqual(canonical_category(raw, caps), expected)

    def test_given_developer_library_when_compiling_then_omits_from_published_payload_but_validates_and_keeps_component_descriptions(self):
        dev_rule = """id: example.uikit
name: UI Kit
category: ui
components:
  dev.ui.HelperActivity:
    recommendToBlock: false
    i18n:
      en:
        description: Helper UI activity
variants:
  standard:
    sources: {"dev:uikit": ["1.0"]}
    allOf: ["class:dev.ui.Widget"]
"""
        write_text(self.file.with_name("example.uikit.yaml"), dev_rule)
        dev_evidence = {
            "dev:uikit@1.0": {
                "aarSha256": "9" * 64,
                "namespace": "dev.ui",
                "declarations": ["class:dev.ui.Widget"],
                "components": ["component:activity:dev.ui.HelperActivity"],
            }
        }
        write_text(self.proof.with_name("example.uikit.json"), json_text(group_releases(dev_evidence)))

        compiled = compile_rules(self.root, {10})
        sdk_ids = [sdk["id"] for sdk in json.loads(compiled.payload)["sdks"]]
        self.assertEqual(sdk_ids, ["rule-10"])
        self.assertIn("dev.ui.HelperActivity", compiled.components)

        # Invalid evidence in an excluded developer library must still fail compilation.
        dev_evidence["dev:uikit@1.0"]["declarations"] = []
        write_text(self.proof.with_name("example.uikit.json"), json_text(group_releases(dev_evidence)))
        with self.assertRaisesRegex(RuleError, "recheck"):
            compile_rules(self.root, {10})

    def test_given_excluded_category_with_v2_link_or_capability_when_compiled_then_publishes_product_records(self):
        def make_sdk(sdk_id, category, **extra):
            rule = {
                "id": sdk_id,
                "name": sdk_id,
                "category": category,
                "variants": {"standard": {"allOf": [f"class:sample.{sdk_id.replace('.', '_')}.Api"]}},
                **extra,
            }
            return VerifiedSdk(rule, {}, {f"sample:{sdk_id}"})

        catalog = {
            "sample.linked": make_sdk("sample.linked", "ui", v2RuleId=10),
            "sample.measured": make_sdk(
                "sample.measured",
                "utilities",
                capabilities=[{"kind": "ad-measurement", "allOf": ["class:sample.measured.Measure"]}],
            ),
            "sample.tracked": make_sdk(
                "sample.tracked",
                "networking",
                capabilities=[{"kind": "behavior-analytics", "allOf": ["class:sample.tracked.Track"]}],
            ),
            "sample.profiler": make_sdk("sample.profiler", "profiling"),
            "sample.camera": make_sdk("sample.camera", "camera-tracking"),
        }
        compiled = compile_catalog(catalog)
        sdks = {sdk["id"]: sdk for sdk in json.loads(compiled.payload)["sdks"]}

        self.assertEqual(set(sdks), {"rule-10", "sample.measured", "sample.tracked"})
        self.assertEqual(sdks["rule-10"]["ruleId"], 10)
        self.assertNotIn("name", sdks["rule-10"])
        self.assertNotIn("category", sdks["rule-10"])
        self.assertNotIn("capabilities", sdks["rule-10"])
        self.assertEqual(sdks["sample.measured"]["name"], "sample.measured")
        self.assertNotIn("ruleId", sdks["sample.measured"])
        self.assertEqual(sdks["sample.measured"]["category"], "advertising")
        self.assertEqual(sdks["sample.measured"]["capabilities"], ["ad-measurement"])
        self.assertEqual(sdks["sample.tracked"]["category"], "analytics")
        self.assertEqual(sdks["sample.tracked"]["capabilities"], ["behavior-analytics"])

    def test_given_shared_component_chains_when_compiling_products_then_keeps_transitive_co_owners_and_drops_excluded_groups(self):
        def mod(sdk_id, category, shared):
            return {
                "id": sdk_id,
                "name": sdk_id,
                "category": category,
                "variants": {"standard": {"allOf": [f"class:sample.{sdk_id.replace('.', '_')}.Api"]}},
                "sharedComponents": shared,
            }

        ad_sdk = mod("example.ad", "advertising", ["component:receiver:shared.pkg.First"])
        bridge_sdk = mod(
            "example.bridge",
            "utilities",
            ["component:receiver:shared.pkg.First", "component:service:shared.pkg.Second"],
        )
        tail_sdk = mod("example.tail", "ui", ["component:service:shared.pkg.Second"])
        hidden_one = mod("example.hidden.one", "ui", ["component:service:shared.pkg.Hidden"])
        hidden_two = mod("example.hidden.two", "utilities", ["component:service:shared.pkg.Hidden"])
        self.assertTrue(is_published_module(ad_sdk))
        self.assertFalse(is_published_module(bridge_sdk))
        products, _, cross_shared = compile_products([ad_sdk, bridge_sdk, tail_sdk, hidden_one, hidden_two])
        self.assertEqual([item["id"] for item in products], ["example.ad", "example.bridge", "example.tail"])
        self.assertEqual(cross_shared, {"shared.pkg.First", "shared.pkg.Second", "shared.pkg.Hidden"})

    def test_given_product_clauses_when_aggregating_then_dedups_same_allof_preserves_scope_and_rejects_route_conflict(self):
        # End-to-end through compile_catalog: two variants in one module sharing allOf merge their
        # initialization while a stronger clause keeps its own initialization, and a second module
        # under the same v2RuleId aggregates into the same product deterministically regardless of order.
        mod_a = VerifiedSdk({
            "id": "vendor.core",
            "name": "Vendor Core",
            "category": "advertising",
            "v2RuleId": 42,
            "variants": {
                "v1": {
                    "allOf": ["class:vendor.Core"],
                    "initialization": [{"route": "explicit", "entryPoint": "method:Lvendor/Core;->initV1()V"}],
                },
                "v1b": {
                    "allOf": ["class:vendor.Core"],
                    "initialization": [{"route": "deferred", "entryPoint": "instance:Lvendor/Core;->start()V"}],
                },
                "v2": {
                    "allOf": ["class:vendor.Core", "class:vendor.Strong"],
                    "initialization": [{"route": "explicit", "entryPoint": "method:Lvendor/Strong;->initV2()V"}],
                },
            },
        }, {}, {"vendor:core"})
        mod_b = VerifiedSdk({
            "id": "vendor.extra",
            "name": "Vendor Extra",
            "category": "advertising",
            "v2RuleId": 42,
            "variants": {
                "extra": {
                    "allOf": ["class:vendor.Extra"],
                    "initialization": [{"route": "explicit", "entryPoint": "method:Lvendor/Extra;->init()V"}],
                },
            },
        }, {}, {"vendor:extra"})
        forward = compile_catalog({"vendor.core": mod_a, "vendor.extra": mod_b})
        reverse = compile_catalog({"vendor.extra": mod_b, "vendor.core": mod_a})
        self.assertEqual(forward.payload, reverse.payload)
        self.assertEqual(forward.sdk_count, 1)
        product, = json.loads(forward.payload)["sdks"]
        self.assertEqual(product["id"], "rule-42")
        self.assertEqual(product["match"], [
            {
                "allOf": ["class:vendor.Core"],
                "initialization": [
                    {"route": "deferred", "entryPoint": "instance:Lvendor/Core;->start()V"},
                    {"route": "explicit", "entryPoint": "method:Lvendor/Core;->initV1()V"},
                ],
            },
            {
                "allOf": ["class:vendor.Core", "class:vendor.Strong"],
                "initialization": [
                    {"route": "explicit", "entryPoint": "method:Lvendor/Strong;->initV2()V"},
                ],
            },
            {
                "allOf": ["class:vendor.Extra"],
                "initialization": [
                    {"route": "explicit", "entryPoint": "method:Lvendor/Extra;->init()V"},
                ],
            },
        ])

        # Conflicting startup route for the same entryPoint under identical allOf fails compilation.
        conflicting = VerifiedSdk({
            **mod_a.rule,
            "variants": {
                "v1": mod_a.rule["variants"]["v1"],
                "v1_conflict": {
                    "allOf": ["class:vendor.Core"],
                    "initialization": [{"route": "deferred", "entryPoint": "method:Lvendor/Core;->initV1()V"}],
                },
            },
        }, {}, {"vendor:core"})
        with self.assertRaisesRegex(RuleError, "conflicting startup route"):
            compile_catalog({"vendor.core": conflicting})

    def test_given_reserved_product_id_or_invalid_compiled_products_when_verified_then_rejected(self):
        reserved = RULE.replace("example.metrics", "rule-42").replace("v2RuleId: 10\n", "")
        reserved_file = self.file.with_name("rule-42.yaml")
        reserved_file.write_text(reserved)
        with self.assertRaisesRegex(RuleError, "reserved product ID"):
            read_module(reserved_file, {10, 42})

        cases = [
            (
                "reserved unlinked id",
                [{"id": "rule-42", "name": "Fake", "match": [{"allOf": ["class:sample.Sdk"]}]}],
                "reserved product ID",
            ),
            (
                "conflicting exclusive component kinds",
                [{
                    "id": "sample.sdk",
                    "name": "Sample",
                    "match": [{"allOf": ["class:sample.Sdk"]}],
                    "components": ["component:activity:sample.Svc", "component:service:sample.Svc"],
                }],
                "duplicate exclusive component class",
            ),
            (
                "platform identity class",
                [{"id": "sample.sdk", "name": "Sample", "match": [{"allOf": ["class:android.app.Activity"]}]}],
                "platform identity signal",
            ),
            (
                "platform initialization method",
                [{
                    "id": "sample.sdk",
                    "name": "Sample",
                    "match": [{
                        "allOf": ["class:sample.Sdk"],
                        "initialization": [{"route": "explicit", "entryPoint": "method:Ljava/lang/System;->gc()V"}],
                    }],
                }],
                "platform initialization owner",
            ),
        ]
        for label, products, pattern in cases:
            with self.subTest(case=label), self.assertRaisesRegex(RuleError, pattern):
                verify_compiled_products(products)

    def test_given_sdk_display_metadata_when_parsed_and_compiled_then_validates_and_emits_deterministically(self):
        rich = (
            "id: example.metrics\n"
            "name: Example Metrics\n"
            "category: advertising\n"
            "icon: icon/example.svg\n"
            "website: https://example.com/sdk\n"
            "i18n:\n"
            "  zh-CN:\n"
            "    description: 示例广告 SDK\n"
            "    company: 示例公司\n"
            "    name: 示例统计\n"
            "  en:\n"
            "    description: Example advertising SDK\n"
            "    company: Example Corp\n"
            "    name: Example Metrics SDK\n"
            "variants:\n"
            "  standard:\n"
            "    sources:\n"
            "      org.example:metrics:\n"
            "      - '1.0'\n"
            "    allOf:\n"
            "    - class:org.example.metrics.Client\n"
        )
        self.file.write_text(rich, encoding="utf-8")
        parsed = read_module(self.file, {10})
        self.assertEqual(parsed["icon"], "icon/example.svg")
        self.assertEqual(parsed["website"], "https://example.com/sdk")
        self.assertEqual(list(parsed["i18n"]), ["en", "zh-CN"])
        self.assertEqual(list(parsed["i18n"]["en"]), ["name", "company", "description"])
        self.assertEqual(list(parsed["i18n"]["zh-CN"]), ["name", "company", "description"])

        # Missing icon file on disk is rejected by verify_sdk.
        proof = {
            "org.example:metrics@1.0": {
                "aarSha256": "a" * 64,
                "namespace": "org.example.metrics",
                "declarations": ["class:org.example.metrics.Client"],
            }
        }
        with self.assertRaisesRegex(RuleError, "missing icon"):
            verify_sdk(self.root, parsed, proof)

        (self.root / "data/icons").mkdir(parents=True, exist_ok=True)
        (self.root / "data/icons/example.svg").write_text("<svg/>", encoding="utf-8")
        checked = verify_sdk(self.root, parsed, proof)
        compiled = compile_catalog({"example.metrics": checked})
        product, = json.loads(compiled.payload)["sdks"]
        self.assertEqual(product["category"], "advertising")
        self.assertEqual(product["icon"], "icon/example.svg")
        self.assertEqual(product["website"], "https://example.com/sdk")
        self.assertEqual(list(product["i18n"]), ["en", "zh-CN"])
        self.assertEqual(list(product["i18n"]["en"]), ["name", "company", "description"])
        self.assertEqual(product["i18n"]["en"]["company"], "Example Corp")
        self.assertEqual(product["i18n"]["zh-CN"]["company"], "示例公司")

        # Linked SDKs keep rules.json as source of truth and omit icon/website/i18n from sdks.json,
        # while still emitting canonical category and sorted distinct capabilities.
        linked = dict(checked.rule)
        linked["v2RuleId"] = 10
        linked["capabilities"] = [
            {"kind": "ad-serving", "allOf": ["class:org.example.metrics.Ad"]},
            {"kind": "ad-mediation", "allOf": ["class:org.example.metrics.Med"]},
        ]
        linked_compiled = compile_catalog({"example.metrics": VerifiedSdk(linked, {}, {"org.example:metrics"})})
        linked_prod, = json.loads(linked_compiled.payload)["sdks"]
        self.assertEqual(linked_prod["id"], "rule-10")
        self.assertEqual(linked_prod["category"], "advertising")
        self.assertEqual(linked_prod["capabilities"], ["ad-mediation", "ad-serving"])
        for field in ("icon", "website", "i18n"):
            self.assertNotIn(field, linked_prod)

    def test_given_invalid_sdk_display_metadata_when_parsed_or_verified_then_rejected(self):
        base = (
            "id: example.metrics\n"
            "name: Example Metrics\n"
            "category: advertising\n"
            "variants:\n"
            "  standard:\n"
            "    sources:\n"
            "      org.example:metrics:\n"
            "      - '1.0'\n"
            "    allOf:\n"
            "    - class:org.example.metrics.Client\n"
        )
        bad_yaml_cases = [
            ("icon without prefix", "icon: example.svg\n", "invalid icon path"),
            ("icon traversal", "icon: icon/../secret.svg\n", "invalid icon path"),
            ("icon empty filename", "icon: icon/\n", "invalid icon path"),
            ("website non-http", "website: ftp://example.com\n", "invalid website"),
            ("website missing host", "website: https://\n", "invalid website"),
            ("website whitespace", "website: 'https://example.com/a b'\n", "invalid website"),
            ("i18n empty dict", "i18n: {}\n", "expected nonempty mapping"),
            ("i18n unknown lang", "i18n:\n  fr:\n    company: Example\n", "invalid i18n language"),
            ("i18n empty lang", "i18n:\n  en: {}\n", "expected nonempty mapping"),
            ("i18n unknown field", "i18n:\n  en:\n    sideEffect: none\n", "unexpected i18n text fields"),
            ("i18n empty string", "i18n:\n  en:\n    company: ''\n", "expected nonempty string"),
            ("i18n non-string", "i18n:\n  en:\n    company: 123\n", "expected nonempty string"),
        ]
        for label, extra, pattern in bad_yaml_cases:
            with self.subTest(source_case=label):
                self.file.write_text(base + extra, encoding="utf-8")
                with self.assertRaisesRegex(RuleError, pattern):
                    read_module(self.file, {10})

        bad_compiled_cases = [
            (
                "invalid category",
                [{"id": "sample.sdk", "name": "Sample", "category": "other", "match": [{"allOf": ["class:sample.Sdk"]}]}],
                "invalid category",
            ),
            (
                "unsorted capabilities",
                [{
                    "id": "sample.sdk", "name": "Sample", "category": "advertising",
                    "capabilities": ["ad-serving", "ad-mediation"],
                    "match": [{"allOf": ["class:sample.Sdk"]}],
                }],
                "expected sorted list",
            ),
            (
                "unknown capability",
                [{
                    "id": "sample.sdk", "name": "Sample", "category": "advertising",
                    "capabilities": ["not-real"],
                    "match": [{"allOf": ["class:sample.Sdk"]}],
                }],
                "unknown capability",
            ),
            (
                "linked sdk duplicating icon",
                [{
                    "id": "rule-10", "ruleId": 10, "category": "advertising", "icon": "icon/sample.svg",
                    "match": [{"allOf": ["class:sample.Sdk"]}],
                }],
                "linked SDK must not include icon",
            ),
            (
                "unordered i18n keys",
                [{
                    "id": "sample.sdk", "name": "Sample", "category": "advertising",
                    "i18n": {"zh-CN": {"company": "示例"}, "en": {"company": "Sample"}},
                    "match": [{"allOf": ["class:sample.Sdk"]}],
                }],
                "expected deterministic key order",
            ),
        ]
        for label, products, pattern in bad_compiled_cases:
            with self.subTest(compiled_case=label), self.assertRaisesRegex(RuleError, pattern):
                verify_compiled_products(products)

    def test_parse_approved_namespaces_multi_root_and_bundled_libs(self):
        parsed = parse_approved_namespaces(
            "cn.jiguang.sdk:jpush:\n"
            "  namespace: cn.jpush.client.android\n"
            "  implementationRoot: cn.jpush.android\n"
            "com.tencent.tpns:tpns:\n"
            "  namespace: com.example.tpns\n"
            "  implementationRoots:\n"
            "    - com.tencent.tpns\n"
            "    - com.tencent.android.tpush\n"
            "  includeBundledLibs: true\n"
        )
        self.assertEqual(parsed["cn.jiguang.sdk:jpush"]["implementationRoots"], ["cn.jpush.android"])
        self.assertFalse(parsed["cn.jiguang.sdk:jpush"]["includeBundledLibs"])
        self.assertEqual(
            parsed["com.tencent.tpns:tpns"]["implementationRoots"],
            ["com.tencent.android.tpush", "com.tencent.tpns"],
        )
        self.assertTrue(parsed["com.tencent.tpns:tpns"]["includeBundledLibs"])
        self.assertEqual(
            approved_roots_for(
                parsed,
                ["com.tencent.tpns:tpns@1.4.4.14-release"],
                namespaces_by_ref={"com.tencent.tpns:tpns@1.4.4.14-release": "com.example.tpns"},
            ),
            ["com.tencent.android.tpush", "com.tencent.tpns"],
        )
        self.assertEqual(
            approved_inspection_options(parsed, "com.tencent.tpns:tpns@1.4.4.14-release", "com.example.tpns"),
            (("com.tencent.android.tpush", "com.tencent.tpns"), True),
        )
        self.assertEqual(
            approved_inspection_options(parsed, "com.tencent.tpns:tpns@1.4.4.14-release", "com.wrong.ns"),
            ((), False),
        )

        # Reject specifying both implementationRoot and implementationRoots, or non-bool includeBundledLibs.
        with self.assertRaisesRegex(RuleError, "exactly one"):
            parse_approved_namespaces(
                "com.example:sdk:\n"
                "  namespace: com.example\n"
                "  implementationRoot: com.example.a\n"
                "  implementationRoots: [com.example.b]\n"
            )
        with self.assertRaisesRegex(RuleError, "boolean"):
            parse_approved_namespaces(
                "com.example:sdk:\n"
                "  namespace: com.example\n"
                "  implementationRoot: com.example.a\n"
                "  includeBundledLibs: 'yes'\n"
            )

    def test_repositories_for_coordinate_scopes_vendor_repos_and_rejects_arbitrary_urls(self):
        central_only = repositories_for_coordinate("com.example:sdk")
        self.assertNotIn("https://jfrog.anythinktech.com/artifactory/overseas_sdk", central_only)
        topon_repos = repositories_for_coordinate("com.anythink.sdk:core")
        self.assertIn("https://jfrog.anythinktech.com/artifactory/overseas_sdk", topon_repos)
        with self.assertRaisesRegex(RuleError, "Disallowed Maven repository"):
            repositories_for_coordinate("com.example:sdk", repositories=("https://evil.example.com/maven2",))
        with self.assertRaisesRegex(RuleError, "Disallowed Maven repository"):
            repositories_for_coordinate("com.example:sdk", repositories=("http://repo1.maven.org/maven2",))
