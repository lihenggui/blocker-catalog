"""Exercise analyst input validation, publication, rollback and removal without network access."""
import json
import tempfile
import unittest
from pathlib import Path

from rulelib import RuleError, json_text, write_text
from sdk_rules import VerifiedSdk, compile_catalog, compile_rules, read_module

RULE = """id: example.metrics
name: Metrics
category: analytics
v2RuleId: 10
variants:
  standard:
    sources: ["sample:sdk@2.0", "sample:sdk@1.0"]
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
        write_text(self.proof, json_text(self.evidence))

    def test_large_catalog_keeps_every_module(self):
        catalog = {}
        for i in range(5000):
            key = f"sample.sdk{i}"
            rule = {"id": key, "name": "Example", "category": "analytics",
                    "variants": {"main": {"allOf": [f"class:sample.sdk.Client{i}"]}}}
            catalog[key] = VerifiedSdk(rule, {}, {f"sample:sdk{i}"})

        rules = json.loads(compile_catalog(catalog).payload)["rules"]
        self.assertEqual([rule["id"] for rule in rules], sorted(catalog))

    def test_given_new_module_when_rebuilt_and_removed_then_advances_once_per_payload(self):
        compiled = compile_rules(self.root, {10})
        variant = json.loads(compiled.payload)["rules"][0]["variants"]["standard"]
        self.assertNotIn("sources", variant)
        self.assertEqual(variant["allOf"], ["class:sample.sdk.Api"])
        self.assertEqual(variant["initialization"], [{"route": "explicit", "entryPoint": "method:Lsample/sdk/Api;->init(I)V"}])
        self.file.write_text(RULE.replace('"sample:sdk@2.0", "sample:sdk@1.0"', '"sample:sdk@1.0", "sample:sdk@2.0"'))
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
        self.proof.write_text(json_text(self.evidence))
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

    def test_given_component_reference_when_description_is_missing_then_rejects_the_rule(self):
        self.file.write_text(RULE + "components: {sample.sdk.Events: null}\n")
        for record in self.evidence.values():
            record["components"] = ["component:service:sample.sdk.Events"]
        self.proof.write_text(json_text(self.evidence))
        with self.assertRaisesRegex(RuleError, "missing component description"):
            compile_rules(self.root, {10})

    def test_given_distinct_classes_when_two_sdk_ids_claim_one_maven_module_then_rejects_both(self):
        other = RULE.replace("example.metrics", "other.metrics").replace("sdk.Api", "sdk.Second")
        other = other.replace("sdk/Api", "sdk/Second")
        write_text(self.file.with_name("other.metrics.yaml"), other)
        evidence = json_text(self.evidence).replace("sdk.Api", "sdk.Second").replace("sdk/Api", "sdk/Second")
        write_text(self.proof.with_name("other.metrics.json"), evidence)
        with self.assertRaisesRegex(RuleError, "Multiple SDK IDs"):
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
            self.proof.write_text(json_text(self.evidence))
            with self.subTest(kind=kind), self.assertRaisesRegex(RuleError, "recheck"):
                compile_rules(self.root, {10})
            for record in self.evidence.values():
                record["declarations"] = sorted([*record["declarations"], "class:sample.sdk.Auto"])
            self.proof.write_text(json_text(self.evidence))
            compiled = json.loads(compile_rules(self.root, {10}).payload)["rules"][0]["variants"]["standard"]
            self.assertEqual(compiled["allOf"], ["class:sample.sdk.Api"])
            self.assertEqual(len(compiled["initialization"]), 2)
            self.file.write_text(source + f"      - route: automatic\n        entryPoint: '{target}'\n")
            with self.assertRaisesRegex(RuleError, "duplicate"):
                read_module(self.file, {10})

    def test_given_missing_or_wrong_evidence_when_compiling_then_rejects_each_release_individually(self):
        self.evidence["sample:sdk@1.0"]["declarations"].pop()
        self.proof.write_text(json_text(self.evidence))
        with self.assertRaisesRegex(RuleError, "recheck"):
            compile_rules(self.root, {10})
        self.proof.unlink()
        with self.assertRaisesRegex(RuleError, "Missing SDK"):
            compile_rules(self.root, {10})

    def test_given_shared_targets_when_compiling_then_rejects_even_with_a_unique_class(self):
        other = RULE.replace("example.metrics", "other.metrics").replace("class:sample.sdk.Api", "class:sample.sdk.Other")
        write_text(self.file.with_name("other.metrics.yaml"), other)
        write_text(self.proof.with_name("other.metrics.json"), json_text(self.evidence).replace("class:sample.sdk.Api", "class:sample.sdk.Other"))
        with self.assertRaisesRegex(RuleError, "shared entry point"):
            compile_rules(self.root, {10})
