"""Fixture-only tests for single-SDK contributor workflow and restricted HTTP checks."""

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml

from indexlib.http import DisallowedUrlError, HttpClient, Response
from sdk_contribute import (
    ALLOWED_MAVEN_HOSTS,
    apply_sdk_job,
    is_client_hook_candidate,
    parse_sdk_spec,
    prepare_sdk_job,
)
from test_sdk_capability_import import compile_classes, make_aar
from test_support import FixtureTest

_RULES_DIR = str(Path(__file__).resolve().parents[1] / "rules")
if _RULES_DIR not in sys.path:
    sys.path.append(_RULES_DIR)
from rulelib import RuleError, yaml_text
from sdk_rules import read_evidence, read_module


class SdkContributeTest(FixtureTest):
    @classmethod
    def setUpClass(cls):
        cls.v1_classes = compile_classes({
            "sample/ads/Http.java": "package sample.ads; public class Http { public static void post(String u) {} }",
            "sample/ads/AdSdk.java": (
                "package sample.ads; public class AdSdk {"
                " public static void init() {}"
                ' public static void loadAd() { Http.post("ad"); }'
                " }"
            ),
            "sample/ads/AdService.java": "package sample.ads; public class AdService {}",
        })
        cls.v1_aar = make_aar("sample.ads", cls.v1_classes, services=(".AdService",))

    def setUp(self):
        super().setUp()
        rules_dir = self.root / "data/rules"
        rules_dir.mkdir(parents=True, exist_ok=True)
        (rules_dir / "example.yaml").write_text(
            "id: 1\nkeywords:\n- sample.example\ni18n:\n  en:\n    name: Example\n",
            encoding="utf-8",
        )

    def _valid_proposal(self):
        return yaml_text({
            "id": "sample.ads",
            "name": "Sample Ads",
            "category": "advertising",
            "capabilities": [
                {
                    "kind": "ad-serving",
                    "allOf": ["class:sample.ads.AdSdk"],
                    "paths": [[
                        "Lsample/ads/AdSdk;->loadAd()V",
                        "Lsample/ads/Http;->post(Ljava/lang/String;)V",
                    ]],
                }
            ],
            "variants": {
                "standard": {
                    "allOf": ["class:sample.ads.AdSdk"],
                    "initialization": [
                        {
                            "route": "explicit",
                            "entryPoint": "method:Lsample/ads/AdSdk;->init()V",
                        }
                    ],
                }
            },
            "components": {
                "sample.ads.AdService": {
                    "recommendToBlock": False,
                    "i18n": {
                        "en": {
                            "description": "Loads banner ads for Sample Ads.",
                            "disableEffect": "Sample Ads banners stop loading.",
                        },
                        "zh-CN": {
                            "description": "加载 Sample Ads 横幅广告。",
                            "disableEffect": "Sample Ads 横幅广告将停止加载。",
                        },
                    },
                }
            },
        })

    def test_local_aar_prepare_and_apply_imports_verified_sdk(self):
        with tempfile.TemporaryDirectory() as tmp:
            aar_path = Path(tmp) / "ads-1.0.0.aar"
            aar_path.write_bytes(self.v1_aar)
            work_dir = Path(tmp) / "job"

            specs = parse_sdk_spec([f"sample.ads:ads@1.0.0={aar_path}"])
            prepared = prepare_sdk_job(self.root, specs, work_dir=work_dir)
            self.assertTrue(prepared["brief"].is_file())
            self.assertEqual(prepared["owner"], None)
            self.assertEqual(
                prepared["artifacts"]["sample.ads:ads@1.0.0"]["sha256"],
                hashlib.sha256(self.v1_aar).hexdigest(),
            )

            prepared["response"].write_text(self._valid_proposal(), encoding="utf-8")
            result = apply_sdk_job(self.root, work_dir)
            self.assertEqual(result["status"], "imported")
            self.assertEqual(result["sdk_id"], "sample.ads")
            self.assertIn("hook candidate: `method:Lsample/ads/AdSdk;->init()V`", result["summary"])

            module = read_module(self.root / "data/sdks/sample.ads.yaml", set())
            self.assertEqual(module["category"], "advertising")
            ev = read_evidence(self.root / "evidence/sdks/sample.ads.json")
            self.assertEqual(ev["sample.ads:ads@1.0.0"]["aarSha256"], hashlib.sha256(self.v1_aar).hexdigest())

    def test_out_of_scope_response_makes_no_catalog_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            aar_path = Path(tmp) / "ads-1.0.0.aar"
            aar_path.write_bytes(self.v1_aar)
            work_dir = Path(tmp) / "job"

            specs = parse_sdk_spec([f"sample.ads:ads@1.0.0={aar_path}"])
            prepared = prepare_sdk_job(self.root, specs, work_dir=work_dir)
            prepared["response"].write_text("outOfScope: true\n", encoding="utf-8")

            result = apply_sdk_job(self.root, work_dir)
            self.assertEqual(result["status"], "out_of_scope")
            self.assertEqual(result["changed"], [])
            self.assertFalse((self.root / "data/sdks/sample.ads.yaml").exists())

    def test_tampered_aar_between_prepare_and_apply_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            aar_path = Path(tmp) / "ads-1.0.0.aar"
            aar_path.write_bytes(self.v1_aar)
            work_dir = Path(tmp) / "job"

            specs = parse_sdk_spec([f"sample.ads:ads@1.0.0={aar_path}"])
            prepared = prepare_sdk_job(self.root, specs, work_dir=work_dir)
            prepared["response"].write_text(self._valid_proposal(), encoding="utf-8")
            staged = work_dir / prepared["artifacts"]["sample.ads:ads@1.0.0"]["path"]
            staged.write_bytes(b"tampered")

            with self.assertRaisesRegex(RuleError, "digest changed"):
                apply_sdk_job(self.root, work_dir)

    def test_public_maven_coordinate_download_uses_restricted_client(self):
        def fake_transport(url, _headers, _limit, _timeout):
            if url.endswith("/ads-1.0.0.aar") and "repo1.maven.org" in url:
                return Response(200, {}, self.v1_aar)
            return Response(404, {}, b"")

        client = HttpClient(
            transport=fake_transport,
            allowed_hosts=ALLOWED_MAVEN_HOSTS,
            interval=0,
        )
        with tempfile.TemporaryDirectory() as tmp:
            specs = parse_sdk_spec(["sample.ads:ads:1.0.0"])
            prepared = prepare_sdk_job(self.root, specs, work_dir=Path(tmp) / "job", client=client)
            self.assertEqual(
                prepared["artifacts"]["sample.ads:ads@1.0.0"]["repository"],
                "https://repo1.maven.org/maven2",
            )

    def test_restricted_http_client_rejects_disallowed_hosts_and_http(self):
        client = HttpClient(allowed_hosts=ALLOWED_MAVEN_HOSTS, interval=0)
        with self.assertRaises(DisallowedUrlError):
            client.get("http://repo1.maven.org/maven2/a.aar")
        with self.assertRaises(DisallowedUrlError):
            client.get("https://evil.example.com/a.aar")

    def test_hook_candidate_helper_matches_phase4_contract(self):
        self.assertTrue(is_client_hook_candidate("method:Lsample/ads/AdSdk;->init()V"))
        self.assertTrue(is_client_hook_candidate("component:provider:sample.ads.AdInitProvider"))
        self.assertFalse(is_client_hook_candidate("method:Lsample/ads/AdSdk;->init()Z"))
        self.assertFalse(is_client_hook_candidate("initializer:sample.ads.AdInitializer"))
        self.assertFalse(is_client_hook_candidate("component:provider:androidx.startup.InitializationProvider"))

    def test_reprepare_with_different_aar_invalidates_stale_response_and_summary(self):
        v2_classes = compile_classes({
            "sample/ads/Http.java": "package sample.ads; public class Http { public static void post(String u) {} }",
            "sample/ads/AdSdk.java": (
                "package sample.ads; public class AdSdk {"
                " public static void init() {}"
                ' public static void loadAd() { Http.post("v2"); }'
                " }"
            ),
            "sample/ads/AdService.java": "package sample.ads; public class AdService {}",
        })
        v2_aar = make_aar("sample.ads", v2_classes, services=(".AdService",))
        with tempfile.TemporaryDirectory() as tmp:
            aar_path = Path(tmp) / "ads-1.0.0.aar"
            work_dir = Path(tmp) / "job"
            aar_path.write_bytes(self.v1_aar)
            p1 = prepare_sdk_job(self.root, parse_sdk_spec([f"sample.ads:ads@1.0.0={aar_path}"]), work_dir=work_dir)
            self.assertIn("## Final instruction", p1["brief"].read_text(encoding="utf-8"))
            p1["response"].write_text("notSdk: true\n", encoding="utf-8")
            (work_dir / "pr-summary.md").write_text("stale\n", encoding="utf-8")

            aar_path.write_bytes(v2_aar)
            p2 = prepare_sdk_job(self.root, parse_sdk_spec([f"sample.ads:ads@1.0.0={aar_path}"]), work_dir=work_dir)
            self.assertNotEqual(p1["fingerprint"], p2["fingerprint"])
            self.assertTrue((work_dir / "response.yaml.stale").is_file())
            self.assertFalse((work_dir / "pr-summary.md").exists())
            self.assertNotIn("notSdk", p2["response"].read_text(encoding="utf-8"))

    def test_job_manifest_path_traversal_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            aar_path = Path(tmp) / "ads-1.0.0.aar"
            aar_path.write_bytes(self.v1_aar)
            work_dir = Path(tmp) / "job"
            prepared = prepare_sdk_job(self.root, parse_sdk_spec([f"sample.ads:ads@1.0.0={aar_path}"]), work_dir=work_dir)
            v2_proposal = yaml_text({
                "id": "sample.ads",
                "name": "Sample Ads",
                "category": "advertising",
                "capabilities": [{
                    "kind": "ad-serving",
                    "allOf": ["class:sample.ads.AdSdk"],
                    "paths": [[
                        "Lsample/ads/AdSdk;->loadAd()V",
                        "Lsample/ads/Http;->post(Ljava/lang/String;)V",
                    ]],
                }],
                "variants": {
                    "v2": {
                        "allOf": ["class:sample.ads.AdSdk"],
                        "initialization": [{
                            "route": "explicit",
                            "entryPoint": "method:Lsample/ads/AdSdk;->init()V",
                        }],
                    }
                },
            })
            prepared["response"].write_text(v2_proposal, encoding="utf-8")
            job_data = json.loads(prepared["job"].read_text(encoding="utf-8"))
            job_data["artifacts"]["sample.ads:ads@1.0.0"]["path"] = "../ads-1.0.0.aar"
            prepared["job"].write_text(json.dumps(job_data), encoding="utf-8")
            with self.assertRaisesRegex(RuleError, "disallowed relative path"):
                apply_sdk_job(self.root, work_dir)

    def test_existing_sdk_capability_update_auto_stages_public_historical_aar(self):
        import sdk_analysis
        with tempfile.TemporaryDirectory() as tmp:
            aar_v1 = Path(tmp) / "ads-1.0.0.aar"
            aar_v1.write_bytes(self.v1_aar)
            initial = yaml_text({
                "id": "sample.ads",
                "name": "Sample Ads",
                "category": "advertising",
                "variants": {"standard": {"allOf": ["class:sample.ads.AdSdk"]}},
            })
            sdk_analysis.ingest(self.root, initial, {"sample.ads:ads@1.0.0": aar_v1})

            aar_v2 = Path(tmp) / "ads-2.0.0.aar"
            aar_v2.write_bytes(self.v1_aar)
            work_dir = Path(tmp) / "job-v2"
            prepared = prepare_sdk_job(self.root, parse_sdk_spec([f"sample.ads:ads@2.0.0={aar_v2}"]), work_dir=work_dir)
            v2_proposal = yaml_text({
                "id": "sample.ads",
                "name": "Sample Ads",
                "category": "advertising",
                "capabilities": [{
                    "kind": "ad-serving",
                    "allOf": ["class:sample.ads.AdSdk"],
                    "paths": [[
                        "Lsample/ads/AdSdk;->loadAd()V",
                        "Lsample/ads/Http;->post(Ljava/lang/String;)V",
                    ]],
                }],
                "variants": {
                    "v2": {
                        "allOf": ["class:sample.ads.AdSdk"],
                        "initialization": [{
                            "route": "explicit",
                            "entryPoint": "method:Lsample/ads/AdSdk;->init()V",
                        }],
                    }
                },
            })
            prepared["response"].write_text(v2_proposal, encoding="utf-8")

            def fake_transport(url, _headers, _limit, _timeout):
                if url.endswith("/ads-1.0.0.aar") and "repo1.maven.org" in url:
                    return Response(200, {}, self.v1_aar)
                return Response(404, {}, b"")

            client = HttpClient(transport=fake_transport, allowed_hosts=ALLOWED_MAVEN_HOSTS, interval=0)
            result = apply_sdk_job(self.root, work_dir, client=client)
            self.assertEqual(result["status"], "imported")
            ev = read_evidence(self.root / "evidence/sdks/sample.ads.json")
            self.assertEqual(set(ev.keys()), {"sample.ads:ads@1.0.0", "sample.ads:ads@2.0.0"})
            self.assertIn("behavior", ev["sample.ads:ads@1.0.0"])

    def test_contribute_cli_sdk_prepare_and_apply(self):
        import subprocess
        cli = Path(__file__).resolve().parents[1] / "contribute.py"
        with tempfile.TemporaryDirectory() as tmp:
            aar_path = Path(tmp) / "ads-1.0.0.aar"
            aar_path.write_bytes(self.v1_aar)
            work_dir = Path(tmp) / "cli-job"
            p1 = subprocess.run(
                [sys.executable, str(cli), "--root", str(self.root), "sdk", "prepare",
                 "--work-dir", str(work_dir), f"sample.ads:ads@1.0.0={aar_path}"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True,
            )
            self.assertIn("Prepared SDK job:", p1.stdout)
            (work_dir / "response.yaml").write_text(self._valid_proposal(), encoding="utf-8")
            p2 = subprocess.run(
                [sys.executable, str(cli), "--root", str(self.root), "sdk", "apply", str(work_dir)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True,
            )
            self.assertIn("## SDK Contribution Summary", p2.stdout)
            self.assertTrue((self.root / "data/sdks/sample.ads.yaml").is_file())


if __name__ == "__main__":
    unittest.main()
