"""Tests for independent public Maven AAR verification of changed SDK PRs."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_CRAWL_DIR = str(Path(__file__).resolve().parents[1] / "crawl")
if _CRAWL_DIR not in sys.path:
    sys.path.append(_CRAWL_DIR)

from indexlib.http import HttpClient, Response
from sdk_analysis import ingest
from test_sdk_capability_import import compile_classes, make_aar
from verify_sdk_changes import ALLOWED_MAVEN_HOSTS, verify_sdk_changes
from rulelib import yaml_text


def _git(root, *args):
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class VerifySdkChangesTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v1_classes = compile_classes({
            "sample/verify/Http.java": "package sample.verify; public class Http { public static void send(String s) {} }",
            "sample/verify/Tracker.java": (
                "package sample.verify; public class Tracker {"
                " public static void init() {}"
                ' public static void log(String s) { Http.send(s); }'
                " }"
            ),
            "sample/verify/UploadService.java": "package sample.verify; public class UploadService {}",
        })
        cls.v1_aar = make_aar("sample.verify", cls.v1_classes, services=(".UploadService",))

    def _init_repo(self):
        tmp = tempfile.TemporaryDirectory()
        root = Path(tmp.name)
        _git(root, "init")
        _git(root, "config", "user.email", "test@example.com")
        _git(root, "config", "user.name", "Test")
        (root / "data/rules").mkdir(parents=True)
        (root / "data/sdks").mkdir(parents=True)
        (root / "data/components").mkdir(parents=True)
        (root / "evidence/sdks").mkdir(parents=True)
        (root / "data/rules/example.yaml").write_text(
            "id: 1\nkeywords:\n- sample.example\ni18n:\n  en:\n    name: Example\n",
            encoding="utf-8",
        )
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "base")
        base = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()
        return tmp, root, base

    def _commit(self, root):
        _git(root, "add", "-A")
        _git(root, "commit", "-m", "change")
        return subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"], text=True).strip()

    def _client_serving(self, mapping):
        def fake_transport(url, _headers, _limit, _timeout):
            for suffix, body in mapping.items():
                if url.endswith(suffix):
                    return Response(200, {}, body)
            return Response(404, {}, b"")
        return HttpClient(transport=fake_transport, allowed_hosts=ALLOWED_MAVEN_HOSTS, interval=0)

    def test_valid_public_sdk_pr_is_independently_verified(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        aar_file = root / ".local/tracker-1.0.0.aar"
        aar_file.parent.mkdir(parents=True, exist_ok=True)
        aar_file.write_bytes(self.v1_aar)
        proposal = yaml_text({
            "id": "sample.verify",
            "name": "Sample Verify",
            "category": "analytics",
            "capabilities": [{
                "kind": "behavior-analytics",
                "allOf": ["class:sample.verify.Tracker"],
                "paths": [[
                    "Lsample/verify/Tracker;->log(Ljava/lang/String;)V",
                    "Lsample/verify/Http;->send(Ljava/lang/String;)V",
                ]],
            }],
            "variants": {
                "standard": {
                    "allOf": ["class:sample.verify.Tracker"],
                    "initialization": [{
                        "route": "explicit",
                        "entryPoint": "method:Lsample/verify/Tracker;->init()V",
                    }],
                }
            },
            "components": {
                "sample.verify.UploadService": {
                    "recommendToBlock": False,
                    "i18n": {"en": {"description": "Uploads events."}},
                }
            },
        })
        ingest(root, proposal, {"sample.verify:tracker@1.0.0": aar_file})
        aar_file.unlink()
        head = self._commit(root)

        result = verify_sdk_changes(
            root,
            base=base,
            head=head,
            client=self._client_serving({"/tracker-1.0.0.aar": self.v1_aar}),
        )
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["unverified"], [])
        self.assertEqual(len(result["verified"]), 1)

    def test_fabricated_evidence_fails_independent_verification(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        (root / "data/sdks/sample.fake.yaml").write_text(
            "id: sample.fake\nname: Fake\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample.verify:tracker:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.verify.NonExistent\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/sample.fake.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.verify:tracker",
                    "namespace": "sample.verify",
                    "declarations": ["class:sample.verify.NonExistent"],
                    "versions": {"1.0.0": hashlib.sha256(self.v1_aar).hexdigest()},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit(root)

        result = verify_sdk_changes(
            root,
            base=base,
            head=head,
            client=self._client_serving({"/tracker-1.0.0.aar": self.v1_aar}),
        )
        self.assertEqual(result["verified"], [])
        self.assertTrue(any("Missing AAR declarations" in err or "absent from AAR" in err for err in result["errors"]))

    def test_private_or_missing_public_maven_aar_is_marked_unverified(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        (root / "data/sdks/sample.private.yaml").write_text(
            "id: sample.private\nname: Private\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample.private:sdk:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.private.Sdk\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/sample.private.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.private:sdk",
                    "namespace": "sample.private",
                    "declarations": ["class:sample.private.Sdk"],
                    "versions": {"1.0.0": "0" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit(root)

        result = verify_sdk_changes(root, base=base, head=head, client=self._client_serving({}))
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["unverified"]), 1)

        strict = verify_sdk_changes(
            root, base=base, head=head, client=self._client_serving({}), require_public=True,
        )
        self.assertEqual(len(strict["unverified"]), 1)
        self.assertTrue(any("Unverified public AAR" in e for e in strict["errors"]))

    def test_sdk_with_shared_components_verifies_without_error(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        (root / "data/sdks/sample.shared.yaml").write_text(
            "id: sample.shared\nname: Sample Shared\ncategory: analytics\n"
            "sharedComponents:\n- sample.verify.UploadService\n"
            "variants:\n  standard:\n"
            "    sources:\n      sample.verify:tracker:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.verify.Tracker\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/sample.shared.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.verify:tracker",
                    "namespace": "sample.verify",
                    "declarations": ["class:sample.verify.Tracker"],
                    "components": ["component:service:sample.verify.UploadService"],
                    "versions": {"1.0.0": hashlib.sha256(self.v1_aar).hexdigest()},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit(root)

        result = verify_sdk_changes(
            root,
            base=base,
            head=head,
            client=self._client_serving({"/tracker-1.0.0.aar": self.v1_aar}),
        )
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["verified"]), 1)

    def test_exceeding_max_aars_fails_when_require_complete(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        versions = {f"1.0.{i}": hashlib.sha256(self.v1_aar).hexdigest() for i in range(3)}
        (root / "data/sdks/sample.many.yaml").write_text(
            "id: sample.many\nname: Many\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample.verify:tracker:\n"
            + "".join(f"      - '{v}'\n" for v in versions)
            + "    allOf:\n    - class:sample.verify.Tracker\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/sample.many.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.verify:tracker",
                    "namespace": "sample.verify",
                    "declarations": ["class:sample.verify.Tracker"],
                    "versions": versions,
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit(root)

        result = verify_sdk_changes(
            root,
            base=base,
            head=head,
            client=self._client_serving({f"/tracker-{v}.aar": self.v1_aar for v in versions}),
            max_aars=2,
            require_complete=True,
        )
        self.assertEqual(len(result["verified"]), 2)
        self.assertEqual(len(result["skipped"]), 1)
        self.assertTrue(any("Incomplete verification" in e for e in result["errors"]))

    def test_timeout_or_budget_failure_produces_hard_error_and_attempted_budget_bounds_404s(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        versions = {f"1.0.{i}": "0" * 64 for i in range(4)}
        (root / "data/sdks/sample.missing.yaml").write_text(
            "id: sample.missing\nname: Missing\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample.missing:sdk:\n"
            + "".join(f"      - '{v}'\n" for v in versions)
            + "    allOf:\n    - class:sample.missing.Sdk\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/sample.missing.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.missing:sdk",
                    "namespace": "sample.missing",
                    "declarations": ["class:sample.missing.Sdk"],
                    "versions": versions,
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit(root)

        # Even when all coordinates 404, attempted cap bounds work to max_aars=2.
        res_404 = verify_sdk_changes(
            root, base=base, head=head, client=self._client_serving({}), max_aars=2, require_complete=True,
        )
        self.assertEqual(len(res_404["unverified"]), 2)
        self.assertEqual(len(res_404["skipped"]), 2)
        self.assertTrue(any("Incomplete verification" in e for e in res_404["errors"]))

        # Infrastructure/timeout error must become a hard error, never silent unverified.
        def timeout_transport(_url, _headers, _limit, _timeout):
            raise TimeoutError("simulated timeout")

        timeout_client = HttpClient(
            transport=timeout_transport, allowed_hosts=ALLOWED_MAVEN_HOSTS, interval=0, sleep=lambda _: None,
        )
        res_err = verify_sdk_changes(
            root, base=base, head=head, client=timeout_client, max_aars=1, require_complete=False,
        )
        self.assertEqual(res_err["unverified"], [])
        self.assertTrue(any("download/verification failure" in e for e in res_err["errors"]))

    def test_metadata_only_yaml_edit_skips_historical_downloads(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        versions = {f"1.0.{i}": hashlib.sha256(self.v1_aar).hexdigest() for i in range(6)}
        yaml_body = (
            "id: sample.meta\nname: Old Name\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample.verify:tracker:\n"
            + "".join(f"      - '{v}'\n" for v in versions)
            + "    allOf:\n    - class:sample.verify.Tracker\n"
        )
        (root / "data/sdks/sample.meta.yaml").write_text(yaml_body, encoding="utf-8")
        (root / "evidence/sdks/sample.meta.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.verify:tracker",
                    "namespace": "sample.verify",
                    "declarations": ["class:sample.verify.Tracker"],
                    "versions": versions,
                }]
            }) + "\n",
            encoding="utf-8",
        )
        base_with_sdk = self._commit(root)

        (root / "data/sdks/sample.meta.yaml").write_text(
            yaml_body.replace("Old Name", "Renamed SDK"), encoding="utf-8"
        )
        head = self._commit(root)

        result = verify_sdk_changes(
            root, base=base_with_sdk, head=head, client=self._client_serving({}), max_aars=5,
        )
        self.assertEqual(result, {"verified": [], "unverified": [], "skipped": [], "errors": []})


if __name__ == "__main__":
    unittest.main()
