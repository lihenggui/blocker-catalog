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

    def test_sibling_namespace_verification_trusts_only_base_config(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        sibling_classes = compile_classes({
            "cn/vendor/android/api/PushApi.java": (
                "package cn.vendor.android.api; public class PushApi {"
                " public static void init() {}"
                " public static void reg() { cn.vendor.android.net.Channel.open(); }"
                " }"
            ),
            "cn/vendor/android/net/Channel.java": (
                "package cn.vendor.android.net; public class Channel { public static void open() {} }"
            ),
            "cn/vendor/android/ui/PushService.java": (
                "package cn.vendor.android.ui; public class PushService {}"
            ),
        })
        sibling_aar = make_aar(
            "cn.vendor.client.android",
            sibling_classes,
            services=("cn.vendor.android.ui.PushService",),
        )
        (root / "config").mkdir(parents=True, exist_ok=True)
        (root / "config/sdk-namespaces.yaml").write_text(
            "cn.vendor.sdk:push:\n  namespace: cn.vendor.client.android\n  implementationRoot: cn.vendor.android\n",
            encoding="utf-8",
        )
        base_with_ns = self._commit(root)

        aar_file = root / ".local/push-1.0.0.aar"
        aar_file.parent.mkdir(parents=True, exist_ok=True)
        aar_file.write_bytes(sibling_aar)
        proposal = yaml_text({
            "id": "cn.vendor.sdk.push",
            "name": "Vendor Push",
            "category": "push",
            "additionalPackages": [
                "cn.vendor.android.api",
                "cn.vendor.android.ui",
            ],
            "capabilities": [{
                "kind": "push-messaging",
                "allOf": ["class:cn.vendor.android.api.PushApi"],
                "paths": [[
                    "Lcn/vendor/android/api/PushApi;->reg()V",
                    "Lcn/vendor/android/net/Channel;->open()V",
                ]],
            }],
            "variants": {
                "standard": {
                    "allOf": ["class:cn.vendor.android.api.PushApi"],
                    "initialization": [{
                        "route": "explicit",
                        "entryPoint": "method:Lcn/vendor/android/api/PushApi;->init()V",
                    }],
                }
            },
            "components": {
                "cn.vendor.android.ui.PushService": {
                    "recommendToBlock": False,
                    "i18n": {"en": {"description": "Handles push delivery."}},
                }
            },
        })
        ingest(root, proposal, {"cn.vendor.sdk:push@1.0.0": aar_file})
        aar_file.unlink()
        head = self._commit(root)

        # Against base_with_ns (trusted approval present in base), verification succeeds.
        ok = verify_sdk_changes(
            root,
            base=base_with_ns,
            head=head,
            client=self._client_serving({"/push-1.0.0.aar": sibling_aar}),
            require_public=True,
        )
        self.assertEqual(ok["errors"], [])
        self.assertEqual(len(ok["verified"]), 1)

        # Against original base (where config/sdk-namespaces.yaml was NOT approved), verification fails.
        rejected = verify_sdk_changes(
            root,
            base=base,
            head=head,
            client=self._client_serving({"/push-1.0.0.aar": sibling_aar}),
            require_public=True,
        )
        self.assertEqual(rejected["verified"], [])
        self.assertTrue(any("evidence/namespace verification failed" in e for e in rejected["errors"]))

    def test_cross_coordinate_approval_leak_and_unauthorized_additional_package_rejected(self):
        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        (root / "config").mkdir(parents=True, exist_ok=True)
        (root / "config/sdk-namespaces.yaml").write_text(
            "cn.vendor.sdk:push:\n  namespace: cn.vendor.client.android\n  implementationRoot: cn.vendor.android\n",
            encoding="utf-8",
        )
        base_with_ns = self._commit(root)

        # Case A: In-namespace identity trying to sneak an unauthorized external initialization package.
        extra_classes = compile_classes({
            "sample/verify/Tracker.java": "package sample.verify; public class Tracker {}",
            "com/other/ext/Helper.java": "package com.other.ext; public class Helper { public static void init() {} }",
        })
        ext_aar = make_aar("sample.verify", extra_classes)
        (root / "data/sdks/sample.leak.yaml").write_text(
            "id: sample.leak\nname: Sample Leak\ncategory: analytics\n"
            "additionalPackages:\n- com.other.ext\n"
            "variants:\n  standard:\n    sources:\n      sample.verify:tracker:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.verify.Tracker\n"
            "    initialization:\n    - route: explicit\n"
            "      entryPoint: method:Lcom/other/ext/Helper;->init()V\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/sample.leak.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.verify:tracker",
                    "namespace": "sample.verify",
                    "declarations": [
                        "class:sample.verify.Tracker",
                        "method:Lcom/other/ext/Helper;->init()V",
                    ],
                    "versions": {"1.0.0": hashlib.sha256(ext_aar).hexdigest()},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head_a = self._commit(root)
        res_a = verify_sdk_changes(
            root,
            base=base_with_ns,
            head=head_a,
            client=self._client_serving({"/tracker-1.0.0.aar": ext_aar}),
            require_public=True,
        )
        self.assertEqual(res_a["verified"], [])
        self.assertTrue(any("unauthorized additionalPackage" in e for e in res_a["errors"]))

        # Case B: Multi-coordinate SDK trying to leak cn.jiguang/cn.vendor approval onto an unrelated artifact.
        cross_classes = compile_classes({
            "sample/other/Main.java": "package sample.other; public class Main {}",
            "cn/vendor/android/api/PushApi.java": "package cn.vendor.android.api; public class PushApi { public static void init() {} }",
            "cn/vendor/android/ui/PushService.java": "package cn.vendor.android.ui; public class PushService {}",
        })
        push_aar = make_aar("cn.vendor.client.android", cross_classes, services=("cn.vendor.android.ui.PushService",))
        other_aar = make_aar("sample.other", cross_classes)
        (root / "data/sdks/cn.vendor.sdk.cross.yaml").write_text(
            "id: cn.vendor.sdk.cross\nname: Cross\ncategory: push\n"
            "additionalPackages:\n- cn.vendor.android.api\n- cn.vendor.android.ui\n"
            "components:\n  cn.vendor.android.ui.PushService:\n    recommendToBlock: false\n"
            "    i18n:\n      en:\n        description: Push service.\n"
            "variants:\n  v1:\n    sources:\n      cn.vendor.sdk:push:\n      - '1.0.0'\n"
            "    allOf:\n    - class:cn.vendor.android.api.PushApi\n"
            "  v2:\n    sources:\n      sample.other:wrapper:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.other.Main\n"
            "    initialization:\n    - route: explicit\n"
            "      entryPoint: method:Lcn/vendor/android/api/PushApi;->init()V\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/cn.vendor.sdk.cross.json").write_text(
            json.dumps({
                "groups": [
                    {
                        "module": "cn.vendor.sdk:push",
                        "namespace": "cn.vendor.client.android",
                        "declarations": ["class:cn.vendor.android.api.PushApi"],
                        "components": ["component:service:cn.vendor.android.ui.PushService"],
                        "versions": {"1.0.0": hashlib.sha256(push_aar).hexdigest()},
                    },
                    {
                        "module": "sample.other:wrapper",
                        "namespace": "sample.other",
                        "declarations": [
                            "class:sample.other.Main",
                            "method:Lcn/vendor/android/api/PushApi;->init()V",
                        ],
                        "versions": {"1.0.0": hashlib.sha256(other_aar).hexdigest()},
                    },
                ]
            }) + "\n",
            encoding="utf-8",
        )
        head_b = self._commit(root)
        res_b = verify_sdk_changes(
            root,
            base=head_a,
            head=head_b,
            client=self._client_serving({"/push-1.0.0.aar": push_aar, "/wrapper-1.0.0.aar": other_aar}),
            require_public=True,
        )
        self.assertEqual(res_b["verified"], [])
        self.assertTrue(any("sample.other:wrapper@1.0.0: unauthorized additionalPackage" in e for e in res_b["errors"]))

    def test_multi_namespace_bundled_libs_and_vendor_repo_verification(self):
        import io
        from zipfile import ZipFile

        tmp, root, base = self._init_repo()
        self.addCleanup(tmp.cleanup)
        bundled_classes = compile_classes({
            "com/anythink/core/api/ATSDK.java": (
                "package com.anythink.core.api; public class ATSDK {"
                " public static void init() { com.anythink.core.net.AdLoader.load(); }"
                " }"
            ),
            "com/anythink/core/net/AdLoader.java": (
                "package com.anythink.core.net; public class AdLoader { public static void load() {} }"
            ),
            "com/anythink/core/ui/GdprActivity.java": (
                "package com.anythink.core.ui; public class GdprActivity {}"
            ),
            "com/thirdparty/lib/Helper.java": (
                "package com.thirdparty.lib; public class Helper { public static void ping() {} }"
            ),
        })
        wrapper_classes = compile_classes({
            "com/anythink/sdk/core/BuildConfig.java": "package com.anythink.sdk.core; public class BuildConfig {}",
        })

        def zip_bytes(entries):
            buf = io.BytesIO()
            with ZipFile(buf, "w") as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            return buf.getvalue()

        manifest = (
            '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.anythink.sdk.core">'
            '<application><activity android:name="com.anythink.core.ui.GdprActivity"/></application></manifest>'
        )
        vendor_aar = zip_bytes({
            "AndroidManifest.xml": manifest,
            "classes.jar": zip_bytes(wrapper_classes),
            "libs/anythink_core.jar": zip_bytes(bundled_classes),
        })

        (root / "config").mkdir(parents=True, exist_ok=True)
        (root / "config/sdk-namespaces.yaml").write_text(
            "com.anythink.sdk:core:\n"
            "  namespace: com.anythink.sdk.core\n"
            "  implementationRoots:\n"
            "    - com.anythink.core\n"
            "  includeBundledLibs: true\n",
            encoding="utf-8",
        )
        aar_file = root / ".local/core-6.6.22.1.aar"
        aar_file.parent.mkdir(parents=True, exist_ok=True)
        aar_file.write_bytes(vendor_aar)
        proposal = yaml_text({
            "id": "com.anythink.sdk.core",
            "name": "TopOn",
            "category": "advertising",
            "additionalPackages": [
                "com.anythink.core.api",
                "com.anythink.core.ui",
            ],
            "capabilities": [{
                "kind": "ad-mediation",
                "allOf": ["class:com.anythink.core.api.ATSDK"],
                "paths": [[
                    "Lcom/anythink/core/api/ATSDK;->init()V",
                    "Lcom/anythink/core/net/AdLoader;->load()V",
                ]],
            }],
            "variants": {
                "standard": {
                    "allOf": ["class:com.anythink.core.api.ATSDK"],
                    "initialization": [{
                        "route": "explicit",
                        "entryPoint": "method:Lcom/anythink/core/api/ATSDK;->init()V",
                    }],
                }
            },
            "components": {
                "com.anythink.core.ui.GdprActivity": {
                    "recommendToBlock": False,
                    "i18n": {"en": {"description": "Displays GDPR consent dialog for TopOn ads."}},
                }
            },
        })
        ingest(root, proposal, {"com.anythink.sdk:core@6.6.22.1": aar_file})
        aar_file.unlink()
        head = self._commit(root)

        requested_urls = []

        def vendor_transport(url, _headers, _limit, _timeout):
            requested_urls.append(url)
            if url == "https://jfrog.anythinktech.com/artifactory/overseas_sdk/com/anythink/sdk/core/6.6.22.1/core-6.6.22.1.aar":
                return Response(200, {}, vendor_aar)
            return Response(404, {}, b"")

        client = HttpClient(transport=vendor_transport, allowed_hosts=ALLOWED_MAVEN_HOSTS, interval=0)

        # Default (base-only namespaces) rejects self-approved config/sdk-namespaces.yaml in same PR.
        rejected = verify_sdk_changes(root, base=base, head=head, client=client, require_public=True)
        self.assertEqual(rejected["verified"], [])
        self.assertTrue(any("evidence/namespace verification failed" in e for e in rejected["errors"]))

        # Maintainer mode (--allow-head-namespaces) fetches from curated vendor JFrog repo and verifies libs/*.jar!
        ok = verify_sdk_changes(
            root,
            base=base,
            head=head,
            client=client,
            require_public=True,
            allow_head_namespaces=True,
        )
        self.assertEqual(ok["errors"], [])
        self.assertEqual(len(ok["verified"]), 1)
        self.assertIn("jfrog.anythinktech.com", ok["verified"][0])
        self.assertTrue(any("jfrog.anythinktech.com" in u for u in requested_urls))

        # Non-TopOn coordinates must NEVER query the TopOn vendor repository.
        requested_urls.clear()
        (root / "data/sdks/sample.other.yaml").write_text(
            "id: sample.other\nname: Other\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample.other:lib:\n      - '1.0.0'\n    allOf:\n    - class:sample.other.Api\n",
            encoding="utf-8",
        )
        (root / "evidence/sdks/sample.other.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample.other:lib",
                    "namespace": "sample.other",
                    "declarations": ["class:sample.other.Api"],
                    "versions": {"1.0.0": "a" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head_other = self._commit(root)
        res_other = verify_sdk_changes(root, base=head, head=head_other, client=client, require_public=True)
        self.assertEqual(res_other["verified"], [])
        self.assertFalse(any("jfrog.anythinktech.com" in u for u in requested_urls))


if __name__ == "__main__":
    unittest.main()
