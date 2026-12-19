"""Tests for fast read-only catalog coverage lookup."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from catalog_lookup import format_lookup, lookup_catalog


class CatalogLookupTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "data/components/com/example/app").mkdir(parents=True)
        (self.root / "data/sdks").mkdir(parents=True)
        (self.root / "data/rules").mkdir(parents=True)
        (self.root / "upstream/exodus").mkdir(parents=True)

        (self.root / "data/components/com/example/app/MainActivity.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: Main app entry point.\n",
            encoding="utf-8",
        )
        (self.root / "data/sdks/cn.jiguang.sdk.jpush.yaml").write_text(
            "id: cn.jiguang.sdk.jpush\nname: JPush\ncategory: push\n"
            "additionalPackages:\n- cn.jpush.android.api\n"
            "components:\n  cn.jpush.android.ui.PushActivity: null\n"
            "variants:\n  standard:\n    sources:\n      cn.jiguang.sdk:jpush:\n      - '6.3.1'\n"
            "    allOf:\n    - class:cn.jpush.android.api.JPushInterface\n",
            encoding="utf-8",
        )
        (self.root / "data/rules/example-ads.yaml").write_text(
            "id: 10\nkeywords:\n- com.example.ads.\nupstream:\n  exodus: 99\n"
            "i18n:\n  en:\n    name: Example Ads\n",
            encoding="utf-8",
        )
        (self.root / "upstream/exodus/trackers.json").write_text(
            json.dumps([
                {
                    "id": 99,
                    "name": "Example Ads Upstream",
                    "code_signature": "com.upstream.tracker.",
                    "network_signature": "",
                    "website": "",
                    "description": "",
                    "categories": [],
                }
            ]) + "\n",
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_lookup_covers_components_sdks_rules_and_uncovered(self):
        records = lookup_catalog(
            self.root,
            [
                "com.example.app.MainActivity",
                "com.example.app.",
                "cn.jpush.android.ui.PushActivity",
                "cn.jpush.android.",
                "com.upstream.tracker.SdkInit",
                "com.uncovered.app.NewService",
            ],
        )
        by_q = {r["query"]: r for r in records}
        self.assertTrue(by_q["com.example.app.MainActivity"]["component"]["exact"])
        self.assertEqual(by_q["com.example.app."]["component"]["underPrefixCount"], 1)
        self.assertIn("cn.jiguang.sdk.jpush", by_q["cn.jpush.android.ui.PushActivity"]["sdks"]["componentOwner"])
        self.assertIn("cn.jiguang.sdk.jpush", by_q["cn.jpush.android."]["sdks"]["markerOrPackage"])
        self.assertEqual(by_q["com.upstream.tracker.SdkInit"]["rules"][0]["id"], 10)
        self.assertFalse(by_q["com.uncovered.app.NewService"]["covered"])
        text = format_lookup(records)
        self.assertIn("COVERED", text)
        self.assertIn("UNCOVERED com.uncovered.app.NewService", text)

    def test_contribute_cli_lookup_json(self):
        cli = Path(__file__).resolve().parents[1] / "contribute.py"
        proc = subprocess.run(
            [sys.executable, str(cli), "--root", str(self.root), "lookup", "--json", "com.example.app.MainActivity"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        parsed = json.loads(proc.stdout)
        self.assertEqual(len(parsed), 1)
        self.assertTrue(parsed[0]["covered"])

    def test_lookup_matches_unicode_component_names_and_method_only_sdk_markers(self):
        (self.root / "data/components/sow/e").mkdir(parents=True)
        (self.root / "data/components/sow/e/EE£Test.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: Unicode-named component.\n",
            encoding="utf-8",
        )
        (self.root / "data/sdks/demo.method.yaml").write_text(
            "id: demo.method\nname: Demo Method\ncategory: analytics\n"
            "variants:\n  standard:\n    sources:\n      demo:method:\n      - '1.0'\n"
            "    allOf:\n    - method:Lcom/methodonly/Tracker;->init()V\n",
            encoding="utf-8",
        )
        records = lookup_catalog(self.root, ["sow.e.EE£Test", "com.methodonly.Tracker", "com.methodonly."])
        by_q = {r["query"]: r for r in records}
        self.assertTrue(by_q["sow.e.EE£Test"]["component"]["exact"])
        self.assertIn("demo.method", by_q["com.methodonly.Tracker"]["sdks"]["markerOrPackage"])
        self.assertIn("demo.method", by_q["com.methodonly."]["sdks"]["markerOrPackage"])

    def test_lookup_matches_kotlin_keyword_segments_inner_classes_and_additional_packages(self):
        native_dir = self.root / "data/components/com/bilibili/lib/fasthybrid/playlet/native/activity"
        native_dir.mkdir(parents=True)
        (native_dir / "PlayletDetailNativeActivity.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: Playlet detail activity.\n",
            encoding="utf-8",
        )
        (self.root / "data/components/com/example/app/Outer$InnerService.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: Inner service.\n",
            encoding="utf-8",
        )
        records = lookup_catalog(
            self.root,
            [
                "com.bilibili.lib.fasthybrid.playlet.native.activity.PlayletDetailNativeActivity",
                "com.example.app.Outer$InnerService",
                "cn.jpush.android.api.SomeHelper",
            ],
        )
        by_q = {r["query"]: r for r in records}
        self.assertTrue(
            by_q["com.bilibili.lib.fasthybrid.playlet.native.activity.PlayletDetailNativeActivity"]["component"]["exact"]
        )
        self.assertTrue(by_q["com.example.app.Outer$InnerService"]["component"]["exact"])
        self.assertIn("cn.jiguang.sdk.jpush", by_q["cn.jpush.android.api.SomeHelper"]["sdks"]["markerOrPackage"])


if __name__ == "__main__":
    unittest.main()
