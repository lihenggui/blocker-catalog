"""Tests for offline PR contribution policy checks."""

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from check_contribution import check_contribution


def _git(root, *args):
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class CheckContributionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        _git(self.root, "init")
        _git(self.root, "config", "user.email", "test@example.com")
        _git(self.root, "config", "user.name", "Test")
        (self.root / "data/components/com/example").mkdir(parents=True)
        (self.root / "data/sdks").mkdir(parents=True)
        (self.root / "evidence/sdks").mkdir(parents=True)
        (self.root / "data/components/com/example/OldService.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: Handles sync.\n",
            encoding="utf-8",
        )
        (self.root / "data/sdks/sample.sdk.yaml").write_text(
            "id: sample.sdk\nname: Sample\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample:sdk:\n      - '1.0.0'\n    allOf:\n    - class:sample.Sdk\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/sample.sdk.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:sdk",
                    "namespace": "sample",
                    "declarations": ["class:sample.Sdk"],
                    "versions": {"1.0.0": "a" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-m", "base")
        self.base = subprocess.check_output(["git", "-C", str(self.root), "rev-parse", "HEAD"], text=True).strip()

    def tearDown(self):
        self.tmp.cleanup()

    def _commit_head(self):
        _git(self.root, "add", "-A")
        _git(self.root, "commit", "-m", "head")
        return subprocess.check_output(["git", "-C", str(self.root), "rev-parse", "HEAD"], text=True).strip()

    def test_valid_component_addition_passes(self):
        (self.root / "data/components/com/example/PushService.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: Receives push tokens for Example App.\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, notices, stats = check_contribution(self.root, base=self.base, head=head)
        self.assertEqual(errors, [])
        self.assertEqual(notices, [])
        self.assertEqual(stats["components_changed"], 1)

    def test_binary_apk_is_rejected(self):
        (self.root / "leaked.apk").write_bytes(b"PK\x03\x04")
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertTrue(any("binary/archive/bytecode" in e for e in errors))

    def test_empty_and_boilerplate_descriptions_are_rejected(self):
        (self.root / "data/components/com/example/EmptyService.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: ''\n",
            encoding="utf-8",
        )
        (self.root / "data/components/com/example/GenericService.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n"
            "    description: This service provides essential background functionality for the application.\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertEqual(len(errors), 2)

    def test_mutated_aar_digest_and_removed_variant_are_rejected(self):
        (self.root / "data/sdks/sample.sdk.yaml").write_text(
            "id: sample.sdk\nname: Sample\ncategory: analytics\nvariants:\n  v2:\n"
            "    sources:\n      sample:sdk:\n      - '2.0.0'\n    allOf:\n    - class:sample.Sdk\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/sample.sdk.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:sdk",
                    "namespace": "sample",
                    "declarations": ["class:sample.Sdk"],
                    "versions": {"1.0.0": "b" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertTrue(any("removed historical variant" in e for e in errors))
        self.assertTrue(any("mutated existing aarSha256" in e for e in errors))

    def test_recommend_to_block_flip_emits_notice(self):
        (self.root / "data/components/com/example/OldService.yaml").write_text(
            "recommendToBlock: true\ni18n:\n  en:\n    description: Sends background telemetry pings.\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, notices, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertEqual(errors, [])
        self.assertTrue(any("false -> true" in n for n in notices))

    def test_png_icon_addition_does_not_crash(self):
        (self.root / "data/icons").mkdir(parents=True)
        (self.root / "data/icons/app.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertEqual(errors, [])

    def test_diverged_base_branch_uses_merge_base(self):
        _git(self.root, "checkout", "-b", "topic")
        (self.root / "data/components/com/example/NewService.yaml").write_text(
            "recommendToBlock: false\ni18n:\n  en:\n    description: Handles background sync for Example App.\n",
            encoding="utf-8",
        )
        topic_head = self._commit_head()

        _git(self.root, "checkout", "master") if _git_branch_exists(self.root, "master") else _git(self.root, "checkout", "main")
        (self.root / "evidence/sdks/sample.sdk.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:sdk",
                    "namespace": "sample",
                    "declarations": ["class:sample.Sdk"],
                    "versions": {"1.0.0": "a" * 64, "1.1.0": "c" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        new_base = self._commit_head()

        errors, _, stats = check_contribution(self.root, base=new_base, head=topic_head)
        self.assertEqual(errors, [])
        self.assertEqual(stats["components_changed"], 1)
        self.assertEqual(stats["sdks_changed"], 0)

    def test_inline_component_empty_description_and_variant_mutation_rejected(self):
        (self.root / "data/sdks/sample.sdk.yaml").write_text(
            "id: sample.sdk\nname: Sample\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample:sdk:\n      - '1.0.0'\n    allOf:\n    - class:sample.Changed\n"
            "components:\n  sample.InlineService:\n    recommendToBlock: false\n    i18n:\n      en:\n        description: ''\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertTrue(any("mutated historical allOf" in e for e in errors))
        self.assertTrue(any("InlineService" in e and "non-empty" in e for e in errors))

    def test_untracked_new_sdk_is_counted_in_working_tree_mode(self):
        (self.root / "data/sdks/sample.new.yaml").write_text(
            "id: sample.new\nname: New\ncategory: analytics\n"
            "capabilities:\n- kind: behavior-analytics\n  allOf:\n  - class:sample.New\n"
            "variants:\n  standard:\n"
            "    sources:\n      sample:new:\n      - '1.0.0'\n      - '2.0.0'\n    allOf:\n    - class:sample.New\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/sample.new.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:new",
                    "namespace": "sample",
                    "declarations": ["class:sample.New"],
                    "versions": {"1.0.0": "a" * 64, "2.0.0": "b" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        errors, _, stats = check_contribution(self.root)
        self.assertEqual(errors, [])
        self.assertEqual(stats["sdks_changed"], 1)
        self.assertEqual(stats["releases_added"], 2)

    def test_new_sdk_without_capabilities_is_rejected(self):
        (self.root / "data/sdks/sample.nocap.yaml").write_text(
            "id: sample.nocap\nname: NoCap\ncategory: advertising\nvariants:\n  standard:\n"
            "    sources:\n      sample:nocap:\n      - '1.0.0'\n    allOf:\n    - class:sample.NoCap\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertTrue(any("at least one verified in-scope capability" in e for e in errors))

    def test_moving_sdk_files_out_of_catalog_is_caught_with_no_renames(self):
        (self.root / "moved").mkdir()
        (self.root / "data/sdks/sample.sdk.yaml").rename(self.root / "moved/sample.sdk.yaml")
        (self.root / "evidence/sdks/sample.sdk.json").rename(self.root / "moved/sample.sdk.json")
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertTrue(any("deleting SDK" in e for e in errors))

    def test_default_working_tree_check_catches_already_committed_branch_changes(self):
        _git(self.root, "checkout", "-b", "feature-branch")
        (self.root / "leaked.jar").write_bytes(b"PK\x03\x04")
        self._commit_head()
        errors, _, _ = check_contribution(self.root)
        self.assertTrue(any("leaked.jar" in e for e in errors))

    def test_existing_sdk_category_and_reserved_field_mutations_are_rejected(self):
        (self.root / "data/sdks/sample.sdk.yaml").write_text(
            "id: sample.sdk\nname: Sample\ncategory: advertising\nv2RuleId: 1\n"
            "additionalPackages:\n- sample.extra\n"
            "variants:\n  standard:\n"
            "    sources:\n      sample:sdk:\n      - '1.0.0'\n    allOf:\n    - class:sample.Sdk\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertTrue(any("modifying category" in e for e in errors))
        self.assertTrue(any("modifying v2RuleId" in e for e in errors))
        self.assertTrue(any("additionalPackages" in e for e in errors))

        # Maintainer override allows curated metadata adjustments.
        errors_allowed, notices_allowed, _ = check_contribution(
            self.root, base=self.base, head=head, allow_history_rewrite=True
        )
        self.assertEqual(errors_allowed, [])
        self.assertTrue(any("v2RuleId changed" in n for n in notices_allowed))

    def test_historical_evidence_backfill_exceeding_limit_emits_verification_notice(self):
        versions = {f"1.0.{i}": f"{i:064x}" for i in range(4)}
        (self.root / "data/sdks/sample.many.yaml").write_text(
            "id: sample.many\nname: Many\ncategory: analytics\nvariants:\n  standard:\n"
            "    sources:\n      sample:many:\n"
            + "".join(f"      - '{v}'\n" for v in versions)
            + "    allOf:\n    - class:sample.Many\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/sample.many.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:many",
                    "namespace": "sample",
                    "declarations": ["class:sample.Many"],
                    "versions": versions,
                }]
            }) + "\n",
            encoding="utf-8",
        )
        base_with_many = self._commit_head()

        # Backfill behavior across all 4 historical releases (no new releases added).
        (self.root / "evidence/sdks/sample.many.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:many",
                    "namespace": "sample",
                    "declarations": ["class:sample.Many"],
                    "behavior": {"classes": {"sample.Many": "f" * 64}, "paths": []},
                    "versions": versions,
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, notices, stats = check_contribution(self.root, base=base_with_many, head=head, max_releases=3)
        self.assertEqual(errors, [])
        self.assertEqual(stats["releases_added"], 0)
        self.assertEqual(stats["releases_to_verify"], 4)
        self.assertTrue(any("Large SDK verification" in n for n in notices))

    def test_partial_capability_removal_on_existing_sdk_is_rejected(self):
        (self.root / "data/sdks/sample.caps.yaml").write_text(
            "id: sample.caps\nname: Caps\ncategory: advertising\n"
            "capabilities:\n"
            "- kind: ad-mediation\n  allOf:\n  - class:sample.Med\n"
            "- kind: ad-serving\n  allOf:\n  - class:sample.Ads\n"
            "variants:\n  standard:\n"
            "    sources:\n      sample:caps:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.Ads\n",
            encoding="utf-8",
        )
        base_caps = self._commit_head()

        # Drop ad-mediation while keeping ad-serving.
        (self.root / "data/sdks/sample.caps.yaml").write_text(
            "id: sample.caps\nname: Caps\ncategory: advertising\n"
            "capabilities:\n"
            "- kind: ad-serving\n  allOf:\n  - class:sample.Ads\n"
            "variants:\n  standard:\n"
            "    sources:\n      sample:caps:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.Ads\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=base_caps, head=head)
        self.assertTrue(any("removed historical capability" in e and "ad-mediation" in e for e in errors))

        # Adding a new capability while keeping existing ones is allowed.
        (self.root / "data/sdks/sample.caps.yaml").write_text(
            "id: sample.caps\nname: Caps\ncategory: advertising\n"
            "capabilities:\n"
            "- kind: ad-mediation\n  allOf:\n  - class:sample.Med\n"
            "- kind: ad-serving\n  allOf:\n  - class:sample.Ads\n"
            "- kind: behavior-analytics\n  allOf:\n  - class:sample.Track\n"
            "variants:\n  standard:\n"
            "    sources:\n      sample:caps:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.Ads\n",
            encoding="utf-8",
        )
        head_added = self._commit_head()
        errors_added, _, _ = check_contribution(self.root, base=base_caps, head=head_added)
        self.assertEqual(errors_added, [])

    def test_approved_additional_packages_allowed_only_from_base_config(self):
        (self.root / "config").mkdir(parents=True, exist_ok=True)
        (self.root / "config/sdk-namespaces.yaml").write_text(
            "cn.vendor.sdk:push:\n  namespace: cn.vendor.client.android\n  implementationRoot: cn.vendor.android\n",
            encoding="utf-8",
        )
        base_with_ns = self._commit_head()

        # New SDK using packages under the base-approved root passes.
        (self.root / "data/sdks/cn.vendor.sdk.push.yaml").write_text(
            "id: cn.vendor.sdk.push\nname: Vendor Push\ncategory: push\n"
            "additionalPackages:\n- cn.vendor.android.api\n- cn.vendor.android.ui\n"
            "capabilities:\n- kind: push-messaging\n  allOf:\n  - class:cn.vendor.android.api.PushApi\n"
            "variants:\n  standard:\n    sources:\n      cn.vendor.sdk:push:\n      - '1.0.0'\n"
            "    allOf:\n    - class:cn.vendor.android.api.PushApi\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/cn.vendor.sdk.push.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "cn.vendor.sdk:push",
                    "namespace": "cn.vendor.client.android",
                    "declarations": ["class:cn.vendor.android.api.PushApi"],
                    "components": ["component:service:cn.vendor.android.ui.PushService"],
                    "versions": {"1.0.0": "a" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head_ok = self._commit_head()
        errors_ok, _, _ = check_contribution(self.root, base=base_with_ns, head=head_ok)
        self.assertEqual(errors_ok, [])

        # Self-approving config/sdk-namespaces.yaml in the same PR (relative to self.base without it) fails.
        errors_self, notices_self, _ = check_contribution(self.root, base=self.base, head=head_ok)
        self.assertTrue(any("unauthorized additionalPackages" in e for e in errors_self))
        self.assertTrue(any("sdk-namespaces.yaml" in n for n in notices_self))

        # Missing evidence fails closed when additionalPackages is declared.
        (self.root / "data/sdks/cn.vendor.sdk.noev.yaml").write_text(
            "id: cn.vendor.sdk.noev\nname: NoEv\ncategory: push\n"
            "additionalPackages:\n- cn.vendor.android.api\n"
            "capabilities:\n- kind: push-messaging\n  allOf:\n  - class:cn.vendor.android.api.PushApi\n"
            "variants:\n  standard:\n    sources:\n      cn.vendor.sdk:push:\n      - '1.0.0'\n"
            "    allOf:\n    - class:cn.vendor.android.api.PushApi\n",
            encoding="utf-8",
        )
        head_noev = self._commit_head()
        errors_noev, _, _ = check_contribution(self.root, base=head_ok, head=head_noev)
        self.assertTrue(any("without valid evidence" in e for e in errors_noev))

        # Cross-coordinate leak: unrelated coordinate cannot borrow approval from cn.vendor.sdk:push.
        (self.root / "data/sdks/cn.vendor.sdk.cross.yaml").write_text(
            "id: cn.vendor.sdk.cross\nname: Cross\ncategory: push\n"
            "additionalPackages:\n- cn.vendor.android.api\n"
            "capabilities:\n- kind: push-messaging\n  allOf:\n  - class:cn.vendor.android.api.PushApi\n"
            "variants:\n  v1:\n    sources:\n      cn.vendor.sdk:push:\n      - '1.0.0'\n"
            "    allOf:\n    - class:cn.vendor.android.api.PushApi\n"
            "  v2:\n    sources:\n      sample.other:wrapper:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.other.Main\n"
            "    initialization:\n    - route: explicit\n"
            "      entryPoint: method:Lcn/vendor/android/api/PushApi;->init()V\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/cn.vendor.sdk.cross.json").write_text(
            json.dumps({
                "groups": [
                    {
                        "module": "cn.vendor.sdk:push",
                        "namespace": "cn.vendor.client.android",
                        "declarations": ["class:cn.vendor.android.api.PushApi"],
                        "versions": {"1.0.0": "a" * 64},
                    },
                    {
                        "module": "sample.other:wrapper",
                        "namespace": "sample.other",
                        "declarations": [
                            "class:sample.other.Main",
                            "method:Lcn/vendor/android/api/PushApi;->init()V",
                        ],
                        "versions": {"1.0.0": "b" * 64},
                    },
                ]
            }) + "\n",
            encoding="utf-8",
        )
        head_cross = self._commit_head()
        errors_cross, _, _ = check_contribution(self.root, base=head_noev, head=head_cross)
        self.assertTrue(any("sample.other:wrapper@1.0.0: unauthorized additionalPackage" in e for e in errors_cross))

    def test_sdk_archive_validation_and_deletion_guard(self):
        from sdk_rules import format_sdk_archive

        (self.root / "config").mkdir(parents=True, exist_ok=True)
        (self.root / "config/sdk-archive.json").write_text(
            format_sdk_archive({"com.example:util": ["1.0.0", "2.0.0"]}),
            encoding="utf-8",
        )
        head_ok = self._commit_head()
        errors_ok, notices_ok, _ = check_contribution(self.root, base=self.base, head=head_ok)
        self.assertEqual(errors_ok, [])
        self.assertTrue(any("sdk-archive.json" in n for n in notices_ok))

        # Malformed JSON, blank file, and duplicate JSON keys fail policy check.
        (self.root / "config/sdk-archive.json").write_text("{not-json", encoding="utf-8")
        head_bad = self._commit_head()
        errors_bad, _, _ = check_contribution(self.root, base=head_ok, head=head_bad)
        self.assertTrue(any("invalid JSON" in e for e in errors_bad))

        (self.root / "config/sdk-archive.json").write_text("   \n", encoding="utf-8")
        head_blank = self._commit_head()
        errors_blank, _, _ = check_contribution(self.root, base=head_ok, head=head_blank)
        self.assertTrue(any("expected JSON object" in e for e in errors_blank))

        (self.root / "config/sdk-archive.json").write_text(
            '{"com.example:util":["1"],"com.example:util":["2"]}\n',
            encoding="utf-8",
        )
        head_dup = self._commit_head()
        errors_dup, _, _ = check_contribution(self.root, base=head_ok, head=head_dup)
        self.assertTrue(any("duplicate coordinate" in e for e in errors_dup))

        # Deleting archive without --allow-history-rewrite fails.
        (self.root / "config/sdk-archive.json").unlink()
        head_del = self._commit_head()
        errors_del, _, _ = check_contribution(self.root, base=head_ok, head=head_del)
        self.assertTrue(any("deleting SDK" in e for e in errors_del))

    def test_sdk_display_metadata_edit_allowed_and_validated(self):
        (self.root / "data/icons").mkdir(parents=True, exist_ok=True)
        (self.root / "data/icons/sample.svg").write_text(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"/>\n',
            encoding="utf-8",
        )
        base_yaml = (
            "id: sample.sdk\n"
            "name: Sample\n"
            "category: analytics\n"
            "variants:\n"
            "  standard:\n"
            "    sources:\n"
            "      sample:sdk:\n"
            "      - '1.0.0'\n"
            "    allOf:\n"
            "    - class:sample.Sdk\n"
        )
        sdk_path = self.root / "data/sdks/sample.sdk.yaml"
        sdk_path.write_text(base_yaml, encoding="utf-8")
        base = self._commit_head()

        # Community PR adding icon/website/i18n passes without --allow-history-rewrite.
        good_yaml = base_yaml + (
            "icon: icon/sample.svg\n"
            "website: https://sample.example.com\n"
            "i18n:\n"
            "  en:\n"
            "    company: Sample Corp\n"
            "    description: Collects in-app behavioral analytics events.\n"
            "  zh-CN:\n"
            "    company: 示例公司\n"
        )
        sdk_path.write_text(good_yaml, encoding="utf-8")
        head_good = self._commit_head()
        errors, _, _ = check_contribution(self.root, base=base, head=head_good)
        self.assertEqual(errors, [])

        # Missing icon file fails.
        sdk_path.write_text(base_yaml + "icon: icon/missing.svg\n", encoding="utf-8")
        head_missing_icon = self._commit_head()
        errors_icon, _, _ = check_contribution(self.root, base=base, head=head_missing_icon)
        self.assertTrue(any("missing icon" in e for e in errors_icon))

        # Invalid website fails.
        sdk_path.write_text(base_yaml + "website: ftp://sample.example.com\n", encoding="utf-8")
        head_bad_web = self._commit_head()
        errors_web, _, _ = check_contribution(self.root, base=base, head=head_bad_web)
        self.assertTrue(any("invalid website" in e for e in errors_web))

        # Boilerplate description in i18n fails.
        sdk_path.write_text(base_yaml + "i18n:\n  en:\n    description: TBD\n", encoding="utf-8")
        head_boilerplate = self._commit_head()
        errors_bp, _, _ = check_contribution(self.root, base=base, head=head_boilerplate)
        self.assertTrue(any("generic boilerplate" in e for e in errors_bp))

    def test_allow_v2_rule_link_permits_only_v2_rule_id_without_relaxing_history_checks(self):
        # 1. Existing SDK linking v2RuleId fails by default, passes with allow_v2_rule_link=True.
        (self.root / "data/sdks/sample.sdk.yaml").write_text(
            "id: sample.sdk\nname: Sample\ncategory: analytics\nv2RuleId: 1\n"
            "variants:\n  standard:\n    sources:\n      sample:sdk:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.Sdk\n",
            encoding="utf-8",
        )
        head_link = self._commit_head()
        errors_default, _, _ = check_contribution(self.root, base=self.base, head=head_link)
        self.assertTrue(any("modifying v2RuleId" in e for e in errors_default))

        errors_link, notices_link, _ = check_contribution(
            self.root, base=self.base, head=head_link, allow_v2_rule_link=True
        )
        self.assertEqual(errors_link, [])
        self.assertTrue(any("v2RuleId changed" in n for n in notices_link))

        # 2. allow_v2_rule_link MUST NOT permit category or variant mutation.
        (self.root / "data/sdks/sample.sdk.yaml").write_text(
            "id: sample.sdk\nname: Sample\ncategory: advertising\nv2RuleId: 1\n"
            "variants:\n  standard:\n    sources:\n      sample:sdk:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.Mutated\n",
            encoding="utf-8",
        )
        head_mut = self._commit_head()
        errors_mut, _, _ = check_contribution(
            self.root, base=self.base, head=head_mut, allow_v2_rule_link=True
        )
        self.assertTrue(any("modifying category" in e for e in errors_mut))
        self.assertTrue(any("mutated historical allOf" in e for e in errors_mut))

        # 3. New SDK setting v2RuleId fails by default, passes with allow_v2_rule_link=True.
        (self.root / "data/sdks/sample.linked.yaml").write_text(
            "id: sample.linked\nname: Linked\ncategory: analytics\nv2RuleId: 2\n"
            "capabilities:\n- kind: behavior-analytics\n  allOf:\n  - class:sample.Linked\n"
            "variants:\n  standard:\n    sources:\n      sample:linked:\n      - '1.0.0'\n"
            "    allOf:\n    - class:sample.Linked\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/sample.linked.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "sample:linked",
                    "namespace": "sample",
                    "declarations": ["class:sample.Linked"],
                    "versions": {"1.0.0": "c" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head_new = self._commit_head()
        errors_new_default, _, _ = check_contribution(self.root, base=head_mut, head=head_new)
        self.assertTrue(any("must not set v2RuleId" in e for e in errors_new_default))
        errors_new_link, notices_new_link, _ = check_contribution(
            self.root, base=head_mut, head=head_new, allow_v2_rule_link=True
        )
        self.assertEqual(errors_new_link, [])
        self.assertTrue(any("v2RuleId linked (2)" in n for n in notices_new_link))

    def test_allow_head_namespaces_permits_maintainer_same_pr_namespace_approval(self):
        (self.root / "config").mkdir(parents=True, exist_ok=True)
        (self.root / "config/sdk-namespaces.yaml").write_text(
            "cn.vendor.sdk:push:\n"
            "  namespace: cn.vendor.wrapper\n"
            "  implementationRoots:\n"
            "    - cn.vendor.push\n"
            "  includeBundledLibs: true\n",
            encoding="utf-8",
        )
        (self.root / "data/sdks/cn.vendor.sdk.push.yaml").write_text(
            "id: cn.vendor.sdk.push\nname: Vendor Push\ncategory: push\n"
            "capabilities:\n- kind: push-messaging\n  allOf:\n  - class:cn.vendor.push.Api\n"
            "additionalPackages:\n- cn.vendor.push\n"
            "variants:\n  standard:\n    sources:\n      cn.vendor.sdk:push:\n      - '1.0.0'\n"
            "    allOf:\n    - class:cn.vendor.push.Api\n",
            encoding="utf-8",
        )
        (self.root / "evidence/sdks/cn.vendor.sdk.push.json").write_text(
            json.dumps({
                "groups": [{
                    "module": "cn.vendor.sdk:push",
                    "namespace": "cn.vendor.wrapper",
                    "declarations": ["class:cn.vendor.push.Api"],
                    "versions": {"1.0.0": "d" * 64},
                }]
            }) + "\n",
            encoding="utf-8",
        )
        head = self._commit_head()
        # Community/default check MUST reject self-approved namespaces.
        errors_default, _, _ = check_contribution(self.root, base=self.base, head=head)
        self.assertTrue(any("unauthorized additionalPackages" in e for e in errors_default))
        # Maintainer check with allow_head_namespaces=True accepts it.
        errors_maint, notices_maint, _ = check_contribution(
            self.root, base=self.base, head=head, allow_head_namespaces=True
        )
        self.assertEqual(errors_maint, [])
        self.assertTrue(any("sdk-namespaces.yaml" in n for n in notices_maint))


def _git_branch_exists(root, name):
    proc = subprocess.run(
        ["git", "-C", str(root), "show-ref", "--verify", "--quiet", f"refs/heads/{name}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return proc.returncode == 0


if __name__ == "__main__":
    unittest.main()
