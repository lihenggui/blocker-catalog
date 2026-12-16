"""Exercise exact-byte incremental SDK release reuse."""

import hashlib
from zipfile import ZipFile

import yaml
from indexlib.storage import write_json
from sdk_analysis import import_context, ingest
from sdk_delta import reuse_identical
from sdk_rules import read_evidence
from test_sdk_methods import SdkFixture, archive

ANSWER_NO_START = """id: sample.metrics
name: Metrics
category: analytics
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
components:
  sample.sdk.Events: null
"""

ANSWER_WITH_START = """id: sample.metrics
name: Metrics
category: analytics
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
    initialization:
      - route: explicit
        entryPoint: 'method:Lsample/sdk/Api;->init(I)V'
components:
  sample.sdk.Events: null
"""


class SdkDeltaTest(SdkFixture):
    def setUp(self):
        super().setUp()
        self.write_rule(1, ["sample.sdk"])
        component = self.root / "data/components/sample/sdk/Events.yaml"
        component.parent.mkdir(parents=True)
        component.write_text(
            "recommendToBlock: false\ncontributor: blocker-component-index\n"
            "i18n: {en: {description: Original}}\n"
        )
        self.source = self.root / "data/sdks/sample.metrics.yaml"
        self.proof = self.root / "evidence/sdks/sample.metrics.json"
        self.aar_dir = self.root / ".local/aar"
        self.aar_dir.mkdir(parents=True)

    def write_aar(self, name, data=None):
        path = self.aar_dir / name
        raw = self.aar if data is None else data
        path.write_bytes(raw)
        return path, hashlib.sha256(raw).hexdigest()

    def record_crawl(self, versions, coordinate="sample:metrics"):
        write_json(self.store.evidence_path(coordinate), {
            "coordinate": coordinate,
            "repository": "https://repo1.maven.org/maven2",
            "versions": versions,
            "components": [{"name": "sample.sdk.Events", "type": "service"}],
        })

    def import_initial(self, answer=ANSWER_NO_START, versions=("1",)):
        files = {f"sample:metrics@{v}": self.write_aar(f"metrics-{v}.aar")[0] for v in versions}
        ingest(self.root, answer, files)

    def snapshot(self):
        return self.source.read_text(encoding="utf-8"), self.proof.read_text(encoding="utf-8")

    def run_reuse(self, items, owner="sample.metrics", catalog=None):
        files = {ref: path for ref, (path, _) in items.items()}
        digests = {ref: sha for ref, (_, sha) in items.items()}
        cat = import_context(self.root) if catalog is None else catalog
        return reuse_identical(self.store, owner, files, digests, cat), cat

    def assert_no_reuse(self, items, owner="sample.metrics"):
        before = self.snapshot()
        reused, _ = self.run_reuse(items, owner=owner)
        self.assertEqual(reused, set())
        self.assertEqual(self.snapshot(), before)

    def test_reuse_with_startup_and_multiple_new_versions(self):
        self.import_initial(answer=ANSWER_WITH_START)
        self.record_crawl({
            v: {"sha256": self.digest, "dependencies": ["sample:core"]} for v in ("1", "2", "3")
        })
        reused, catalog = self.run_reuse({
            "sample:metrics@2": self.write_aar("metrics-2.aar"),
            "sample:metrics@3": self.write_aar("metrics-3.aar"),
        })
        self.assertEqual(reused, {"sample:metrics@2", "sample:metrics@3"})
        module = yaml.safe_load(self.source.read_text(encoding="utf-8"))
        variant = module["variants"]["default"]
        self.assertEqual(variant["sources"], {"sample:metrics": ["1", "2", "3"]})
        self.assertEqual(variant["initialization"][0]["entryPoint"], "method:Lsample/sdk/Api;->init(I)V")
        evidence = read_evidence(self.proof)
        self.assertEqual(evidence["sample:metrics@2"], evidence["sample:metrics@1"])
        self.assertEqual(evidence["sample:metrics@3"], evidence["sample:metrics@1"])
        self.assertIn("sample.metrics", catalog[1])

    def test_same_byte_no_start_case(self):
        self.import_initial(answer=ANSWER_NO_START)
        self.record_crawl({v: {"sha256": self.digest, "dependencies": []} for v in ("1", "2")})
        reused, _ = self.run_reuse({"sample:metrics@2": self.write_aar("metrics-2.aar")})
        self.assertEqual(reused, {"sample:metrics@2"})
        module = yaml.safe_load(self.source.read_text(encoding="utf-8"))
        self.assertEqual(module["variants"]["default"]["sources"], {"sample:metrics": ["1", "2"]})
        self.assertNotIn("initialization", module["variants"]["default"])

    def test_changed_bytes_and_digest_mismatch(self):
        self.import_initial()
        with ZipFile(self.aar_dir / "metrics-1.aar") as zf:
            manifest = zf.read("AndroidManifest.xml")
        changed = archive({"AndroidManifest.xml": manifest, "classes.jar": self.jar, "extra.txt": b"diff"})
        p2, d2 = self.write_aar("metrics-2.aar", changed)
        self.assertNotEqual(d2, self.digest)
        manifest_sha = hashlib.sha256(manifest).hexdigest()
        self.record_crawl({v: {"sha256": manifest_sha, "dependencies": []} for v in ("1", "2")})

        # Actual new digest does not match historical full AAR SHA.
        self.assert_no_reuse({"sample:metrics@2": (p2, d2)})
        # File changed after digesting fails clearly via require.
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.run_reuse({"sample:metrics@2": (p2, self.digest)})
        # Inconsistent digest key set fails clearly via require.
        with self.assertRaises(ValueError):
            reuse_identical(self.store, "sample.metrics", {"sample:metrics@2": p2}, {}, import_context(self.root))
        self.assertEqual(self.snapshot(), before)

    def test_missing_info_returns_empty_without_changes(self):
        self.import_initial()
        item = {"sample:metrics@2": self.write_aar("metrics-2.aar")}
        # No crawl evidence.
        self.assert_no_reuse(item)
        # Missing owner.
        self.record_crawl({v: {"sha256": self.digest, "dependencies": []} for v in ("1", "2")})
        self.assert_no_reuse(item, owner=None)
        # Missing dependencies on pending version.
        self.record_crawl({"1": {"sha256": self.digest, "dependencies": []}, "2": {"sha256": self.digest}})
        self.assert_no_reuse(item)
        # Missing historical version in crawl evidence.
        self.record_crawl({"2": {"sha256": self.digest, "dependencies": []}})
        self.assert_no_reuse(item)

    def test_changed_dependencies_not_reused(self):
        self.import_initial()
        self.record_crawl({
            "1": {"sha256": self.digest, "dependencies": []},
            "2": {"sha256": self.digest, "dependencies": ["sample:core"]},
        })
        self.assert_no_reuse({"sample:metrics@2": self.write_aar("metrics-2.aar")})

    def test_cross_coordinate_not_reused(self):
        self.import_initial()
        self.record_crawl({"1": {"sha256": self.digest, "dependencies": []}}, "sample:metrics")
        self.record_crawl({"1": {"sha256": self.digest, "dependencies": []}}, "sample:other")
        self.assert_no_reuse({"sample:other@1": self.write_aar("other-1.aar")})

    def test_ambiguous_prior_variants_not_reused(self):
        ambiguous = """id: sample.metrics
name: Metrics
category: analytics
variants:
  v1:
    sources: {sample:metrics: ['1']}
    allOf: ['class:sample.sdk.MetricsCore']
  v2:
    sources: {sample:metrics: ['2']}
    allOf: ['class:sample.sdk.Api']
components:
  sample.sdk.Events: null
"""
        self.import_initial(answer=ambiguous, versions=("1", "2"))
        self.record_crawl({v: {"sha256": self.digest, "dependencies": []} for v in ("1", "2", "3")})
        self.assert_no_reuse({"sample:metrics@3": self.write_aar("metrics-3.aar")})

    def test_immutable_release_conflict_returns_empty(self):
        self.import_initial()
        self.record_crawl({v: {"sha256": self.digest, "dependencies": []} for v in ("1", "2")})
        changed = archive({"AndroidManifest.xml": b"<manifest package='sample.sdk'/>", "classes.jar": self.jar})
        self.assert_no_reuse({
            "sample:metrics@1": self.write_aar("metrics-1-bad.aar", changed),
            "sample:metrics@2": self.write_aar("metrics-2.aar"),
        })

    def test_identity_classes_exception_is_not_auto_reused_for_new_releases(self):
        from test_sdk_capability_import import compile_classes

        compiled = compile_classes({
            "other/pkg/PublicApi.java": (
                "package other.pkg;"
                "public class PublicApi { public static void run() { System.getProperty(\"x\"); } }"
            ),
        })
        aar = archive({
            "AndroidManifest.xml": '<manifest package="sample.sdk" xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>',
            "classes.jar": archive(compiled),
        })
        p1, d1 = self.write_aar("exc-1.aar", aar)
        p2, d2 = self.write_aar("exc-2.aar", aar)
        ans = """id: sample.metrics
name: Metrics
category: analytics
variants:
  default:
    allOf: ['class:other.pkg.PublicApi']
"""
        ingest(self.root, ans, {"sample:metrics@1": p1}, reviewed_identity_classes=("other.pkg.PublicApi",))
        self.record_crawl({v: {"sha256": d1, "dependencies": []} for v in ("1", "2")})
        self.assert_no_reuse({"sample:metrics@2": (p2, d2)})
