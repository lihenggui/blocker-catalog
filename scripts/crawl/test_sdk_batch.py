"""Exercise incremental SDK analysis with local archives and a fake Maven repository."""

import hashlib
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch
from zipfile import ZipFile

import yaml
from indexlib.storage import write_json
from sdk_batch import batch, pending
from test_sdk_methods import SdkFixture, archive
from test_support import FixtureClient, response

ANSWER = """id: sample.metrics
name: Metrics
category: analytics
variants:
  default:
    allOf: ['class:sample.sdk.MetricsCore']
components:
  sample.sdk.Events: null
"""


class SdkBatchTest(SdkFixture):
    def setUp(self):
        super().setUp()
        self.write_rule(1, ["sample.sdk"])
        self.work = self.root / ".local"
        self.client = FixtureClient(handler=lambda url, **kw: response(self.aar))
        self.component = self.root / "data/components/sample/sdk/Events.yaml"
        self.component.parent.mkdir(parents=True)
        self.component.write_text("recommendToBlock: false\ncontributor: blocker-component-index\n"
                                  "i18n: {en: {description: Original}}\n")
        self.source = self.root / "data/sdks/sample.metrics.yaml"
        self.proof = self.root / "evidence/sdks/sample.metrics.json"
        self.record()

    def record(self, coordinate="sample:metrics", versions=("1",), *, kind="service",
               name="sample.sdk.Events", digest=None, repository="https://repo1.maven.org/maven2"):
        write_json(self.store.evidence_path(coordinate), {
            "coordinate": coordinate, "repository": repository,
            "versions": {v: {"sha256": digest or self.digest, "dependencies": []} for v in versions},
            "components": [{"name": name, "type": kind}] if kind else [],
        })

    def execute(self, mode, selectors=(), **kwargs):
        self.messages = io.StringIO()
        with redirect_stdout(self.messages), redirect_stderr(self.messages):
            return batch(self.store, self.work, mode, selectors, client=self.client, **kwargs)

    def test_group_versions_and_rank_known_components_before_related_libraries(self):
        self.record("aaa:shared", kind="provider")
        self.record("sample:base", kind=None)
        self.record("zzz:other", kind=None)
        self.component.with_name("Auto.yaml").write_bytes(self.component.read_bytes())
        self.record("zzz:provider", ("1", "2", "<unknown>"), name="sample.sdk.Auto", kind="provider")
        self.record("abc:unrelated", kind=None)
        self.assertEqual(self.execute("list", include_all=True), 0)
        lines = self.messages.getvalue().splitlines()
        self.assertIn("Skipping unsupported release", self.messages.getvalue())
        self.assertEqual([line for line in lines if not line.startswith("Skipping")], [
            "zzz:provider@1 zzz:provider@2", "aaa:shared@1", "sample:metrics@1",
            "sample:base@1", "zzz:other@1", "abc:unrelated@1",
        ])
        self.assertEqual(self.client.calls, [])
        self.assertFalse(self.work.exists())
        with redirect_stderr(io.StringIO()):
            self.assertEqual(len(list(pending(self.store, ()))), 3)
        with self.assertRaisesRegex(ValueError, "unknown versions"):
            list(pending(self.store, ["sample:metrics@3"]))

    def test_resume_saved_response_and_import_only_new_versions(self):
        before = self.component.read_bytes()
        self.record(versions=("1", "2"))
        self.assertEqual(self.execute("prepare"), 0)
        request, = self.work.rglob("brief.txt")
        self.assertIn('"catalogComponents": [', request.read_text())
        self.assertEqual(self.execute("prepare"), 0)
        request.with_name("response.yaml").write_text(ANSWER)
        self.assertEqual(self.execute("apply"), 0, self.messages.getvalue())
        self.assertEqual(set(json.loads(self.proof.read_text())), {"sample:metrics@1", "sample:metrics@2"})
        self.assertEqual(self.execute("run", agent=["must-not-run"]), 0)
        self.assertEqual(len(self.client.calls), 2)
        self.record(versions=("1", "2", "3"))
        agent = [sys.executable, "-c", "import sys; assert 'sample:metrics@3' in sys.stdin.read(); print(sys.argv[1])",
                 ANSWER.replace("null", "{recommendToBlock: true, i18n: {en: {description: Changed}}}")]
        self.assertEqual(self.execute("run", agent=agent), 0, self.messages.getvalue())
        self.assertEqual(len(self.client.calls), 3)
        self.assertEqual(self.component.read_bytes(), before)
        module = yaml.safe_load(self.source.read_text())
        self.assertEqual(module["components"], {"sample.sdk.Events": None})
        self.assertEqual(len(module["variants"]["default"]["sources"]), 3)

    def test_failing_module_does_not_block_others_or_repeat_without_a_retry(self):
        self.record("other:invalid", digest="a" * 64)
        self.assertEqual(self.execute("prepare"), 1)
        self.assertIn("does not match", self.messages.getvalue())
        self.assertEqual(len(list(self.work.rglob("brief.txt"))), 1)
        self.assertEqual(self.execute("prepare"), 0)
        self.assertEqual(len(self.client.calls), 2)
        self.assertEqual(self.execute("prepare", ["other:invalid"]), 1)
        self.assertEqual(len(self.client.calls), 3)
        self.assertFalse(list(self.work.rglob("*.part")))

    def test_manifest_only_crawl_hash_is_never_used_as_the_full_digest(self):
        with ZipFile(io.BytesIO(self.aar)) as source:
            manifest = source.read("AndroidManifest.xml")
        self.record(digest=hashlib.sha256(manifest).hexdigest())
        self.assertEqual(self.execute("prepare"), 0)
        request, = self.work.rglob("brief.txt")
        self.assertIn(self.digest, request.read_text())
        request.with_name("response.yaml").write_text(ANSWER)
        cached, = self.work.rglob("*.aar")
        cached.write_bytes(archive({"AndroidManifest.xml": manifest, "classes.jar": self.jar, "changed": "1"}))
        self.assertEqual(self.execute("apply"), 1)
        self.assertIn("inputs changed", self.messages.getvalue())
        self.assertFalse(self.source.exists())
        self.assertFalse(self.proof.exists())

    def test_changing_input_during_analysis_prevents_import(self):
        def change(*args, **kwargs):
            cached, = self.work.rglob("*.aar")
            cached.write_bytes(self.aar + b"changed")
            return ANSWER
        with patch("sdk_batch.ask_agent", side_effect=change):
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
        self.assertIn("AAR changed", self.messages.getvalue())
        self.assertFalse(self.source.exists())

    def test_wrong_module_id_cannot_replace_an_existing_rule(self):
        with patch("sdk_batch.ask_agent", return_value=ANSWER):
            self.assertEqual(self.execute("run", agent=["fake"]), 0)
            before = self.source.read_bytes(), self.proof.read_bytes()
            self.record("other:library")
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
            self.assertIn("unrelated SDK", self.messages.getvalue())
        self.record(versions=("1", "2"))
        with patch("sdk_batch.ask_agent", return_value=ANSWER.replace("id: sample.metrics", "id: another")):
            self.assertEqual(self.execute("run", ["sample:metrics"], agent=["fake"]), 1)
            self.assertIn("Expected SDK ID", self.messages.getvalue())
        self.assertEqual((self.source.read_bytes(), self.proof.read_bytes()), before)

    def test_invalid_model_output_can_be_corrected_offline(self):
        self.record("vendor:artifact", repository="https://vendor.example/")
        self.assertEqual(self.execute("prepare", ["vendor:artifact"]), 1)
        self.assertEqual(self.client.calls, [])
        with patch("sdk_batch.ask_agent", return_value="id: invalid"):
            self.assertEqual(self.execute("run", ["sample:metrics"], agent=["fake"]), 1)
        self.assertFalse(self.proof.exists())
        result, = self.work.rglob("response.yaml")
        result.write_text(ANSWER)
        self.assertEqual(self.execute("apply", ["sample:metrics"]), 0)
        self.assertTrue(self.source.exists())
        self.assertFalse(result.with_name("error.txt").exists())

    def test_explicit_retry_replaces_a_failed_response_and_reuses_the_archive(self):
        with patch("sdk_batch.ask_agent", side_effect=["", ANSWER]) as agent:
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
            self.assertEqual(self.execute("run", agent=["fake"]), 0)
            self.assertEqual(agent.call_count, 1)
            self.assertEqual(self.execute("run", ["sample:metrics"], agent=["fake"]), 0)
            self.assertEqual(agent.call_count, 2)
        self.assertEqual(len(self.client.calls), 1)
        self.assertTrue(self.source.exists())

    def test_one_failed_import_does_not_undo_other_jobs_or_mark_itself_complete(self):
        self.record("zzz:other")
        with patch("sdk_batch.ask_agent", side_effect=[ANSWER, ANSWER.replace("id: sample.metrics", "id: other")]):
            self.assertEqual(self.execute("run", agent=["fake"]), 1)
        self.assertIn("Multiple SDK owners", self.messages.getvalue())
        self.assertTrue(self.source.exists())
        self.assertFalse(self.source.with_name("other.yaml").exists())
        self.assertEqual([job[0] for job in pending(self.store, ())], ["zzz:other"])
