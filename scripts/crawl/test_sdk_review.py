"""Fixture-only tests for resumable capability review over existing SDK entries."""

import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import BytesIO
from pathlib import Path
from unittest.mock import patch
from zipfile import ZipFile

import yaml

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import indexlib.sdk as indexlib_sdk
from indexlib.sdk import PinnedAar
from indexlib.storage import write_json
import sdk_batch
import sdk_capabilities
import sdk_review
from rulelib import trim_trackers
from sdk_capabilities import aar_digest, read_aar, stage_local_aar
from sdk_review import aar_relpath, discover_sdks, job_dir, main, prompt_instructions, review, stage_archives
from sdk_rules import read_evidence
from test_support import FixtureClient, FixtureTest, response


def archive(entries):
    buf = BytesIO()
    with ZipFile(buf, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def make_aar(package, class_entries, components=()):
    comp_xml = "".join(f'<{kind} android:name="{name}"/>' for kind, name in components)
    manifest = (f'<manifest package="{package}" xmlns:android="http://schemas.android.com/apk/res/android">'
                f"<application>{comp_xml}</application></manifest>")
    return archive({"AndroidManifest.xml": manifest, "classes.jar": archive(class_entries)})


VALID_ANSWER = """capabilities:
  - kind: behavior-analytics
    allOf:
      - "class:sample.tracker.Tracker"
    paths:
      - - "Lsample/tracker/Tracker;->track(Ljava/lang/String;)V"
        - "Lsample/tracker/Transport;->send(Ljava/lang/String;)V"
"""


class SdkReviewTest(FixtureTest):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "Tracker.java").write_text("""package sample.tracker;
                public class Tracker {
                    public static void track(String event) { Transport.send(event); }
                }
                class Transport {
                    static void send(String event) {}
                }
            """)
            (root / "Util.java").write_text("""package sample.util;
                public class Util {
                    public static int add(int a, int b) { return a + b; }
                }
            """)
            subprocess.run(
                ["javac", "-proc:none", "-d", folder, str(root / "Tracker.java"), str(root / "Util.java")],
                check=True,
            )
            tracker_classes = {
                f"sample/tracker/{n}.class": (root / f"sample/tracker/{n}.class").read_bytes()
                for n in ("Tracker", "Transport")
            }
            util_classes = {"sample/util/Util.class": (root / "sample/util/Util.class").read_bytes()}
        cls.tracker_aar = make_aar("sample.tracker", tracker_classes)
        cls.tracker_sha = hashlib.sha256(cls.tracker_aar).hexdigest()
        cls.util_aar = make_aar("sample.util", util_classes)
        cls.util_sha = hashlib.sha256(cls.util_aar).hexdigest()

    def setUp(self):
        super().setUp()
        self.assertEqual(Path(sdk_review.__file__).resolve(), _HERE / "sdk_review.py")
        self.write_rule(1, ["sample.tracker"])
        self.work = self.root / ".local/sdk-review"
        self.messages = io.StringIO()

    def add_sdk(self, sdk_id, *, name="Sample SDK", category="utilities", groups=None, components=None, shared_components=None):
        if groups is None:
            groups = [{
                "module": "sample:tracker",
                "namespace": "sample.tracker",
                "declarations": ["class:sample.tracker.Tracker"],
                "versions": {"1.0": self.tracker_sha},
            }]
        variants = {}
        for idx, g in enumerate(groups):
            key = "default" if len(groups) == 1 else f"v{idx + 1}"
            variants[key] = {
                "sources": {g["module"]: sorted(g["versions"])},
                "allOf": list(g["declarations"]),
            }
        doc = {
            "id": sdk_id,
            "name": name,
            "category": category,
            "variants": variants,
        }
        if components:
            doc["components"] = components
        if shared_components:
            doc["sharedComponents"] = shared_components
        src = self.root / "data/sdks" / f"{sdk_id}.yaml"
        ev = self.root / "evidence/sdks" / f"{sdk_id}.json"
        src.parent.mkdir(parents=True, exist_ok=True)
        ev.parent.mkdir(parents=True, exist_ok=True)
        src.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
        ev.write_text(json.dumps({"groups": groups}, indent=2) + "\n", encoding="utf-8")
        return src, ev

    def write_exodus(self, trackers, ignored=None):
        exodus_dir = self.root / "upstream/exodus"
        exodus_dir.mkdir(parents=True, exist_ok=True)
        entries = {str(tid): {"code_signature": sig} for tid, sig in trackers.items()}
        (exodus_dir / "trackers.json").write_text(
            json.dumps(trim_trackers({"trackers": entries}), indent=2) + "\n", encoding="utf-8"
        )
        if ignored is not None:
            (exodus_dir / "ignore.yaml").write_text(yaml.safe_dump(ignored, sort_keys=False), encoding="utf-8")

    def add_crawl_state(self, coordinate, *, repository="https://repo1.maven.org/maven2", versions=None):
        write_json(self.store.evidence_path(coordinate), {
            "coordinate": coordinate,
            "repository": repository,
            "versions": versions or {"1.0": {"sha256": self.tracker_sha, "dependencies": []}},
            "components": [],
        })

    def run_review(self, mode, selectors=(), **kwargs):
        self.messages = io.StringIO()
        with redirect_stdout(self.messages), redirect_stderr(self.messages):
            return review(self.store, self.work, mode, selectors, **kwargs)

    def test_ordering_uses_independent_generic_clues_dependencies_and_stable_id_tie_break(self):
        # 4 direct clues: name, category, coordinate, declaration
        self.add_sdk("z.rich", name="Event Analytics", category="analytics", groups=[{
            "module": "org.example:analytics-core", "namespace": "sample.tracker",
            "declarations": ["class:sample.tracker.Tracker"], "versions": {"1.0": self.tracker_sha},
        }])
        # 2 clues: component + dependency on clue-bearing catalog SDK
        self.add_sdk("b.mid", name="Core", category="utilities", groups=[{
            "module": "org.example:core-lib", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"],
            "components": ["component:service:sample.util.AdService"],
            "versions": {"1.0": self.util_sha},
        }])
        self.add_crawl_state("org.example:core-lib", versions={
            "1.0": {"sha256": self.util_sha, "dependencies": ["org.example:analytics-core"]},
        })
        # 1 clue: dependency token clue from store
        self.add_sdk("a.dep", name="Helper", category="utilities", groups=[{
            "module": "org.example:helper", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"], "versions": {"1.0": self.util_sha},
        }])
        self.add_crawl_state("org.example:helper", versions={
            "1.0": {"sha256": self.util_sha, "dependencies": ["org.other:attribution-sdk"]},
        })
        # 0 clues: still included, ordered by sdk_id tie-break
        self.add_sdk("c.plain", name="Math", category="utilities", groups=[{
            "module": "org.example:math", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"], "versions": {"1.0": self.util_sha},
        }])
        self.add_sdk("a.plain", name="Strings", category="utilities", groups=[{
            "module": "org.example:strings", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"], "versions": {"1.0": self.util_sha},
        }])

        entries = discover_sdks(self.store)
        self.assertEqual([e.sdk_id for e in entries], ["z.rich", "b.mid", "a.dep", "a.plain", "c.plain"])
        self.assertEqual(entries[0].clues, frozenset({"name", "category", "coordinate", "declaration"}))
        self.assertEqual(entries[1].clues, frozenset({"component", "dependency"}))
        self.assertEqual(entries[2].clues, frozenset({"dependency"}))
        self.assertEqual(entries[3].clues, frozenset())

        client = FixtureClient(handler=lambda url, **kw: (_ for _ in ()).throw(AssertionError("no HTTP on list")))
        self.assertEqual(self.run_review("list", client=client), 0)
        lines = [line.split("\t")[0] for line in self.messages.getvalue().splitlines() if "\t" in line]
        self.assertEqual(lines, ["z.rich", "b.mid", "a.dep", "a.plain", "c.plain"])
        self.assertFalse(self.work.exists())

        # Catalog mismatch must surface immediately rather than skipping silently.
        (self.root / "evidence/sdks/c.plain.json").unlink()
        with self.assertRaisesRegex(ValueError, "catalog mismatch"):
            discover_sdks(self.store)

    def test_prepare_apply_pins_full_digest_multi_coordinate_and_cleans_up_downloads(self):
        src, ev = self.add_sdk("sample.multi", name="Sample Tracker", category="analytics", groups=[
            {
                "module": "sample:tracker", "namespace": "sample.tracker",
                "declarations": ["class:sample.tracker.Tracker"], "versions": {"1.0": self.tracker_sha},
            },
            {
                "module": "sample:extra", "namespace": "sample.util",
                "declarations": ["class:sample.util.Util"], "versions": {"2.0": self.util_sha},
            },
        ])

        def handler(url, **kw):
            if url == "https://repo1.maven.org/maven2/sample/tracker/1.0/tracker-1.0.aar":
                return response(self.tracker_aar)
            if url == "https://repo1.maven.org/maven2/sample/extra/2.0/extra-2.0.aar":
                return response(b"", status=404)
            if url == "https://dl.google.com/android/maven2/sample/extra/2.0/extra-2.0.aar":
                return response(self.util_aar)
            raise AssertionError(f"Unexpected URL: {url}")

        client = FixtureClient(handler=handler)
        self.assertEqual(self.run_review("prepare", client=client), 0, self.messages.getvalue())
        # Downloads are cleaned up via TemporaryDirectory; no AAR residue left in work/aar.
        self.assertFalse((self.work / "aar").exists())
        brief, = list(self.work.rglob("brief.txt"))
        brief_text = brief.read_text(encoding="utf-8")
        self.assertIn("only the `capabilities` key", brief_text)
        self.assertIn("## Capabilities", brief_text)
        self.assertIn("`ad-mediation`", brief_text)
        self.assertIn("`capabilities: []`", brief_text)
        self.assertIn("Do not add `additionalPackages`", brief_text)
        self.assertIn('"implementations":', brief_text)
        self.assertIn("Lsample/tracker/Tracker;->track(Ljava/lang/String;)V", brief_text)

        brief.with_name("response.yaml").write_text(VALID_ANSWER, encoding="utf-8")
        self.assertEqual(self.run_review("apply", client=client), 0, self.messages.getvalue())
        self.assertFalse((self.work / "aar").exists())

        updated_doc = yaml.safe_load(src.read_text(encoding="utf-8"))
        self.assertEqual(updated_doc["capabilities"], [
            {"kind": "behavior-analytics", "allOf": ["class:sample.tracker.Tracker"]},
        ])
        records = read_evidence(ev)
        self.assertIn("behavior", records["sample:tracker@1.0"])
        self.assertEqual(records["sample:extra@2.0"]["behavior"]["classes"], {"sample.tracker.Tracker": None})

        # Subsequent run sees done and invokes neither HTTP nor agent.
        calls_before = len(client.calls)
        with patch("sdk_analysis.ask_agent", side_effect=AssertionError("must not call agent")):
            self.assertEqual(self.run_review("run", agent=["fake"], client=client), 0)
        self.assertEqual(len(client.calls), calls_before)

    def test_offline_replays_existing_local_aars_intact_and_rejects_untrusted_or_tampered(self):
        self.add_sdk("sample.local", name="Local", category="utilities", groups=[{
            "module": "vendor:custom", "namespace": "sample.tracker",
            "declarations": ["class:sample.tracker.Tracker"], "versions": {"1.0": self.tracker_sha},
        }])
        self.add_crawl_state("vendor:custom", repository="https://untrusted.example/maven")

        # Untrusted repository must be rejected without making HTTP requests.
        client = FixtureClient(handler=lambda url, **kw: (_ for _ in ()).throw(AssertionError("no HTTP")))
        self.assertEqual(self.run_review("prepare", client=client), 1)
        self.assertIn("supply a local AAR", self.messages.getvalue())

        # Offline without local AAR fails cleanly and is retriable once supplied.
        self.assertEqual(self.run_review("prepare", offline=True), 1)
        self.assertIn("missing local AAR", self.messages.getvalue())

        local_aar = self.work / aar_relpath("vendor:custom@1.0")
        local_aar.parent.mkdir(parents=True, exist_ok=True)
        # Tampered AAR fails full-digest check.
        local_aar.write_bytes(self.tracker_aar + b"tampered")
        self.assertEqual(self.run_review("prepare", offline=True), 1)
        self.assertIn("does not match evidence", self.messages.getvalue())

        # Valid local AAR replays offline, applies empty capabilities, and stays intact.
        local_aar.write_bytes(self.tracker_aar)
        user_dir = self.work / "aar/keep-me"
        user_dir.mkdir(parents=True, exist_ok=True)
        (user_dir / "note.txt").write_text("user-file", encoding="utf-8")

        self.assertEqual(self.run_review("prepare", offline=True), 0, self.messages.getvalue())
        brief, = list(self.work.rglob("brief.txt"))
        brief.with_name("response.yaml").write_text("capabilities: []\n", encoding="utf-8")
        self.assertEqual(self.run_review("apply", offline=True), 0, self.messages.getvalue())
        self.assertEqual(local_aar.read_bytes(), self.tracker_aar)
        self.assertEqual((user_dir / "note.txt").read_text(encoding="utf-8"), "user-file")

    def test_content_addressed_jobs_preserve_old_responses_on_catalog_or_prompt_change(self):
        src, ev = self.add_sdk("sample.evo", name="Evo", category="analytics")
        client = FixtureClient(handler=lambda url, **kw: response(self.tracker_aar))
        self.assertEqual(self.run_review("prepare", client=client), 0)
        brief1, = list(self.work.rglob("brief.txt"))
        resp1 = brief1.with_name("response.yaml")
        resp1.write_text(VALID_ANSWER, encoding="utf-8")
        self.assertEqual(self.run_review("apply", client=client), 0)

        # Updating SDK catalog input (adding release 2.0) moves to a new content-addressed directory
        # while leaving old brief.txt and response.yaml untouched.
        self.add_sdk("sample.evo", name="Evo", category="analytics", groups=[{
            "module": "sample:tracker", "namespace": "sample.tracker",
            "declarations": ["class:sample.tracker.Tracker"],
            "versions": {"1.0": self.tracker_sha, "2.0": self.tracker_sha},
        }])
        self.assertEqual(self.run_review("prepare", client=client), 0)
        briefs = set(self.work.rglob("brief.txt"))
        self.assertEqual(len(briefs), 2)
        self.assertEqual(resp1.read_text(encoding="utf-8"), VALID_ANSWER)
        self.assertNotIn(brief1, briefs - {brief1})

        # Prompt change also creates a new content-addressed directory without deleting old responses.
        with patch.object(sdk_review, "CAPABILITY_INSTRUCTIONS", sdk_review.CAPABILITY_INSTRUCTIONS + "\n# v2\n"):
            self.assertEqual(self.run_review("prepare", client=client), 0)
        self.assertEqual(len(list(self.work.rglob("brief.txt"))), 3)
        self.assertEqual(resp1.read_text(encoding="utf-8"), VALID_ANSWER)

    def test_validation_delegates_to_ingest_capabilities_and_retries_preserve_responses_and_surface_errors(self):
        src, ev = self.add_sdk("sample.retry", name="Retry", category="analytics")
        self.add_sdk("sample.other", name="Other", category="utilities", groups=[{
            "module": "sample:util", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"], "versions": {"1.0": self.util_sha},
        }])
        before_yaml, before_ev = src.read_bytes(), ev.read_bytes()
        client = FixtureClient(handler=lambda url, **kw: response(
            self.tracker_aar if "tracker" in url else self.util_aar
        ))

        bad_extra_key = "id: sample.retry\ncapabilities: []\n"
        bad_unverified_path = (
            "capabilities:\n"
            "  - kind: behavior-analytics\n"
            "    allOf: ['class:sample.tracker.Tracker']\n"
            "    paths:\n"
            "      - ['Lsample/tracker/Tracker;->track(Ljava/lang/String;)V', 'Lsample/tracker/Transport;->fake()V']\n"
        )
        # Attempt 1: extra top-level key rejected; Attempt 2: unverified bytecode path rejected by ingest_capabilities;
        # Attempt 3: valid response succeeds. Meanwhile sample.other succeeds cleanly with capabilities: [].
        with patch("sdk_analysis.ask_agent", side_effect=[bad_extra_key, "capabilities: []\n"]):
            self.assertEqual(self.run_review("run", agent=["fake"], client=client), 1)
        self.assertEqual((src.read_bytes(), ev.read_bytes()), (before_yaml, before_ev))

        # Running prepare on an SDK with an unresolved response error must surface it, never skip silently.
        self.assertEqual(self.run_review("prepare", client=client), 1)
        self.assertIn("unresolved error", self.messages.getvalue())

        # Attempt 2 via run retries failed sample.retry, archives attempt 1 to response.1.yaml, fails bytecode check.
        with patch("sdk_analysis.ask_agent", return_value=bad_unverified_path):
            self.assertEqual(self.run_review("run", agent=["fake"], client=client), 1)
        self.assertIn("no supplied capability path verified in bytecode", self.messages.getvalue())

        # Attempt 3 via run archives attempt 2 to response.2.yaml and applies valid answer.
        with patch("sdk_analysis.ask_agent", return_value=VALID_ANSWER):
            self.assertEqual(self.run_review("run", agent=["fake"], client=client), 0, self.messages.getvalue())

        entry = discover_sdks(self.store, ["sample.retry"])[0]
        folder = job_dir(self.work, entry, hashlib.sha256(prompt_instructions().encode()).hexdigest())
        self.assertEqual((folder / "response.1.yaml").read_text(encoding="utf-8"), bad_extra_key)
        self.assertEqual((folder / "response.2.yaml").read_text(encoding="utf-8"), bad_unverified_path)
        self.assertEqual((folder / "response.yaml").read_text(encoding="utf-8"), VALID_ANSWER)
        self.assertFalse((folder / "error.txt").exists())

    def test_manual_fix_apply_surfaces_unrelated_prepare_errors_and_stale_after_withdraw(self):
        src, ev = self.add_sdk("sample.fix", name="Fix", category="analytics")
        self.add_sdk("sample.broken", name="Broken", category="utilities", groups=[{
            "module": "sample:missing", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"], "versions": {"1.0": self.util_sha},
        }])
        orig_yaml, orig_ev = src.read_bytes(), ev.read_bytes()
        local_aar = self.work / aar_relpath("sample:tracker@1.0")
        local_aar.parent.mkdir(parents=True, exist_ok=True)
        local_aar.write_bytes(self.tracker_aar)

        # Offline prepare succeeds for sample.fix and fails for sample.broken (missing local AAR).
        self.assertEqual(self.run_review("prepare", offline=True), 1)
        brief, = list(self.work.rglob("brief.txt"))
        resp = brief.with_name("response.yaml")
        resp.write_text("capabilities: [{kind: bogus, allOf: ['class:sample.tracker.Tracker'], paths: []}]\n", encoding="utf-8")

        # Targeted apply fails on invalid capability kind, then succeeds after manual fix.
        self.assertEqual(self.run_review("apply", ["sample.fix"], offline=True), 1)
        resp.write_text(VALID_ANSWER, encoding="utf-8")
        # Unselected apply applies sample.fix AND still surfaces sample.broken's unresolved error.
        self.assertEqual(self.run_review("apply", offline=True), 1)
        self.assertIn("sample.broken: unresolved error", self.messages.getvalue())
        self.assertIn("capabilities:", src.read_text(encoding="utf-8"))

        # Withdrawing a capability after application marks the job stale: apply must error and
        # never auto-reinstate the old response, including on retries after error.txt is created.
        src.write_bytes(orig_yaml)
        ev.write_bytes(orig_ev)
        self.assertEqual(self.run_review("list", ["sample.fix"], offline=True), 0)
        self.assertIn("sample.fix\t1\t3\tstale", self.messages.getvalue())
        self.assertEqual(self.run_review("apply", ["sample.fix"], offline=True), 1)
        self.assertIn("stale applied response", self.messages.getvalue())
        self.assertTrue(brief.with_name("error.txt").is_file())
        self.assertEqual(self.run_review("list", ["sample.fix"], offline=True), 0)
        self.assertIn("sample.fix\t1\t3\tstale", self.messages.getvalue())
        self.assertEqual(self.run_review("apply", ["sample.fix"], offline=True), 1)
        self.assertIn("stale applied response", self.messages.getvalue())
        self.assertNotIn("capabilities:", src.read_text(encoding="utf-8"))
        self.assertEqual(resp.read_text(encoding="utf-8"), VALID_ANSWER)

        # Preparing a stale job retains the old response in response.1.yaml and yields a fresh
        # prepared job without silently pairing the old response with the rewritten brief.
        self.assertEqual(self.run_review("prepare", ["sample.fix"], offline=True), 0, self.messages.getvalue())
        self.assertFalse(resp.exists())
        self.assertFalse(brief.with_name("applied").exists())
        self.assertFalse(brief.with_name("error.txt").exists())
        self.assertEqual(brief.with_name("response.1.yaml").read_text(encoding="utf-8"), VALID_ANSWER)
        self.assertEqual(self.run_review("list", ["sample.fix"], offline=True), 0)
        self.assertIn("sample.fix\t1\t3\tprepared", self.messages.getvalue())
        self.assertEqual(self.run_review("apply", ["sample.fix"], offline=True), 1)
        self.assertIn("missing", self.messages.getvalue())

        # Running with an agent gets a fresh answer while keeping the archived old response.
        with patch("sdk_analysis.ask_agent", return_value="capabilities: []\n") as mocked:
            self.assertEqual(self.run_review("run", ["sample.fix"], agent=["fake"], offline=True), 0, self.messages.getvalue())
        mocked.assert_called_once()
        self.assertEqual(brief.with_name("response.1.yaml").read_text(encoding="utf-8"), VALID_ANSWER)
        self.assertEqual(resp.read_text(encoding="utf-8"), "capabilities: []\n")
        self.assertNotIn("capabilities:", src.read_text(encoding="utf-8"))

    def test_saved_brief_verified_before_reusing_response_and_rejects_additional_packages(self):
        src, _ = self.add_sdk("sample.check", name="Check", category="analytics")
        local_aar = self.work / aar_relpath("sample:tracker@1.0")
        local_aar.parent.mkdir(parents=True, exist_ok=True)
        local_aar.write_bytes(self.tracker_aar)

        self.assertEqual(self.run_review("prepare", offline=True), 0)
        brief, = list(self.work.rglob("brief.txt"))
        orig_brief = brief.read_text(encoding="utf-8")
        resp = brief.with_name("response.yaml")

        # additionalPackages must never be accepted in a capability review answer.
        resp.write_text("additionalPackages: ['other.pkg']\ncapabilities: []\n", encoding="utf-8")
        self.assertEqual(self.run_review("apply", ["sample.check"], offline=True), 1)
        self.assertIn("additionalPackages", self.messages.getvalue())

        # Edited brief.txt must fail apply without applying response.yaml, and run must fetch a fresh answer.
        resp.write_text(VALID_ANSWER, encoding="utf-8")
        brief.write_text(orig_brief + "\n# tampered\n", encoding="utf-8")
        self.assertEqual(self.run_review("apply", ["sample.check"], offline=True), 1)
        self.assertIn("does not match current prompt", self.messages.getvalue())
        self.assertNotIn("capabilities:", src.read_text(encoding="utf-8"))
        brief.with_name("error.txt").unlink(missing_ok=True)
        with patch("sdk_analysis.ask_agent", return_value="capabilities: []\n") as mocked:
            self.assertEqual(self.run_review("run", ["sample.check"], agent=["fake"], offline=True), 0, self.messages.getvalue())
        mocked.assert_called_once()
        self.assertEqual(brief.read_text(encoding="utf-8"), orig_brief)
        self.assertEqual(brief.with_name("response.1.yaml").read_text(encoding="utf-8"), VALID_ANSWER)

        # Missing brief.txt must also fail apply; prepare archives response.yaml rather than
        # silently pairing it with a rewritten brief, and run fetches a fresh answer.
        brief.with_name("applied").unlink()
        resp.write_text(VALID_ANSWER, encoding="utf-8")
        brief.unlink()
        self.assertEqual(self.run_review("apply", ["sample.check"], offline=True), 1)
        self.assertIn("missing", self.messages.getvalue())
        self.assertEqual(self.run_review("prepare", ["sample.check"], offline=True), 0, self.messages.getvalue())
        self.assertFalse(resp.exists())
        self.assertEqual(brief.read_text(encoding="utf-8"), orig_brief)
        self.assertEqual(brief.with_name("response.2.yaml").read_text(encoding="utf-8"), VALID_ANSWER)
        with patch("sdk_analysis.ask_agent", return_value="capabilities: []\n") as mocked:
            self.assertEqual(self.run_review("run", ["sample.check"], agent=["fake"], offline=True), 0, self.messages.getvalue())
        mocked.assert_called_once()
        self.assertEqual(brief.read_text(encoding="utf-8"), orig_brief)
        self.assertEqual(brief.with_name("response.2.yaml").read_text(encoding="utf-8"), VALID_ANSWER)
        self.assertEqual(resp.read_text(encoding="utf-8"), "capabilities: []\n")

    def test_cli_validation_and_selected_sdks(self):
        self.add_sdk("sample.one", name="One", category="utilities", groups=[{
            "module": "sample:util", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"], "versions": {"1.0": self.util_sha},
        }])
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["run"])
            with self.assertRaises(SystemExit):
                main(["prepare", "--agent", "cat"])
        with patch.object(sdk_review, "ROOT", self.root):
            buf = io.StringIO()
            with redirect_stdout(buf), redirect_stderr(buf):
                code = main(["list", "sample.one", "--work-dir", str(self.work), "--offline"])
            self.assertEqual(code, 0)
            self.assertIn("sample.one\t1\t0\tpending", buf.getvalue())
            # Unrelated extra flags must not exist.
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    main(["list", "--limit", "1"])

    def test_exodus_matches_namespace_declaration_and_owned_component(self):
        self.add_sdk("z.ns", name="Alpha", category="utilities", groups=[{
            "module": "org.plain:alpha", "namespace": "com.alpha.sdk",
            "declarations": ["class:com.alpha.sdk.Core"], "versions": {"1.0": self.util_sha},
        }])
        self.add_sdk("y.decl", name="Beta", category="utilities", groups=[{
            "module": "org.plain:beta", "namespace": "org.plain.beta",
            "declarations": ["method:Lcom/beta/Core;->run(Ljava/lang/String;)V"],
            "versions": {"1.0": self.util_sha},
        }])
        self.add_sdk("x.comp", name="Gamma", category="utilities", groups=[{
            "module": "org.plain:gamma", "namespace": "org.plain.gamma",
            "declarations": ["class:org.plain.gamma.Util"],
            "components": ["component:service:com.gamma.Svc"],
            "versions": {"1.0": self.util_sha},
        }])
        self.add_sdk("a.plain", name="Plain", category="utilities", groups=[{
            "module": "org.plain:plain", "namespace": "org.plain.util",
            "declarations": ["class:org.plain.util.Util"], "versions": {"1.0": self.util_sha},
        }])
        self.write_exodus({
            1: "com.alpha.|com.alpha.sdk",
            2: r"com\.beta\.|com.gamma.Svc",
        })

        entries = discover_sdks(self.store)
        self.assertEqual([e.sdk_id for e in entries], ["x.comp", "y.decl", "z.ns", "a.plain"])
        self.assertEqual({e.sdk_id: e.clues for e in entries}, {
            "x.comp": frozenset({"exodus"}),
            "y.decl": frozenset({"exodus"}),
            "z.ns": frozenset({"exodus"}),
            "a.plain": frozenset(),
        })

    def test_exodus_ignores_non_boundary_case_invalid_signatures_and_ignored_trackers(self):
        self.add_sdk("a.fp", name="Plain", category="utilities", groups=[{
            "module": "org.plain:fp", "namespace": "com.alpha2.sdk",
            "declarations": [
                "class:com.Alpha.sdk.Core",
                "class:org.com.alpha.Core",
                "class:com.re.RegexMatch",
                "class:com.ignored.Core",
                "method:Lorg/plain/Util;->call(Lcom/alpha/Param;)V",
            ],
            "versions": {"1.0": self.util_sha},
        }])
        self.write_exodus({
            1: "com.alpha.",
            2: "com.|.alpha.|com.re.*|^com.re.|com.alpha..",
            3: "com.ignored.",
        }, ignored=[{"id": 3, "reason": "ignored in test"}])

        entry, = discover_sdks(self.store)
        self.assertEqual(entry.clues, frozenset())

    def test_exodus_excludes_shared_components_from_record_evidence(self):
        self.add_sdk("a.shared", name="Plain", category="utilities", groups=[{
            "module": "org.plain:shared", "namespace": "org.plain.shared",
            "declarations": ["class:org.plain.shared.Util", "class:com.alpha.SharedProvider"],
            "components": ["component:provider:com.alpha.SharedProvider"],
            "versions": {"1.0": self.util_sha},
        }], shared_components=["com.alpha.SharedProvider"])
        self.write_exodus({1: "com.alpha."})

        entry, = discover_sdks(self.store)
        self.assertEqual(entry.clues, frozenset())

    def test_exodus_does_not_propagate_over_dependencies_and_preserves_selector_order_and_hashes(self):
        self.add_sdk("z.ns", name="Alpha", category="utilities", groups=[{
            "module": "org.plain:alpha", "namespace": "com.alpha.sdk",
            "declarations": ["class:com.alpha.sdk.Core"], "versions": {"1.0": self.util_sha},
        }])
        self.add_sdk("a.dep", name="Plain", category="utilities", groups=[{
            "module": "org.plain:dep", "namespace": "org.plain.dep",
            "declarations": ["class:org.plain.dep.Util"], "versions": {"1.0": self.util_sha},
        }])
        self.add_crawl_state("org.plain:dep", versions={
            "1.0": {"sha256": self.util_sha, "dependencies": ["org.plain:alpha", "com.alpha:transitive"]},
        })

        prompt_sha = hashlib.sha256(prompt_instructions().encode("utf-8")).hexdigest()
        before = discover_sdks(self.store)
        self.assertEqual([e.sdk_id for e in before], ["a.dep", "z.ns"])
        self.assertTrue(all(e.clues == frozenset() for e in before))
        hashes_before = {e.sdk_id: job_dir(self.work, e, prompt_sha) for e in before}

        self.write_exodus({1: "com.alpha."})
        after = discover_sdks(self.store)
        self.assertEqual([e.sdk_id for e in after], ["z.ns", "a.dep"])
        self.assertEqual({e.sdk_id: e.clues for e in after}, {
            "z.ns": frozenset({"exodus"}),
            "a.dep": frozenset(),
        })
        self.assertEqual([e.sdk_id for e in discover_sdks(self.store, ["a.dep", "z.ns"])], ["a.dep", "z.ns"])
        self.assertEqual({e.sdk_id: job_dir(self.work, e, prompt_sha) for e in after}, hashes_before)

    def _oversized_tracker(self):
        with ZipFile(BytesIO(self.tracker_aar)) as zf:
            raw = archive({
                "AndroidManifest.xml": zf.read("AndroidManifest.xml"),
                "classes.jar": zf.read("classes.jar"),
                "jni/arm64-v8a/libnative.so": b"ELF" + bytes(range(256)) * 16,
            })
        threshold = max(len(self.tracker_aar), len(self.util_aar)) + 64
        self.assertGreater(len(raw), threshold)
        return raw, hashlib.sha256(raw).hexdigest(), threshold

    def _cap_max_aar(self, threshold):
        stack = ExitStack()
        for mod in (indexlib_sdk, sdk_capabilities, sdk_review, sdk_batch):
            stack.enter_context(patch.object(mod, "MAX_AAR", threshold))
        return stack

    def test_offline_review_supports_pinned_oversized_local_aars(self):
        big_tracker, big_sha, threshold = self._oversized_tracker()
        src, ev = self.add_sdk("sample.large", name="Large Tracker", category="analytics", groups=[
            {
                "module": "sample:tracker", "namespace": "sample.tracker",
                "declarations": ["class:sample.tracker.Tracker"], "versions": {"1.0": big_sha},
            },
            {
                "module": "sample:util", "namespace": "sample.util",
                "declarations": ["class:sample.util.Util"], "versions": {"1.0": self.util_sha},
            },
        ])
        local_big = self.work / aar_relpath("sample:tracker@1.0")
        local_util = self.work / aar_relpath("sample:util@1.0")
        local_big.parent.mkdir(parents=True, exist_ok=True)
        local_util.parent.mkdir(parents=True, exist_ok=True)
        local_big.write_bytes(big_tracker)
        local_util.write_bytes(self.util_aar)

        with self._cap_max_aar(threshold):
            with stage_archives(self.store, self.work, None, read_evidence(ev)) as staged_files:
                pinned = staged_files["sample:tracker@1.0"]
                self.assertIsInstance(pinned, PinnedAar)
                self.assertEqual(staged_files["sample:util@1.0"], local_util)
                self.assertNotEqual(pinned.path, local_big)
                self.assertEqual(stat.S_IMODE(os.stat(pinned.path).st_mode), 0o600)
                staged_copy = pinned.path
            self.assertFalse(staged_copy.exists())

            self.assertEqual(self.run_review("prepare", ["sample.large"], offline=True), 0, self.messages.getvalue())
            brief, = list((self.work / "jobs/sample.large").rglob("brief.txt"))
            brief.with_name("response.yaml").write_text(VALID_ANSWER, encoding="utf-8")
            self.assertEqual(self.run_review("apply", ["sample.large"], offline=True), 0, self.messages.getvalue())

        self.assertEqual(yaml.safe_load(src.read_text(encoding="utf-8"))["capabilities"], [
            {"kind": "behavior-analytics", "allOf": ["class:sample.tracker.Tracker"]},
        ])
        self.assertIn("behavior", read_evidence(ev)["sample:tracker@1.0"])
        self.assertEqual(local_big.read_bytes(), big_tracker)
        self.assertEqual(local_util.read_bytes(), self.util_aar)

    def test_oversized_cap_retained_for_ordinary_and_remote_inputs(self):
        big_tracker, big_sha, threshold = self._oversized_tracker()
        local_big = self.root / "oversized.aar"
        local_big.write_bytes(big_tracker)
        self.add_sdk("sample.remote", name="Remote Large", category="analytics", groups=[{
            "module": "sample:remote", "namespace": "sample.tracker",
            "declarations": ["class:sample.tracker.Tracker"], "versions": {"1.0": big_sha},
        }])

        with self._cap_max_aar(threshold):
            with self.assertRaisesRegex(ValueError, "oversized AAR"):
                read_aar(local_big)
            with self.assertRaisesRegex(ValueError, "oversized AAR"):
                aar_digest(local_big)
            client = FixtureClient(handler=lambda url, **kw: response(big_tracker))
            self.assertEqual(self.run_review("prepare", ["sample.remote"], client=client), 1)
            self.assertIn("oversized aar", self.messages.getvalue().lower())

    def test_oversized_local_aar_rejects_bad_digest_before_zip_and_cleans_up(self):
        _, big_sha, threshold = self._oversized_tracker()
        stage_dir = self.root / "stage-check"
        stage_dir.mkdir()
        bad_big = self.root / "bad-big.aar"
        bad_big.write_bytes(b"NOT_A_ZIP" * 600)

        corrupt_raw = b"CORRUPT_AAR_DATA" * 400
        corrupt_sha = hashlib.sha256(corrupt_raw).hexdigest()
        self.add_sdk("sample.corrupt", name="Corrupt Large", category="utilities", groups=[{
            "module": "sample:corrupt", "namespace": "sample.util",
            "declarations": ["class:sample.util.Util"], "versions": {"1.0": corrupt_sha},
        }])
        corrupt_local = self.work / aar_relpath("sample:corrupt@1.0")
        corrupt_local.parent.mkdir(parents=True, exist_ok=True)
        corrupt_local.write_bytes(corrupt_raw)

        with self._cap_max_aar(threshold):
            with patch("indexlib.sdk.ZipFile", side_effect=AssertionError("must not open unverified zip")):
                with self.assertRaisesRegex(ValueError, "does not match evidence"):
                    stage_local_aar(bad_big, big_sha, stage_dir)
            self.assertEqual(list(stage_dir.iterdir()), [])
            self.assertEqual(self.run_review("prepare", ["sample.corrupt"], offline=True), 1)
            self.assertIn("not a zip file", self.messages.getvalue().lower())
        self.assertEqual(corrupt_local.read_bytes(), corrupt_raw)


if __name__ == "__main__":
    import unittest
    unittest.main()
