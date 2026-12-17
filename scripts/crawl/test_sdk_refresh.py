"""Exercise incremental SDK refresh selection, staging, cursoring, and dispatch."""

import hashlib
import io
import json
import unittest
from contextlib import ExitStack, redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch

import sdk_refresh
import yaml
from indexlib.storage import write_json
from test_support import FixtureClient, FixtureTest, aar, response


class SdkRefreshTest(FixtureTest):
    def setUp(self):
        super().setUp()
        self.write_rule(1, ["sample.sdk"])
        self.aar = aar()
        self.digest = hashlib.sha256(self.aar).hexdigest()
        self.work = self.root / ".work"
        self.client = FixtureClient(handler=lambda url, **kw: response(self.aar))

    def record(self, coordinate, versions=("1",), *, components=(), dependencies=(), digest=None):
        write_json(
            self.store.evidence_path(coordinate),
            {
                "coordinate": coordinate,
                "repository": "https://repo1.maven.org/maven2",
                "versions": {
                    v: {"sha256": digest or self.digest, "dependencies": list(dependencies)}
                    for v in versions
                },
                "components": list(components),
            },
        )

    def write_sdk(self, sdk_id, coordinate, versions=("0",), *, capabilities=(), components=None, shared_components=()):
        doc = {
            "id": sdk_id,
            "name": sdk_id,
            "category": "utility",
            "variants": {"default": {"allOf": ["class:sample.sdk.Core"], "sources": {coordinate: list(versions)}}},
        }
        if capabilities:
            doc["capabilities"] = list(capabilities)
        if components:
            doc["components"] = dict(components)
        if shared_components:
            doc["sharedComponents"] = list(shared_components)
        src = self.root / "data/sdks" / f"{sdk_id}.yaml"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text(yaml.safe_dump(doc), encoding="utf-8")
        ev = self.root / "evidence/sdks" / f"{sdk_id}.json"
        ev.parent.mkdir(parents=True, exist_ok=True)
        ev.write_text(
            json.dumps({
                "groups": [{
                    "module": coordinate,
                    "namespace": "sample.sdk",
                    "versions": {v: self.digest for v in versions},
                    "declarations": ["class:sample.sdk.Core"],
                }]
            }),
            encoding="utf-8",
        )

    def run_refresh(self, mode, selectors=(), *, reuse=None, review=None, catalog=({"r1"}, {}), **kwargs):
        out, err = io.StringIO(), io.StringIO()
        ctx_mock = MagicMock(return_value=catalog)
        with ExitStack() as stack:
            stack.enter_context(patch("sdk_refresh.import_context", ctx_mock))
            if reuse is not None:
                stack.enter_context(patch("sdk_refresh.sdk_delta.reuse_identical", side_effect=reuse))
            if review is not None:
                stack.enter_context(patch("sdk_refresh.sdk_proposal.review", side_effect=review))
            stack.enter_context(redirect_stdout(out))
            stack.enter_context(redirect_stderr(err))
            rc = sdk_refresh.refresh(self.store, self.work, mode, selectors, client=self.client, **kwargs)
        return rc, out.getvalue(), err.getvalue(), ctx_mock

    def test_priority_queues_and_list_is_side_effect_free(self):
        self.write_sdk(
            "verified.measure",
            "com.example:measure",
            capabilities=[{"kind": "ad-measurement", "allOf": ["class:sample.sdk.Core"]}],
        )
        self.record("com.example:measure", versions=("0", "1"))
        self.record("com.example:analytics-core")  # componentless candidate
        self.record("com.example:plain-util")  # unrelated

        rc, out, err, ctx = self.run_refresh("list")
        self.assertEqual(rc, 0, err)
        self.assertEqual(ctx.call_count, 0)
        self.assertEqual(out.splitlines(), ["verified\tcom.example:measure@1", "candidate\tcom.example:analytics-core@1"])
        self.assertEqual(self.client.calls, [])
        self.assertFalse(self.work.exists())

        rc, out, _, _ = self.run_refresh("list", include_all=True)
        self.assertEqual(rc, 0)
        self.assertEqual(
            out.splitlines(),
            ["verified\tcom.example:measure@1", "candidate\tcom.example:analytics-core@1", "other\tcom.example:plain-util@1"],
        )

        rc, out, _, _ = self.run_refresh("list", selectors=["com.example:plain-util@1"])
        self.assertEqual(rc, 0)
        self.assertEqual(out.splitlines(), ["selected\tcom.example:plain-util@1"])

    def test_push_crash_geofencing_clues_and_no_functional_suppression(self):
        self.write_sdk(
            "verified.push",
            "com.example:push-verified",
            capabilities=[{"kind": "push-messaging", "allOf": ["class:sample.sdk.Core"]}],
        )
        self.record("com.example:push-verified", versions=("0", "1"))
        self.record("com.example:fcm-helper")
        self.record("com.example:crash-reporter")
        self.record("com.example:ble-geofences")
        # A tracker/push sibling under a functional.yaml prefix must still be queued as a candidate.
        self.record("com.pay.checkout:analytics-sdk")
        (self.root / "config").mkdir(exist_ok=True)
        (self.root / "config/functional.yaml").write_text(
            "- prefix: com.pay.checkout\n  sdk: Pay Checkout\n  reason: Payment checkout SDK\n",
            encoding="utf-8",
        )

        rc, out, err, _ = self.run_refresh("list")
        self.assertEqual(rc, 0, err)
        self.assertEqual(
            out.splitlines(),
            [
                "verified\tcom.example:push-verified@1",
                "candidate\tcom.example:ble-geofences@1",
                "candidate\tcom.example:crash-reporter@1",
                "candidate\tcom.example:fcm-helper@1",
                "candidate\tcom.pay.checkout:analytics-sdk@1",
            ],
        )

    def test_malformed_unhashable_proposal_does_not_abort_subsequent_modules_and_version_invalidates_failures(self):
        from zipfile import ZipFile

        def zip_bytes(entries):
            buf = io.BytesIO()
            with ZipFile(buf, "w") as zf:
                for name, data in entries.items():
                    zf.writestr(name, data)
            return buf.getvalue()

        valid_aar = zip_bytes({
            "AndroidManifest.xml": b'<manifest package="sample.sdk"/>',
            "classes.jar": zip_bytes({}),
        })
        valid_digest = hashlib.sha256(valid_aar).hexdigest()
        self.client = FixtureClient(handler=lambda url, **kw: response(valid_aar))
        self.record("com.example:ads-a", digest=valid_digest)
        self.record("com.example:ads-b", digest=valid_digest)
        replies = [
            "id: sample.a\nname: A\ncategory: [advertising]\ncapabilities: []\nvariants:\n  default:\n    allOf: ['class:sample.sdk.Core']\n    initialization: []\n",
            "outOfScope: true\n",
            "approved: true\n",
        ]
        with patch("sdk_analysis.ask_agent", side_effect=lambda *a, **kw: replies.pop(0)):
            rc, out, err, _ = self.run_refresh(
                "run",
                agent=["fake-agent"],
                reuse=lambda *a: (),
                snapshot_id="snap-1",
            )
        self.assertEqual(rc, 1, err)
        self.assertIn("com.example:ads-a: error:", err)
        self.assertIn("com.example:ads-b: excluded", out)
        self.assertIn("imported=0 reused=0 excluded=1 cached=0 skipped=0 errors=1", out)

        # Bumping VALIDATOR_VERSION invalidates both the failure fingerprint and exclusion cache on the same snapshot.
        replies_retry = ["outOfScope: true\n", "approved: true\n", "outOfScope: true\n", "approved: true\n"]
        with (
            patch.object(sdk_refresh.sdk_proposal, "VALIDATOR_VERSION", sdk_refresh.sdk_proposal.VALIDATOR_VERSION + 1),
            patch("sdk_analysis.ask_agent", side_effect=lambda *a, **kw: replies_retry.pop(0)),
        ):
            rc2, out2, err2, _ = self.run_refresh(
                "run",
                agent=["fake-agent"],
                reuse=lambda *a: (),
                snapshot_id="snap-1",
            )
        self.assertEqual(rc2, 0, err2)
        self.assertIn("com.example:ads-a: excluded", out2)
        self.assertIn("skipped=0 errors=0", out2)

    def test_missing_empty_snapshot_and_invalid_selection_fail(self):
        with self.assertRaisesRegex(ValueError, "Missing crawl snapshot"):
            self.run_refresh("list")
        self.store.artifacts_dir.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "Empty crawl snapshot"):
            self.run_refresh("list")
        self.record("com.example:ads-sdk")
        with self.assertRaisesRegex(ValueError, "Invalid artifact"):
            self.run_refresh("list", selectors=["not-a-coord"])
        with self.assertRaisesRegex(ValueError, "unknown versions"):
            self.run_refresh("list", selectors=["com.example:ads-sdk@9"])

    def test_owned_and_shared_raw_components_exclude_shared_from_clues_and_exodus(self):
        self.write_sdk(
            "owned.exodus",
            "com.example:plain-owned",
            components={"com.tracker.OwnedReceiver": {"type": "receiver"}},
        )
        self.write_sdk(
            "shared.exodus",
            "com.example:plain-shared",
            components={"com.tracker.SharedAdReceiver": {"type": "receiver"}},
            shared_components=["com.tracker.SharedAdReceiver"],
        )
        self.record("com.example:plain-owned", versions=("0", "1"))
        self.record(
            "com.example:plain-shared",
            versions=("0", "1"),
            components=[{"name": "com.tracker.SharedAdReceiver", "type": "receiver"}],
        )

        with patch("sdk_refresh.sdk_review.exodus_prefixes", return_value=frozenset({"com.tracker"})):
            rc, out, err, _ = self.run_refresh("list")
            self.assertEqual(rc, 0, err)
            self.assertEqual(out.splitlines(), ["candidate\tcom.example:plain-owned@1"])

            rc, out, err, _ = self.run_refresh("list", include_all=True)
            self.assertEqual(rc, 0, err)
            self.assertEqual(out.splitlines(), ["candidate\tcom.example:plain-owned@1", "other\tcom.example:plain-shared@1"])

    def test_delta_reuse_partial_review_budget_and_cleanup(self):
        self.record("com.example:ads-a", versions=("1", "2"))
        self.record("com.example:ads-b")
        self.record("com.example:ads-c")
        staged_dirs, review_calls = [], []

        def fake_reuse(store, owner, files, digests, catalog):
            staged_dirs.extend(p.parent for p in files.values())
            self.assertEqual(set(digests), set(files))
            return {"com.example:ads-a@1"} if "com.example:ads-a@1" in files else set()

        def fake_review(store, owner, files, digests, catalog, work, agent, client):
            self.assertIs(client, self.client)
            review_calls.append((sorted(files), agent))
            return "imported" if "com.example:ads-c@1" in files else "cached"

        rc, out, err, ctx = self.run_refresh(
            "run", limit=2, agent=["fake-agent", "--flag"], reuse=fake_reuse, review=fake_review
        )
        self.assertEqual(rc, 0, err)
        self.assertEqual(ctx.call_count, 1)
        self.assertEqual(
            review_calls,
            [
                (["com.example:ads-a@2"], ["fake-agent", "--flag"]),
                (["com.example:ads-b@1"], ["fake-agent", "--flag"]),
                (["com.example:ads-c@1"], ["fake-agent", "--flag"]),
            ],
        )
        self.assertIn("Summary: imported=1 reused=1 excluded=0 cached=2 skipped=0 errors=0", out)
        for path in staged_dirs:
            self.assertFalse(path.exists())
            self.assertNotIn(self.root, path.parents)

    def test_single_catalog_load_after_error_and_cursor_avoids_starvation(self):
        self.record("com.example:ads-a")
        self.record("com.example:ads-b")
        seen, staged_on_error = [], []

        def fake_review(store, owner, files, digests, catalog, work, agent, client):
            self.assertIs(client, self.client)
            ref = next(iter(files))
            seen.append(ref)
            if ref.startswith("com.example:ads-a@"):
                staged_on_error.append(files[ref])
                raise ValueError("boom")
            return "imported"

        # Single run with error on first item and success on second must load catalog only once.
        rc, out, err, ctx = self.run_refresh(
            "run", limit=2, agent=["fake-agent"], reuse=lambda *a: set(), review=fake_review
        )
        self.assertEqual(rc, 1)
        self.assertEqual(ctx.call_count, 1)
        self.assertIn("com.example:ads-a: error: boom", err)
        self.assertIn("com.example:ads-b: imported", out)
        self.assertFalse(staged_on_error[0].exists())
        self.assertEqual(seen, ["com.example:ads-a@1", "com.example:ads-b@1"])

    def test_persistent_verified_errors_snapshot_skips_and_pruning(self):
        self.write_sdk(
            "verified.broken",
            "com.example:v-broken",
            capabilities=[{"kind": "ad-measurement", "allOf": ["class:sample.sdk.Core"]}],
        )
        self.record("com.example:v-broken", versions=("0", "1"))
        self.record("com.example:analytics-ok")

        seen = []
        fail_verified = True

        def fake_review(store, owner, files, digests, catalog, work, agent, client):
            self.assertIs(client, self.client)
            ref = next(iter(files))
            seen.append(ref)
            if ref.startswith("com.example:v-broken@") and fail_verified:
                raise ValueError("persistent failure")
            return "imported"

        # Run 1 on snap-1: verified fails, consuming limit=1.
        rc1, _, err1, _ = self.run_refresh(
            "run", limit=1, agent=["fake-agent"], snapshot_id="snap-1", reuse=lambda *a: set(), review=fake_review
        )
        self.assertEqual(rc1, 1)
        self.assertIn("com.example:v-broken: error: persistent failure", err1)

        # Inject a stale failure entry; next run should prune it.
        state = sdk_refresh.load_state(self.work)
        state["failures"]["com.example:gone"] = {"fingerprint": "deadbeef", "snapshot_id": "snap-0"}
        sdk_refresh.save_state(self.work, state)

        # Run 2 on snap-1: failed verified is skipped, candidate runs instead of starving.
        rc2, out2, err2, _ = self.run_refresh(
            "run", limit=1, agent=["fake-agent"], snapshot_id="snap-1", reuse=lambda *a: set(), review=fake_review
        )
        self.assertEqual(rc2, 0, err2)
        self.assertIn("com.example:analytics-ok: imported", out2)
        self.assertIn("skipped=1", out2)
        self.assertNotIn("com.example:gone", sdk_refresh.load_state(self.work)["failures"])

        # Targeted selection always retries even on same snapshot.
        rc3, _, err3, _ = self.run_refresh(
            "run",
            selectors=["com.example:v-broken@1"],
            agent=["fake-agent"],
            snapshot_id="snap-1",
            reuse=lambda *a: set(),
            review=fake_review,
        )
        self.assertEqual(rc3, 1)
        self.assertIn("com.example:v-broken: error: persistent failure", err3)

        # If only the skipped item remains pending on snap-1, catalog must not be loaded.
        self.store.evidence_path("com.example:analytics-ok").unlink()
        rc_skip, out_skip, _, ctx_skip = self.run_refresh(
            "run", limit=1, agent=["fake-agent"], snapshot_id="snap-1", reuse=lambda *a: set(), review=fake_review
        )
        self.assertEqual(rc_skip, 0)
        self.assertIn("skipped=1", out_skip)
        self.assertEqual(ctx_skip.call_count, 0)

        # New snapshot (snap-2) reattempts failed job last (after untried candidates) and clears failure.
        self.record("com.example:analytics-new")
        fail_verified = False
        rc4, out4, err4, _ = self.run_refresh(
            "run", limit=2, agent=["fake-agent"], snapshot_id="snap-2", reuse=lambda *a: set(), review=fake_review
        )
        self.assertEqual(rc4, 0, err4)
        self.assertIn("skipped=0", out4)
        self.assertEqual(
            seen,
            [
                "com.example:v-broken@1",
                "com.example:analytics-ok@1",
                "com.example:v-broken@1",
                "com.example:analytics-new@1",
                "com.example:v-broken@1",
            ],
        )
        self.assertNotIn("com.example:v-broken", sdk_refresh.load_state(self.work)["failures"])

    def test_changed_inputs_retry_immediately_and_cached_avoids_state_writes(self):
        self.record("com.example:ads-a", dependencies=["dep:1"])
        self.record("com.example:ads-cached")

        rc, out, err, _ = self.run_refresh(
            "run", limit=1, agent=["fake-agent"], snapshot_id="snap-1", reuse=lambda *a: set(), review=lambda *a: "cached"
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("cached=2", out)
        self.assertFalse((self.work / sdk_refresh.STATE_FILE).exists())

        def fail_a(store, owner, files, digests, catalog, work, agent, client):
            self.assertIs(client, self.client)
            if any(ref.startswith("com.example:ads-a@") for ref in files):
                raise ValueError("bad a")
            return "cached"

        rc, _, _, _ = self.run_refresh(
            "run", limit=1, agent=["fake-agent"], snapshot_id="snap-1", reuse=lambda *a: set(), review=fail_a
        )
        self.assertEqual(rc, 1)

        # Changing dependencies updates fingerprint -> retries immediately even on same snapshot.
        self.record("com.example:ads-a", dependencies=["dep:2"])
        rc, out, err, _ = self.run_refresh(
            "run", limit=2, agent=["fake-agent"], snapshot_id="snap-1", reuse=lambda *a: set(), review=lambda *a: "imported"
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("com.example:ads-a: imported", out)
        self.assertIn("skipped=0", out)

    def test_default_run_preserves_other_scope_failures_and_full_fingerprint(self):
        self.record("com.example:plain-broken")  # other queue
        self.record("com.example:analytics-ok")  # candidate queue
        seen = []

        def fake_review(store, owner, files, digests, catalog, work, agent, client):
            self.assertIs(client, self.client)
            ref = next(iter(files))
            seen.append(ref)
            if ref.startswith("com.example:plain-broken@"):
                raise ValueError("other failure")
            return "imported"

        # --all run fails the 'other' module and records a full 64-char SHA-256 fingerprint.
        rc, _, err, _ = self.run_refresh(
            "run",
            include_all=True,
            agent=["fake-agent"],
            snapshot_id="snap-1",
            reuse=lambda *a: set(),
            review=fake_review,
        )
        self.assertEqual(rc, 1)
        self.assertIn("com.example:plain-broken: error: other failure", err)
        failures = sdk_refresh.load_state(self.work)["failures"]
        self.assertIn("com.example:plain-broken", failures)
        self.assertEqual(len(failures["com.example:plain-broken"]["fingerprint"]), 64)

        # Default run excludes 'other' but must NOT prune its failure while still pending.
        self.record("com.example:analytics-second")
        rc, out, err, _ = self.run_refresh(
            "run",
            agent=["fake-agent"],
            snapshot_id="snap-1",
            reuse=lambda *a: set(),
            review=fake_review,
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("com.example:analytics-second: imported", out)
        self.assertIn("com.example:plain-broken", sdk_refresh.load_state(self.work)["failures"])

        # Repeated --all run on the same snapshot skips the failed 'other' module.
        rc, out, err, _ = self.run_refresh(
            "run",
            include_all=True,
            agent=["fake-agent"],
            snapshot_id="snap-1",
            reuse=lambda *a: set(),
            review=fake_review,
        )
        self.assertEqual(rc, 0, err)
        self.assertIn("skipped=1", out)
        self.assertEqual(seen.count("com.example:plain-broken@1"), 1)

    def test_invalid_state_fails_closed(self):
        self.record("com.example:ads-a")
        self.work.mkdir(parents=True, exist_ok=True)
        (self.work / sdk_refresh.STATE_FILE).write_text("{not-json", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid refresh state"):
            self.run_refresh("run", agent=["fake-agent"])

        (self.work / sdk_refresh.STATE_FILE).write_text(
            json.dumps({"cursors": {}, "failures": {"com.example:ads-a": {"fingerprint": ""}}}),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "Invalid refresh state"):
            self.run_refresh("run", agent=["fake-agent"])

    def test_cli_validation(self):
        with redirect_stderr(io.StringIO()):
            for argv in (["list", "--limit", "0"], ["run"], ["list", "--agent", "echo"]):
                with self.assertRaises(SystemExit) as ctx:
                    sdk_refresh.main(argv)
                self.assertNotEqual(ctx.exception.code, 0)


if __name__ == "__main__":
    unittest.main()
