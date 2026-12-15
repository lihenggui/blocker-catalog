"""Exercise publication on local Git remotes. No provider calls or credentials are required."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from assets import PublishError
from providers import Commands
from sdk_channel import CHANNELS, prepare, publish_channels, publish_sdk

SDK_REF = "refs/heads/sdk-v1"


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], stderr=subprocess.PIPE)


class LocalMirror:
    def __init__(self, repo):
        self.repo = repo
        self.fail = False

    def push(self, ref, *, cwd):
        if self.fail:
            raise PublishError("Simulated mirror outage")
        git(cwd, "push", str(self.repo), ref)


class ChannelTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.primary = self.root / "origin"
        self.mirror = LocalMirror(self.root / "mirror")
        for repo in (self.primary, self.mirror.repo):
            repo.mkdir()
            git(repo, "init", "--quiet", "-b", "main")
        git(self.primary, "-c", "user.name=Test", "-c", "user.email=test@example.org", "commit", "--allow-empty", "-m", "Start")
        self.sha = git(self.primary, "rev-parse", "HEAD").decode().strip()
        self.commands = Commands(self.root, {}, subprocess.run)

    def publish(self, payload, version=1):
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            publish_sdk(self.commands, Path(directory) / "output", payload, "", self.mirror, self.sha,
                        version=version, source=str(self.primary))

    def test_given_republish_and_rollback_when_mirroring_then_only_changes_increment_the_sequence(self):
        for payload, sequence in ((b"first", 1), (b"first", 1), (b"second", 2), (b"first", 3)):
            self.publish(payload)
            digest = hashlib.sha256(payload).hexdigest()
            for repo in (self.primary, self.mirror.repo):
                header = json.loads(git(repo, "show", f"{SDK_REF}:manifest.json"))
                self.assertEqual(header["sequence"], sequence)
                self.assertEqual(header["sha256"], digest)
                self.assertEqual(git(repo, "show", f"{SDK_REF}:rules/{digest}.json"), payload)
            self.assertEqual(git(self.primary, "rev-parse", SDK_REF), git(self.mirror.repo, "rev-parse", SDK_REF))

    def test_channels_advance_independently_on_both_mirrors(self):
        self.publish(b"static", version=1)
        self.publish(b"static and instance", version=2)
        self.publish(b"updated v2", version=2)
        self.publish(b"capabilities v3", version=3)
        self.publish(b"updated v3", version=3)
        self.publish(b"final v3", version=3)
        for repo in (self.primary, self.mirror.repo):
            for version, sequence, payload in (
                (1, 1, b"static"),
                (2, 2, b"updated v2"),
                (3, 3, b"final v3"),
            ):
                ref = f"refs/heads/sdk-v{version}"
                header = json.loads(git(repo, "show", f"{ref}:manifest.json"))
                self.assertEqual((header["format"], header["sequence"]), (version, sequence))
                self.assertEqual(header["size"], len(payload))
                self.assertEqual(header["sha256"], hashlib.sha256(payload).hexdigest())
                self.assertEqual(git(repo, "show", f"{ref}:rules/{header['sha256']}.json"), payload)

    def test_publish_channels_maps_all_three_outputs_and_only_advances_changed_v3(self):
        self.assertEqual(CHANNELS, {1: "rules-v1.json", 2: "rules-v2.json", 3: "rules.json"})
        out = self.root / "checkout/out/sdk"
        out.mkdir(parents=True)
        v1 = b'{"rules":[{"id":"sample.sdk","variants":{"standard":{"allOf":["class:sample.sdk.Api"]}}}]}'
        v2 = b'{"rules":[{"id":"sample.sdk","variants":{"standard":{"allOf":["class:sample.sdk.Api"],"initialization":[{"route":"deferred","entryPoint":"instance:Lsample/sdk/Api;->start()V"}]}}}]}'
        v3_initial = v2
        v3_capabilities = (
            b'{"rules":[{"id":"sample.sdk","variants":{"standard":{"allOf":["class:sample.sdk.Api"],'
            b'"initialization":[{"route":"deferred","entryPoint":"instance:Lsample/sdk/Api;->start()V"}]}},'
            b'"capabilities":[{"kind":"ads","allOf":["class:sample.sdk.AdLoader"]}]}]}'
        )
        (out / "rules-v1.json").write_bytes(v1)
        (out / "rules-v2.json").write_bytes(v2)
        (out / "rules.json").write_bytes(v3_initial)

        with tempfile.TemporaryDirectory(dir=self.root) as workdir:
            publish_channels(self.commands, self.root / "checkout", workdir, "", self.mirror, self.sha,
                             source=str(self.primary))

        initial_commits = {
            version: git(self.primary, "rev-parse", f"refs/heads/sdk-v{version}")
            for version in (1, 2, 3)
        }
        for repo in (self.primary, self.mirror.repo):
            for version, payload in ((1, v1), (2, v2), (3, v3_initial)):
                ref = f"refs/heads/sdk-v{version}"
                header = json.loads(git(repo, "show", f"{ref}:manifest.json"))
                self.assertEqual((header["format"], header["sequence"]), (version, 1))
                self.assertEqual(header["sha256"], hashlib.sha256(payload).hexdigest())
                self.assertEqual(git(repo, "show", f"{ref}:rules/{header['sha256']}.json"), payload)

        # Updating only rules.json (v3) leaves sdk-v1 and sdk-v2 commits untouched.
        (out / "rules.json").write_bytes(v3_capabilities)
        with tempfile.TemporaryDirectory(dir=self.root) as workdir:
            publish_channels(self.commands, self.root / "checkout", workdir, "", self.mirror, self.sha,
                             source=str(self.primary))

        for repo in (self.primary, self.mirror.repo):
            for version in (1, 2):
                ref = f"refs/heads/sdk-v{version}"
                self.assertEqual(git(repo, "rev-parse", ref), initial_commits[version])
            v3_ref = "refs/heads/sdk-v3"
            self.assertNotEqual(git(repo, "rev-parse", v3_ref), initial_commits[3])
            header = json.loads(git(repo, "show", f"{v3_ref}:manifest.json"))
            self.assertEqual((header["format"], header["sequence"]), (3, 2))
            self.assertEqual(header["sha256"], hashlib.sha256(v3_capabilities).hexdigest())
            self.assertEqual(git(repo, "show", f"{v3_ref}:rules/{header['sha256']}.json"), v3_capabilities)
            old_digest = hashlib.sha256(v3_initial).hexdigest()
            self.assertEqual(git(repo, "show", f"{v3_ref}:rules/{old_digest}.json"), v3_initial)

    def test_invalid_channel_version_or_format_mismatch_is_rejected(self):
        for bad_version in (0, 4, True, "3"):
            with self.subTest(version=bad_version):
                with self.assertRaisesRegex(PublishError, "channel version"):
                    prepare(self.root, b"payload", initial=True, version=bad_version)
                with self.assertRaisesRegex(PublishError, "channel version"):
                    self.publish(b"payload", version=bad_version)

        prepare(self.root, b"v2", initial=True, version=2)
        with self.assertRaisesRegex(PublishError, "previous SDK sequence"):
            prepare(self.root, b"v3", initial=False, version=3)

        manifest = self.root / "manifest.json"
        data = json.loads(manifest.read_bytes())
        manifest.write_bytes(json.dumps({**data, "format": True}).encode())
        with self.assertRaisesRegex(PublishError, "previous SDK sequence"):
            prepare(self.root, b"v2", initial=False, version=1)

    def test_large_payload_keeps_exact_size_digest_and_immutable_bytes(self):
        payload = b'{"rules":[' + b" " * (4 * 1024 * 1024) + b']}'
        self.assertTrue(prepare(self.root, payload, initial=True, version=1))
        header = json.loads((self.root / "manifest.json").read_bytes())
        self.assertEqual(header["size"], len(payload))
        self.assertEqual(header["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertFalse(prepare(self.root, payload, initial=False, version=1))
        with self.assertRaises(PublishError):
            prepare(self.root, b"", initial=False, version=1)

    def test_given_a_link_to_the_expected_bytes_when_republishing_then_refuses_the_link(self):
        prepare(self.root, b"original", initial=True, version=1)
        target = next((self.root / "rules").iterdir())
        original = self.root / "original"
        target.rename(original)
        target.symlink_to(original)
        with self.assertRaisesRegex(PublishError, "payload path"):
            prepare(self.root, b"original", initial=False, version=1)

    def test_given_mirror_failure_when_retrying_then_reuses_release_and_blocks_stale_checkouts(self):
        self.mirror.fail = True
        with self.assertRaisesRegex(PublishError, "outage"):
            self.publish(b"snapshot")
        original = git(self.primary, "rev-parse", SDK_REF)
        self.mirror.fail = False
        self.publish(b"snapshot")
        self.assertEqual(git(self.mirror.repo, "rev-parse", SDK_REF), original)
        self.sha = "0" * 40
        with self.assertRaisesRegex(PublishError, "current main"):
            self.publish(b"stale")
        self.assertEqual(git(self.primary, "rev-parse", SDK_REF), original)
