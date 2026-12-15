"""Exercise publication on local Git remotes. No provider calls or credentials are required."""

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from assets import PublishError
from providers import Commands
from sdk_channel import prepare, publish_sdk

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
        self.publish(b"static")
        self.publish(b"static and instance", version=2)
        self.publish(b"updated", version=2)
        for repo in (self.primary, self.mirror.repo):
            for version, sequence, payload in ((1, 1, b"static"), (2, 2, b"updated")):
                ref = f"refs/heads/sdk-v{version}"
                header = json.loads(git(repo, "show", f"{ref}:manifest.json"))
                self.assertEqual((header["format"], header["sequence"]), (version, sequence))
                self.assertEqual(header["sha256"], hashlib.sha256(payload).hexdigest())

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
