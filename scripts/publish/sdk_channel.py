"""Build and mirror the independent, append-only SDK distribution branch."""

import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from assets import PublishError
from providers import SOURCE_URL, Commands, GitLab

SDK_REF = "refs/heads/sdk-v1"


def prepare(folder, payload, *, initial):
    """Reusing older bytes for a rollback still creates a new, monotonically larger sequence."""
    header = folder / "manifest.json"
    rules = folder / "rules"
    if header.is_symlink() or rules.is_symlink():
        raise PublishError("Invalid SDK distribution paths")
    digest = hashlib.sha256(payload).hexdigest()
    target = rules / (digest + ".json")
    if target.is_symlink():
        raise PublishError("Invalid SDK payload path")
    sequence = 0
    if not initial:
        previous = json.loads(header.read_bytes())
        sequence = previous["sequence"]
        if previous["format"] != 1 or type(sequence) is not int or sequence < 1:
            raise PublishError("Invalid previous SDK sequence")
        if previous["sha256"] == digest:
            if previous["size"] != len(payload) or target.read_bytes() != payload:
                raise PublishError("Previous SDK release has inconsistent bytes")
            return False
    if sequence >= 2**63 - 1 or not 0 < len(payload) <= 4 * 1024 * 1024:
        raise PublishError("Invalid SDK publication size or sequence")
    rules.mkdir(exist_ok=True)
    if target.exists() and target.read_bytes() != payload:
        raise PublishError("Immutable SDK payload changed")
    if not target.exists():
        target.write_bytes(payload)
    data = {"format": 1, "sequence": sequence + 1, "size": len(payload), "sha256": digest}
    header.write_bytes((json.dumps(data, indent=2) + "\n").encode())
    return True


def publish_sdk(commands, folder, payload, gh_token, gitlab, source_commit, *, source=SOURCE_URL):
    """The serialized publish job assigns the sequence. Never force-push either distribution branch."""
    def git(*args, **options):
        return commands("git", *args, cwd=folder, operation="Publish SDK data", **options).stdout

    folder.mkdir()
    git("init", "--quiet")
    refs = git("ls-remote", "--refs", source, "refs/heads/main", SDK_REF)
    heads = {ref: sha for sha, ref in (line.split() for line in refs.decode().splitlines())}
    if heads.get("refs/heads/main") != source_commit:
        raise PublishError("Only the current main commit can publish SDK data")
    if SDK_REF in heads:
        git("fetch", "--no-tags", source, SDK_REF)
        git("checkout", "--quiet", "--detach", heads[SDK_REF])
    if prepare(folder, payload, initial=SDK_REF not in heads):
        git("add", "--", "manifest.json", "rules")
        git("-c", "user.name=github-actions[bot]", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit", "-m", f"Publish SDK data from {source_commit}")
        git("-c", "http.followRedirects=false", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
            "push", source, "HEAD:" + SDK_REF, env={"GH_TOKEN": gh_token})
    # Also runs on unchanged inputs after a prior mirror failure.
    gitlab.push("HEAD:" + SDK_REF, cwd=folder)


def main():
    root = Path(__file__).resolve().parents[2]
    commands = Commands(root, os.environ, subprocess.run)
    sha = os.environ["GITHUB_SHA"]
    if commands("git", "rev-parse", "HEAD", operation="Read checkout").stdout.decode().strip() != sha:
        raise PublishError("Unexpected SDK publication checkout")
    with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        mirror = GitLab(commands, os.environ["GITLAB_TOKEN"], folder, now=lambda: datetime.now(UTC))
        publish_sdk(commands, Path(folder) / "channel", (root / "out/sdk/rules.json").read_bytes(),
                    os.environ["GH_TOKEN"], mirror, sha)


if __name__ == "__main__":
    main()
