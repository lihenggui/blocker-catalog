"""Publish SDK rules to GitHub and mirror the same commit to GitLab."""

import hashlib
import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from assets import PublishError
from providers import SOURCE_URL, Commands, GitLab

CHANNELS = {1: "rules-v1.json", 2: "rules-v2.json", 3: "rules.json"}


def prepare(folder, payload, *, initial, version):
    """A rollback restores an earlier payload under a new sequence number."""
    if type(version) is not int or version not in CHANNELS:
        raise PublishError("Invalid SDK channel version")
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
        if not isinstance(previous, dict):
            raise PublishError("Invalid previous SDK sequence")
        sequence = previous.get("sequence")
        if (type(previous.get("format")) is not int or previous["format"] != version
                or type(sequence) is not int or sequence < 1):
            raise PublishError("Invalid previous SDK sequence")
        if previous.get("sha256") == digest:
            if (type(previous.get("size")) is not int or previous["size"] != len(payload)
                    or target.read_bytes() != payload):
                raise PublishError("Previous SDK release has inconsistent bytes")
            return False
    if sequence >= 2**63 - 1 or not payload:
        raise PublishError("Invalid SDK publication size or sequence")
    rules.mkdir(exist_ok=True)
    if target.exists() and target.read_bytes() != payload:
        raise PublishError("Immutable SDK payload changed")
    if not target.exists():
        target.write_bytes(payload)
    data = {"format": version, "sequence": sequence + 1, "size": len(payload), "sha256": digest}
    header.write_bytes((json.dumps(data, indent=2) + "\n").encode())
    return True


def publish_sdk(commands, folder, payload, gh_token, gitlab, source_commit, *, version, source=SOURCE_URL):
    """Publish SDK rules only if the source commit is still the tip of main."""
    if type(version) is not int or version not in CHANNELS:
        raise PublishError("Invalid SDK channel version")

    def git(*args, **options):
        return commands("git", *args, cwd=folder, operation="Publish SDK data", **options).stdout

    ref = f"refs/heads/sdk-v{version}"
    folder.mkdir()
    git("init", "--quiet")
    refs = git("ls-remote", "--refs", source, "refs/heads/main", ref)
    heads = {name: sha for sha, name in (line.split() for line in refs.decode().splitlines())}
    if heads.get("refs/heads/main") != source_commit:
        raise PublishError("Only the current main commit can publish SDK data")
    if ref in heads:
        git("fetch", "--no-tags", source, ref)
        git("checkout", "--quiet", "--detach", heads[ref])
    if prepare(folder, payload, initial=ref not in heads, version=version):
        git("add", "--", "manifest.json", "rules")
        git("-c", "user.name=github-actions[bot]", "-c", "user.email=41898282+github-actions[bot]@users.noreply.github.com",
            "commit", "-m", f"Publish SDK data from {source_commit}")
        git("-c", "http.followRedirects=false", "-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential",
            "push", source, "HEAD:" + ref, env={"GH_TOKEN": gh_token})
    # Retry an interrupted mirror even if the rules have not changed.
    gitlab.push("HEAD:" + ref, cwd=folder)


def publish_channels(commands, root, workdir, gh_token, gitlab, source_commit, *, source=SOURCE_URL):
    for version, filename in CHANNELS.items():
        publish_sdk(commands, Path(workdir) / f"channel-{version}", (Path(root) / "out/sdk" / filename).read_bytes(),
                    gh_token, gitlab, source_commit, version=version, source=source)


def main():
    root = Path(__file__).resolve().parents[2]
    commands = Commands(root, os.environ, subprocess.run)
    sha = os.environ["GITHUB_SHA"]
    if commands("git", "rev-parse", "HEAD", operation="Read checkout").stdout.decode().strip() != sha:
        raise PublishError("Unexpected SDK publication checkout")
    with TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as folder:
        mirror = GitLab(commands, os.environ["GITLAB_TOKEN"], folder, now=lambda: datetime.now(UTC))
        publish_channels(commands, root, folder, os.environ["GH_TOKEN"], mirror, sha)


if __name__ == "__main__":
    main()
