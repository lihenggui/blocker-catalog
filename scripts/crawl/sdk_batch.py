#!/usr/bin/env python3
"""Group new AARs by Maven module for local SDK analysis."""

import argparse
import hashlib
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile, ZipFile

import yaml
from indexlib.http import HttpClient
from indexlib.sdk import MAX_AAR
from indexlib.storage import Store, valid_coordinate
from sdk_analysis import (
    ROOT,
    SOURCE,
    ask_agent,
    import_context,
    ingest,
    prepare_analysis,
    read_evidence,
    require,
)
from sdk_rules import load_sdk_archive

# Explicit coordinates can also use local archives from other repositories.
REPOSITORIES = {
    "https://repo1.maven.org/maven2",
    "https://repo.maven.apache.org/maven2",
    "https://dl.google.com/android/maven2",
}


def imported(root):
    known = {}
    for path in sorted((root / "evidence/sdks").glob("*.json")):
        require((root / "data/sdks" / (path.stem + ".yaml")).is_file(), f"Orphan SDK evidence: {path}")
        for ref in read_evidence(path):
            coordinate, version = ref.split("@")
            owner, releases = known.setdefault(coordinate, (path.stem, set()))
            require(owner == path.stem, f"{coordinate}: multiple SDK IDs")
            releases.add(version)
    return known


def ranked_paths(store, known, include_all):
    """Prioritize updates and known components. A unique name alone cannot establish ownership."""
    sources = store.root / "data/components"
    catalog = {".".join(p.relative_to(sources).with_suffix("").parts) for p in sources.rglob("*.yaml")}
    counts = Counter()
    groups = set()
    candidates = []
    for path in sorted(store.artifacts_dir.glob("*/*.json")):
        row = json.loads(path.read_text(encoding="utf-8"))
        coordinate = row["coordinate"]
        components = row["components"]
        if not include_all and not components and coordinate not in known:
            continue
        names = {item["name"] for item in components if item["name"] in catalog}
        if names:
            counts.update(names)
            groups.add(coordinate.split(":")[0])
        providers = {item["name"] for item in components if item["type"] == "provider"}
        candidates.append((path, coordinate, names, providers, bool(components)))

    def priority(item):
        _, coordinate, names, providers, has_components = item
        if coordinate in known:
            return 0
        unique = {name for name in names if counts[name] == 1}
        if unique:
            return 1 if unique & providers else 2
        if has_components:
            return 3
        return 4 if coordinate.split(":")[0] in groups else 5

    return (item[0] for item in sorted(candidates, key=priority))


def pending(store, selectors, *, include_all=False):
    """Use the catalog and archived exclusions as the record of completed imports."""
    known = imported(store.root)
    archived = load_sdk_archive(store.root)

    selected = defaultdict(set)
    for spec in selectors:
        coordinate, _, version = spec.partition("@")
        require(valid_coordinate(spec) or SOURCE.fullmatch(spec), f"Invalid artifact: {spec}")
        selected[coordinate].add(version)
    require(store.artifacts_dir.is_dir(), f"Missing crawl state: {store.artifacts_dir}")
    paths = (map(store.evidence_path, sorted(selected)) if selected else ranked_paths(store, known, include_all))
    for path in paths:
        row = json.loads(path.read_text(encoding="utf-8"))
        coordinate = row["coordinate"]
        require(store.evidence_path(coordinate) == path, f"Unexpected coordinate in {path}")
        owner, done = known.get(coordinate, (None, set()))
        done = done.union(archived.get(coordinate, ()))
        versions = row["versions"]
        wanted = selected.get(coordinate, set()) - {""}
        require(wanted <= versions.keys(), f"{coordinate}: unknown versions {sorted(wanted - versions.keys())}")
        refs = {}
        for version, data in versions.items():
            if version in done or (wanted and version not in wanted and "" not in selected[coordinate]):
                continue
            ref = f"{coordinate}@{version}"
            if not SOURCE.fullmatch(ref):
                print(f"Skipping unsupported release {ref!r}", file=sys.stderr)
                continue
            refs[ref] = data["sha256"]
        if refs:
            yield coordinate, owner, row["repository"], refs


def download(client, repository, ref):
    require(repository in REPOSITORIES, f"{ref}: supply a local AAR for {repository}")
    coordinate, version = ref.split("@")
    group, name = coordinate.split(":")
    require(all(group.split(".")), f"Invalid group: {group}")
    version = quote(version, safe="")
    base = f"{repository}/{group.replace('.', '/')}/{name}/{version}"
    response = client.get(f"{base}/{name}-{version}.aar", limit=MAX_AAR)
    require(response.status == 200, f"{ref}: AAR download returned HTTP {response.status}")
    return response.body


def check_archive(path, digest):
    require(path.stat().st_size <= MAX_AAR, f"{path.name}: oversized AAR")
    with path.open("rb") as stream:
        full = hashlib.file_digest(stream, "sha256").hexdigest()
    if full != digest:
        # A range fetch records the manifest hash. Always pin the full file on import.
        with ZipFile(path) as archive:
            manifests = [e for e in archive.infolist() if e.filename == "AndroidManifest.xml"]
            require(len(manifests) == 1 and manifests[0].file_size <= 4 * 1024 * 1024,
                    f"{path.name}: invalid manifest")
            actual = hashlib.sha256(archive.read(manifests[0])).hexdigest()
            require(actual == digest, f"{path.name}: AAR does not match the crawl record")


def archives(work, client, repository, refs):
    files = {}
    for ref, digest in refs.items():
        coordinate, version = ref.split("@")
        group, name = coordinate.split(":")
        path = work / "aar" / group / name / version / f"{name}-{version}.aar"
        if not path.is_file() and client:
            data = download(client, repository, ref)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix(".part")
            try:
                temporary.write_bytes(data)
                check_archive(temporary, digest)
                temporary.replace(path)
            finally:
                temporary.unlink(missing_ok=True)
        else:
            check_archive(path, digest)
        files[ref] = path
    return files


def save(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".tmp")
    temporary.write_text(text, encoding="utf-8")
    temporary.replace(path)


def analyze_job(folder, coordinate, prompt, mode, agent):
    request = folder / "brief.txt"
    response = folder / "response.yaml"
    retry = mode == "run" and (folder / "error.txt").exists()
    if response.exists() and not retry:
        require(request.read_text(encoding="utf-8") == prompt,
                f"{coordinate}: inputs changed since the analysis")
        if mode == "prepare":
            print(f"Response available for {coordinate} in {folder}")
            return
        answer = response.read_text(encoding="utf-8")
    else:
        require(mode != "apply", f"{coordinate}: missing {response}")
        if mode == "prepare":
            save(request, prompt)
            print(f"Prepared {coordinate} in {folder}")
            return
        folder.mkdir(parents=True, exist_ok=True)
        answer = ask_agent(agent, prompt, cwd=folder)
        if retry and response.exists():
            response.replace(folder / "rejected.yaml")
        save(request, prompt)
        save(response, answer)
    require(answer.strip(), f"{coordinate}: no SDK identified")
    return answer


def batch(store, work, mode, selectors=(), *, limit=10, agent=None, client=None, include_all=False):
    client = (client or HttpClient()) if mode in ("prepare", "run") else None
    catalog = None
    count = failures = 0
    for coordinate, owner, repository, refs in pending(store, selectors, include_all=include_all):
        if mode == "list":
            print(*refs)
            continue
        # Keep older briefs and responses intact when the same releases need a grouped brief.
        key = json.dumps(["release-groups", repository, refs], sort_keys=True).encode()
        folder = work / "jobs" / Path(*coordinate.split(":")) / hashlib.sha256(key).hexdigest()
        error = folder / "error.txt"
        if not selectors:
            if error.exists() or (mode == "prepare" and (folder / "brief.txt").exists()):
                continue
            if mode == "apply" and not (folder / "response.yaml").is_file():
                continue
        if count >= limit:
            break
        count += 1
        if catalog is None and mode != "prepare":
            catalog = import_context(store.root)
        try:
            files = archives(work, client, repository, refs)
            prompt, digests = prepare_analysis(store, files, existing_ids=[owner] if owner else [])
            answer = analyze_job(folder, coordinate, prompt, mode, agent)
            if answer is not None:
                changes = ingest(store.root, answer, files, expected_id=owner, catalog=catalog,
                                 expected_digests=digests)
                print(f"Imported {coordinate} into {changes[0]}")
            error.unlink(missing_ok=True)
        except (OSError, ValueError, BadZipFile, ParseError, yaml.YAMLError, subprocess.SubprocessError) as exc:
            failures += 1
            save(error, f"{exc}\n")
            print(f"{coordinate}: {exc}", file=sys.stderr)
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "By default, select modules with manifest components and previously imported SDKs. "
        "Name a module to retry a failed job or include a library without components. "
        "For manual review, save response.yaml next to brief.txt and run apply with the same selection."
    ))
    parser.add_argument("mode", choices=("list", "prepare", "apply", "run"),
                        help="List pending versions, prepare briefs, apply saved responses or run a local analyzer")
    parser.add_argument("modules", nargs="*", metavar="group:artifact[@version]")
    parser.add_argument("--state-dir", type=Path, help="Crawler state directory")
    parser.add_argument("--all", action="store_true", help="Include modules without manifest components")
    parser.add_argument("--work-dir", type=Path, default=ROOT / ".local/sdk-analysis",
                        help="Directory for cached AARs, briefs and responses")
    parser.add_argument("--limit", type=int, default=10, help="Process up to this many modules per batch (default 10)")
    parser.add_argument("--agent", nargs=argparse.REMAINDER, help="Local command that reads a brief and writes YAML")
    args = parser.parse_args()
    if args.limit <= 0:
        parser.error("--limit must be positive")
    if (args.mode == "run") != bool(args.agent):
        parser.error("run requires --agent. Other modes use local files.")
    try:
        store = Store(ROOT, state_dir=args.state_dir)
        failures = batch(store, args.work_dir, args.mode, args.modules, limit=args.limit,
                         agent=args.agent, include_all=args.all)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(str(exc))
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
