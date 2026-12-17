#!/usr/bin/env python3
"""Incremental scheduled SDK refresh CLI for pending Maven releases."""

import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from collections import Counter, namedtuple
from pathlib import Path
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile

import sdk_batch
import sdk_delta
import sdk_proposal
import sdk_review
import yaml
from indexlib.http import HttpClient
from indexlib.storage import Store
from sdk_analysis import ROOT, import_context, require
from sdk_capabilities import aar_digest
from sdk_rules import CAPABILITY_FILTERS

QUEUES = ("verified", "candidate", "other")
STATE_FILE = "refresh-state.json"
PendingModule = namedtuple("PendingModule", "queue coordinate owner repository refs")


def check_snapshot(store):
    """Fail fast when the crawl snapshot directory is missing or empty."""
    require(store.artifacts_dir.is_dir(), f"Missing crawl snapshot: {store.artifacts_dir}")
    require(any(store.artifacts_dir.glob("*/*.json")), f"Empty crawl snapshot: {store.artifacts_dir}")


def _load_sdk_doc(root, owner):
    if not owner:
        return None
    path = root / "data/sdks" / f"{owner}.yaml"
    if not path.is_file():
        return None
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=sdk_review.YAML_LOADER)
    return doc if isinstance(doc, dict) else None


def _classify_module(doc, evidence, coordinate, owner, refs, prefixes):
    # Prioritize verified capabilities, including ad-measurement as an explicit supplemental scope.
    if doc and any(
        isinstance(item, dict) and item.get("kind") in CAPABILITY_FILTERS
        for item in (doc.get("capabilities") or ())
    ):
        return "verified"

    shared = set(doc.get("sharedComponents") or ()) if doc else set()
    components = [
        name
        for item in (evidence.get("components") or ())
        if isinstance(item, dict) and (name := item.get("name", "")) and name not in shared
    ]
    versions = evidence.get("versions") or {}
    deps = [
        dep
        for ref in refs
        for dep in (versions.get(ref.split("@", 1)[1], {}).get("dependencies") or ())
    ]
    names = (owner, doc.get("name", ""), doc.get("category", "")) if doc else ()
    if sdk_review.has_clue((coordinate, *names, *components, *deps)):
        return "candidate"

    if prefixes:
        targets = {coordinate.split(":", 1)[0], *components}
        if doc:
            targets |= set(doc.get("components") or ()) - shared
        if sdk_review.has_exodus_match({t for t in targets if t}, prefixes):
            return "candidate"

    return "other"


def select_pending(store, selectors=(), *, include_all=False):
    """Select and prioritize pending releases without mutating state or downloading."""
    check_snapshot(store)
    raw = sdk_batch.pending(store, selectors, include_all=True)
    if selectors:
        return [PendingModule("selected", c, o, r, refs) for c, o, r, refs in raw]

    prefixes = sdk_review.exodus_prefixes(store.root)
    doc_cache = {}
    grouped = {queue: [] for queue in QUEUES}
    for coordinate, owner, repository, refs in raw:
        if owner not in doc_cache:
            doc_cache[owner] = _load_sdk_doc(store.root, owner)
        evidence = store.evidence(coordinate) or {}
        queue = _classify_module(doc_cache[owner], evidence, coordinate, owner, refs, prefixes)
        if queue == "other" and not include_all:
            continue
        grouped[queue].append(PendingModule(queue, coordinate, owner, repository, refs))

    return [
        item
        for queue in QUEUES
        for item in sorted(grouped[queue], key=lambda m: m.coordinate)
    ]


def _item_fingerprint(store, item):
    evidence = store.evidence(item.coordinate) or {}
    versions = evidence.get("versions") if isinstance(evidence, dict) else {}
    rows = []
    for ref in sorted(item.refs):
        meta = versions.get(ref.split("@", 1)[1]) if isinstance(versions, dict) else None
        meta = meta if isinstance(meta, dict) else {}
        rows.append([ref, meta.get("sha256", ""), sorted(meta.get("dependencies") or ())])
    payload = json.dumps(
        {
            "owner": item.owner,
            "repository": item.repository,
            "refs": rows,
            "validatorVersion": sdk_proposal.VALIDATOR_VERSION,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_state(work):
    path = work / STATE_FILE
    if not path.is_file():
        return {"cursors": {}, "failures": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid refresh state {path}: {exc}") from exc
    require(isinstance(data, dict), f"Invalid refresh state {path}: expected JSON object")
    cursors = data.get("cursors", {})
    failures = data.get("failures", {})
    require(
        isinstance(cursors, dict)
        and all(isinstance(k, str) and isinstance(v, str) for k, v in cursors.items()),
        f"Invalid refresh state {path}: invalid cursors",
    )
    require(isinstance(failures, dict), f"Invalid refresh state {path}: invalid failures")
    for coord, entry in failures.items():
        snap = entry.get("snapshot_id") if isinstance(entry, dict) else False
        require(
            isinstance(coord, str)
            and isinstance(entry, dict)
            and isinstance(entry.get("fingerprint"), str)
            and bool(entry["fingerprint"])
            and (snap is None or (isinstance(snap, str) and bool(snap))),
            f"Invalid refresh state {path}: invalid failure entry for {coord!r}",
        )
    return {
        "cursors": dict(cursors),
        "failures": {
            c: {"fingerprint": e["fingerprint"], "snapshot_id": e.get("snapshot_id")}
            for c, e in failures.items()
        },
    }


def save_state(work, state):
    sdk_batch.save(work / STATE_FILE, json.dumps(state, indent=2, sort_keys=True) + "\n")


def _plan_run(store, items, state, snapshot_id, *, include_all=False):
    """Order unattended items: untried first, previously failed last, same-snapshot skipped."""
    pending_coords = {item.coordinate for item in items}
    stale = [coord for coord in state["failures"] if coord not in pending_coords]
    for coord in stale:
        del state["failures"][coord]

    active = items if include_all else [item for item in items if item.queue != "other"]
    rotated = []
    for queue in QUEUES:
        entries = [item for item in active if item.queue == queue]
        cursor = state["cursors"].get(queue)
        if cursor:
            entries = (
                [i for i in entries if i.coordinate > cursor]
                + [i for i in entries if i.coordinate <= cursor]
            )
        rotated.extend(entries)

    untried, retry_later, skipped = [], [], 0
    for item in rotated:
        fp = _item_fingerprint(store, item)
        prev = state["failures"].get(item.coordinate)
        if prev and prev["fingerprint"] == fp:
            if snapshot_id is not None and prev["snapshot_id"] == snapshot_id:
                skipped += 1
                continue
            retry_later.append((item, fp))
        else:
            untried.append((item, fp))
    return untried + retry_later, skipped, bool(stale)


def _process_item(store, work, item, client, catalog, agent):
    with tempfile.TemporaryDirectory(prefix="sdk-refresh-") as stage:
        files = sdk_batch.archives(Path(stage), client, item.repository, item.refs)
        digests = {ref: aar_digest(path) for ref, path in files.items()}
        reused = set(sdk_delta.reuse_identical(store, item.owner, files, digests, catalog) or ())
        remaining = {ref: path for ref, path in files.items() if ref not in reused}
        if not remaining:
            return ("reused",)
        outcome = sdk_proposal.review(
            store,
            item.owner,
            remaining,
            {ref: digests[ref] for ref in remaining},
            catalog,
            work,
            agent,
            client,
        )
        require(
            outcome in ("imported", "excluded", "cached"),
            f"{item.coordinate}: unexpected review outcome {outcome!r}",
        )
        return ("reused", outcome) if reused else (outcome,)


def refresh(
    store,
    work,
    mode,
    selectors=(),
    *,
    limit=None,
    agent=None,
    client=None,
    include_all=False,
    snapshot_id=None,
):
    """List or incrementally refresh pending SDK releases."""
    if limit is not None:
        require(limit > 0, "--limit must be positive")
    items = select_pending(
        store,
        selectors,
        include_all=include_all or (mode == "run" and not selectors),
    )
    if mode == "list":
        for item in (items[:limit] if limit is not None else items):
            print(f"{item.queue}\t{' '.join(sorted(item.refs))}")
        return 0

    require(bool(agent), "run requires --agent")
    if selectors:
        state, plan, skipped, pruned = None, [(item, None) for item in items], 0, False
    else:
        state = load_state(work)
        plan, skipped, pruned = _plan_run(
            store, items, state, snapshot_id, include_all=include_all
        )
        if pruned:
            save_state(work, state)

    catalog = import_context(store.root) if plan else None
    client = client or HttpClient()
    counts = Counter()
    attempted = 0
    for item, fp in plan:
        if limit is not None and attempted >= limit:
            break
        dirty = False
        try:
            statuses = _process_item(store, work, item, client, catalog, agent)
            counts.update(statuses)
            did_work = statuses != ("cached",)
            if did_work:
                attempted += 1
            if state is not None:
                if state["failures"].pop(item.coordinate, None) is not None:
                    dirty = True
                if did_work:
                    state["cursors"][item.queue] = item.coordinate
                    dirty = True
            print(f"{item.coordinate}: {'+'.join(statuses)} ({len(item.refs)} refs)")
        except (
            OSError,
            ValueError,
            BadZipFile,
            ParseError,
            yaml.YAMLError,
            subprocess.SubprocessError,
        ) as exc:
            counts["errors"] += 1
            attempted += 1
            if state is not None:
                state["failures"][item.coordinate] = {
                    "fingerprint": fp,
                    "snapshot_id": snapshot_id,
                }
                state["cursors"][item.queue] = item.coordinate
                dirty = True
            print(f"{item.coordinate}: error: {exc}", file=sys.stderr)
        finally:
            if dirty:
                save_state(work, state)

    print(
        f"Summary: imported={counts['imported']} reused={counts['reused']} "
        f"excluded={counts['excluded']} cached={counts['cached']} "
        f"skipped={skipped} errors={counts['errors']}"
    )
    return counts["errors"]


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode", choices=("list", "run"), help="List pending modules or run incremental refresh"
    )
    parser.add_argument("modules", nargs="*", metavar="group:artifact[@version]")
    parser.add_argument("--state-dir", type=Path, help="Crawler state directory")
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=ROOT / ".local/sdk-refresh",
        help="Directory for refresh progress and proposal cache",
    )
    parser.add_argument("--limit", type=int, default=None, help="Maximum attempted modules per run")
    parser.add_argument(
        "--all", action="store_true", help="Include unrelated modules outside priority queues"
    )
    parser.add_argument("--snapshot-id", default=None, help="Immutable crawl snapshot identifier")
    parser.add_argument(
        "--agent", nargs=argparse.REMAINDER, help="Command and arguments for proposal review"
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.limit is not None and args.limit <= 0:
        parser.error("--limit must be positive")
    if (args.mode == "run") != bool(args.agent):
        parser.error("run requires --agent; list does not accept --agent")
    try:
        store = Store(ROOT, state_dir=args.state_dir)
        errors = refresh(
            store,
            args.work_dir,
            args.mode,
            args.modules,
            limit=args.limit,
            agent=args.agent,
            include_all=args.all,
            snapshot_id=args.snapshot_id,
        )
    except (OSError, ValueError, yaml.YAMLError) as exc:
        parser.error(str(exc))
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
