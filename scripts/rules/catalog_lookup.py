#!/usr/bin/env python3
"""Fast read-only coverage lookup across components, SDK definitions, and curated general rules."""

import argparse
import json
import re
import sys
from pathlib import Path

import yaml

from rulelib import COMPONENT_SOURCES, ROOT, RuleError, UniqueKeyLoader, load_snapshot, load_sources, merge_keywords
from sdk_rules import component_path, owner_class


def _normalize_query(raw):
    text = raw.strip()
    if not text:
        return None
    return text


def _lookup_component(root, query):
    comp_root = Path(root) / COMPONENT_SOURCES
    if query.endswith("."):
        parts = [p for p in query.rstrip(".").split(".") if p]
        target_dir = comp_root.joinpath(*parts) if parts else comp_root
        if not target_dir.is_dir():
            return {"exact": False, "underPrefixCount": 0}
        count = sum(1 for _ in target_dir.rglob("*.yaml"))
        return {"exact": False, "underPrefixCount": count}
    if "." not in query:
        return {"exact": False, "underPrefixCount": 0}
    try:
        rel = component_path(query)
    except (RuleError, ValueError):
        return {"exact": False, "underPrefixCount": 0}
    return {"exact": (comp_root / rel).is_file(), "underPrefixCount": 0}


def _scan_sdks(root, queries):
    """Scan data/sdks/*.yaml once using fast text pre-filtering before YAML parsing."""
    sdks_dir = Path(root) / "data/sdks"
    matches = {q: {"componentOwner": [], "markerOrPackage": []} for q in queries}
    if not sdks_dir.is_dir() or not queries:
        return matches

    # Build fast search tokens: both dotted (class:/components) and slash-separated (method:L...;).
    needles = [(q, q.rstrip("."), q.rstrip(".").replace(".", "/")) for q in queries]
    for path in sorted(sdks_dir.glob("*.yaml")):
        raw = path.read_text(encoding="utf-8")
        has_add_pkgs = "additionalPackages:" in raw
        hit_queries = [q for q, dotted, slashed in needles if dotted in raw or slashed in raw or has_add_pkgs]
        if not hit_queries:
            continue
        try:
            doc = yaml.load(raw, Loader=UniqueKeyLoader)
        except yaml.YAMLError:
            continue
        if not isinstance(doc, dict):
            continue
        sdk_id = doc.get("id") or path.stem
        comp_names = set((doc.get("components") or {}).keys()) | set(doc.get("sharedComponents") or ())
        add_pkgs = list(doc.get("additionalPackages") or ())
        marker_classes = set()
        for variant in (doc.get("variants") or {}).values():
            if not isinstance(variant, dict):
                continue
            for fact in variant.get("allOf") or ():
                if isinstance(fact, str) and ":" in fact:
                    try:
                        marker_classes.add(owner_class(fact))
                    except (IndexError, ValueError):
                        pass
        for cap in doc.get("capabilities") or ():
            if isinstance(cap, dict):
                for fact in cap.get("allOf") or ():
                    if isinstance(fact, str) and ":" in fact:
                        try:
                            marker_classes.add(owner_class(fact))
                        except (IndexError, ValueError):
                            pass

        for q in hit_queries:
            is_prefix = q.endswith(".")
            prefix = q if is_prefix else q + "."
            bare = q.rstrip(".")
            if is_prefix:
                if any(c.startswith(prefix) for c in comp_names):
                    matches[q]["componentOwner"].append(sdk_id)
                if (
                    any(c.startswith(prefix) for c in marker_classes)
                    or any(p == bare or p.startswith(prefix) for p in add_pkgs)
                ):
                    matches[q]["markerOrPackage"].append(sdk_id)
            else:
                if q in comp_names:
                    matches[q]["componentOwner"].append(sdk_id)
                if (
                    q in marker_classes
                    or any(c.startswith(prefix) for c in marker_classes)
                    or any(bare == p or bare.startswith(p + ".") for p in add_pkgs)
                ):
                    matches[q]["markerOrPackage"].append(sdk_id)
    return matches


def _scan_rules(root, queries):
    """Match queries against rendered curated general rule keywords (including Exodus-linked keywords)."""
    results = {q: [] for q in queries}
    rules_dir = Path(root) / "data/rules"
    if not rules_dir.is_dir() or not queries:
        return results
    rows = load_sources(Path(root))
    trackers = {}
    if (Path(root) / "upstream/exodus/trackers.json").is_file():
        trackers = load_snapshot(Path(root))
    for path, row in rows:
        upstream_id = (row.get("upstream") or {}).get("exodus")
        tracker = trackers.get(upstream_id) if upstream_id is not None else None
        upstream_kws = tracker.get("code_signature", "") if isinstance(tracker, dict) else ""
        keywords = merge_keywords(upstream_kws, row.get("keywords") or [], row.get("excludeKeywords") or ())
        if not keywords:
            continue
        rule_id = row.get("id")
        en_name = ((row.get("i18n") or {}).get("en") or {}).get("name") or (
            tracker.get("name") if isinstance(tracker, dict) else None
        ) or path.stem
        kw_lowers = [k.lower() for k in keywords if isinstance(k, str) and k]
        for q in queries:
            ql = q.lower()
            if any(kw in ql or (q.endswith(".") and ql in kw) for kw in kw_lowers):
                results[q].append({"id": rule_id, "slug": path.stem, "name": en_name})
    return results


def lookup_catalog(root, queries):
    """Return coverage lookup records for each non-empty class name or package prefix."""
    cleaned = []
    seen = set()
    for raw in queries:
        norm = _normalize_query(raw)
        if norm and norm not in seen:
            seen.add(norm)
            cleaned.append(norm)
    if not cleaned:
        return []
    sdk_hits = _scan_sdks(root, cleaned)
    rule_hits = _scan_rules(root, cleaned)
    out = []
    for q in cleaned:
        comp = _lookup_component(root, q)
        sdk_info = sdk_hits[q]
        rules = rule_hits[q]
        covered = bool(
            comp["exact"]
            or comp["underPrefixCount"] > 0
            or sdk_info["componentOwner"]
            or sdk_info["markerOrPackage"]
            or rules
        )
        out.append({
            "query": q,
            "covered": covered,
            "component": comp,
            "sdks": sdk_info,
            "rules": rules,
        })
    return out


def format_lookup(records):
    lines = []
    for item in records:
        q = item["query"]
        tags = []
        comp = item["component"]
        if comp["exact"]:
            tags.append("component=exact")
        elif comp["underPrefixCount"]:
            tags.append(f"components_under_prefix={comp['underPrefixCount']}")
        if item["sdks"]["componentOwner"]:
            owners = ", ".join(item["sdks"]["componentOwner"][:5])
            tags.append(f"sdk_component=[{owners}]")
        if item["sdks"]["markerOrPackage"]:
            sdks = ", ".join(item["sdks"]["markerOrPackage"][:5])
            tags.append(f"sdk=[{sdks}]")
        if item["rules"]:
            rules = ", ".join(f"{r['id']}:{r['slug']}" for r in item["rules"][:5])
            tags.append(f"rule=[{rules}]")
        status = "COVERED" if item["covered"] else "UNCOVERED"
        detail = "; ".join(tags) if tags else "no catalog match"
        lines.append(f"{status:9s} {q} -> {detail}")
    return "\n".join(lines) + ("\n" if lines else "")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--from-file", type=Path, help="Read newline-delimited queries from file ('-' for stdin)")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    parser.add_argument("queries", nargs="*", help="Class names or dotted package prefixes (e.g. cn.jpush.android.)")
    args = parser.parse_args(argv)

    queries = list(args.queries)
    if args.from_file is not None:
        text = sys.stdin.read() if str(args.from_file) == "-" else args.from_file.read_text(encoding="utf-8")
        for line in text.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                queries.append(stripped)
    if not queries:
        parser.error("Provide at least one class name or package prefix (or --from-file)")

    records = lookup_catalog(args.root, queries)
    if args.as_json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
    else:
        print(format_lookup(records), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
