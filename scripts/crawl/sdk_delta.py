"""Reuse previously reviewed exact-byte SDK releases without re-running analysis."""

from collections import defaultdict
from pathlib import Path

from sdk_capabilities import aar_digest, write_changes
from rulelib import json_text, yaml_text
from sdk_rules import (
    SHA256,
    SOURCE,
    compile_catalog,
    group_releases,
    group_sources,
    parse_module,
    read_evidence,
    read_module,
    require,
    source_refs,
    verify_sdk,
)


def _dependencies(crawl, version):
    entry = crawl["versions"].get(version)
    if not isinstance(entry, dict):
        return None
    deps = entry.get("dependencies")
    if not isinstance(deps, list) or not all(isinstance(item, str) for item in deps):
        return None
    return tuple(sorted(deps))


def _variant_memberships(module):
    memberships = defaultdict(set)
    for key, variant in module["variants"].items():
        for ref in source_refs(variant["sources"]):
            memberships[ref].add(key)
    return {ref: frozenset(keys) for ref, keys in memberships.items()}


def _eligible_matches(coordinate, crawl, old_records, memberships):
    matches = {}
    ambiguous = set()
    for ref, record in old_records.items():
        hist_coordinate, hist_version = ref.split("@")
        if hist_coordinate != coordinate:
            continue
        if "identityClasses" in record:
            continue
        deps = _dependencies(crawl, hist_version)
        vkeys = memberships.get(ref)
        if deps is None or not vkeys:
            continue
        key = (record["aarSha256"], deps)
        if key in ambiguous:
            continue
        candidate = (record, vkeys)
        if key in matches:
            if matches[key] != candidate:
                ambiguous.add(key)
                del matches[key]
        else:
            matches[key] = candidate
    return matches


def reuse_identical(store, owner, files, digests, catalog):
    if not owner or not files:
        return set()
    require(set(digests) == set(files), "digest keys must match files")
    rule_ids, verified = catalog
    if owner not in verified:
        return set()

    coordinates = set()
    for ref, digest in digests.items():
        require(SOURCE.fullmatch(ref), f"invalid source ref: {ref}")
        require(SHA256.fullmatch(digest), f"invalid sha256 for {ref}: {digest}")
        coordinates.add(ref.split("@")[0])
    require(len(coordinates) == 1, "reuse_identical requires a single coordinate")
    coordinate = next(iter(coordinates))

    root = store.root
    source_rel = Path("data/sdks") / (owner + ".yaml")
    proof_rel = Path("evidence/sdks") / (owner + ".json")
    source = root / source_rel
    proof = root / proof_rel
    require(source.is_file() and proof.is_file(), f"missing catalog files for {owner}")

    crawl = store.evidence(coordinate)
    if not isinstance(crawl, dict) or not isinstance(crawl.get("versions"), dict):
        return set()

    module = read_module(source, rule_ids)
    require(module["id"] == owner, f"{source_rel}: module id {module['id']!r} != {owner!r}")
    records = read_evidence(proof)
    if any(ref in records for ref in files):
        return set()

    matches = _eligible_matches(coordinate, crawl, records, _variant_memberships(module))
    if not matches:
        return set()

    reused = {}
    for ref in sorted(files):
        _, version = ref.split("@")
        deps = _dependencies(crawl, version)
        if deps is None:
            continue
        expected = digests[ref]
        match = matches.get((expected, deps))
        if match is None:
            continue
        require(aar_digest(files[ref]) == expected, f"{ref}: archive changed after digesting")
        reused[ref] = match

    if not reused:
        return set()

    additions = defaultdict(set)
    for ref, (template, vkeys) in reused.items():
        records[ref] = template
        for vkey in vkeys:
            additions[vkey].add(ref)
    for vkey, new_refs in additions.items():
        variant = module["variants"][vkey]
        variant["sources"] = group_sources(set(source_refs(variant["sources"])) | new_refs)
    module["variants"] = dict(sorted(module["variants"].items()))

    normalized = parse_module(module, rule_ids, source_rel)
    checked = verify_sdk(root, normalized, records)
    compile_catalog(verified | {owner: checked})
    changes = {
        source_rel: yaml_text(normalized),
        proof_rel: json_text(group_releases(records)),
    }
    write_changes(root, changes)
    verified[owner] = checked
    return set(reused)
