#!/usr/bin/env python3
"""Offline PR contribution policy and quality checks for blocker-catalog."""

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml

from rulelib import COMPONENT_SOURCES, ROOT, RuleError, UniqueKeyLoader, component_name
from sdk_rules import (
    APPROVED_NAMESPACES_PATH,
    SDK_ARCHIVE_PATH,
    capabilities as parse_capabilities,
    capability_key,
    parse_approved_namespaces,
    parse_evidence,
    parse_sdk_archive,
    primary_capability_category,
    source_refs,
    validate_sdk_i18n,
    validate_sdk_icon,
    validate_sdk_website,
    verify_release_additional_packages,
)

FORBIDDEN_EXTENSIONS = frozenset({
    ".aar", ".apk", ".apks", ".xapk", ".dex", ".jar", ".class", ".smali", ".zip", ".so",
})
FORBIDDEN_PREFIXES = (".local/", "out/", ".cache/", ".crawl-state/")
BOILERPLATE_PATTERNS = (
    re.compile(r"^this (?:service|receiver|activity|provider|component) provides (?:essential )?background functionality", re.I),
    re.compile(r"^disabling this component may (?:impact|affect) related features\.?$", re.I),
    re.compile(r"^(?:todo|tbd|n/a|unknown|placeholder)\.?$", re.I),
)
SECRET_PATTERNS = (
    ("WeChat App ID", re.compile(r"\bwx[0-9a-f]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("Stripe key", re.compile(r"\b(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}\b")),
    ("Mapbox token", re.compile(r"\b(?:pk|sk)\.eyJ[A-Za-z0-9._-]{20,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("QQ SDK App ID scheme", re.compile(r"\btencent\d{8,12}\b")),
)


def _check_no_secrets(label, field_name, text, errors):
    if not text:
        return
    for kind, pattern in SECRET_PATTERNS:
        if pattern.search(text):
            errors.append(
                f"{label}: {field_name} must not contain hardcoded credentials or app IDs ({kind})"
            )


def _git(root, *args):
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if proc.returncode != 0:
        raise RuleError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _git_optional(root, *args):
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc.stdout if proc.returncode == 0 else None


def resolve_diff_base(root, base, head):
    """Use merge-base for commit ranges; in working-tree mode default to upstream main merge-base."""
    if base and head:
        merged = _git_optional(root, "merge-base", base, head)
        if merged and merged.strip():
            return merged.strip()
        return base
    if base:
        return base
    for candidate in ("origin/main", "main", "origin/master", "master"):
        merged = _git_optional(root, "merge-base", candidate, "HEAD")
        if merged and merged.strip():
            return merged.strip()
    return "HEAD"


def _changed_entries(root, effective_base, head):
    if head:
        out = _git(root, "diff", "--no-renames", "--name-status", "-z", effective_base, head)
    else:
        out = _git(root, "diff", "--no-renames", "--name-status", "-z", effective_base)
    tokens = [t for t in out.split("\0") if t]
    entries = []
    seen = set()
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        path = tokens[idx + 1]
        idx += 2
        entries.append((status[0], path, None))
        seen.add(path)
    if not head:
        untracked = _git(root, "ls-files", "--others", "--exclude-standard", "-z")
        for path in untracked.split("\0"):
            if path and path not in seen:
                entries.append(("A", path, None))
                seen.add(path)
    return entries


def _read_head_text(root, head, path):
    if head:
        return _git_optional(root, "show", f"{head}:{path}")
    file_path = Path(root) / path
    return file_path.read_text(encoding="utf-8") if file_path.is_file() else None


def _head_file_exists(root, head, path):
    if head:
        return _git_optional(root, "cat-file", "-e", f"{head}:{path}") is not None
    return (Path(root) / path).is_file()


def _check_sdk_display_metadata(root, head, path, base_doc, head_doc, errors):
    if "icon" in head_doc:
        try:
            icon = validate_sdk_icon(head_doc["icon"], f"{path}.icon")
        except RuleError as exc:
            errors.append(str(exc))
        else:
            icon_rel = "data/icons/" + icon.removeprefix("icon/")
            if not _head_file_exists(root, head, icon_rel):
                errors.append(f"{path}: missing icon {icon!r}")
    if "website" in head_doc:
        try:
            validate_sdk_website(head_doc["website"], f"{path}.website")
        except RuleError as exc:
            errors.append(str(exc))
    if "i18n" in head_doc:
        try:
            validated_i18n = validate_sdk_i18n(head_doc["i18n"], f"{path}.i18n")
        except RuleError as exc:
            errors.append(str(exc))
        else:
            base_i18n = base_doc.get("i18n") if isinstance(base_doc, dict) else None
            if head_doc["i18n"] != base_i18n:
                for lang, entry in validated_i18n.items():
                    desc = entry.get("description")
                    if desc and any(pattern.search(desc) for pattern in BOILERPLATE_PATTERNS):
                        errors.append(
                            f"{path}: i18n.{lang}.description looks like generic boilerplate ({desc!r})"
                        )
                    _check_no_secrets(path, f"i18n.{lang}.description", desc, errors)


def _check_component_record(label, base_doc, head_doc, errors, notices):
    if not isinstance(head_doc, dict):
        errors.append(f"{label}: component record must be a YAML mapping")
        return
    en = (head_doc.get("i18n") or {}).get("en") or {}
    desc = (en.get("description") or "").strip()
    disable_effect = (en.get("disableEffect") or "").strip()

    base_en = ((base_doc.get("i18n") or {}).get("en") or {}) if isinstance(base_doc, dict) else {}
    base_desc = (base_en.get("description") or "").strip()
    if not desc and (base_doc is None or base_desc):
        errors.append(f"{label}: requires a non-empty i18n.en.description")
    for text, field in ((desc, "description"), (disable_effect, "disableEffect")):
        if text and any(pattern.search(text) for pattern in BOILERPLATE_PATTERNS):
            errors.append(f"{label}: i18n.en.{field} looks like generic boilerplate ({text!r})")
    i18n = head_doc.get("i18n") or {}
    if isinstance(i18n, dict):
        for lang, entry in i18n.items():
            if not isinstance(entry, dict):
                continue
            for field in ("description", "disableEffect"):
                val = entry.get(field)
                if isinstance(val, str):
                    _check_no_secrets(label, f"i18n.{lang}.{field}", val, errors)

    rec = head_doc.get("recommendToBlock")
    if base_doc is None and rec is True:
        notices.append(f"recommendToBlock=true added on {label}")
    elif isinstance(base_doc, dict) and base_doc.get("recommendToBlock") is False and rec is True:
        notices.append(f"recommendToBlock flipped false -> true on {label}")


def _check_additional_packages_policy(path, sdk_id, head_doc, prior_packages, approved_namespaces, head_evidence_map, errors):
    """Fail closed when additionalPackages are added without valid per-release approved evidence."""
    raw_pkgs = head_doc.get("additionalPackages")
    if raw_pkgs is None:
        return
    if not isinstance(raw_pkgs, list):
        errors.append(f"{path}: additionalPackages must be a list")
        return
    head_set = set(raw_pkgs)
    prior_set = set(prior_packages)
    if prior_set - head_set:
        errors.append(
            f"{path}: removing existing additionalPackages requires maintainer review (--allow-history-rewrite)"
        )
    if not (head_set - prior_set):
        return
    if not isinstance(head_evidence_map, dict) or not head_evidence_map:
        errors.append(
            f"{path}: unauthorized additionalPackages without valid evidence/sdks/{sdk_id}.json"
        )
        return
    probe_module = {
        "id": sdk_id,
        "variants": head_doc.get("variants") or {},
        "additionalPackages": raw_pkgs,
    }
    try:
        verify_release_additional_packages(
            probe_module,
            head_evidence_map,
            prior_packages=prior_set,
            approved_namespaces=approved_namespaces,
        )
    except (RuleError, ValueError, KeyError, TypeError) as exc:
        errors.append(f"{path}: unauthorized additionalPackages ({exc})")


def _check_sdk_doc(
    root,
    head,
    path,
    base_raw,
    head_raw,
    allow_history_rewrite,
    errors,
    notices,
    added_releases,
    *,
    allow_v2_rule_link=False,
    approved_namespaces=None,
    head_evidence_map=None,
):
    head_doc = yaml.load(head_raw, Loader=UniqueKeyLoader)
    if not isinstance(head_doc, dict):
        return
    sdk_id = head_doc.get("id") or Path(path).stem
    base_doc = yaml.load(base_raw, Loader=UniqueKeyLoader) if base_raw is not None else None
    if not isinstance(base_doc, dict):
        base_doc = None

    _check_sdk_display_metadata(root, head, path, base_doc, head_doc, errors)

    # Check inline component descriptions with the exact same quality rules as standalone files.
    base_comps = (base_doc.get("components") or {}) if base_doc else {}
    head_comps = head_doc.get("components") or {}
    if isinstance(head_comps, dict):
        for comp_name, comp_rec in sorted(head_comps.items()):
            if comp_rec is None:
                continue
            prior_rec = base_comps.get(comp_name) if isinstance(base_comps, dict) else None
            if prior_rec != comp_rec:
                _check_component_record(f"{path}#{comp_name}", prior_rec, comp_rec, errors, notices)

    head_variants = head_doc.get("variants") or {}
    head_refs = {ref for v in head_variants.values() if isinstance(v, dict) for ref in source_refs(v.get("sources") or {})}
    if base_doc is None:
        if not allow_history_rewrite:
            raw_caps = head_doc.get("capabilities")
            if not isinstance(raw_caps, list) or not raw_caps:
                errors.append(
                    f"{path}: new SDK module requires at least one verified in-scope capability"
                )
            else:
                try:
                    parsed_caps = parse_capabilities(raw_caps, path)
                    expected_cat = primary_capability_category(parsed_caps)
                    if head_doc.get("category") != expected_cat:
                        errors.append(
                            f"{path}: new SDK category must be {expected_cat!r} for declared capabilities"
                        )
                except RuleError as exc:
                    errors.append(str(exc))
            for reserved_field in ("v2RuleId", "sharedComponents"):
                if reserved_field in head_doc:
                    if reserved_field == "v2RuleId" and allow_v2_rule_link:
                        continue
                    errors.append(
                        f"{path}: new community SDK must not set {reserved_field} without maintainer review"
                    )
            _check_additional_packages_policy(
                path, sdk_id, head_doc, set(), approved_namespaces, head_evidence_map, errors
            )
        if "v2RuleId" in head_doc and (allow_history_rewrite or allow_v2_rule_link):
            notices.append(f"{path}: v2RuleId linked ({head_doc['v2RuleId']})")
        for ref in head_refs:
            added_releases.add((sdk_id, ref))
        return

    if not allow_history_rewrite:
        for immutable_field in ("category", "v2RuleId", "sharedComponents"):
            if base_doc.get(immutable_field) != head_doc.get(immutable_field):
                if immutable_field == "v2RuleId" and allow_v2_rule_link:
                    continue
                errors.append(
                    f"{path}: modifying {immutable_field} on an existing SDK requires maintainer review (--allow-history-rewrite)"
                )
        if base_doc.get("additionalPackages") != head_doc.get("additionalPackages"):
            _check_additional_packages_policy(
                path,
                sdk_id,
                head_doc,
                set(base_doc.get("additionalPackages") or ()),
                approved_namespaces,
                head_evidence_map,
                errors,
            )
        base_caps = base_doc.get("capabilities") or []
        head_caps = head_doc.get("capabilities") or []
        parsed_head_caps = None
        if head_caps and head_caps != base_caps:
            try:
                parsed_head_caps = parse_capabilities(head_caps, path)
            except RuleError as exc:
                errors.append(str(exc))
        if base_caps:
            try:
                base_cap_keys = {capability_key(item) for item in parse_capabilities(base_caps, path)}
                if parsed_head_caps is None:
                    head_cap_keys = (
                        {capability_key(item) for item in parse_capabilities(head_caps, path)}
                        if head_caps
                        else set()
                    )
                else:
                    head_cap_keys = {capability_key(item) for item in parsed_head_caps}
                removed_caps = sorted(base_cap_keys - head_cap_keys)
                if removed_caps:
                    removed_kinds = ", ".join(sorted({kind for kind, _ in removed_caps}))
                    errors.append(
                        f"{path}: removed historical capability(s) ({removed_kinds}); "
                        "requires maintainer review (--allow-history-rewrite)"
                    )
            except RuleError as exc:
                if not errors:
                    errors.append(str(exc))

    base_variants = base_doc.get("variants") or {}
    removed_variants = sorted(set(base_variants) - set(head_variants))
    if removed_variants and not allow_history_rewrite:
        errors.append(f"{path}: removed historical variant(s): {', '.join(removed_variants)}")

    for key, before in base_variants.items():
        current = head_variants.get(key)
        if not isinstance(before, dict) or not isinstance(current, dict):
            continue
        if not allow_history_rewrite:
            for field in ("allOf", "initialization"):
                if before.get(field) != current.get(field):
                    errors.append(f"{path}: variant {key} mutated historical {field}; add a new variant instead")
            before_vrefs = set(source_refs(before.get("sources") or {}))
            current_vrefs = set(source_refs(current.get("sources") or {}))
            dropped = sorted(before_vrefs - current_vrefs)
            if dropped:
                errors.append(f"{path}: variant {key} removed historical release(s): {', '.join(dropped[:5])}")

    base_refs = {ref for v in base_variants.values() if isinstance(v, dict) for ref in source_refs(v.get("sources") or {})}
    for ref in head_refs - base_refs:
        added_releases.add((sdk_id, ref))
    if base_doc.get("v2RuleId") != head_doc.get("v2RuleId"):
        notices.append(f"{path}: v2RuleId changed ({base_doc.get('v2RuleId')} -> {head_doc.get('v2RuleId')})")


def _check_evidence_history(path, base_raw, head_raw, allow_history_rewrite, errors, added_releases, modified_releases):
    sdk_id = Path(path).stem
    head_map = parse_evidence(head_raw, path)
    if base_raw is None:
        for ref in head_map:
            added_releases.add((sdk_id, ref))
            modified_releases.add((sdk_id, ref))
        return
    base_map = parse_evidence(base_raw, path)
    for ref, old_rec in base_map.items():
        if ref not in head_map:
            if not allow_history_rewrite:
                errors.append(f"{path}: removed historical evidence entry {ref}")
            continue
        new_rec = head_map[ref]
        if old_rec.get("aarSha256") != new_rec.get("aarSha256") and not allow_history_rewrite:
            errors.append(
                f"{path}: mutated existing aarSha256 for {ref} "
                f"({old_rec.get('aarSha256')} -> {new_rec.get('aarSha256')})"
            )
        if old_rec != new_rec:
            modified_releases.add((sdk_id, ref))
    for ref in set(head_map) - set(base_map):
        added_releases.add((sdk_id, ref))
        modified_releases.add((sdk_id, ref))


def check_contribution(
    root,
    *,
    base=None,
    head=None,
    max_components=500,
    max_sdks=5,
    max_releases=25,
    allow_history_rewrite=False,
    allow_v2_rule_link=False,
    allow_head_namespaces=False,
    allow_large=False,
):
    """Run offline PR policy checks and return (errors, notices, stats)."""
    root = Path(root)
    effective_base = resolve_diff_base(root, base, head)
    if allow_head_namespaces:
        ns_raw = _read_head_text(root, head, APPROVED_NAMESPACES_PATH.as_posix())
    else:
        ns_raw = _git_optional(root, "show", f"{effective_base}:{APPROVED_NAMESPACES_PATH.as_posix()}")
    approved_namespaces = parse_approved_namespaces(ns_raw) if ns_raw else {}
    entries = _changed_entries(root, effective_base, head)
    errors = []
    notices = []
    added_releases = set()
    modified_releases = set()
    sdks_touched = set()
    stats = {
        "components_changed": 0,
        "sdks_changed": 0,
        "rules_changed": 0,
        "releases_added": 0,
        "releases_to_verify": 0,
    }

    for status, path, _old_path in entries:
        lower = path.lower()
        if any(lower.startswith(prefix) for prefix in FORBIDDEN_PREFIXES):
            errors.append(f"{path}: generated or local scratch paths must not be committed")
            continue
        if Path(lower).suffix in FORBIDDEN_EXTENSIONS:
            errors.append(f"{path}: binary/archive/bytecode files must not be committed")
            continue
        if status == "D":
            if (
                path.startswith("evidence/sdks/")
                or path.startswith("data/sdks/")
                or path == APPROVED_NAMESPACES_PATH.as_posix()
                or path == SDK_ARCHIVE_PATH.as_posix()
            ) and not allow_history_rewrite:
                errors.append(f"{path}: deleting SDK definitions, evidence, archive, or namespace policy requires maintainer review (--allow-history-rewrite)")
            continue
        if path == APPROVED_NAMESPACES_PATH.as_posix():
            head_raw = _read_head_text(root, head, path)
            if head_raw is not None:
                try:
                    parse_approved_namespaces(head_raw, path)
                except RuleError as exc:
                    errors.append(str(exc))
            notices.append(f"Maintainer review required: approved SDK implementation roots modified ({path})")
            continue
        if path == SDK_ARCHIVE_PATH.as_posix():
            head_raw = _read_head_text(root, head, path)
            if head_raw is not None:
                try:
                    parse_sdk_archive(head_raw, path)
                except RuleError as exc:
                    errors.append(str(exc))
            notices.append(f"Maintainer review required: archived SDK index modified ({path})")
            continue

        # Classify paths before reading UTF-8 text so binary assets (e.g. PNG icons) are never decoded.
        if path.startswith(COMPONENT_SOURCES.as_posix() + "/") and path.endswith(".yaml"):
            stats["components_changed"] += 1
            rel = Path(path).relative_to(COMPONENT_SOURCES)
            try:
                component_name(rel)
            except RuleError as exc:
                errors.append(str(exc))
            head_raw = _read_head_text(root, head, path)
            base_raw = _git_optional(root, "show", f"{effective_base}:{path}")
            if head_raw is not None:
                head_doc = yaml.load(head_raw, Loader=UniqueKeyLoader)
                base_doc = yaml.load(base_raw, Loader=UniqueKeyLoader) if base_raw is not None else None
                _check_component_record(path, base_doc, head_doc, errors, notices)
        elif path.startswith("data/sdks/") and path.endswith(".yaml"):
            sdk_stem = Path(path).stem
            sdks_touched.add(sdk_stem)
            head_raw = _read_head_text(root, head, path)
            base_raw = _git_optional(root, "show", f"{effective_base}:{path}")
            ev_path = f"evidence/sdks/{sdk_stem}.json"
            ev_raw = _read_head_text(root, head, ev_path)
            head_ev_map = None
            if ev_raw is not None:
                try:
                    head_ev_map = parse_evidence(ev_raw, ev_path)
                except (RuleError, ValueError):
                    head_ev_map = None
            if head_raw is not None:
                _check_sdk_doc(
                    root,
                    head,
                    path,
                    base_raw,
                    head_raw,
                    allow_history_rewrite,
                    errors,
                    notices,
                    added_releases,
                    allow_v2_rule_link=allow_v2_rule_link,
                    approved_namespaces=approved_namespaces,
                    head_evidence_map=head_ev_map,
                )
        elif path.startswith("evidence/sdks/") and path.endswith(".json"):
            sdks_touched.add(Path(path).stem)
            head_raw = _read_head_text(root, head, path)
            base_raw = _git_optional(root, "show", f"{effective_base}:{path}")
            if head_raw is not None:
                _check_evidence_history(
                    path, base_raw, head_raw, allow_history_rewrite, errors, added_releases, modified_releases
                )
        elif path.startswith("data/rules/") and path.endswith(".yaml"):
            stats["rules_changed"] += 1
            notices.append(f"Curated general rule modified: {path}")

    stats["sdks_changed"] = len(sdks_touched)
    stats["releases_added"] = len(added_releases)
    stats["releases_to_verify"] = len(modified_releases | added_releases)

    if not allow_large:
        if stats["components_changed"] > max_components:
            notices.append(
                f"Large PR: {stats['components_changed']} component files changed "
                f"(over {max_components}; consider splitting very large apps by module or component type)"
            )
        if stats["sdks_changed"] > max_sdks:
            notices.append(
                f"Large PR: {stats['sdks_changed']} SDK modules changed "
                f"(recommended community limit: {max_sdks})"
            )
        if stats["releases_added"] > max_releases:
            notices.append(
                f"Large PR: {stats['releases_added']} SDK releases added "
                f"(recommended community limit: {max_releases})"
            )
        if stats["releases_to_verify"] > max_releases:
            notices.append(
                f"Large SDK verification: {stats['releases_to_verify']} SDK releases require CI AAR "
                f"verification (default CI cap: {max_releases}; maintainer verification is required)"
            )
    return errors, notices, stats


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument(
        "--base",
        help="Base git ref/SHA (defaults to merge-base with origin/main or main, falling back to HEAD)",
    )
    parser.add_argument("--head", help="Head git ref/SHA (omit to check working tree against --base)")
    parser.add_argument("--max-components", type=int, default=500)
    parser.add_argument("--max-sdks", type=int, default=5)
    parser.add_argument("--max-releases", type=int, default=25)
    parser.add_argument("--allow-history-rewrite", action="store_true")
    parser.add_argument(
        "--allow-v2-rule-link",
        action="store_true",
        help="Maintainer-only: allow setting or updating v2RuleId without relaxing immutable history checks",
    )
    parser.add_argument(
        "--allow-head-namespaces",
        action="store_true",
        help="Maintainer-only: evaluate additionalPackages against head config/sdk-namespaces.yaml",
    )
    parser.add_argument("--allow-large", action="store_true")
    args = parser.parse_args(argv)

    errors, notices, stats = check_contribution(
        args.root,
        base=args.base,
        head=args.head,
        max_components=args.max_components,
        max_sdks=args.max_sdks,
        max_releases=args.max_releases,
        allow_history_rewrite=args.allow_history_rewrite,
        allow_v2_rule_link=args.allow_v2_rule_link,
        allow_head_namespaces=args.allow_head_namespaces,
        allow_large=args.allow_large,
    )
    print(
        f"Contribution check: {stats['sdks_changed']} SDK(s), "
        f"{stats['components_changed']} component(s), "
        f"{stats['rules_changed']} general rule(s), "
        f"{stats['releases_added']} added release(s)"
    )
    for note in notices:
        print(f"NOTICE: {note}")
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
