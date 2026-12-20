#!/usr/bin/env python3
"""Independently verify changed SDK evidence in a PR against allowlisted public Maven AARs."""

import argparse
import hashlib
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

import yaml

_CRAWL_DIR = str(Path(__file__).resolve().parents[1] / "crawl")
if _CRAWL_DIR not in sys.path:
    sys.path.append(_CRAWL_DIR)

from indexlib.behavior import inspect_behavior
from indexlib.http import DownloadTooLarge, HttpClient
from indexlib.sdk import MAX_AAR, inspect_aar
from rulelib import ROOT, RuleError, UniqueKeyLoader, load_sources
from sdk_rules import (
    ALLOWED_MAVEN_HOSTS,
    APPROVED_NAMESPACES_PATH,
    PUBLIC_MAVEN_REPOS,
    SOURCE,
    VENDOR_MAVEN_REPOS,
    approved_inspection_options,
    call_markers,
    capability_key,
    component_names,
    owner_class,
    parse_approved_namespaces,
    parse_evidence,
    parse_module,
    read_evidence,
    repositories_for_coordinate,
    requirements,
    verify_evidence,
    verify_release_additional_packages,
)

DEFAULT_MAX_AARS = 25
DEFAULT_MAX_TOTAL_BYTES = 250 * 1024 * 1024


def _git_output(root, *args):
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


def _resolve_base(root, base, head):
    if base and head:
        merged = _git_optional(root, "merge-base", base, head)
        if merged and merged.strip():
            return merged.strip()
    return base


def _expand_evidence(raw, label="evidence"):
    if not raw:
        return {}
    return parse_evidence(raw, label)


def _verification_signature(yaml_text):
    """Extract only bytecode-verification-relevant fields so metadata-only edits avoid re-downloads."""
    if not yaml_text:
        return None
    doc = yaml.load(yaml_text, Loader=UniqueKeyLoader)
    if not isinstance(doc, dict):
        return None
    comps = doc.get("components")
    comp_keys = sorted(comps.keys()) if isinstance(comps, dict) else []
    return {
        "variants": doc.get("variants"),
        "capabilities": doc.get("capabilities"),
        "additionalPackages": doc.get("additionalPackages"),
        "sharedComponents": doc.get("sharedComponents"),
        "componentKeys": comp_keys,
    }


def affected_sdk_releases(root, base, head=None):
    """Return {sdk_id: sorted_refs} for SDK releases whose verifiable source or evidence changed."""
    effective_base = _resolve_base(root, base, head)
    diff_args = (
        ["diff", "--no-renames", "--name-only", effective_base, head]
        if head
        else ["diff", "--no-renames", "--name-only", effective_base]
    )
    changed_paths = {p.strip() for p in _git_output(root, *diff_args).splitlines() if p.strip()}
    if not head:
        untracked = _git_output(root, "ls-files", "--others", "--exclude-standard")
        changed_paths.update(p.strip() for p in untracked.splitlines() if p.strip())

    sdk_ids = set()
    for path in changed_paths:
        if path.startswith("data/sdks/") and path.endswith(".yaml"):
            sdk_ids.add(Path(path).stem)
        elif path.startswith("evidence/sdks/") and path.endswith(".json"):
            sdk_ids.add(Path(path).stem)

    affected = {}
    for sdk_id in sorted(sdk_ids):
        yaml_rel = f"data/sdks/{sdk_id}.yaml"
        ev_rel = f"evidence/sdks/{sdk_id}.json"
        head_yaml = _git_optional(root, "show", f"{head}:{yaml_rel}") if head else (
            (Path(root) / yaml_rel).read_text(encoding="utf-8") if (Path(root) / yaml_rel).is_file() else None
        )
        head_ev_raw = _git_optional(root, "show", f"{head}:{ev_rel}") if head else (
            (Path(root) / ev_rel).read_text(encoding="utf-8") if (Path(root) / ev_rel).is_file() else None
        )
        if head_yaml is None or head_ev_raw is None:
            continue
        base_yaml = _git_optional(root, "show", f"{effective_base}:{yaml_rel}")
        base_ev = _expand_evidence(_git_optional(root, "show", f"{effective_base}:{ev_rel}"), ev_rel)
        head_ev = _expand_evidence(head_ev_raw, ev_rel)

        changed_refs = {
            ref for ref, rec in head_ev.items()
            if ref not in base_ev or base_ev[ref] != rec
        }
        if not changed_refs and _verification_signature(base_yaml) != _verification_signature(head_yaml):
            changed_refs = set(head_ev.keys())
        if changed_refs:
            affected[sdk_id] = sorted(changed_refs)
    return affected


def _fetch_public_aar(
    client,
    ref,
    repositories=PUBLIC_MAVEN_REPOS,
    *,
    vendor_repositories=VENDOR_MAVEN_REPOS,
):
    """Return ('ok', bytes, repo), ('not_found', None, reason), or ('error', None, reason)."""
    if not SOURCE.fullmatch(ref):
        return "error", None, f"Invalid artifact reference: {ref}"
    coordinate, version = ref.split("@")
    group, artifact = coordinate.split(":")
    try:
        candidate_repos = repositories_for_coordinate(
            coordinate,
            repositories=repositories,
            vendor_repositories=vendor_repositories,
        )
    except RuleError as exc:
        return "error", None, str(exc)
    encoded_ver = quote(version, safe="")
    for repo in candidate_repos:
        url = f"{repo}/{group.replace('.', '/')}/{artifact}/{encoded_ver}/{artifact}-{encoded_ver}.aar"
        response = client.get(url, limit=MAX_AAR)
        if response.status == 200:
            return "ok", response.body, repo
        if response.status != 404:
            return "error", None, f"{repo} returned HTTP {response.status}"
    return "not_found", None, "not found on allowlisted public or curated vendor Maven repositories"


def _verify_release_bytes(sdk_id, module, ref, submitted_record, raw, *, approved_namespaces=None):
    """Independently verify AAR digest, declarations, components, and capability paths."""
    actual_sha = hashlib.sha256(raw).hexdigest()
    expected_sha = submitted_record.get("aarSha256")
    if actual_sha != expected_sha:
        raise RuleError(
            f"{sdk_id} {ref}: AAR SHA-256 mismatch (submitted {expected_sha}, downloaded {actual_sha})"
        )

    req_map = requirements(module)
    if ref not in req_map:
        raise RuleError(f"{sdk_id} {ref}: release present in evidence but not referenced by variants")
    required_facts = req_map[ref]
    # component_names(module) already includes both exclusive components and sharedComponents.
    components = component_names(module)

    submitted_namespace = submitted_record.get("namespace")
    allowed_roots, include_bundled = approved_inspection_options(
        approved_namespaces, ref, submitted_namespace
    )
    extracted = inspect_aar(
        raw,
        required_facts,
        components,
        allowed_roots=allowed_roots,
        include_bundled_libs=include_bundled,
    )
    if extracted["namespace"] != submitted_namespace:
        raise RuleError(
            f"{sdk_id} {ref}: namespace mismatch "
            f"(submitted {submitted_namespace!r}, extracted {extracted['namespace']!r})"
        )
    submitted_decls = set(submitted_record.get("declarations", ()))
    extracted_decls = set(extracted.get("declarations", ()))
    missing_decls = sorted(submitted_decls - extracted_decls)
    if missing_decls:
        raise RuleError(f"{sdk_id} {ref}: submitted declarations absent from AAR: {missing_decls[:5]}")

    submitted_comps = set(submitted_record.get("components", ()))
    extracted_comps = set(extracted.get("components", ()))
    missing_comps = sorted(submitted_comps - extracted_comps)
    if missing_comps:
        raise RuleError(f"{sdk_id} {ref}: submitted components absent from AAR: {missing_comps[:5]}")

    behavior = submitted_record.get("behavior")
    if behavior is not None:
        submitted_classes = behavior.get("classes") or {}
        owners = set(submitted_classes.keys())
        verified_roots, verified_bundled = approved_inspection_options(
            approved_namespaces, ref, extracted["namespace"]
        )
        inspected = inspect_behavior(
            raw,
            owners,
            namespace=extracted["namespace"],
            allowed_roots=verified_roots,
            include_bundled_libs=verified_bundled,
        )
        additional_packages = frozenset(module.get("additionalPackages", ()))
        for cls_name, expected_hash in submitted_classes.items():
            info = inspected.get(cls_name)
            if expected_hash is None:
                if info is not None:
                    raise RuleError(f"{sdk_id} {ref}: class {cls_name} is present in AAR but evidence marks it absent")
                continue
            if info is None or info["sha256"] != expected_hash:
                raise RuleError(f"{sdk_id} {ref}: class hash mismatch for {cls_name}")
            if not cls_name.startswith(extracted["namespace"] + "."):
                pkg = cls_name.rpartition(".")[0]
                if pkg not in additional_packages:
                    raise RuleError(f"{sdk_id} {ref}: capability class outside SDK namespace: {cls_name}")

        expected_caps = {capability_key(cap): cap for cap in module.get("capabilities", ())}
        for entry in behavior.get("paths", ()):
            kind = entry.get("kind")
            path = entry.get("path") or []
            markers = call_markers(path, f"{sdk_id} {ref}")
            if (kind, markers) not in expected_caps:
                raise RuleError(f"{sdk_id} {ref}: behavior path references undeclared capability {(kind, markers)}")
            for caller, callee in zip(path, path[1:]):
                caller_cls = owner_class("method:" + caller)
                info = inspected.get(caller_cls)
                if info is None or callee not in info["calls"].get(caller, ()):
                    raise RuleError(
                        f"{sdk_id} {ref}: capability call edge not found in AAR bytecode: {caller} -> {callee}"
                    )


def verify_sdk_changes(
    root,
    *,
    base,
    head=None,
    client=None,
    repositories=PUBLIC_MAVEN_REPOS,
    vendor_repositories=VENDOR_MAVEN_REPOS,
    max_aars=DEFAULT_MAX_AARS,
    max_total_bytes=DEFAULT_MAX_TOTAL_BYTES,
    require_public=False,
    require_complete=True,
    allow_head_namespaces=False,
):
    """Verify changed SDK evidence in [merge-base(base, head)..head] against public AARs."""
    root = Path(root)
    affected = affected_sdk_releases(root, base, head)
    if not affected:
        return {"verified": [], "unverified": [], "skipped": [], "errors": []}

    effective_base = _resolve_base(root, base, head)
    if allow_head_namespaces:
        ns_raw = (
            _git_optional(root, "show", f"{head}:{APPROVED_NAMESPACES_PATH.as_posix()}")
            if head
            else (
                (root / APPROVED_NAMESPACES_PATH).read_text(encoding="utf-8")
                if (root / APPROVED_NAMESPACES_PATH).is_file()
                else None
            )
        )
    else:
        ns_raw = _git_optional(root, "show", f"{effective_base}:{APPROVED_NAMESPACES_PATH.as_posix()}")
    approved_namespaces = parse_approved_namespaces(ns_raw) if ns_raw else {}

    rule_ids = {row["id"] for _, row in load_sources(root)}
    http_client = client if client is not None else HttpClient(
        allowed_hosts=ALLOWED_MAVEN_HOSTS,
        total_limit=max_total_bytes,
    )

    verified = []
    unverified = []
    skipped = []
    errors = []
    attempted = 0

    for sdk_id, refs in sorted(affected.items()):
        yaml_rel = Path("data/sdks") / f"{sdk_id}.yaml"
        ev_rel = Path("evidence/sdks") / f"{sdk_id}.json"
        if head:
            yaml_raw = _git_optional(root, "show", f"{head}:{yaml_rel.as_posix()}")
            ev_raw = _git_optional(root, "show", f"{head}:{ev_rel.as_posix()}")
            doc = yaml.load(yaml_raw, Loader=UniqueKeyLoader)
            evidence_map = _expand_evidence(ev_raw, ev_rel.as_posix())
        else:
            doc = yaml.load((root / yaml_rel).read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
            evidence_map = read_evidence(root / ev_rel)
        module = parse_module(doc, rule_ids, yaml_rel)
        base_yaml = _git_optional(root, "show", f"{effective_base}:{yaml_rel.as_posix()}")
        base_doc = yaml.load(base_yaml, Loader=UniqueKeyLoader) if base_yaml else None
        prior_packages = (
            set(base_doc.get("additionalPackages") or ())
            if isinstance(base_doc, dict)
            else set()
        )
        try:
            verify_evidence(module, evidence_map, approved_namespaces=approved_namespaces)
            verify_release_additional_packages(
                module,
                evidence_map,
                prior_packages=prior_packages,
                approved_namespaces=approved_namespaces,
            )
        except (RuleError, ValueError) as exc:
            errors.append(f"{sdk_id}: evidence/namespace verification failed ({exc})")
            continue

        for ref in refs:
            if attempted >= max_aars:
                skipped.append(f"{sdk_id} {ref} (exceeded max {max_aars} AAR verification attempts per PR)")
                continue
            attempted += 1
            try:
                status, raw, info = _fetch_public_aar(
                    http_client,
                    ref,
                    repositories=repositories,
                    vendor_repositories=vendor_repositories,
                )
            except (DownloadTooLarge, OSError, ValueError) as exc:
                errors.append(f"{sdk_id} {ref}: download/verification failure ({exc})")
                continue
            if status == "error":
                errors.append(f"{sdk_id} {ref}: {info}")
                continue
            if status == "not_found":
                unverified.append(f"{sdk_id} {ref} ({info})")
                continue
            try:
                _verify_release_bytes(
                    sdk_id,
                    module,
                    ref,
                    evidence_map[ref],
                    raw,
                    approved_namespaces=approved_namespaces,
                )
                verified.append(f"{sdk_id} {ref} ({info})")
            except (RuleError, ValueError) as exc:
                errors.append(str(exc))

    if require_public and unverified:
        errors.extend(f"Unverified public AAR: {item}" for item in unverified)
    if require_complete and skipped:
        errors.extend(f"Incomplete verification: {item}" for item in skipped)
    return {
        "verified": verified,
        "unverified": unverified,
        "skipped": skipped,
        "errors": errors,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--base", required=True, help="Base git ref or SHA")
    parser.add_argument("--head", help="Head git ref or SHA (omit for working tree)")
    parser.add_argument("--max-aars", type=int, default=DEFAULT_MAX_AARS)
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_MAX_TOTAL_BYTES)
    parser.add_argument("--require-public", action="store_true", help="Fail if any changed AAR is not on public Maven")
    parser.add_argument("--allow-incomplete", action="store_true", help="Do not fail when --max-aars cap skips releases")
    parser.add_argument(
        "--allow-head-namespaces",
        action="store_true",
        help="Maintainer-only: read config/sdk-namespaces.yaml from head instead of base",
    )
    args = parser.parse_args(argv)

    result = verify_sdk_changes(
        args.root,
        base=args.base,
        head=args.head,
        max_aars=args.max_aars,
        max_total_bytes=args.max_total_bytes,
        require_public=args.require_public,
        require_complete=not args.allow_incomplete,
        allow_head_namespaces=args.allow_head_namespaces,
    )
    for item in result["verified"]:
        print(f"VERIFIED: {item}")
    for item in result["unverified"]:
        print(f"UNVERIFIED: {item}")
    for item in result["skipped"]:
        print(f"SKIPPED: {item}")
    for err in result["errors"]:
        print(f"ERROR: {err}", file=sys.stderr)
    if not any(result.values()):
        print("No changed SDK releases to verify.")
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
