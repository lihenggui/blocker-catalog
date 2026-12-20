#!/usr/bin/env python3
"""Single-SDK contributor prepare/apply workflow backed by existing catalog verifiers."""

from collections import Counter
import hashlib
import io
import json
import re
import shutil
import sys
from pathlib import Path
from urllib.parse import quote
from zipfile import BadZipFile, ZipFile

import yaml

import sdk_analysis
import sdk_batch
import sdk_proposal
from indexlib.http import HttpClient
from indexlib.sdk import MAX_AAR, inspect_aar
from indexlib.storage import Store, valid_coordinate
from sdk_capabilities import aar_digest, import_context

_RULES_DIR = str(Path(__file__).resolve().parents[1] / "rules")
if _RULES_DIR not in sys.path:
    sys.path.append(_RULES_DIR)
from rulelib import ROOT, RuleError, UniqueKeyLoader, json_text, yaml_text
from sdk_rules import (
    ALLOWED_MAVEN_HOSTS,
    PUBLIC_MAVEN_REPOS,
    SOURCE,
    SOURCE_ONLY_SIGNALS,
    VENDOR_MAVEN_REPOS,
    approved_roots_for,
    compile_rules,
    load_approved_namespaces,
    product_id_of,
    read_evidence,
    read_module,
    repositories_for_coordinate,
    require,
)

DEFAULT_WORK_ROOT = Path(".local/contribute/sdk")
RESPONSE_PLACEHOLDER = "# Replace this file with the single YAML document requested in brief.txt.\n"
_METHOD_VOID_RE = re.compile(r"^(?:method|instance):L[^;]+;->[^(<]+\([^)]*\)V$")
_PROVIDER_RE = re.compile(r"^component:provider:[A-Za-z_][A-Za-z0-9_$.]*$")
_PLATFORM_OWNER_PREFIXES = (
    "android.",
    "androidx.",
    "java.",
    "javax.",
    "kotlin.",
    "kotlinx.",
    "dalvik.",
    "com.android.",
)


def parse_sdk_spec(items):
    """Parse Maven coordinates (group:artifact:version) or local AARs (coord@ver=path.aar)."""
    if not items:
        raise RuleError(
            "Supply at least one Maven coordinate or local AAR "
            "(group:artifact:version or group:artifact@version=path.aar)"
        )
    specs = {}
    for raw in items:
        ref_part, sep, path_part = raw.partition("=")
        ref = _normalize_ref(ref_part)
        if ref in specs:
            raise RuleError(f"Duplicate artifact reference: {ref}")
        if sep:
            path = Path(path_part).expanduser()
            require(bool(path_part) and path.is_file(), f"{ref}: local AAR not found: {path}")
            specs[ref] = path
        else:
            specs[ref] = None
    return specs


def _normalize_ref(raw):
    text = raw.strip()
    if "@" in text:
        ref = text
    else:
        parts = text.split(":")
        if len(parts) != 3 or not all(parts):
            raise RuleError(
                f"Invalid Maven coordinate {raw!r}; expected group:artifact:version or group:artifact@version"
            )
        ref = f"{parts[0]}:{parts[1]}@{parts[2]}"
    require(bool(SOURCE.fullmatch(ref)), f"Invalid artifact reference: {raw!r}")
    coordinate, _ = ref.split("@")
    require(valid_coordinate(coordinate), f"Invalid Maven coordinate: {coordinate!r}")
    return ref


def _safe_job_slug(refs):
    first = sorted(refs)[0]
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", first).strip("-")
    return slug[:80] or "sdk-job"


def _restricted_client(total_limit=150 * 1024 * 1024):
    return HttpClient(allowed_hosts=ALLOWED_MAVEN_HOSTS, total_limit=total_limit)


def _job_fingerprint(owner, artifact_meta, prompt):
    payload = json.dumps(
        {
            "owner": owner,
            "digests": {ref: artifact_meta[ref]["sha256"] for ref in sorted(artifact_meta)},
            "promptSha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def download_public_aar(client, ref, *, repositories=PUBLIC_MAVEN_REPOS, vendor_repositories=VENDOR_MAVEN_REPOS):
    """Download an AAR for `group:artifact@version` from allowlisted public or vendor Maven repos."""
    coordinate, version = ref.split("@")
    group, artifact = coordinate.split(":")
    require(all(group.split(".")), f"Invalid group: {group}")
    candidate_repos = repositories_for_coordinate(
        coordinate,
        repositories=repositories,
        vendor_repositories=vendor_repositories,
    )
    encoded_ver = quote(version, safe="")
    errors = []
    for repo in candidate_repos:
        url = f"{repo}/{group.replace('.', '/')}/{artifact}/{encoded_ver}/{artifact}-{encoded_ver}.aar"
        response = client.get(url, limit=MAX_AAR)
        if response.status == 200:
            return response.body, repo
        errors.append(f"{repo} -> HTTP {response.status}")
    raise RuleError(
        f"{ref}: could not download AAR from public Maven repositories ({'; '.join(errors)}). "
        "Supply a local AAR with group:artifact@version=/path/to/file.aar if hosted elsewhere."
    )


def _resolve_owner(root, refs):
    known = sdk_batch.imported(root)
    owners = set()
    for ref in refs:
        coordinate = ref.split("@")[0]
        if coordinate in known:
            owners.add(known[coordinate][0])
    require(len(owners) <= 1, f"Coordinates belong to multiple existing SDKs: {sorted(owners)}")
    return next(iter(owners), None)


def _stage_artifact(job_dir, ref, local_path, client, repositories, *, expected_sha256=None):
    coordinate, version = ref.split("@")
    group, artifact = coordinate.split(":")
    dest = job_dir / "aar" / group / artifact / version / f"{artifact}-{version}.aar"
    dest.parent.mkdir(parents=True, exist_ok=True)
    if local_path is not None:
        size = local_path.stat().st_size
        require(size <= MAX_AAR, f"{local_path.name}: oversized AAR ({size} bytes)")
        tmp = dest.with_suffix(".part")
        try:
            shutil.copyfile(local_path, tmp)
            digest = aar_digest(tmp)
            if expected_sha256 is not None:
                require(digest == expected_sha256, f"{ref}: historical AAR SHA-256 mismatch")
            tmp.replace(dest)
        finally:
            tmp.unlink(missing_ok=True)
        return dest, digest, "local"

    if dest.is_file() and expected_sha256 is not None:
        existing_digest = aar_digest(dest)
        if existing_digest == expected_sha256:
            return dest, existing_digest, "cached"

    data, repo = download_public_aar(client, ref, repositories=repositories)
    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None:
        require(digest == expected_sha256, f"{ref}: historical AAR SHA-256 mismatch")
    tmp = dest.with_suffix(".part")
    try:
        tmp.write_bytes(data)
        tmp.replace(dest)
    finally:
        tmp.unlink(missing_ok=True)
    return dest, digest, repo


def _inspect_aar_packages(aar_path, namespace):
    """Count primary classes.jar classes and how many fall under the manifest namespace."""
    pkg_counts = Counter()
    total = 0
    ns_count = 0
    ns_prefix = (namespace + ".") if isinstance(namespace, str) and namespace else None
    try:
        with ZipFile(aar_path) as outer:
            if "classes.jar" in outer.namelist():
                with ZipFile(io.BytesIO(outer.read("classes.jar"))) as jar:
                    for name in jar.namelist():
                        if not name.endswith(".class") or name.endswith("module-info.class"):
                            continue
                        fqcn = name[:-6].replace("/", ".")
                        if "." not in fqcn:
                            continue
                        total += 1
                        pkg = fqcn.rpartition(".")[0]
                        pkg_counts[pkg] += 1
                        if ns_prefix and fqcn.startswith(ns_prefix):
                            ns_count += 1
    except (BadZipFile, OSError, KeyError):
        return {"class_count": 0, "namespace_class_count": 0, "top_packages": []}
    top = [pkg for pkg, _ in pkg_counts.most_common(5)]
    return {"class_count": total, "namespace_class_count": ns_count, "top_packages": top}


def prepare_sdk_job(root, specs, *, work_dir=None, client=None, repositories=PUBLIC_MAVEN_REPOS):
    """Download/stage AARs, extract facts, and write a digest-pinned contributor job."""
    root = Path(root)
    owner = _resolve_owner(root, specs.keys())
    job_dir = Path(work_dir) if work_dir is not None else (root / DEFAULT_WORK_ROOT / _safe_job_slug(specs.keys()))
    job_dir.mkdir(parents=True, exist_ok=True)

    http_client = client if client is not None else _restricted_client()
    approved_namespaces = load_approved_namespaces(root)
    existing_additional_packages = set()
    if owner is not None:
        owner_path = root / "data/sdks" / f"{owner}.yaml"
        if owner_path.is_file():
            owner_doc = yaml.load(owner_path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
            if isinstance(owner_doc, dict):
                existing_additional_packages = set(owner_doc.get("additionalPackages") or ())
    files = {}
    artifact_meta = {}
    warnings = []
    for ref in sorted(specs):
        staged, digest, repo = _stage_artifact(job_dir, ref, specs[ref], http_client, repositories)
        files[ref] = staged
        raw = staged.read_bytes()
        namespace = inspect_aar(raw, set(), ())["namespace"]
        pkg_stats = _inspect_aar_packages(staged, namespace)
        coord = ref.split("@", 1)[0]
        approved_entry = approved_namespaces.get(coord)
        approved_roots = (
            list(approved_entry["implementationRoots"])
            if approved_entry and approved_entry["namespace"] == namespace
            else []
        )
        approved_root = approved_roots[0] if approved_roots else None
        artifact_meta[ref] = {
            "path": staged.relative_to(job_dir).as_posix(),
            "sha256": digest,
            "repository": repo,
            "namespace": namespace,
            "class_count": pkg_stats["class_count"],
            "namespace_class_count": pkg_stats["namespace_class_count"],
            "top_packages": pkg_stats["top_packages"],
            "approved_root": approved_root,
            "approved_roots": approved_roots,
        }
        if pkg_stats["class_count"] > 0 and pkg_stats["namespace_class_count"] == 0:
            top_str = ", ".join(pkg_stats["top_packages"][:3]) or "unknown"
            if approved_roots:
                roots_str = ", ".join(f"'{r}'" for r in approved_roots)
                warnings.append(
                    f"{ref}: 0/{pkg_stats['class_count']} classes match manifest namespace "
                    f"'{namespace}' (top packages: {top_str}); approved implementationRoot "
                    f"{roots_str} is active (list exact used packages in additionalPackages)."
                )
            elif existing_additional_packages:
                warnings.append(
                    f"{ref}: 0/{pkg_stats['class_count']} classes match manifest namespace "
                    f"'{namespace}' (top packages: {top_str}); existing SDK already defines "
                    f"{len(existing_additional_packages)} additionalPackages entry/entries."
                )
            else:
                warnings.append(
                    f"{ref}: 0/{pkg_stats['class_count']} classes match manifest namespace "
                    f"'{namespace}' (top packages: {top_str}). This SDK requires a maintainer-approved "
                    "entry in config/sdk-namespaces.yaml before community submission."
                )

    prompt, digests = sdk_proposal.build_proposal_brief(
        Store(root),
        owner,
        files,
        include_dependencies=False,
    )
    for ref, digest in digests.items():
        require(digest == artifact_meta[ref]["sha256"], f"{ref}: AAR digest changed during prepare")

    fingerprint = _job_fingerprint(owner, artifact_meta, prompt)
    job_path = job_dir / "job.json"
    previous_fingerprint = None
    if job_path.is_file():
        try:
            previous_fingerprint = json.loads(job_path.read_text(encoding="utf-8")).get("fingerprint")
        except (OSError, ValueError):
            previous_fingerprint = None

    brief_path = job_dir / "brief.txt"
    brief_path.write_text(prompt, encoding="utf-8", newline="\n")
    job = {
        "kind": "sdk",
        "owner": owner,
        "fingerprint": fingerprint,
        "artifacts": artifact_meta,
    }
    job_path.write_text(json_text(job), encoding="utf-8", newline="\n")

    response_path = job_dir / "response.yaml"
    summary_path = job_dir / "pr-summary.md"
    if previous_fingerprint != fingerprint:
        summary_path.unlink(missing_ok=True)
        if response_path.exists():
            archived = job_dir / "response.yaml.stale"
            response_path.replace(archived)
        response_path.write_text(RESPONSE_PLACEHOLDER, encoding="utf-8", newline="\n")
    elif not response_path.exists():
        response_path.write_text(RESPONSE_PLACEHOLDER, encoding="utf-8", newline="\n")

    return {
        "job_dir": job_dir,
        "brief": brief_path,
        "job": job_path,
        "response": response_path,
        "owner": owner,
        "fingerprint": fingerprint,
        "artifacts": artifact_meta,
        "warnings": warnings,
    }


def is_client_hook_candidate(entry_point):
    """Conservative Phase 4 Blocker client hook eligibility check for reporting."""
    if _METHOD_VOID_RE.fullmatch(entry_point):
        class_desc = entry_point.split(":", 1)[1].split("->", 1)[0]
        fqcn = class_desc[1:-1].replace("/", ".")
        return not fqcn.startswith(_PLATFORM_OWNER_PREFIXES)
    if _PROVIDER_RE.fullmatch(entry_point):
        fqcn = entry_point.removeprefix("component:provider:")
        return not fqcn.startswith(_PLATFORM_OWNER_PREFIXES)
    return False


def _resolve_contained_path(job_dir, rel_path, label):
    require(isinstance(rel_path, str) and bool(rel_path), f"{label}: invalid artifact path")
    rel = Path(rel_path)
    require(not rel.is_absolute() and ".." not in rel.parts, f"{label}: disallowed relative path {rel_path!r}")
    root_resolved = job_dir.resolve()
    candidate = (root_resolved / rel).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise RuleError(f"{label}: artifact path escapes job directory") from exc
    return candidate


def _load_job(job_dir):
    job_dir = Path(job_dir)
    job_path = job_dir / "job.json"
    require(job_path.is_file(), f"Missing job manifest: {job_path}")
    job = json.loads(job_path.read_text(encoding="utf-8"))
    require(isinstance(job, dict) and job.get("kind") == "sdk", f"{job_path}: expected kind='sdk'")
    artifacts = job.get("artifacts")
    require(isinstance(artifacts, dict) and bool(artifacts), f"{job_path}: missing artifacts")
    files = {}
    digests = {}
    for ref, meta in artifacts.items():
        require(bool(SOURCE.fullmatch(ref)), f"{job_path}: invalid artifact reference {ref!r}")
        require(isinstance(meta, dict), f"{job_path}: invalid artifact entry for {ref}")
        path = _resolve_contained_path(job_dir, meta.get("path"), ref)
        require(path.is_file(), f"{ref}: staged AAR missing: {path}")
        actual = aar_digest(path)
        require(actual == meta.get("sha256"), f"{ref}: AAR digest changed since prepare (expected {meta.get('sha256')}, got {actual})")
        files[ref] = path
        digests[ref] = actual
    return job, files, digests


def _stage_historical_archives(job_dir, missing_records, explicit_files, client, repositories):
    staged = {}
    missing_public = []
    explicit_files = explicit_files or {}
    http_client = client if client is not None else _restricted_client()
    for ref, rec in sorted(missing_records.items()):
        expected = rec["aarSha256"]
        if ref in explicit_files:
            path, _, _ = _stage_artifact(
                job_dir, ref, Path(explicit_files[ref]), http_client, repositories, expected_sha256=expected
            )
            staged[ref] = path
            continue
        try:
            path, _, _ = _stage_artifact(
                job_dir, ref, None, http_client, repositories, expected_sha256=expected
            )
            staged[ref] = path
        except RuleError:
            missing_public.append(ref)
    if missing_public:
        hint = " ".join(f"--historical {ref}=/path/to/{ref.split('@')[0].split(':')[1]}-{ref.split('@')[1]}.aar" for ref in missing_public)
        raise RuleError(
            "Capability update requires re-verifying historical release(s) not found on public Maven: "
            + ", ".join(missing_public)
            + f". Supply them locally with: {hint}"
        )
    return staged


def _products_from_compiled(compiled):
    products = json.loads(compiled.payload.decode("utf-8"))["sdks"]
    return {item["id"]: item for item in products}


def _summarize_sdk_apply(root, sdk_id, owner, changed_paths, artifacts, before_products, after_products, rule_ids):
    module = read_module(root / "data/sdks" / f"{sdk_id}.yaml", rule_ids)
    product_id = product_id_of(module)
    before_prod = before_products.get(product_id)
    after_prod = after_products.get(product_id)

    source_inits = []
    seen = set()
    for variant in module["variants"].values():
        for item in variant.get("initialization", ()):
            key = (item["route"], item["entryPoint"])
            if key not in seen:
                seen.add(key)
                source_inits.append(f"{item['route']}: {item['entryPoint']}")

    published_inits = []
    hook_candidates = []
    if after_prod is not None:
        seen_pub = set()
        for clause in after_prod.get("match", ()):
            for item in clause.get("initialization", ()):
                key = (item["route"], item["entryPoint"])
                if key not in seen_pub:
                    seen_pub.add(key)
                    published_inits.append(f"{item['route']}: {item['entryPoint']}")
                    if is_client_hook_candidate(item["entryPoint"]):
                        hook_candidates.append(item["entryPoint"])

    inline_components = module.get("components", {})
    recommended_true = sorted(
        name for name, rec in inline_components.items()
        if isinstance(rec, dict) and rec.get("recommendToBlock") is True
    )

    lines = [
        "### SDK Contribution Summary",
        "",
        f"- **Action**: {'Update existing SDK' if owner else 'Add new SDK'} (`{sdk_id}`)",
        f"- **Name / Category**: {module['name']} (`{module['category']}`)",
        f"- **Published in v2 `sdks.json`**: {'Yes' if after_prod is not None else 'No'} (`{product_id}`)",
        "- **Artifacts verified**:",
    ]
    for ref, meta in sorted(artifacts.items()):
        lines.append(f"  - `{ref}` (`{meta['repository']}`, sha256 `{meta['sha256']}`)")
    lines.append(f"- **Files written**: {', '.join(f'`{p.as_posix()}`' for p in changed_paths)}")
    lines.append(
        f"- **Initialization paths**: {len(source_inits)} in this module, "
        f"{len(published_inits)} published under `{product_id}`, {len(hook_candidates)} client hook candidate(s)"
    )
    for entry in hook_candidates:
        lines.append(f"  - hook candidate: `{entry}`")
    if after_prod is not None and before_prod is None:
        lines.append(f"- **v2 diff**: New published SDK product `{product_id}`")
    elif after_prod != before_prod:
        lines.append(f"- **v2 diff**: Updated published SDK product `{product_id}`")
    else:
        lines.append("- **v2 diff**: No published v2 SDK payload change")
    if recommended_true:
        lines.append(f"- **recommendToBlock=true**: {', '.join(f'`{c}`' for c in recommended_true)}")
    return "\n".join(lines) + "\n"


def _approved_roots_for_job(root, files):
    approved = load_approved_namespaces(root)
    if not approved:
        return []
    matching = [ref for ref in files if ref.split("@", 1)[0] in approved]
    if not matching:
        return []
    namespaces = {
        ref: inspect_aar(files[ref].read_bytes(), set(), ())["namespace"]
        for ref in matching
    }
    return approved_roots_for(approved, matching, namespaces_by_ref=namespaces)


def apply_sdk_job(
    root,
    job_dir,
    *,
    response_path=None,
    historical_files=None,
    client=None,
    repositories=PUBLIC_MAVEN_REPOS,
):
    """Validate a contributor YAML response against pinned AARs and import it into the catalog."""
    root = Path(root)
    job_dir = Path(job_dir)
    job, files, digests = _load_job(job_dir)
    owner = job.get("owner")

    resp_file = Path(response_path) if response_path is not None else (job_dir / "response.yaml")
    require(resp_file.is_file(), f"Missing response file: {resp_file}")
    raw_answer = resp_file.read_text(encoding="utf-8")

    prior_doc = None
    if owner is not None:
        prior_path = root / "data/sdks" / f"{owner}.yaml"
        require(prior_path.is_file(), f"Missing existing SDK definition: {prior_path}")
        prior_doc = yaml.load(prior_path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)

    approved_roots = _approved_roots_for_job(root, files)
    status, sdk_id, normalized = sdk_proposal.validate_proposal(
        raw_answer, owner, prior_doc, approved_roots=approved_roots
    )
    if status in ("out_of_scope", "not_sdk"):
        (job_dir / "pr-summary.md").unlink(missing_ok=True)
        return {
            "status": status,
            "sdk_id": None,
            "changed": [],
            "summary": f"Result: `{status}` — no catalog files modified.\n",
        }

    needed_historical = sdk_proposal.historical_reverify_records(root, owner, files, prior_doc, normalized)
    staged_historical = None
    if needed_historical:
        staged_historical = _stage_historical_archives(
            job_dir,
            needed_historical,
            historical_files,
            client,
            repositories,
        )

    # Validate the single SDK and its pinned AAR(s) before loading all catalog SDKs so errors fail fast.
    prepared = sdk_analysis.prepare_ingest(
        root,
        yaml_text(normalized),
        files,
        expected_id=owner,
        expected_digests=digests,
        historical_files=staged_historical,
        enforce_package_policy=True,
    )
    rule_ids, verified = import_context(root)
    changed, before_compiled, after_compiled = sdk_analysis.commit_ingest(
        root,
        prepared,
        catalog=(rule_ids, verified),
        compute_before=True,
    )
    before_products = _products_from_compiled(before_compiled)
    after_products = _products_from_compiled(after_compiled)
    summary = _summarize_sdk_apply(
        root,
        sdk_id,
        owner,
        changed,
        job["artifacts"],
        before_products,
        after_products,
        rule_ids,
    )
    (job_dir / "pr-summary.md").write_text(summary, encoding="utf-8", newline="\n")
    return {
        "status": "imported",
        "sdk_id": sdk_id,
        "changed": changed,
        "summary": summary,
    }
