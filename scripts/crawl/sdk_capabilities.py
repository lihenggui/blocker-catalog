"""Verify SDK behavioral capabilities against AAR bytecode and update catalog files."""

import hashlib
import os
import stat
import sys
import tempfile
from pathlib import Path

import yaml
from indexlib.behavior import inspect_behavior
from indexlib.sdk import MAX_AAR, PinnedAar, verify_pinned_aar

_RULES_DIR = str(Path(__file__).resolve().parents[1] / "rules")
if _RULES_DIR not in sys.path:
    sys.path.append(_RULES_DIR)
from rulelib import (
    UniqueKeyLoader,
    json_text,
    load_sources,
    write_text,
    yaml_text,
)
from sdk_rules import (
    CLASS,
    PACKAGE,
    PLATFORM_PREFIXES,
    SHA256,
    approved_inspection_options,
    call_markers,
    capabilities,
    capability_key,
    compile_catalog,
    group_releases,
    load_sdks,
    mapping,
    owner_class,
    parse_module,
    read_evidence,
    require,
    slug,
    valid_call,
    verify_sdk,
)


def read_aar(path):
    """Read an AAR once with the size bound and return its bytes and full SHA-256."""
    if isinstance(path, PinnedAar):
        return path, verify_pinned_aar(path)
    path = Path(path)
    with path.open("rb") as stream:
        raw = stream.read(MAX_AAR + 1)
    require(len(raw) <= MAX_AAR, f"{path}: oversized AAR")
    return raw, hashlib.sha256(raw).hexdigest()


def aar_digest(path):
    """Stream an AAR with the size bound and return its full SHA-256 without retaining bytes."""
    if isinstance(path, PinnedAar):
        return verify_pinned_aar(path)
    path = Path(path)
    digest = hashlib.sha256()
    total = 0
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            total += len(chunk)
            require(total <= MAX_AAR, f"{path}: oversized AAR")
            digest.update(chunk)
    return digest.hexdigest()


def stage_local_aar(path, expected, stage_root):
    """Verify a preexisting local AAR against its pinned digest, staging oversized files privately."""
    path = Path(path)
    stage_root = Path(stage_root)
    require(isinstance(expected, str) and SHA256.fullmatch(expected), f"{path.name}: invalid AAR digest")
    require(path.is_file(), f"{path.name}: expected a regular file")
    with path.open("rb") as src:
        st = os.fstat(src.fileno())
        require(stat.S_ISREG(st.st_mode), f"{path.name}: expected a regular file")
        if st.st_size <= MAX_AAR:
            require(aar_digest(path) == expected, f"{path.name}: AAR SHA-256 does not match evidence")
            return path
        require(stage_root.is_absolute() and ".." not in stage_root.parts
                and stage_root.is_dir() and not stage_root.is_symlink(),
                f"{stage_root}: invalid staging directory")
        staged = None
        try:
            with tempfile.NamedTemporaryFile(dir=stage_root, prefix="pinned-", suffix=".aar", delete=False) as dst:
                staged = Path(dst.name)
                digest = hashlib.sha256()
                total = 0
                while chunk := src.read(1024 * 1024):
                    total += len(chunk)
                    digest.update(chunk)
                    dst.write(chunk)
                dst.flush()
                dst_st = os.fstat(dst.fileno())
            require(digest.hexdigest() == expected, f"{path.name}: AAR SHA-256 does not match evidence")
            require(dst_st.st_size == total, f"{path.name}: staged AAR size mismatch")
            if total <= MAX_AAR:
                staged.unlink(missing_ok=True)
                return path
            return PinnedAar(staged, expected, total, dst_st.st_dev, dst_st.st_ino)
        except BaseException:
            if staged is not None:
                staged.unlink(missing_ok=True)
            raise


def import_context(root):
    rule_ids = {row["id"] for _, row in load_sources(root)}
    return rule_ids, load_sdks(root, rule_ids)


def write_changes(root, changes):
    """Write updated files and restore originals if a write fails partway."""
    previous = {}
    try:
        for relative, text in changes.items():
            path = root / relative
            previous[path] = path.read_bytes() if path.exists() else None
            write_text(path, text)
    except OSError:
        for path, raw in previous.items():
            if raw is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(raw)
        raise


def _in_sdk_namespace(name, namespace):
    return bool(namespace) and name.startswith(namespace + ".") and not name.startswith(PLATFORM_PREFIXES)


def _class_package(name):
    return name.rpartition(".")[0]


def _parse_approved_packages(packages, label):
    require(isinstance(packages, (list, tuple, set, frozenset)), f"{label}: expected approved package names")
    seen = set()
    for item in packages:
        require(isinstance(item, str) and CLASS.fullmatch(item), f"{label}: invalid approved package: {item!r}")
        require(not item.startswith(PLATFORM_PREFIXES), f"{label}: platform package cannot be approved: {item}")
        require(item not in seen, f"{label}: duplicate approved package: {item}")
        seen.add(item)
    return sorted(seen)


def _facts_digest(facts):
    digest = hashlib.sha256()
    for cls, calls in facts.items():
        digest.update(cls.encode("utf-8"))
        digest.update(b"\0")
        for caller, targets in calls.items():
            digest.update(caller.encode("utf-8"))
            digest.update(b"\1")
            for target in targets:
                digest.update(target.encode("utf-8"))
                digest.update(b"\2")
            digest.update(b"\3")
        digest.update(b"\4")
    return digest.hexdigest()


def inspect_implementation(raw, namespace, *, allowed_roots=(), include_bundled_libs=False):
    """Extract non-platform SDK call edges plus compact digests of edges and class bytes."""
    if not namespace or namespace.startswith(PLATFORM_PREFIXES):
        return {}, _facts_digest({}), None
    inspected = inspect_behavior(
        raw,
        namespace=namespace,
        allowed_roots=allowed_roots,
        include_bundled_libs=include_bundled_libs,
    )
    facts = {}
    class_digest = hashlib.sha256()
    has_classes = False
    for cls, info in sorted(inspected.items()):
        if not CLASS.fullmatch(cls) or cls.startswith(PLATFORM_PREFIXES):
            continue
        has_classes = True
        class_digest.update(cls.encode("utf-8"))
        class_digest.update(b"\0")
        class_digest.update(info["sha256"].encode("ascii"))
        class_digest.update(b"\n")
        calls = {}
        for caller, targets in sorted(info["calls"].items()):
            if not valid_call(caller, allow_clinit=True):
                continue
            valid = sorted(target for target in targets if valid_call(target))
            if valid:
                calls[caller] = valid
        if calls:
            facts[cls] = calls
    return facts, _facts_digest(facts), (class_digest.hexdigest() if has_classes else None)


def parse_capability_proposals(items, label, *, allow_empty=False):
    """Validate analyst capability proposals and strip paths for source YAML normalization."""
    require(isinstance(items, list), f"{label}: expected capability conditions")
    if not items:
        require(allow_empty, f"{label}: expected capability conditions")
        return [], {}
    stripped = []
    raw_paths_list = []
    for item in items:
        mapping(item, {"kind", "allOf", "paths"}, set(), label)
        stripped.append({"kind": item["kind"], "allOf": item["allOf"]})
        raw_paths_list.append(item["paths"])
    normalized = capabilities(stripped, label)
    by_key = {capability_key(cond): cond for cond in normalized}
    proposals = {}
    for item, raw_paths in zip(stripped, raw_paths_list):
        key = (item["kind"], tuple(sorted(item["allOf"])))
        cond = by_key[key]
        require(isinstance(raw_paths, list) and raw_paths, f"{label}: expected capability paths")
        seen = set()
        validated = []
        for path in raw_paths:
            owners = call_markers(path, label)
            require(owners == key[1], f"{label}: call path caller owners must match allOf")
            path_key = tuple(path)
            require(path_key not in seen, f"{label}: duplicate capability path")
            seen.add(path_key)
            validated.append(list(path))
        proposals[key] = {**cond, "paths": validated}
    return normalized, proposals


def merge_capabilities(prior_caps, new_caps):
    """Preserve earlier capability declarations alongside newly proposed ones."""
    merged = {capability_key(item): item for item in prior_caps}
    for item in new_caps:
        merged[capability_key(item)] = item
    return [merged[key] for key in sorted(merged)]


def _path_matches_bytecode(path, inspected):
    for caller, target in zip(path, path[1:]):
        info = inspected.get(owner_class("method:" + caller))
        if info is None:
            return False
        edges = info["calls"].get(caller)
        if not edges or target not in edges:
            return False
    return True


class BehaviorVerifier:
    """Verify capability call paths one AAR at a time without retaining archive bytes."""

    def __init__(self, sdk_id, combined_caps, proposals_by_key, old_records, *,
                 additional_packages=(), approved_namespaces=None):
        self.sdk_id = sdk_id
        self.expected = {capability_key(item): item for item in combined_caps}
        self.all_markers = {fact[6:] for _, facts in self.expected for fact in facts}
        self.proposals_by_key = proposals_by_key
        self.old_records = old_records
        self.additional_packages = frozenset(additional_packages)
        self.approved_namespaces = approved_namespaces or {}
        self.used_packages = set()
        self.used_paths = {key: set() for key in proposals_by_key}
        self.cache = {}
        self.owner_key = frozenset(self.all_markers)

    def _old_verified_path(self, ref, digest, kind, key, inspected):
        old_record = self.old_records.get(ref)
        if not (old_record and old_record.get("aarSha256") == digest and isinstance(old_record.get("behavior"), dict)):
            return None
        old_paths = old_record["behavior"].get("paths", [])
        if not isinstance(old_paths, list):
            return None
        for entry in old_paths:
            if (isinstance(entry, dict) and entry.get("kind") == kind
                    and "path" in entry and call_markers(entry["path"], ref) == key[1]
                    and _path_matches_bytecode(entry["path"], inspected)):
                return entry["path"]
        return None

    def verify_release(self, ref, record, raw, digest, *, historical=False):
        if not self.expected:
            return
        namespace = record["namespace"]
        require(isinstance(namespace, str) and PACKAGE.fullmatch(namespace), f"{ref}: invalid AAR namespace")
        allowed_roots, include_bundled = approved_inspection_options(
            self.approved_namespaces, ref, namespace
        )
        cache_key = (digest, namespace, self.owner_key, allowed_roots, include_bundled)
        inspected = self.cache.get(cache_key)
        if inspected is None:
            inspected = inspect_behavior(
                raw,
                self.all_markers,
                namespace=namespace,
                allowed_roots=allowed_roots,
                include_bundled_libs=include_bundled,
            )
            self.cache[cache_key] = inspected

        classes = {}
        for name in sorted(self.all_markers):
            require(not name.startswith(PLATFORM_PREFIXES), f"{ref}: capability outside SDK namespace: {name}")
            if name in inspected:
                if not _in_sdk_namespace(name, namespace):
                    package = _class_package(name)
                    require(package in self.additional_packages, f"{ref}: capability outside SDK namespace: {name}")
                    self.used_packages.add(package)
                classes[name] = inspected[name]["sha256"]
            else:
                require("class:" + name not in record["declarations"],
                        f"{ref}: contradictory class evidence: {name}")
                classes[name] = None

        matching = [key for key in sorted(self.expected) if all(classes[m[6:]] for m in key[1])]
        ref_paths = []
        for key in matching:
            kind, _ = key
            if historical or key not in self.proposals_by_key:
                old_path = self._old_verified_path(ref, digest, kind, key, inspected)
                if old_path is not None:
                    ref_paths.append({"kind": kind, "path": list(old_path)})
                    continue
            if key in self.proposals_by_key:
                chosen = None
                for idx, candidate in enumerate(self.proposals_by_key[key]["paths"]):
                    if _path_matches_bytecode(candidate, inspected):
                        chosen = (idx, candidate)
                        break
                require(chosen is not None,
                        f"{ref}: no supplied capability path verified in bytecode for {kind}")
                if not historical:
                    self.used_paths[key].add(chosen[0])
                ref_paths.append({"kind": kind, "path": list(chosen[1])})
            else:
                require(False, f"{ref}: missing reviewed capability path for {kind}")
        record["behavior"] = {"classes": classes, "paths": ref_paths}

    def finish(self):
        if not self.expected:
            return
        for key, proposal in self.proposals_by_key.items():
            unused = sorted(set(range(len(proposal["paths"]))) - self.used_paths[key])
            require(not unused, f"{self.sdk_id}: unused or unverified capability path for {proposal['kind']}")


def _entry_end_line(start_line, val_node, lines):
    if val_node.end_mark.column > 0:
        return val_node.end_mark.line + 1
    end_line = val_node.end_mark.line
    while end_line > start_line + 1:
        prev = lines[end_line - 1].strip()
        if not prev or prev.startswith("#"):
            end_line -= 1
        else:
            break
    return end_line


def _update_yaml_block(raw_text, key, value, *, after=(), before=()):
    """Insert or replace one top-level YAML mapping entry without reformatting unrelated lines."""
    block = yaml_text({key: value})
    node = yaml.compose(raw_text, Loader=UniqueKeyLoader)
    require(isinstance(node, yaml.MappingNode), "Expected a YAML mapping")
    if node.flow_style:
        doc = yaml.load(raw_text, Loader=UniqueKeyLoader)
        doc[key] = value
        return yaml_text(doc)

    lines = raw_text.splitlines(keepends=True)
    entries = {k.value: (k, v) for k, v in node.value}
    if key in entries:
        key_node, val_node = entries[key]
        start = key_node.start_mark.line
        end = _entry_end_line(start, val_node, lines)
        if start > 0 and not lines[start - 1].endswith("\n"):
            lines[start - 1] += "\n"
        lines[start:end] = [block]
        return "".join(lines)

    insert_at = None
    for anchor in after:
        if anchor in entries:
            key_node, val_node = entries[anchor]
            insert_at = _entry_end_line(key_node.start_mark.line, val_node, lines)
            break
    if insert_at is None:
        for anchor in before:
            if anchor in entries:
                insert_at = entries[anchor][0].start_mark.line
                break
    if insert_at is None:
        insert_at = len(lines)
    if insert_at > 0 and not lines[insert_at - 1].endswith("\n"):
        lines[insert_at - 1] += "\n"
    lines.insert(insert_at, block)
    return "".join(lines)


def update_capabilities_yaml(raw_text, normalized_caps):
    """Insert or replace only the top-level capabilities block without reformatting unrelated lines."""
    if not normalized_caps:
        return raw_text
    return _update_yaml_block(raw_text, "capabilities", normalized_caps, after=("category",), before=("variants",))


def update_additional_packages_yaml(raw_text, packages):
    """Insert or replace only the top-level additionalPackages block without reformatting unrelated lines."""
    if not packages:
        return raw_text
    return _update_yaml_block(
        raw_text,
        "additionalPackages",
        packages,
        after=("capabilities", "category"),
        before=("v2RuleId", "sharedComponents", "components", "variants"),
    )


def ingest_capabilities(root, sdk_id, proposals, files, *, catalog=None, approved_packages=()):
    """Backfill verified capabilities onto an existing SDK across all of its saved releases."""
    root = Path(root)
    name = slug(sdk_id, "module")
    source = Path("data/sdks") / (name + ".yaml")
    proof = Path("evidence/sdks") / (name + ".json")
    require((root / source).is_file(), f"Missing SDK definition: {source}")
    require((root / proof).is_file(), f"Missing SDK evidence: {proof}")

    approved = _parse_approved_packages(approved_packages, name)
    raw_yaml = (root / source).read_text(encoding="utf-8")
    prior_doc = yaml.load(raw_yaml, Loader=UniqueKeyLoader)
    require(isinstance(prior_doc, dict), f"{source.name}: expected a mapping")
    old_records = read_evidence(root / proof)

    require(isinstance(files, dict) and files.keys() == old_records.keys(),
            f"{name}: supply AARs for all known releases")
    new_caps, proposals_by_key = parse_capability_proposals(proposals, name, allow_empty=True)
    if not new_caps:
        require("capabilities" not in prior_doc,
                f"{name}: empty capability review cannot update SDK with existing capabilities; "
                "edit source YAML to remove capabilities")
        require(not approved, f"{name}: unused approved packages: {approved}")
        for ref in sorted(files):
            require("behavior" not in old_records[ref], f"{ref}: orphan capability evidence")
            digest = aar_digest(files[ref])
            require(digest == old_records[ref]["aarSha256"], f"{ref}: AAR digest does not match saved evidence")
        return [source, proof]

    rule_ids, verified = catalog if catalog is not None else import_context(root)
    prior = parse_module(prior_doc, rule_ids, source)
    combined_caps = merge_capabilities(prior.get("capabilities", []), new_caps)
    prior_packages = prior.get("additionalPackages", [])
    combined_packages = sorted(set(prior_packages) | set(approved))
    records = {ref: {k: v for k, v in rec.items() if k != "behavior"} for ref, rec in old_records.items()}

    verifier = BehaviorVerifier(
        name,
        combined_caps,
        proposals_by_key,
        old_records,
        additional_packages=combined_packages,
    )
    for ref in sorted(files):
        raw, digest = read_aar(files[ref])
        require(digest == old_records[ref]["aarSha256"], f"{ref}: AAR digest does not match saved evidence")
        verifier.verify_release(ref, records[ref], raw, digest)
    verifier.finish()
    unused_approved = sorted(set(approved) - verifier.used_packages)
    require(not unused_approved, f"{name}: unused approved packages: {unused_approved}")

    updated_yaml = update_capabilities_yaml(raw_yaml, combined_caps)
    if combined_packages != prior_packages:
        updated_yaml = update_additional_packages_yaml(updated_yaml, combined_packages)
    updated_doc = yaml.load(updated_yaml, Loader=UniqueKeyLoader)
    checked = verify_sdk(root, parse_module(updated_doc, rule_ids, source), records)
    compile_catalog(verified | {name: checked})

    changes = {}
    if updated_yaml != raw_yaml:
        changes[source] = updated_yaml
    updated_proof = json_text(group_releases(records))
    raw_proof = (root / proof).read_text(encoding="utf-8")
    if updated_proof != raw_proof:
        changes[proof] = updated_proof
    if changes:
        write_changes(root, changes)
    verified[name] = checked
    return [source, proof]
