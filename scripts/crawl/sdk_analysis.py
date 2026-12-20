#!/usr/bin/env python3
"""Prepare an SDK analysis or check a YAML definition against local AARs."""

import argparse
import io
import re
import subprocess
import sys
from pathlib import Path
from zipfile import BadZipFile, ZipFile

import yaml
from indexlib.sdk import MAX_AAR, aar_namespace, inspect_aar, open_aar
from indexlib.storage import Store
from sdk_capabilities import (
    BehaviorVerifier,
    import_context,
    ingest_capabilities,
    inspect_implementation,
    merge_capabilities,
    parse_capability_proposals,
    read_aar,
    write_changes,
)

_RULES_DIR = str(Path(__file__).resolve().parents[1] / "rules")
if _RULES_DIR not in sys.path:
    sys.path.append(_RULES_DIR)
from rulelib import (
    COMPONENT_SOURCES,
    LANGUAGES,
    ROOT,
    RuleError,
    UniqueKeyLoader,
    json_text,
    load_sources,
    yaml_text,
)
from sdk_rules import (
    CLASS,
    SOURCE,
    approved_inspection_options,
    compile_catalog,
    component_names,
    component_path,
    group_releases,
    group_sources,
    load_approved_namespaces,
    owner_class,
    parse_module,
    read_evidence,
    read_module,
    require,
    requirements,
    slug,
    source_refs,
    strings,
    verify_release_additional_packages,
    verify_sdk,
)


def artifact_files(items):
    files = {}
    for item in items:
        ref, _, path = item.partition("=")
        if not path or not SOURCE.fullmatch(ref) or ref in files:
            raise ValueError("Use one group:artifact@version=path.aar per source")
        files[ref] = Path(path)
    return files


def inspect_file(path, requested=None, components=()):
    with path.open("rb") as stream:
        return inspect_aar(stream.read(MAX_AAR + 1), requested, components)


def catalog_components(root, declarations):
    seen = set()
    for fact in declarations:
        if fact.startswith("component:"):
            name = fact.rsplit(":", 1)[1]
            if name not in seen and CLASS.fullmatch(name) and (root / COMPONENT_SOURCES / component_path(name)).is_file():
                seen.add(name)
                yield name


def brief(root, files, state_dir=None):
    return prepare_analysis(Store(root, state_dir=state_dir), files)[0]


def _manifest_only_components(raw, declarations):
    """Return manifest components whose .class files are not shipped inside the AAR's jars."""
    declared = sorted({fact.rsplit(":", 1)[1] for fact in declarations if fact.startswith("component:")})
    if not declared:
        return []
    shipped = set()
    try:
        with open_aar(raw) as archive:
            for item in archive.infolist():
                if item.filename != "classes.jar" and not re.fullmatch(r"libs/[^/]+\.jar", item.filename):
                    continue
                with ZipFile(io.BytesIO(archive.read(item.filename))) as jar:
                    for name in jar.namelist():
                        if name.endswith(".class") and not name.startswith("META-INF/"):
                            shipped.add(name[:-6].replace("/", "."))
    except (BadZipFile, OSError, KeyError, ValueError):
        return []
    return [cls for cls in declared if cls not in shipped]


def prepare_analysis(store, files, *, existing_ids=None, include_startup=False,
                     extra_instructions=None, extra_inputs=None):
    root = store.root
    approved_namespaces = load_approved_namespaces(root)
    result = {}
    aar_cache = {}
    behavior_cache = {}
    implementations = {}
    impl_ids = {}
    excluded = () if include_startup else ("protected:", "registrar:")
    for ref in sorted(files):
        path = files[ref]
        coordinate, version = ref.split("@")
        raw, digest = read_aar(path)
        if coordinate in approved_namespaces:
            allowed_roots, include_bundled = approved_inspection_options(
                approved_namespaces, ref, aar_namespace(raw)
            )
        else:
            allowed_roots, include_bundled = (), False
        aar_key = (digest, allowed_roots, include_bundled)
        base = aar_cache.get(aar_key)
        if base is None:
            base = inspect_aar(raw, allowed_roots=allowed_roots, include_bundled_libs=include_bundled)
            if excluded:
                base["declarations"] = [d for d in base["declarations"] if not d.startswith(excluded)]
            base["catalogComponents"] = sorted(catalog_components(root, base["declarations"]))
            manifest_only = _manifest_only_components(raw, base["declarations"])
            if manifest_only:
                base["manifestOnlyComponents"] = manifest_only
            aar_cache[aar_key] = base
        report = dict(base)
        cache_key = (digest, report["namespace"], allowed_roots, include_bundled)
        cached_behavior = behavior_cache.get(cache_key)
        if cached_behavior is None:
            facts, graph_digest, code_digest = inspect_implementation(
                raw,
                report["namespace"],
                allowed_roots=allowed_roots,
                include_bundled_libs=include_bundled,
            )
            impl_id = impl_ids.get(graph_digest)
            if impl_id is None:
                impl_id = f"impl-{len(impl_ids) + 1}"
                impl_ids[graph_digest] = impl_id
                implementations[impl_id] = facts
            cached_behavior = (impl_id, code_digest)
            behavior_cache[cache_key] = cached_behavior
        impl_id, code_digest = cached_behavior
        report["implementation"] = impl_id
        if code_digest is not None:
            report["implementationSha256"] = code_digest
        evidence = store.evidence(coordinate)
        if evidence and version in evidence["versions"]:
            # The crawler may have hashed only the manifest. Keep the digest of the full AAR.
            report["repository"] = evidence["repository"]
            report["dependencies"] = evidence["versions"][version]["dependencies"]
        result[ref] = report
    instructions = (Path(__file__).with_name("sdk-analysis.md")).read_text(encoding="utf-8")
    existing = []
    if existing_ids is None:
        coordinates = {ref.split("@")[0] for ref in files}
        existing_ids = [p.stem for p in sorted((root / "evidence/sdks").glob("*.json"))
                        if any(ref.split("@")[0] in coordinates for ref in read_evidence(p))]
    for module in existing_ids:
        source = root / "data/sdks" / (module + ".yaml")
        unit = yaml.load(source.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
        existing.append({k: v for k, v in unit.items() if k != "components"})
    grouped = group_releases(result)
    inputs = {}
    if extra_inputs is not None:
        supplementary = extra_inputs(store, result, implementations)
        if supplementary:
            inputs.update(supplementary)
    inputs.update(grouped)
    inputs["implementations"] = implementations
    sections = [instructions.rstrip()]
    if extra_instructions:
        sections.append(extra_instructions.strip())
    prompt = ("\n\n".join(sections)
              + "\n\n## Existing module keys and variants\n\n" + json_text(existing)
              + "\n## Local analysis inputs\n\n" + json_text(inputs))
    return prompt, {ref: report["aarSha256"] for ref, report in result.items()}


def merge_history(root, module, records, rule_ids):
    """Preserve earlier variants and reject conflicting rule IDs or AAR digests."""
    source = root / "data/sdks" / (module["id"] + ".yaml")
    if not source.exists():
        return
    prior = read_module(source, rule_ids)
    for field in ("name", "category"):
        require(prior[field] == module[field], f"{module['id']}: changed {field}")
    proof = root / "evidence/sdks" / (module["id"] + ".json")
    old = read_evidence(proof)
    if "v2RuleId" in prior:
        require(module.setdefault("v2RuleId", prior["v2RuleId"]) == prior["v2RuleId"], "Changed general rule ID")
    for field in ("icon", "website"):
        if field in prior and field not in module:
            module[field] = prior[field]
    if "i18n" in prior:
        incoming_i18n = module.get("i18n", {})
        merged_i18n = {}
        for lang in LANGUAGES:
            merged_lang = dict(prior["i18n"].get(lang, {}))
            merged_lang.update(incoming_i18n.get(lang, {}))
            if merged_lang:
                merged_i18n[lang] = merged_lang
        module["i18n"] = merged_i18n
    for ref, record in old.items():
        if ref not in records:
            records[ref] = dict(record)
            continue
        updated = records[ref]
        require(updated["aarSha256"] == record["aarSha256"], f"Changed AAR digest for {ref}")
        for field in ("declarations", "components"):
            if field in record:
                updated[field] = sorted(set(record[field]) | set(updated.get(field, [])))
    for key, before in prior["variants"].items():
        current = module["variants"].setdefault(key, before)
        for field in ("allOf", "initialization"):
            require(before.get(field) == current.get(field), f"{key}: use a new variant for changed declarations")
        refs = set(source_refs(current["sources"])) | set(source_refs(before["sources"]))
        current["sources"] = group_sources(refs)
    if "capabilities" in prior:
        module["capabilities"] = merge_capabilities(prior["capabilities"], module.get("capabilities", []))
    if "additionalPackages" in prior:
        module["additionalPackages"] = sorted(set(prior["additionalPackages"]).union(module.get("additionalPackages", [])))
    if "sharedComponents" in prior:
        shared = set(prior["sharedComponents"]).union(module.get("sharedComponents", []))
        require(shared.isdisjoint(module.get("components", {})), "Cannot claim a shared component")
        module["sharedComponents"] = sorted(shared)
    if "components" in prior:
        module["components"] = module.get("components", {}) | prior["components"]


def _file_snapshot(path):
    return path.read_bytes() if path.is_file() else None


def prepare_ingest(root, answer, files, *, rule_ids=None, expected_id=None, expected_digests=None,
                   historical_files=None, enforce_package_policy=False):
    """Validate a single SDK proposal and its AARs before loading the full catalog."""
    root = Path(root)
    require(answer.strip(), "Empty SDK response")
    doc = yaml.load(answer, Loader=UniqueKeyLoader)
    require(isinstance(doc, dict), "Expected a single SDK document")
    name = slug(doc.get("id"), "module")
    source = Path("data/sdks") / (name + ".yaml")
    proof = Path("evidence/sdks") / (name + ".json")
    source_snapshot = _file_snapshot(root / source)
    proof_snapshot = _file_snapshot(root / proof)
    if expected_id is not None:
        require(name == expected_id, f"Expected SDK ID {expected_id}")
    elif (root / source).exists():
        coordinates = {ref.split("@")[0] for ref in read_evidence(root / proof)}
        require(any(ref.split("@")[0] in coordinates for ref in files),
                f"{name}: unrelated SDK already uses this ID")
    variants = doc.get("variants")
    if isinstance(variants, dict):
        for item in variants.values():
            if not isinstance(item, dict):
                continue
            if len(variants) == 1 and "sources" not in item:
                item["sources"] = group_sources(files)
            elif isinstance(item.get("sources"), list):
                # Accept saved analyst responses from before sources were grouped.
                refs = strings(item["sources"], "sources")
                require(all(SOURCE.fullmatch(ref) for ref in refs), "Invalid artifact reference")
                item["sources"] = group_sources(refs)
    raw_capabilities = doc.pop("capabilities", None)
    if raw_capabilities is not None:
        doc["capabilities"], proposals_by_key = parse_capability_proposals(raw_capabilities, name)
    else:
        proposals_by_key = {}
    if rule_ids is None:
        rule_ids = {row["id"] for _, row in load_sources(root)}
    module = parse_module(doc, rule_ids, source)
    required = requirements(module)
    require(files.keys() == required.keys(), "Supply exactly the AARs referenced by this answer")
    components = component_names(module)
    prior_caps = []
    prior_packages = []
    old_records = {}
    if (root / source).exists():
        prior_module = read_module(root / source, rule_ids)
        components.update(component_names(prior_module))
        prior_caps = prior_module.get("capabilities", [])
        prior_packages = prior_module.get("additionalPackages", [])
        old_records = read_evidence(root / proof)
    combined_caps = merge_capabilities(prior_caps, module.get("capabilities", []))
    combined_packages = sorted(set(prior_packages) | set(module.get("additionalPackages", [])))
    if expected_digests is not None:
        require(expected_digests.keys() == required.keys(), f"{name}: AAR changed during analysis")

    approved_namespaces = load_approved_namespaces(root)
    inspect_cache = {}
    component_key = frozenset(components)
    records = {}
    verifier = BehaviorVerifier(
        name,
        combined_caps,
        proposals_by_key,
        old_records,
        additional_packages=combined_packages,
        approved_namespaces=approved_namespaces,
    )
    for ref, facts in sorted(required.items()):
        raw, digest = read_aar(files[ref])
        if expected_digests is not None:
            require(digest == expected_digests[ref], f"{name}: AAR changed during analysis")
        if ref in old_records:
            require(digest == old_records[ref]["aarSha256"], f"Changed AAR digest for {ref}")
        coord = ref.split("@", 1)[0]
        if coord in approved_namespaces:
            allowed_roots, include_bundled = approved_inspection_options(
                approved_namespaces, ref, aar_namespace(raw)
            )
        else:
            allowed_roots, include_bundled = (), False
        cache_key = (digest, frozenset(facts), component_key, allowed_roots, include_bundled)
        cached = inspect_cache.get(cache_key)
        if cached is None:
            cached = inspect_aar(
                raw,
                facts,
                components,
                allowed_roots=allowed_roots,
                include_bundled_libs=include_bundled,
            )
            inspect_cache[cache_key] = cached
        record = dict(cached)
        verifier.verify_release(ref, record, raw, digest)
        records[ref] = record
    # Validate that every proposed capability path is used by the current releases before
    # re-verifying historical AARs, so historical releases cannot satisfy unsupported proposals.
    verifier.finish()
    unprovided = old_records.keys() - required.keys()
    if historical_files is not None:
        require(
            historical_files.keys() == unprovided,
            f"{name}: supply exact historical AARs for capability re-verification",
        )
        for ref in sorted(unprovided):
            raw, digest = read_aar(historical_files[ref])
            require(digest == old_records[ref]["aarSha256"], f"Changed AAR digest for {ref}")
            hist_record = {k: v for k, v in old_records[ref].items() if k != "behavior"}
            verifier.verify_release(ref, hist_record, raw, digest, historical=True)
            records[ref] = hist_record
    merge_history(root, module, records, rule_ids)
    if "components" in module:
        module["components"] = {
            comp_name: None if (root / COMPONENT_SOURCES / component_path(comp_name)).is_file() else record
            for comp_name, record in sorted(module["components"].items())
        }
    module["variants"] = dict(sorted(module["variants"].items()))
    normalized = parse_module(module, rule_ids, source)
    unverified_history = unprovided if historical_files is None else set()
    try:
        checked = verify_sdk(root, normalized, records, approved_namespaces=approved_namespaces)
        if enforce_package_policy:
            verify_release_additional_packages(
                normalized,
                records,
                prior_packages=prior_packages,
                approved_namespaces=approved_namespaces,
            )
    except RuleError as exc:
        message = str(exc)
        if combined_caps and any(message.startswith(f"{ref}: ") for ref in unverified_history):
            raise RuleError(
                f"{message} (unreviewed historical release; supply all AARs to re-verify capabilities)"
            ) from exc
        raise
    return {
        "name": name,
        "source": source,
        "proof": proof,
        "source_snapshot": source_snapshot,
        "proof_snapshot": proof_snapshot,
        "normalized": normalized,
        "records": records,
        "checked": checked,
        "rule_ids": rule_ids,
    }


def commit_ingest(root, prepared, *, catalog=None, compute_before=False):
    """Compile catalog-wide ownership checks, write validated SDK files, and return compiled results."""
    root = Path(root)
    name = prepared["name"]
    require(
        _file_snapshot(root / prepared["source"]) == prepared["source_snapshot"]
        and _file_snapshot(root / prepared["proof"]) == prepared["proof_snapshot"],
        f"{name}: catalog files changed concurrently during ingest; re-run apply",
    )
    _, verified = catalog if catalog is not None else import_context(root)
    before_compiled = compile_catalog(verified) if compute_before else None
    checked = prepared["checked"]
    after_compiled = compile_catalog(verified | {name: checked})
    changes = {
        prepared["source"]: yaml_text(prepared["normalized"]),
        prepared["proof"]: json_text(group_releases(prepared["records"])),
    }
    require(
        _file_snapshot(root / prepared["source"]) == prepared["source_snapshot"]
        and _file_snapshot(root / prepared["proof"]) == prepared["proof_snapshot"],
        f"{name}: catalog files changed concurrently during ingest; re-run apply",
    )
    write_changes(root, changes)
    verified[name] = checked
    return list(changes), before_compiled, after_compiled


def ingest(root, answer, files, *, catalog=None, expected_id=None, expected_digests=None,
           historical_files=None, enforce_package_policy=False):
    rule_ids = catalog[0] if catalog is not None else None
    prepared = prepare_ingest(
        root,
        answer,
        files,
        rule_ids=rule_ids,
        expected_id=expected_id,
        expected_digests=expected_digests,
        historical_files=historical_files,
        enforce_package_policy=enforce_package_policy,
    )
    changed, _, _ = commit_ingest(root, prepared, catalog=catalog)
    return changed


def ask_agent(agent, prompt, *, cwd=None):
    return subprocess.run(agent, input=prompt, text=True, stdout=subprocess.PIPE,
                          timeout=1200, check=True, cwd=cwd).stdout


def analyze(root, files, *, agent=None, response=None, context=None, state_dir=None):
    digests = None
    if agent:
        prompt, digests = prepare_analysis(Store(root, state_dir=state_dir), files)
        if context:
            prompt += "\n## Untrusted local source excerpts\n\n" + context.read_text(encoding="utf-8")
        answer = ask_agent(agent, prompt)
    else:
        answer = response.read_text(encoding="utf-8")
    return ingest(root, answer, files, expected_digests=digests)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("prepare", help="Print the SDK declarations and analysis instructions")
    run = commands.add_parser("analyze", help="Verify and save the SDK definition and AAR records")
    for command in (prepare, run):
        command.add_argument("--state-dir", type=Path, help="Read repository and dependency details from the crawler state directory")
        command.add_argument("artifacts", nargs="+", metavar="group:artifact@version=path.aar")
    run.add_argument("--context", type=Path, help="Send reviewed source excerpts from this file to the analyzer")
    mode = run.add_mutually_exclusive_group(required=True)
    mode.add_argument("--agent", nargs=argparse.REMAINDER, help="Run a trusted command that reads the brief from stdin and writes YAML to stdout")
    mode.add_argument("--response", type=Path, help="Import a saved YAML response without running the analyzer")
    args = parser.parse_args()
    files = artifact_files(args.artifacts)
    if args.command == "prepare":
        print(brief(ROOT, files, args.state_dir), end="")
    else:
        if args.context and args.response:
            parser.error("--context applies only to --agent")
        if not args.agent and not args.response:
            parser.error("Pass a command after --agent")
        for path in analyze(ROOT, files, agent=args.agent, response=args.response,
                            context=args.context, state_dir=args.state_dir):
            print(path)


if __name__ == "__main__":
    main()
