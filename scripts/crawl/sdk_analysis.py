#!/usr/bin/env python3
"""Prepare an SDK analysis or check a YAML definition against local AARs."""

import argparse
import subprocess
import sys
from pathlib import Path

import yaml
from indexlib.sdk import MAX_AAR, inspect_aar
from indexlib.storage import Store

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rules"))
from rulelib import (
    COMPONENT_SOURCES,
    ROOT,
    UniqueKeyLoader,
    json_text,
    load_sources,
    write_text,
    yaml_text,
)
from sdk_rules import (
    CLASS,
    SOURCE,
    compile_catalog,
    component_names,
    component_path,
    group_releases,
    group_sources,
    load_sdks,
    owner_class,
    parse_module,
    read_evidence,
    read_module,
    require,
    requirements,
    slug,
    source_refs,
    strings,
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


def prepare_analysis(store, files, *, existing_ids=None):
    root = store.root
    result = {}
    for ref, path in files.items():
        coordinate, version = ref.split("@")
        report = inspect_file(path)
        report["catalogComponents"] = sorted(catalog_components(root, report["declarations"]))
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
    prompt = (instructions + "\n## Existing module keys and variants\n\n" + json_text(existing)
              + "\n## Local analysis inputs\n\n" + json_text(group_releases(result)))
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
    for ref, record in old.items():
        updated = records.setdefault(ref, record)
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
    if "additionalPackages" in prior:
        module["additionalPackages"] = sorted(set(prior["additionalPackages"]).union(module.get("additionalPackages", [])))
    if "sharedComponents" in prior:
        shared = set(prior["sharedComponents"]).union(module.get("sharedComponents", []))
        require(shared.isdisjoint(module.get("components", {})), "Cannot claim a shared component")
        module["sharedComponents"] = sorted(shared)
    if "components" in prior:
        module["components"] = module.get("components", {}) | prior["components"]


def import_context(root):
    rule_ids = {row["id"] for _, row in load_sources(root)}
    return rule_ids, load_sdks(root, rule_ids)


def ingest(root, answer, files, *, catalog=None, expected_id=None, expected_digests=None):
    require(answer.strip(), "Empty SDK response")
    doc = yaml.load(answer, Loader=UniqueKeyLoader)
    require(isinstance(doc, dict), "Expected a single SDK document")
    name = slug(doc.get("id"), "module")
    source = Path("data/sdks") / (name + ".yaml")
    proof = Path("evidence/sdks") / (name + ".json")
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
    rule_ids, verified = catalog if catalog is not None else import_context(root)
    module = parse_module(doc, rule_ids, source)
    required = requirements(module)
    require(files.keys() == required.keys(), "Supply exactly the AARs referenced by this answer")
    components = component_names(module)
    if name in verified:
        prior = verified[name]
        components.update(prior.components)
        components.update(map(owner_class, prior.rule.get("sharedComponents", [])))
    records = {ref: inspect_file(files[ref], facts, components)
               for ref, facts in sorted(required.items())}
    if expected_digests is not None:
        require({ref: row["aarSha256"] for ref, row in records.items()} == expected_digests,
                f"{name}: AAR changed during analysis")
    merge_history(root, module, records, rule_ids)
    if "components" in module:
        module["components"] = {
            name: None if (root / COMPONENT_SOURCES / component_path(name)).is_file() else record
            for name, record in sorted(module["components"].items())
        }
    module["variants"] = dict(sorted(module["variants"].items()))
    checked = verify_sdk(root, parse_module(module, rule_ids, source), records)
    compile_catalog(verified | {name: checked})
    changes = {source: yaml_text(module), proof: json_text(group_releases(records))}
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
    verified[name] = checked
    return list(changes)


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
