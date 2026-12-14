#!/usr/bin/env python3
"""Prepare an SDK analysis or check a YAML definition against local AARs."""

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from indexlib.sdk import MAX_AAR, inspect_aar
from indexlib.storage import Store

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rules"))
from rulelib import (
    ROOT,
    UniqueKeyLoader,
    json_text,
    load_sources,
    write_text,
    yaml_text,
)
from sdk_rules import (
    SOURCE,
    compile_rules,
    parse_module,
    read_module,
    require,
    requirements,
    slug,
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


def brief(root, files, state_dir=None):
    store = Store(root, state_dir=state_dir)
    result = {}
    for ref, path in files.items():
        coordinate, version = ref.split("@")
        report = inspect_file(path)
        evidence = store.evidence(coordinate)
        if evidence and version in evidence["versions"]:
            # The crawler may have hashed only the manifest. Keep the digest of the full AAR.
            report["repository"] = evidence["repository"]
            report["dependencies"] = evidence["versions"][version]["dependencies"]
        result[ref] = report
    instructions = (Path(__file__).with_name("sdk-analysis.md")).read_text(encoding="utf-8")
    existing = []
    coordinates = {ref.split("@")[0] for ref in files}
    for path in sorted((root / "evidence/sdks").glob("*.json")):
        records = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
        if any(ref.split("@")[0] in coordinates for ref in records):
            source = root / "data/sdks" / (path.stem + ".yaml")
            unit = yaml.load(source.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
            existing.append({k: v for k, v in unit.items() if k != "components"})
    return (instructions + "\n## Existing module keys and variants\n\n" + json_text(existing)
            + "\n## Local analysis inputs\n\n" + json_text(result))


def merge_history(root, module, records, rule_ids):
    """Preserve earlier variants and reject conflicting rule IDs or AAR digests."""
    source = root / "data/sdks" / (module["id"] + ".yaml")
    if not source.exists():
        return
    prior = read_module(source, rule_ids)
    proof = root / "evidence/sdks" / (module["id"] + ".json")
    require(proof.is_file(), f"Missing SDK evidence: {proof}")
    old = yaml.load(proof.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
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
        current["sources"] = sorted(set(current["sources"]) | set(before["sources"]))
    if "components" in prior:
        module["components"] = prior["components"] | module.get("components", {})


def ingest(root, answer, files):
    require(0 < len(answer) <= 2_000_000, "Invalid response size")
    doc = yaml.load(answer, Loader=UniqueKeyLoader)
    require(isinstance(doc, dict), "Expected a single SDK document")
    name = slug(doc.get("id"), "module")
    source = Path("data/sdks") / (name + ".yaml")
    proof = Path("evidence/sdks") / (name + ".json")
    variants = doc.get("variants")
    if isinstance(variants, dict) and len(variants) == 1:
        single = next(iter(variants.values()))
        if isinstance(single, dict):
            single.setdefault("sources", sorted(files))
    rule_ids = {row["id"] for _, row in load_sources(root)}
    module = parse_module(doc, rule_ids, source)
    required = requirements(module)
    require(files.keys() == required.keys(), "Supply exactly the AARs referenced by this answer")
    records = {ref: inspect_file(files[ref], facts, module.get("components", {}))
               for ref, facts in sorted(required.items())}
    merge_history(root, module, records, rule_ids)
    if "components" in module:
        module["components"] = dict(sorted(module["components"].items()))
    module["variants"] = dict(sorted(module["variants"].items()))
    changes = {source: yaml_text(module), proof: json_text(dict(sorted(records.items())))}
    # Check for conflicts with other SDKs before writing either file.
    with TemporaryDirectory() as folder:
        staged = Path(folder)
        for relative, text in changes.items():
            if (root / relative.parent).exists():
                shutil.copytree(root / relative.parent, staged / relative.parent)
            write_text(staged / relative, text)
        compile_rules(staged, rule_ids)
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
    return list(changes)


def analyze(root, files, *, agent=None, response=None, context=None, state_dir=None):
    if agent:
        prompt = brief(root, files, state_dir)
        if context:
            prompt += "\n## Untrusted local source excerpts\n\n" + context.read_text(encoding="utf-8")
        answer = subprocess.run(agent, input=prompt, text=True, stdout=subprocess.PIPE,
                                timeout=1200, check=True).stdout
    else:
        answer = response.read_text(encoding="utf-8")
    return ingest(root, answer, files)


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
