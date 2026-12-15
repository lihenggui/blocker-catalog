"""Compile SDK detection rules from reviewed library declarations."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from rulelib import (
    COMPONENT_SOURCES,
    RuleError,
    UniqueKeyLoader,
    check_component_source,
    component_name,
    json_text,
)

MAX_BYTES = 4 * 1024 * 1024
SOURCE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*:[A-Za-z0-9_][A-Za-z0-9_.+-]*@[A-Za-z0-9_][A-Za-z0-9_.+-]*")
SLUG = re.compile(r"[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*")
NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
CLASS = re.compile(rf"{NAME}(?:\.{NAME})+")
OWNER = rf"L{NAME}(?:/{NAME})*;"
TYPE = re.compile(rf"\[{{0,255}}(?:[BCDFIJSZ]|{OWNER})")
METHOD = re.compile(rf"L{NAME}(?:/{NAME})+;->{NAME}\(([^()]*)\)(.+)")
COMPONENTS = {"activity", "service", "receiver", "provider"}
ROUTES = {"automatic", "deferred", "explicit"}


def require(ok, message):
    if not ok:
        raise RuleError(message)


def mapping(value, required, optional, label):
    require(isinstance(value, dict), f"{label}: expected a mapping")
    require(all(isinstance(key, str) for key in value), f"{label}: expected string keys")
    require(required <= value.keys(), f"{label}: missing {sorted(required - value.keys())}")
    require(value.keys() <= required | optional, f"{label}: unexpected {sorted(value.keys() - required - optional)}")


def slug(value, label):
    require(isinstance(value, str) and len(value) <= 96 and SLUG.fullmatch(value), f"{label}: invalid ID")
    return value


def strings(items, label):
    require(isinstance(items, list) and items, f"{label}: expected nonempty list")
    require(all(isinstance(item, str) and item for item in items), f"{label}: invalid string")
    require(len(set(items)) == len(items), f"{label}: duplicate value")
    return sorted(items)


def valid_signal(key):
    kind, _, value = key.partition(":")
    if kind in ("class", "initializer"):
        return CLASS.fullmatch(value)
    if kind == "component":
        component, _, name = value.partition(":")
        return component in COMPONENTS and CLASS.fullmatch(name)
    match = METHOD.fullmatch(value) if kind == "method" else None
    if not match or not (match[2] == "V" or TYPE.fullmatch(match[2])):
        return False
    cursor = 0
    while cursor < len(match[1]):
        parameter = TYPE.match(match[1], cursor)
        if not parameter:
            return False
        cursor = parameter.end()
    return True


def variant(value, label):
    mapping(value, {"sources", "allOf"}, {"initialization"}, label)
    result = {key: strings(value[key], f"{label}.{key}") for key in ("sources", "allOf")}
    require(all(SOURCE.fullmatch(ref) for ref in result["sources"]), f"{label}: invalid artifact reference")
    require(len(result["allOf"]) <= 64, f"{label}: too many identity declarations")
    for fact in result["allOf"]:
        require(len(fact) <= 512 and fact.startswith(("class:", "method:")) and valid_signal(fact),
                f"{label}: identity requires code declarations")

    entries = value.get("initialization", [])
    require(isinstance(entries, list) and len(entries) <= 64, f"{label}: invalid initialization list")
    routes = {}
    for entry in entries:
        mapping(entry, {"route", "entryPoint"}, set(), label)
        route, target = entry["route"], entry["entryPoint"]
        require(isinstance(route, str) and route in ROUTES, f"{label}: invalid startup route")
        require(isinstance(target, str) and len(target) <= 512 and valid_signal(target),
                f"{label}: invalid entry point")
        kinds = ("initializer:", "component:provider:") if route == "automatic" else ("method:",)
        require(target.startswith(kinds), f"{label}: unsupported entry point for {route}")
        require(target not in routes, f"{label}: duplicate entry point")
        routes[target] = route
    if routes:
        result["initialization"] = [{"route": routes[key], "entryPoint": key} for key in sorted(routes)]
    return result


def read_module(path, rule_ids):
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    return parse_module(doc, rule_ids, path)


def parse_module(doc, rule_ids, path):
    mapping(doc, {"id", "name", "category", "variants"}, {"v2RuleId", "components"}, path.name)
    module = slug(doc["id"], path.name)
    require(module == path.stem, f"{path.name}: SDK ID must match the filename without the .yaml extension")
    name = doc["name"]
    require(isinstance(name, str) and name.strip() == name and 0 < len(name.encode("utf-16-le")) <= 512, f"{module}: invalid name")
    result = {"id": module, "name": name, "category": slug(doc["category"], module)}
    if "v2RuleId" in doc:
        link = doc["v2RuleId"]
        require(type(link) is int and 0 < link <= 2147483647 and link in rule_ids, f"{module}: unknown v2 link")
        result["v2RuleId"] = link
    components = doc.get("components", {})
    require(isinstance(components, dict) and len(components) <= 1024, f"{module}: invalid components")
    for key, record in components.items():
        require(isinstance(key, str) and CLASS.fullmatch(key), f"{module}: invalid component name")
        require(key != "androidx.startup.InitializationProvider", f"{module}: shared startup provider")
        component_path(key)
        if record is not None:
            check_component_source(record, key)
    if components:
        result["components"] = dict(sorted(components.items()))
    variants = doc["variants"]
    require(isinstance(variants, dict) and all(isinstance(k, str) for k in variants) and 0 < len(variants) <= 32, f"{module}: invalid variants")
    result["variants"] = {
        slug(key, module): variant(variants[key], f"{module}.{key}") for key in sorted(variants)
    }
    return result


def declarations(item):
    """Collect the declarations the AAR must contain, including optional startup paths."""
    facts = set(item["allOf"])
    for entry in item.get("initialization", []):
        target = entry["entryPoint"]
        facts.add(target)
        if entry["route"] == "automatic":
            facts.add("class:" + owner_class(target))
    return facts


def requirements(module):
    result = {}
    for item in module["variants"].values():
        facts = declarations(item)
        for ref in item["sources"]:
            result.setdefault(ref, set()).update(facts)
    return result


def group_releases(records):
    """Share identical analysis inputs or verified declarations within one Maven module."""
    groups = {}
    for ref, record in sorted(records.items()):
        module, version = ref.split("@")
        fields = {k: v for k, v in record.items() if k != "aarSha256"}
        key = (module, json.dumps(fields, sort_keys=True))
        group = groups.setdefault(key, {"module": module, **fields, "versions": {}})
        group["versions"][version] = record["aarSha256"]
    return {"groups": list(groups.values())}


def read_evidence(path):
    require(path.is_file(), f"Missing SDK evidence: {path}")
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    mapping(doc, {"groups"}, set(), path.name)
    groups = doc["groups"]
    require(isinstance(groups, list) and groups, f"{path.name}: expected release groups")
    records = {}
    for group in groups:
        mapping(group, {"module", "namespace", "declarations", "versions"}, {"components"}, path.name)
        module, versions = group["module"], group["versions"]
        require(isinstance(module, str) and isinstance(versions, dict) and versions,
                f"{path.name}: expected a Maven module and its versions")
        fields = {k: v for k, v in group.items() if k not in ("module", "versions")}
        for version, digest in versions.items():
            ref = f"{module}@{version}"
            require(SOURCE.fullmatch(ref), f"{path.name}: invalid artifact reference {ref}")
            require(ref not in records, f"{path.name}: duplicate release {ref}")
            records[ref] = {"aarSha256": digest, **fields}
    return records


def verify_evidence(module, records):
    """Check the saved declarations without downloading the original AARs."""
    requested = requirements(module)
    mapping(records, requested.keys(), set(), module["id"] + ".json")
    for ref, facts in requested.items():
        record = records[ref]
        mapping(record, {"aarSha256", "namespace", "declarations"}, {"components"}, ref)
        namespace = record["namespace"]
        require(isinstance(namespace, str) and CLASS.fullmatch(namespace), f"{ref}: invalid AAR namespace")
        digest = record["aarSha256"]
        require(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest), f"{ref}: invalid digest")
        require(record["declarations"] == sorted(facts), f"{ref}: recheck declarations against the AAR")
        components = record.get("components", [])
        require(isinstance(components, list) and len(components) <= 1024, f"{ref}: invalid components")
        for fact in components:
            require(isinstance(fact, str) and len(fact) <= 512 and fact.startswith("component:") and valid_signal(fact),
                    f"{ref}: invalid component")
        for fact in facts | set(components):
            name = owner_class(fact)
            require(name.startswith(namespace + ".") and not name.startswith(("android.", "androidx.", "java.", "kotlin.")),
                    f"{ref}: declaration outside SDK namespace: {name}")
        require(components == sorted(set(components)), f"{ref}: expected sorted distinct components")
    linked = sorted({fact for record in records.values() for fact in record.get("components", [])})
    require(sorted(owner_class(f) for f in linked) == sorted(module.get("components", {})),
            f"{module['id']}: verify the component declarations against full AARs")
    return linked


def owner_class(fact):
    if fact.startswith("method:"):
        return fact[8:].split(";->", 1)[0].replace("/", ".")
    return fact.rsplit(":", 1)[1]


def component_path(name):
    path = Path(*name.split(".")).with_suffix(".yaml")
    require(component_name(path) == name, "Invalid component path")
    return path


@dataclass
class CompiledSdks:
    payload: bytes
    components: dict
    links: dict

    def merge_components(self, existing):
        merged = dict(existing)
        for name, record in self.components.items():
            path = component_path(name)
            if record is not None:
                merged.setdefault(path, record)
        return sorted(merged.items())


@dataclass
class VerifiedSdk:
    rule: dict
    components: dict
    coordinates: set


def verify_sdk(root, module, records):
    linked = verify_evidence(module, records)
    rule = dict(module)
    metadata = rule.pop("components", {})
    for name, record in metadata.items():
        if record is None:
            require((root / COMPONENT_SOURCES / component_path(name)).is_file(),
                    f"{name}: missing component description")
    if linked:
        rule["components"] = linked
    rule["variants"] = {
        key: {k: v for k, v in variant.items() if k != "sources"}
        for key, variant in module["variants"].items()
    }
    return VerifiedSdk(rule, metadata, {ref.split("@")[0] for ref in records})


def load_sdks(root, rule_ids):
    catalog = {}
    for path in sorted((root / "data/sdks").glob("*.yaml")):
        module = read_module(path, rule_ids)
        records = read_evidence(root / "evidence/sdks" / (path.stem + ".json"))
        catalog[path.stem] = verify_sdk(root, module, records)
    proofs = {p.stem for p in (root / "evidence/sdks").glob("*.json")}
    require(proofs == catalog.keys(), "Orphan SDK evidence")
    return catalog


def compile_rules(root, rule_ids):
    return compile_catalog(load_sdks(root, rule_ids))


def compile_catalog(catalog):
    """Check ownership across modules before publishing or accepting a new analysis."""
    modules = []
    owners, classes = {}, {}
    links, descriptions = {}, {}
    for key, sdk in sorted(catalog.items()):
        module = sdk.rule
        for name, record in sdk.components.items():
            require(name not in descriptions, f"Multiple SDK owners for {name}")
            descriptions[name] = record
            if "v2RuleId" in module:
                links[name] = module["v2RuleId"]
            classes.setdefault(name, set()).add(module["id"])
        for item in module["variants"].values():
            for fact in declarations(item):
                owners.setdefault(fact, set()).add(module["id"])
                classes.setdefault(owner_class(fact), set()).add(module["id"])
        modules.append(module)
    for rule in modules:
        for key, item in rule["variants"].items():
            label = f"{rule['id']}.{key}"
            require(any(owners[fact] == {rule["id"]} for fact in item["allOf"]),
                    f"{label}: no distinguishing declaration")
            for entry in item.get("initialization", []):
                require(classes[owner_class(entry["entryPoint"])] == {rule["id"]},
                        f"{label}: shared entry point owner")
    for name in descriptions:
        require(len(classes[name]) == 1, f"Shared SDK component class: {name}")
    claimed = set()
    for sdk in catalog.values():
        overlap = claimed & sdk.coordinates
        require(not overlap, f"Multiple SDK IDs for Maven modules {sorted(overlap)}")
        claimed.update(sdk.coordinates)
    body = json_text({"rules": modules}).encode("utf-8")
    require(len(body) <= MAX_BYTES, "SDK catalog too large")
    return CompiledSdks(body, descriptions, links)
