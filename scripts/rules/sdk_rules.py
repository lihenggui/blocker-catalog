"""Compile declarative SDK inventory rules against the pinned Android libraries."""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml
from rulelib import (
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
    require(isinstance(items, list) and 0 < len(items) <= 64, f"{label}: expected nonempty list")
    require(all(isinstance(item, str) and 0 < len(item) <= 512 for item in items), f"{label}: invalid string")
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
    mapping(value, {"sources", "allOf"}, {"startup", "entryPoints"}, label)
    result = {k: strings(value[k], f"{label}.{k}") for k in ("sources", "allOf", "startup", "entryPoints") if k in value}
    require(all(SOURCE.fullmatch(ref) for ref in result["sources"]), f"{label}: invalid artifact reference")
    facts = set(result["allOf"])
    for key in facts:
        require(valid_signal(key), f"{label}: invalid signal {key}")
    require(any(f.startswith(("class:", "method:")) for f in facts), f"{label}: missing code declaration")
    routes = set(result.get("startup", []))
    require(routes <= ROUTES, f"{label}: invalid startup route")
    for target in result.get("entryPoints", []):
        require(routes and target in facts, f"{label}: entryPoints requires a declared target and startup route")
        if target.startswith("method:"):
            require(routes & {"explicit", "deferred"}, f"{label}: expected explicit or deferred route")
        else:
            require(target.startswith(("initializer:", "component:provider:")) and "automatic" in routes,
                    f"{label}: unsupported target {target}")
            owner = target.rsplit(":", 1)[1]
            require(owner != "androidx.startup.InitializationProvider" and f"class:{owner}" in facts,
                    f"{label}: missing dedicated startup class")
    require(bool(routes) == bool(result.get("entryPoints")), f"{label}: supply startup routes and entry points together")
    if routes:
        require(("automatic" in routes) == any(t.startswith(("initializer:", "component:provider:")) for t in result["entryPoints"])
                and bool(routes & {"explicit", "deferred"}) == any(t.startswith("method:") for t in result["entryPoints"]),
                f"{label}: incomplete route coverage")
    return result


def read_module(path, rule_ids):
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    return parse_module(doc, rule_ids, path)


def parse_module(doc, rule_ids, path):
    mapping(doc, {"id", "name", "category", "variants"}, {"v2RuleId", "components"}, path.name)
    module = slug(doc["id"], path.name)
    require(module == path.stem, f"{path.name}: SDK ID must equal filename")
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
        check_component_source(record, key)
    if components:
        result["components"] = dict(sorted(components.items()))
    variants = doc["variants"]
    require(isinstance(variants, dict) and all(isinstance(k, str) for k in variants) and 0 < len(variants) <= 32, f"{module}: invalid variants")
    result["variants"] = {
        slug(key, module): variant(variants[key], f"{module}.{key}") for key in sorted(variants)
    }
    return result


def requirements(module):
    result = {}
    for item in module["variants"].values():
        for ref in item["sources"]:
            result.setdefault(ref, set()).update(item["allOf"])
    return result


def verify_evidence(root, module):
    """The analyst verifies AARs locally. CI checks the reviewed declaration records offline."""
    path = root / "evidence/sdks" / (module["id"] + ".json")
    require(path.is_file(), f"Missing SDK evidence: {path}")
    records = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    requested = requirements(module)
    mapping(records, requested.keys(), set(), path.name)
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
    return linked, {ref: item["aarSha256"] for ref, item in records.items()}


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
            previous = merged.get(path)
            if previous is None or previous.get("contributor") == "blocker-component-index":
                merged[path] = record
        return sorted(merged.items())


def compile_rules(root, rule_ids):
    modules = []
    owners, pins, classes = {}, {}, {}
    links, descriptions = {}, {}
    for path in sorted((root / "data/sdks").glob("*.yaml")):
        module = read_module(path, rule_ids)
        linked, hashes = verify_evidence(root, module)
        for ref, digest in hashes.items():
            require(pins.setdefault(ref, digest) == digest, f"{ref}: inconsistent source digests")
        metadata = module.pop("components", {})
        if linked:
            module["components"] = linked
        for name, record in metadata.items():
            require(name not in descriptions, f"Multiple SDK owners for {name}")
            descriptions[name] = record
            if "v2RuleId" in module:
                links[name] = module["v2RuleId"]
            classes.setdefault(name, set()).add(module["id"])
        for item in module["variants"].values():
            del item["sources"]  # Provenance stays in the reviewed sources.
            for fact in item["allOf"]:
                owners.setdefault(fact, set()).add(module["id"])
                classes.setdefault(owner_class(fact), set()).add(module["id"])
        modules.append(module)
    expected = {module["id"] for module in modules}
    require({p.stem for p in (root / "evidence/sdks").glob("*.json")} == expected, "Orphan SDK evidence")
    for rule in modules:
        for key, item in rule["variants"].items():
            label = f"{rule['id']}.{key}"
            unique = {fact for fact in item["allOf"] if owners[fact] == {rule["id"]}}
            require(any(f.startswith(("class:", "method:")) for f in unique),
                    f"{label}: no distinguishing declaration")
            require(set(item.get("entryPoints", [])) <= unique, f"{label}: shared entry point")
            require(all(classes[owner_class(target)] == {rule["id"]} for target in item.get("entryPoints", [])),
                    f"{label}: shared entry point owner")
    for name in descriptions:
        require(len(classes[name]) == 1, f"Shared SDK component class: {name}")
    require(len(modules) <= 4096, "Too many SDK modules")
    body = json_text({"rules": modules}).encode("utf-8")
    require(len(body) <= MAX_BYTES, "SDK catalog too large")
    return CompiledSdks(body, descriptions, links)
