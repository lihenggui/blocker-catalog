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
)

SOURCE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*:[A-Za-z0-9_][A-Za-z0-9_.+-]*@[A-Za-z0-9_][A-Za-z0-9_.+-]*")
SLUG = re.compile(r"[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*")
NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
CLASS = re.compile(rf"{NAME}(?:\.{NAME})+")
OWNER = rf"L{NAME}(?:/{NAME})*;"
TYPE = re.compile(rf"\[{{0,255}}(?:[BCDFIJSZ]|{OWNER})")
METHOD = re.compile(rf"L{NAME}(?:/{NAME})+;->{NAME}\(([^()]*)\)(.+)")
CALL = re.compile(rf"L{NAME}(?:/{NAME})+;->({NAME}|<init>|<clinit>)\(([^()]*)\)(.+)")
KOTLIN_DEFAULT_MARKER = "Lkotlin/jvm/internal/DefaultConstructorMarker;"
SHA256 = re.compile(r"[0-9a-f]{64}")
PLATFORM_PREFIXES = ("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.")
GENERATED_CLASS_NAMES = frozenset({
    "R",
    "BuildConfig",
    "BR",
    "DataBinderMapperImpl",
    "DataBindingTriggerClass",
})
GENERATED_PACKAGE_SEGMENTS = frozenset({"databinding", "viewbinding"})
COMPONENTS = {"activity", "service", "receiver", "provider"}
ROUTES = {"automatic", "deferred", "explicit"}
CAPABILITY_FILTERS = {
    "ad-serving": "ads",
    "ad-mediation": "ads",
    "ad-measurement": None,
    "behavior-analytics": "tracking",
    "attribution": "tracking",
    "session-replay": "tracking",
    "device-fingerprinting": "tracking",
    "audience-profiling": "tracking",
}


def require(ok, message):
    if not ok:
        raise RuleError(message)


def mapping(value, required, optional, label):
    require(isinstance(value, dict), f"{label}: expected a mapping")
    require(all(isinstance(key, str) for key in value), f"{label}: expected string keys")
    require(required <= value.keys(), f"{label}: missing {sorted(required - value.keys())}")
    require(value.keys() <= required | optional, f"{label}: unexpected {sorted(value.keys() - required - optional)}")


def slug(value, label):
    require(isinstance(value, str) and SLUG.fullmatch(value), f"{label}: invalid ID")
    return value


def strings(items, label):
    require(isinstance(items, list) and items, f"{label}: expected nonempty list")
    require(all(isinstance(item, str) and item for item in items), f"{label}: invalid string")
    require(len(set(items)) == len(items), f"{label}: duplicate value")
    return sorted(items)


def valid_descriptor(params, returns):
    if returns != "V" and not TYPE.fullmatch(returns):
        return False
    cursor = 0
    while cursor < len(params):
        parameter = TYPE.match(params, cursor)
        if not parameter:
            return False
        cursor = parameter.end()
    return True


def valid_signal(key):
    kind, _, value = key.partition(":")
    if kind in ("class", "initializer"):
        return bool(CLASS.fullmatch(value))
    if kind == "component":
        component, _, name = value.partition(":")
        return bool(component in COMPONENTS and CLASS.fullmatch(name))
    if kind == "registrar":
        parts = value.split(":")
        return len(parts) in (3, 4) and all(CLASS.fullmatch(part) for part in parts)
    if kind == "constructor":
        match = CALL.fullmatch(value)
        return bool(
            match
            and match[1] == "<init>"
            and match[3] == "V"
            and KOTLIN_DEFAULT_MARKER not in match[2]
            and valid_descriptor(match[2], "V")
        )
    match = METHOD.fullmatch(value) if kind in ("method", "instance", "protected") else None
    return bool(match and valid_descriptor(match[1], match[2]))


def valid_call(descriptor, *, allow_clinit=False):
    match = CALL.fullmatch(descriptor) if isinstance(descriptor, str) else None
    if not match:
        return False
    name, params, returns = match.groups()
    if name == "<clinit>":
        return allow_clinit and params == "" and returns == "V"
    if name == "<init>":
        return returns == "V" and valid_descriptor(params, returns)
    return valid_descriptor(params, returns)


def valid_identity_class_name(name):
    if not isinstance(name, str) or not CLASS.fullmatch(name):
        return False
    if name.startswith(PLATFORM_PREFIXES):
        return False
    package, _, simple = name.rpartition(".")
    if any(seg in GENERATED_PACKAGE_SEGMENTS for seg in package.split(".")):
        return False
    parts = simple.split("$")
    if any(not part for part in parts):
        return False
    if parts[0] in GENERATED_CLASS_NAMES:
        return False
    if any(part[0].isdigit() for part in parts[1:]):
        return False
    if any(part in ("DefaultImpls", "WhenMappings") for part in parts[1:]):
        return False
    return True


def group_sources(refs):
    sources = {}
    for module, version in sorted(ref.split("@") for ref in refs):
        sources.setdefault(module, []).append(version)
    return sources


def source_refs(sources):
    for module, versions in sources.items():
        for version in versions:
            yield f"{module}@{version}"


def validate_sources(value, label):
    require(isinstance(value, dict) and value and all(isinstance(k, str) for k in value),
            f"{label}: expected Maven modules and their versions")
    groups = {key: strings(value[key], f"{label}.sources.{key}") for key in sorted(value)}
    require(all(SOURCE.fullmatch(ref) for ref in source_refs(groups)), f"{label}: invalid artifact reference")
    return groups


def validate_initialization(entry, label):
    mapping(entry, {"route", "entryPoint"}, set(), label)
    route, target = entry["route"], entry["entryPoint"]
    require(isinstance(route, str) and route in ROUTES, f"{label}: invalid startup route")
    require(isinstance(target, str) and valid_signal(target),
            f"{label}: invalid entry point")
    if route == "automatic":
        kinds = ("initializer:", "component:provider:", "registrar:")
    elif route == "deferred":
        kinds = ("method:", "instance:", "constructor:", "protected:")
    else:
        kinds = ("method:", "instance:", "constructor:")
    require(target.startswith(kinds), f"{label}: unsupported entry point for {route}")
    return {"route": route, "entryPoint": target}


def variant(value, label):
    mapping(value, {"sources", "allOf"}, {"initialization"}, label)
    result = {
        "sources": validate_sources(value["sources"], label),
        "allOf": strings(value["allOf"], f"{label}.allOf"),
    }
    for fact in result["allOf"]:
        require(fact.startswith(("class:", "method:")) and valid_signal(fact),
                f"{label}: identity requires code declarations")

    entries = value.get("initialization", [])
    require(isinstance(entries, list), f"{label}: invalid initialization list")
    routes = {}
    for entry in entries:
        item = validate_initialization(entry, label)
        target = item["entryPoint"]
        require(target not in routes, f"{label}: duplicate entry point")
        routes[target] = item["route"]
    if routes:
        result["initialization"] = [{"route": routes[key], "entryPoint": key} for key in sorted(routes)]
    return result


def read_module(path, rule_ids):
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    return parse_module(doc, rule_ids, path)


def capability_key(item):
    return item["kind"], tuple(item["allOf"])


def capabilities(items, label):
    require(isinstance(items, list) and items, f"{label}: expected capability conditions")
    conditions = {}
    for item in items:
        mapping(item, {"kind", "allOf"}, set(), label)
        kind = item["kind"]
        require(isinstance(kind, str) and kind in CAPABILITY_FILTERS, f"{label}: unknown capability")
        markers = strings(item["allOf"], label)
        require(all(m.startswith("class:") and valid_signal(m) for m in markers),
                f"{label}: expected implementation classes")
        key = kind, tuple(markers)
        require(key not in conditions, f"{label}: duplicate capability")
        conditions[key] = {"kind": kind, "allOf": markers}
    return [conditions[key] for key in sorted(conditions)]


def call_markers(path, label):
    require(isinstance(path, list) and len(path) >= 2, f"{label}: expected a call path")
    for index, method in enumerate(path):
        require(valid_call(method, allow_clinit=index == 0), f"{label}: invalid call descriptor")
    require(len(set(path)) == len(path), f"{label}: cyclic call path")
    return tuple(sorted({"class:" + owner_class("method:" + caller) for caller in path[:-1]}))


def verify_capabilities(module, records):
    """Every known release matching a condition must have a reviewed call path."""
    expected = {capability_key(item) for item in module.get("capabilities", [])}
    markers = {fact[6:] for _, facts in expected for fact in facts}
    packages = set(module.get("additionalPackages", []))
    used = set()
    supported = set()
    for ref, record in records.items():
        if not expected:
            require("behavior" not in record, f"{ref}: orphan capability evidence")
            continue
        behavior = record.get("behavior")
        mapping(behavior, {"classes", "paths"}, set(), ref)
        classes = behavior["classes"]
        mapping(classes, markers, set(), ref)
        declared = {owner_class(fact) for fact in record["declarations"]} | {
            owner_class(fact) for fact in record.get("components", [])
        }
        identity_classes = record.get("identityClasses", {})
        for name, digest in classes.items():
            require(not name.startswith(PLATFORM_PREFIXES), f"{ref}: capability outside SDK namespace")
            if digest is not None:
                if not name.startswith(record["namespace"] + "."):
                    package = name.rpartition(".")[0]
                    require(package in packages, f"{ref}: capability outside SDK namespace")
                    used.add(package)
                require(isinstance(digest, str) and SHA256.fullmatch(digest), f"{ref}: invalid class digest")
                if name in identity_classes:
                    require(digest == identity_classes[name], f"{ref}: contradictory class evidence")
            else:
                require(name not in declared, f"{ref}: contradictory class evidence")
        matching = {key for key in expected if all(classes[m[6:]] is not None for m in key[1])}
        paths = behavior["paths"]
        require(isinstance(paths, list), f"{ref}: expected capability paths")
        verified = set()
        for item in paths:
            mapping(item, {"kind", "path"}, set(), ref)
            require(isinstance(item["kind"], str), f"{ref}: expected a capability kind")
            key = item["kind"], call_markers(item["path"], ref)
            require(key in matching and key not in verified, f"{ref}: unmatched or duplicate capability path")
            verified.add(key)
        require(matching == verified, f"{ref}: missing capability path for a matching implementation")
        supported.update(verified)
    require(supported == expected, f"{module['id']}: unsupported capability")
    return used


def parse_module(doc, rule_ids, path):
    mapping(doc, {"id", "name", "category", "variants"},
            {"v2RuleId", "components", "sharedComponents", "additionalPackages", "capabilities"}, path.name)
    module = slug(doc["id"], path.name)
    require(module == path.stem, f"{path.name}: SDK ID must match the filename without the .yaml extension")
    name = doc["name"]
    require(isinstance(name, str) and name and name.strip() == name, f"{module}: invalid name")
    result = {"id": module, "name": name, "category": slug(doc["category"], module)}
    if "capabilities" in doc:
        result["capabilities"] = capabilities(doc["capabilities"], module)
    if "additionalPackages" in doc:
        packages = strings(doc["additionalPackages"], f"{module}.additionalPackages")
        require(all(CLASS.fullmatch(name) for name in packages), f"{module}: invalid package name")
        result["additionalPackages"] = packages
    if "v2RuleId" in doc:
        link = doc["v2RuleId"]
        require(type(link) is int and 0 < link <= 2147483647 and link in rule_ids, f"{module}: unknown v2 link")
        result["v2RuleId"] = link
    components = doc.get("components", {})
    require(isinstance(components, dict), f"{module}: invalid components")
    if "sharedComponents" in doc:
        shared = strings(doc["sharedComponents"], f"{module}.sharedComponents")
        require(components.keys().isdisjoint(shared), f"{module}: conflicting component ownership")
        result["sharedComponents"] = shared
    for key in component_names(doc):
        require(isinstance(key, str) and CLASS.fullmatch(key), f"{module}: invalid component name")
        require(key != "androidx.startup.InitializationProvider", f"{module}: shared startup provider")
        component_path(key)
        record = components.get(key)
        if record is not None:
            check_component_source(record, key)
    if components:
        result["components"] = dict(sorted(components.items()))
    variants = doc["variants"]
    require(isinstance(variants, dict) and variants and all(isinstance(k, str) for k in variants), f"{module}: invalid variants")
    result["variants"] = {
        slug(key, module): variant(variants[key], f"{module}.{key}") for key in sorted(variants)
    }
    return result


def component_names(module):
    return set(module.get("components", {})).union(module.get("sharedComponents", []))


def initialization_declarations(item):
    facts = set()
    for entry in item.get("initialization", []):
        target = entry["entryPoint"]
        facts.add(target)
        if entry["route"] == "automatic":
            facts.add("class:" + owner_class(target))
    return facts


def declarations(item):
    """Collect the declarations the AAR must contain, including optional startup paths."""
    return set(item["allOf"]) | initialization_declarations(item)


def requirements(module):
    result = {}
    for item in module["variants"].values():
        facts = declarations(item)
        for ref in source_refs(item["sources"]):
            result.setdefault(ref, set()).update(facts)
    return result


def group_releases(records):
    """Share identical analysis inputs or verified declarations within one Maven module."""
    groups = {}
    for ref, record in sorted(records.items()):
        module, version = ref.split("@")
        fields = {k: v for k, v in record.items() if k not in ("aarSha256", "behavior")}
        if isinstance(fields.get("identityClasses"), dict):
            fields["identityClasses"] = dict(sorted(fields["identityClasses"].items()))
        key = (module, json.dumps(fields, sort_keys=True))
        group, behaviors = groups.setdefault(key, ({"module": module, **fields, "versions": {}}, {}))
        group["versions"][version] = record["aarSha256"]
        if "behavior" in record:
            behaviors[version] = record["behavior"]
    result = []
    for group, behaviors in groups.values():
        if behaviors:
            if len(behaviors) == len(group["versions"]) and len({json.dumps(v, sort_keys=True) for v in behaviors.values()}) == 1:
                versions = group.pop("versions")
                group["behavior"] = next(iter(behaviors.values()))
                group["versions"] = versions
            else:
                group["behaviorByVersion"] = behaviors
        result.append(group)
    return {"groups": result}


def read_evidence(path):
    require(path.is_file(), f"Missing SDK evidence: {path}")
    doc = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    mapping(doc, {"groups"}, set(), path.name)
    groups = doc["groups"]
    require(isinstance(groups, list) and groups, f"{path.name}: expected release groups")
    records = {}
    for group in groups:
        mapping(
            group,
            {"module", "namespace", "declarations", "versions"},
            {"components", "identityClasses", "behavior", "behaviorByVersion"},
            path.name,
        )
        require(not ("behavior" in group and "behaviorByVersion" in group),
                f"{path.name}: cannot combine behavior and behaviorByVersion")
        module, versions = group["module"], group["versions"]
        require(isinstance(module, str) and isinstance(versions, dict) and versions,
                f"{path.name}: expected a Maven module and its versions")
        by_version = None
        if "behaviorByVersion" in group:
            by_version = group["behaviorByVersion"]
            require(isinstance(by_version, dict) and by_version and all(isinstance(k, str) for k in by_version),
                    f"{path.name}: expected versioned behavior mapping")
            unknown = sorted(by_version.keys() - versions.keys())
            require(not unknown, f"{path.name}: unknown behavior version {unknown}")
        fields = {k: v for k, v in group.items() if k not in ("module", "versions", "behaviorByVersion")}
        for version, digest in versions.items():
            ref = f"{module}@{version}"
            require(SOURCE.fullmatch(ref), f"{path.name}: invalid artifact reference {ref}")
            require(ref not in records, f"{path.name}: duplicate release {ref}")
            record = {"aarSha256": digest, **fields}
            if isinstance(record.get("identityClasses"), dict):
                record["identityClasses"] = dict(record["identityClasses"])
            if by_version is not None and version in by_version:
                record["behavior"] = by_version[version]
            records[ref] = record
    return records


def verify_evidence(module, records):
    """Check the saved declarations without downloading the original AARs."""
    requested = requirements(module)
    identities = {}
    non_identity = {}
    for item in module["variants"].values():
        startup_facts = initialization_declarations(item)
        for ref in source_refs(item["sources"]):
            identities.setdefault(ref, set()).update(item["allOf"])
            non_identity.setdefault(ref, set()).update(startup_facts)
    packages = set(module.get("additionalPackages", []))
    used = set()
    mapping(records, requested.keys(), set(), module["id"] + ".json")
    for ref, facts in requested.items():
        record = records[ref]
        mapping(
            record,
            {"aarSha256", "namespace", "declarations"},
            {"components", "identityClasses", "behavior"},
            ref,
        )
        namespace = record["namespace"]
        require(isinstance(namespace, str) and CLASS.fullmatch(namespace), f"{ref}: invalid AAR namespace")
        digest = record["aarSha256"]
        require(isinstance(digest, str) and SHA256.fullmatch(digest), f"{ref}: invalid digest")
        require(record["declarations"] == sorted(facts), f"{ref}: recheck declarations against the AAR")
        components = record.get("components", [])
        require(isinstance(components, list), f"{ref}: invalid components")
        for fact in components:
            require(isinstance(fact, str) and fact.startswith("component:") and valid_signal(fact),
                    f"{ref}: invalid component")
        outside_identities = set()
        for fact in sorted(identities[ref]):
            name = owner_class(fact)
            require(not name.startswith(PLATFORM_PREFIXES),
                    f"{ref}: declaration outside SDK namespace: {name}")
            if not name.startswith(namespace + "."):
                outside_identities.add(name)
        if not outside_identities:
            require("identityClasses" not in record, f"{ref}: unexpected identityClasses")
        else:
            require("identityClasses" in record,
                    f"{ref}: declaration outside SDK namespace: {sorted(outside_identities)[0]}")
            id_classes = record["identityClasses"]
            mapping(id_classes, outside_identities, set(), f"{ref}.identityClasses")
            for name, class_digest in id_classes.items():
                require(valid_identity_class_name(name), f"{ref}: invalid identity class: {name}")
                require(isinstance(class_digest, str) and SHA256.fullmatch(class_digest),
                        f"{ref}: invalid identity class digest: {name}")
        for fact in sorted(non_identity[ref] | set(components)):
            name = owner_class(fact)
            require(not name.startswith(PLATFORM_PREFIXES),
                    f"{ref}: declaration outside SDK namespace: {name}")
            if not name.startswith(namespace + "."):
                package = name.rpartition(".")[0]
                require(package in packages,
                        f"{ref}: declaration outside SDK namespace: {name}")
                used.add(package)
        require(components == sorted(set(components)), f"{ref}: expected sorted distinct components")
    used.update(verify_capabilities(module, records))
    require(used == packages, f"{module['id']}: unused additional packages: {sorted(packages - used)}")
    linked = sorted({fact for record in records.values() for fact in record.get("components", [])})
    require(sorted(owner_class(f) for f in linked) == sorted(component_names(module)),
            f"{module['id']}: verify the component declarations against full AARs")
    return linked


def owner_class(fact):
    if fact.startswith(("method:", "instance:", "constructor:", "protected:")):
        return fact.partition(":L")[2].split(";->", 1)[0].replace("/", ".")
    return fact.rsplit(":", 1)[1]


def component_path(name):
    path = Path(*name.split(".")).with_suffix(".yaml")
    require(component_name(path) == name, "Invalid component path")
    return path


@dataclass
class CompiledSdks:
    payload: bytes
    legacy_payload: bytes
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
    identity_classes: frozenset = frozenset()


def verify_sdk(root, module, records):
    linked = verify_evidence(module, records)
    rule = dict(module)
    rule.pop("additionalPackages", None)
    metadata = rule.pop("components", {})
    shared = set(rule.pop("sharedComponents", []))
    for name in component_names(module):
        if metadata.get(name) is None:
            require((root / COMPONENT_SOURCES / component_path(name)).is_file(),
                    f"{name}: missing component description")
    if metadata:
        rule["components"] = [fact for fact in linked if owner_class(fact) in metadata]
    if shared:
        rule["sharedComponents"] = [fact for fact in linked if owner_class(fact) in shared]
    rule["variants"] = {
        key: {k: v for k, v in variant.items() if k != "sources"}
        for key, variant in module["variants"].items()
    }
    identity_classes = frozenset(
        name for record in records.values() for name in record.get("identityClasses", ())
    )
    return VerifiedSdk(rule, metadata, {ref.split("@")[0] for ref in records}, identity_classes)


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
    links, descriptions, shared = {}, {}, {}
    sdks = [sdk for _, sdk in sorted(catalog.items())]
    for sdk in sdks:
        module = sdk.rule
        for item in module.get("capabilities", []):
            for fact in item["allOf"]:
                classes.setdefault(owner_class(fact), set()).add(module["id"])
        for fact in module.get("sharedComponents", []):
            claims = shared.setdefault(owner_class(fact), {})
            claims[module["id"]] = fact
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
        for name in sdk.identity_classes:
            classes.setdefault(name, set()).add(module["id"])
        modules.append(module)
    for sdk in sdks:
        rule = sdk.rule
        for name in sorted(sdk.identity_classes):
            require(classes.get(name) == {rule["id"]} and name not in shared,
                    f"{rule['id']}: shared identity class: {name}")
        for item in rule.get("capabilities", []):
            for fact in item["allOf"]:
                require(classes[owner_class(fact)] == {rule["id"]}, f"{rule['id']}: shared capability marker")
        for key, item in rule["variants"].items():
            label = f"{rule['id']}.{key}"
            require(any(owners[fact] == {rule["id"]} for fact in item["allOf"]),
                    f"{label}: no distinguishing declaration")
            for entry in item.get("initialization", []):
                require(classes[owner_class(entry["entryPoint"])] == {rule["id"]},
                        f"{label}: shared entry point owner")
    for name, claims in shared.items():
        require(len(claims) >= 2 and len(set(claims.values())) == 1, f"Unconfirmed shared component: {name}")
        require(name not in classes, f"Shared component used as an exclusive declaration: {name}")
    for name in descriptions:
        require(len(classes[name]) == 1, f"Shared SDK component class: {name}")
    claimed = set()
    for sdk in catalog.values():
        overlap = claimed & sdk.coordinates
        require(not overlap, f"Multiple SDK IDs for Maven modules {sorted(overlap)}")
        claimed.update(sdk.coordinates)
    return CompiledSdks(encode([client_rule(rule) for rule in modules]),
                        encode([legacy_rule(rule) for rule in modules]), descriptions, links)


def _project_variants(variants, unsupported):
    projected = {}
    for key, item in variants.items():
        entries = [entry for entry in item.get("initialization", [])
                   if not entry["entryPoint"].startswith(unsupported)]
        projected[key] = {"allOf": item["allOf"]}
        if entries:
            projected[key]["initialization"] = entries
    return projected


SOURCE_ONLY_SIGNALS = ("constructor:", "protected:", "registrar:")


def client_rule(rule):
    """Several reviewed behaviors can project to the same client filter."""
    result = {k: v for k, v in rule.items() if k != "capabilities"}
    result["variants"] = _project_variants(rule["variants"], SOURCE_ONLY_SIGNALS)
    filters = set()
    for item in rule.get("capabilities", []):
        group = CAPABILITY_FILTERS[item["kind"]]
        if group:
            filters.add((group, tuple(item["allOf"])))
    if filters:
        result["capabilities"] = [{"kind": kind, "allOf": list(markers)} for kind, markers in sorted(filters)]
    return result


def encode(rules):
    return json.dumps({"rules": rules}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def legacy_rule(rule):
    """Keep the identities, owned components and startup paths that v1 understands."""
    result = {k: v for k, v in rule.items() if k not in ("capabilities", "sharedComponents")}
    result["variants"] = _project_variants(rule["variants"], ("instance:", *SOURCE_ONLY_SIGNALS))
    return result
