"""Compile SDK detection rules from reviewed library declarations."""

import json
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from rulelib import (
    COMPONENT_SOURCES,
    LANGUAGES,
    RuleError,
    UniqueKeyLoader,
    check_component_source,
    component_name,
)

SOURCE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*:[A-Za-z0-9_][A-Za-z0-9_.+-]*@[A-Za-z0-9_][A-Za-z0-9_.+-]*")
COORDINATE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*:[A-Za-z0-9_][A-Za-z0-9_.+-]*")
APPROVED_NAMESPACES_PATH = Path("config/sdk-namespaces.yaml")
SDK_ARCHIVE_PATH = Path("config/sdk-archive.json")
PUBLIC_MAVEN_REPOS = (
    "https://repo1.maven.org/maven2",
    "https://dl.google.com/android/maven2",
)
# Audited official HTTPS vendor Maven repositories, scoped by exact Maven group or group prefix.
VENDOR_MAVEN_REPOS = (
    ("com.anythink.sdk", "https://jfrog.anythinktech.com/artifactory/overseas_sdk"),
)
ALLOWED_MAVEN_HOSTS = frozenset({
    "repo1.maven.org",
    "repo.maven.apache.org",
    "dl.google.com",
    "jfrog.anythinktech.com",
})
ALLOWED_MAVEN_REPOS = frozenset(
    (*PUBLIC_MAVEN_REPOS, "https://repo.maven.apache.org/maven2", *(repo for _, repo in VENDOR_MAVEN_REPOS))
)
SLUG = re.compile(r"[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*")
RESERVED_PRODUCT_ID = re.compile(r"rule-[1-9][0-9]*")
NAME = r"[A-Za-z_$][A-Za-z0-9_$]*"
PACKAGE = re.compile(rf"{NAME}(?:\.{NAME})*")
CLASS = re.compile(rf"{NAME}(?:\.{NAME})+")
OWNER = rf"L{NAME}(?:/{NAME})*;"
TYPE = re.compile(rf"\[{{0,255}}(?:[BCDFIJSZ]|{OWNER})")
METHOD = re.compile(rf"L{NAME}(?:/{NAME})+;->{NAME}\(([^()]*)\)(.+)")
CALL = re.compile(rf"L{NAME}(?:/{NAME})+;->({NAME}|<init>|<clinit>)\(([^()]*)\)(.+)")
KOTLIN_DEFAULT_MARKER = "Lkotlin/jvm/internal/DefaultConstructorMarker;"
SHA256 = re.compile(r"[0-9a-f]{64}")
PLATFORM_PREFIXES = ("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.")
GENERIC_GROUPS = {
    "com.github", "io.github", "com.gitlab", "io.gitlab", "com.bitbucket", "io.bitbucket", "net.sf",
}
COMPONENTS = {"activity", "service", "receiver", "provider"}
ROUTES = {"automatic", "deferred", "explicit"}
# Authoritative capability registry: kind -> (review filter group, canonical category).
# Order defines deterministic primary category precedence for multi-capability SDKs.
CAPABILITY_REGISTRY = {
    "ad-serving": ("ads", "advertising"),
    "ad-mediation": ("ads", "advertising"),
    "ad-measurement": (None, "advertising"),
    "behavior-analytics": ("tracking", "analytics"),
    "attribution": ("tracking", "analytics"),
    "session-replay": ("tracking", "analytics"),
    "device-fingerprinting": ("tracking", "analytics"),
    "audience-profiling": ("tracking", "analytics"),
    "push-messaging": ("push", "push"),
    "crash-reporting": ("crash", "crash"),
    "geofencing-proximity": ("location", "location"),
}
CAPABILITY_FILTERS = {kind: filt for kind, (filt, _) in CAPABILITY_REGISTRY.items()}
CATEGORY_ORDER = ("advertising", "analytics", "push", "crash", "location", "privacy")
PUBLISHED_CATEGORIES = frozenset(CATEGORY_ORDER)
SDK_REQUIRED_FIELDS = frozenset({"id", "name", "category", "variants"})
SDK_OPTIONAL_FIELDS = frozenset({
    "v2RuleId", "icon", "website", "i18n",
    "components", "sharedComponents", "additionalPackages", "capabilities",
})
SDK_FIELDS = SDK_REQUIRED_FIELDS | SDK_OPTIONAL_FIELDS
SDK_TEXT_FIELDS = ("name", "company", "description")

_AD_CATEGORIES = frozenset({
    "advertising", "ad-network", "ad-quality", "ad-rendering", "ad-serving", "ad-tracking",
    "in-app-advertising", "mobile-advertising", "monetization", "offerwall", "programmatic-ads",
})
_ANALYTICS_CATEGORIES = frozenset({
    "ab-testing", "analytics", "attribution", "audience-profiling", "behavior-analytics",
    "customer-engagement", "engagement", "experimentation", "marketing", "marketing-analytics",
    "personalization", "session-replay", "survey", "surveys", "telemetry", "tracking",
})
_PUSH_CATEGORIES = frozenset({
    "cloud-messaging", "in-app-messaging", "push", "push-messaging", "push-notifications",
})
_CRASH_CATEGORIES = frozenset({
    "crash-analytics", "crash-and-network-reporting", "crash-reporting",
    "error-reporting", "error-tracking",
})
_PRIVACY_CATEGORIES = frozenset({
    "anti-fraud", "bot-detection", "consent-management", "device-fingerprinting",
    "device-id", "device-identification", "device-identifiers", "device-identity",
    "device-intelligence", "fraud-detection", "fraud-prevention", "privacy",
})
_LOCATION_TRACKING_CATEGORIES = frozenset({
    "beacon", "beacon-marketing", "beacons", "geofencing", "indoor-location",
    "location-geofencing", "location-tracking", "proximity",
})


def primary_capability_category(items):
    """Choose one deterministic canonical category from verified capability items."""
    present = {
        item["kind"]
        for item in items
        if isinstance(item, dict) and isinstance(item.get("kind"), str) and item["kind"] in CAPABILITY_REGISTRY
    }
    for kind, (_, category) in CAPABILITY_REGISTRY.items():
        if kind in present:
            return category
    return "other"


def canonical_category(raw_category, capabilities=()):
    """Map free-text SDK categories to a small stable taxonomy for client rules."""
    if raw_category in _AD_CATEGORIES:
        category = "advertising"
    elif raw_category in _ANALYTICS_CATEGORIES:
        category = "analytics"
    elif raw_category in _PUSH_CATEGORIES:
        category = "push"
    elif raw_category in _CRASH_CATEGORIES:
        category = "crash"
    elif raw_category in _PRIVACY_CATEGORIES:
        category = "privacy"
    elif raw_category in _LOCATION_TRACKING_CATEGORIES:
        category = "location"
    else:
        parts = set(raw_category.split("-"))
        if parts & {"advertising", "ads", "ad", "monetization", "offerwall", "mediation"}:
            category = "advertising"
        elif parts & {"analytics", "attribution", "telemetry"}:
            category = "analytics"
        elif "crash" in parts and not (parts & {"handling", "unwinding"}):
            category = "crash"
        elif "push" in parts:
            category = "push"
        elif parts & {"geofencing", "beacons"}:
            category = "location"
        elif parts & {"fingerprinting", "fraud", "consent"}:
            category = "privacy"
        else:
            category = "other"

    if category == "other" and capabilities:
        return primary_capability_category(capabilities)
    return category


def is_published_module(module):
    """Publish ad, tracking, push, crash, location, and curated SDKs while omitting pure developer libraries."""
    return (
        bool(module.get("capabilities"))
        or module.get("v2RuleId") is not None
        or canonical_category(module["category"]) in PUBLISHED_CATEGORIES
    )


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


def validate_sdk_icon(value, label):
    require(
        isinstance(value, str)
        and value == value.strip()
        and value.startswith("icon/")
        and "\\" not in value,
        f"{label}: invalid icon path {value!r}",
    )
    rel = value[5:]
    parts = rel.split("/")
    require(
        bool(rel) and all(part and part not in (".", "..") for part in parts),
        f"{label}: invalid icon path {value!r}",
    )
    return value


def validate_sdk_website(value, label):
    require(
        isinstance(value, str)
        and bool(value)
        and value == value.strip()
        and not any(ch.isspace() for ch in value)
        and value.startswith(("http://", "https://")),
        f"{label}: invalid website {value!r}",
    )
    parsed = urlsplit(value)
    require(
        parsed.scheme in ("http", "https") and bool(parsed.netloc),
        f"{label}: invalid website {value!r}",
    )
    return value


def validate_sdk_i18n(value, label):
    require(isinstance(value, dict) and bool(value), f"{label}: expected nonempty mapping")
    require(
        all(isinstance(lang, str) and lang in LANGUAGES for lang in value),
        f"{label}: invalid i18n language",
    )
    result = {}
    for lang in LANGUAGES:
        if lang not in value:
            continue
        entry = value[lang]
        require(isinstance(entry, dict) and bool(entry), f"{label}.{lang}: expected nonempty mapping")
        require(
            all(isinstance(key, str) and key in SDK_TEXT_FIELDS for key in entry),
            f"{label}.{lang}: unexpected i18n text fields",
        )
        normalized = {}
        for field in SDK_TEXT_FIELDS:
            if field not in entry:
                continue
            text = entry[field]
            require(
                isinstance(text, str) and bool(text) and text == text.strip(),
                f"{label}.{lang}.{field}: expected nonempty string",
            )
            normalized[field] = text
        result[lang] = normalized
    return result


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
        for name, digest in classes.items():
            require(not name.startswith(PLATFORM_PREFIXES), f"{ref}: capability outside SDK namespace")
            if digest is not None:
                if not name.startswith(record["namespace"] + "."):
                    package = name.rpartition(".")[0]
                    require(package in packages, f"{ref}: capability outside SDK namespace")
                    used.add(package)
                require(isinstance(digest, str) and SHA256.fullmatch(digest), f"{ref}: invalid class digest")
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
    mapping(doc, SDK_REQUIRED_FIELDS, SDK_OPTIONAL_FIELDS, path.name)
    module = slug(doc["id"], path.name)
    require(not RESERVED_PRODUCT_ID.fullmatch(module), f"{module}: reserved product ID namespace")
    require(module == path.stem, f"{path.name}: SDK ID must match the filename without the .yaml extension")
    name = doc["name"]
    require(isinstance(name, str) and name and name.strip() == name, f"{module}: invalid name")
    result = {"id": module, "name": name, "category": slug(doc["category"], module)}
    if "icon" in doc:
        result["icon"] = validate_sdk_icon(doc["icon"], f"{module}.icon")
    if "website" in doc:
        result["website"] = validate_sdk_website(doc["website"], f"{module}.website")
    if "i18n" in doc:
        result["i18n"] = validate_sdk_i18n(doc["i18n"], f"{module}.i18n")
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
        for ref in source_refs(item["sources"]):
            result.setdefault(ref, set()).update(facts)
    return result


def group_releases(records):
    """Share identical analysis inputs or verified declarations within one Maven module."""
    groups = {}
    for ref, record in sorted(records.items()):
        module, version = ref.split("@")
        fields = {k: v for k, v in record.items() if k not in ("aarSha256", "behavior")}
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


def parse_evidence(text, label):
    doc = yaml.load(text, Loader=UniqueKeyLoader)
    mapping(doc, {"groups"}, set(), label)
    groups = doc["groups"]
    require(isinstance(groups, list) and groups, f"{label}: expected release groups")
    records = {}
    for group in groups:
        mapping(
            group,
            {"module", "namespace", "declarations", "versions"},
            {"components", "behavior", "behaviorByVersion"},
            label,
        )
        require(not ("behavior" in group and "behaviorByVersion" in group),
                f"{label}: cannot combine behavior and behaviorByVersion")
        module, versions = group["module"], group["versions"]
        require(isinstance(module, str) and isinstance(versions, dict) and versions,
                f"{label}: expected a Maven module and its versions")
        by_version = None
        if "behaviorByVersion" in group:
            by_version = group["behaviorByVersion"]
            require(isinstance(by_version, dict) and by_version and all(isinstance(k, str) for k in by_version),
                    f"{label}: expected versioned behavior mapping")
            unknown = sorted(by_version.keys() - versions.keys())
            require(not unknown, f"{label}: unknown behavior version {unknown}")
        fields = {k: v for k, v in group.items() if k not in ("module", "versions", "behaviorByVersion")}
        for version, digest in versions.items():
            ref = f"{module}@{version}"
            require(SOURCE.fullmatch(ref), f"{label}: invalid artifact reference {ref}")
            require(ref not in records, f"{label}: duplicate release {ref}")
            record = {"aarSha256": digest, **fields}
            if by_version is not None and version in by_version:
                record["behavior"] = by_version[version]
            records[ref] = record
    return records


def read_evidence(path):
    require(path.is_file(), f"Missing SDK evidence: {path}")
    return parse_evidence(path.read_text(encoding="utf-8"), path.name)


def repositories_for_coordinate(
    coordinate,
    *,
    repositories=PUBLIC_MAVEN_REPOS,
    vendor_repositories=VENDOR_MAVEN_REPOS,
):
    """Return allowlisted HTTPS Maven repository base URLs eligible to serve a coordinate."""
    require(isinstance(coordinate, str) and COORDINATE.fullmatch(coordinate), f"Invalid Maven coordinate: {coordinate!r}")
    group = coordinate.split(":", 1)[0]
    selected = []
    for repo in repositories:
        _require_allowed_maven_repo(repo)
        if repo not in selected:
            selected.append(repo)
    for group_prefix, repo in vendor_repositories:
        _require_allowed_maven_repo(repo)
        if (group == group_prefix or group.startswith(group_prefix + ".")) and repo not in selected:
            selected.append(repo)
    return tuple(selected)


def _require_allowed_maven_repo(repo):
    require(isinstance(repo, str) and repo.startswith("https://"), f"Disallowed Maven repository: {repo!r}")
    parsed = urlsplit(repo)
    require(
        parsed.scheme == "https"
        and parsed.hostname in ALLOWED_MAVEN_HOSTS
        and not parsed.query
        and not parsed.fragment
        and repo in ALLOWED_MAVEN_REPOS,
        f"Disallowed Maven repository: {repo!r}",
    )


def parse_approved_namespaces(text, label="config/sdk-namespaces.yaml"):
    """Parse maintainer-approved coordinate -> namespace/implementationRoots/includeBundledLibs overrides."""
    if not text or not text.strip():
        return {}
    try:
        raw = yaml.load(text, Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise RuleError(f"{label}: invalid YAML: {exc}") from exc
    if raw is None:
        return {}
    require(isinstance(raw, dict), f"{label}: expected mapping of coordinate -> namespace rule")
    approved = {}
    for coord, entry in sorted(raw.items()):
        require(isinstance(coord, str) and COORDINATE.fullmatch(coord),
                f"{label}: invalid Maven coordinate {coord!r}")
        entry_label = f"{label} ({coord})"
        mapping(entry, {"namespace"}, {"implementationRoot", "implementationRoots", "includeBundledLibs"}, entry_label)
        has_single = "implementationRoot" in entry
        has_multi = "implementationRoots" in entry
        require(
            has_single != has_multi,
            f"{entry_label}: specify exactly one of implementationRoot or implementationRoots",
        )
        namespace = entry["namespace"]
        require(isinstance(namespace, str) and PACKAGE.fullmatch(namespace),
                f"{entry_label}: invalid namespace {namespace!r}")
        if has_single:
            impl_root = entry["implementationRoot"]
            require(isinstance(impl_root, str) and CLASS.fullmatch(impl_root),
                    f"{entry_label}: invalid implementationRoot {impl_root!r}")
            roots = [impl_root]
        else:
            roots = strings(entry["implementationRoots"], f"{entry_label}.implementationRoots")
            for root_pkg in roots:
                require(CLASS.fullmatch(root_pkg), f"{entry_label}: invalid implementationRoot {root_pkg!r}")
        for root_pkg in roots:
            require(
                root_pkg not in GENERIC_GROUPS and not (root_pkg + ".").startswith(PLATFORM_PREFIXES),
                f"{entry_label}: disallowed implementationRoot {root_pkg!r}",
            )
        include_bundled = entry.get("includeBundledLibs", False)
        require(type(include_bundled) is bool, f"{entry_label}: includeBundledLibs must be a boolean")
        approved[coord] = {
            "namespace": namespace,
            "implementationRoot": roots[0],
            "implementationRoots": roots,
            "includeBundledLibs": include_bundled,
        }
    return approved


def parse_sdk_archive(text, label=SDK_ARCHIVE_PATH.as_posix()):
    """Parse archived out-of-scope SDK coordinate -> sorted version list JSON."""
    require(isinstance(text, str) and bool(text.strip()), f"{label}: expected JSON object of coordinate -> versions")

    def _unique_object(pairs):
        out = {}
        for key, value in pairs:
            require(key not in out, f"{label}: duplicate coordinate {key!r}")
            out[key] = value
        return out

    try:
        raw = json.loads(text, object_pairs_hook=_unique_object)
    except json.JSONDecodeError as exc:
        raise RuleError(f"{label}: invalid JSON: {exc}") from exc
    require(isinstance(raw, dict), f"{label}: expected JSON object of coordinate -> versions")
    if not raw:
        return {}
    return validate_sources(raw, label)


def load_sdk_archive(root):
    path = Path(root) / SDK_ARCHIVE_PATH
    if not path.is_file():
        return {}
    return parse_sdk_archive(path.read_text(encoding="utf-8"), SDK_ARCHIVE_PATH.as_posix())


def format_sdk_archive(grouped):
    """Format coordinate -> sorted version list compactly with one coordinate per line."""
    if not grouped:
        return "{}\n"
    validated = validate_sources(grouped, SDK_ARCHIVE_PATH.as_posix())
    items = [
        f"  {json.dumps(coord, ensure_ascii=False)}: {json.dumps(versions, ensure_ascii=False, separators=(',', ':'))}"
        for coord, versions in sorted(validated.items())
    ]
    return "{\n" + ",\n".join(items) + "\n}\n"


def load_approved_namespaces(root):
    path = Path(root) / APPROVED_NAMESPACES_PATH
    if not path.is_file():
        return {}
    return parse_approved_namespaces(path.read_text(encoding="utf-8"), APPROVED_NAMESPACES_PATH.as_posix())


def package_in_roots(package, roots):
    """Return True if an exact Java package is equal to or nested under one of roots."""
    if not isinstance(package, str) or not CLASS.fullmatch(package):
        return False
    if (package + ".").startswith(PLATFORM_PREFIXES):
        return False
    return any(package == root or package.startswith(root + ".") for root in roots)


def _entry_roots(entry):
    roots = entry.get("implementationRoots")
    if roots:
        return tuple(roots)
    single = entry.get("implementationRoot")
    return (single,) if single else ()


def approved_roots_for(approved_namespaces, refs, namespaces_by_ref=None):
    """Return sorted approved implementationRoots matching the given refs (and optional manifest namespaces)."""
    if not approved_namespaces:
        return []
    roots = set()
    for ref in refs:
        coord = ref.split("@", 1)[0]
        entry = approved_namespaces.get(coord)
        if not entry:
            continue
        if namespaces_by_ref is not None:
            actual_ns = namespaces_by_ref.get(ref)
            if actual_ns != entry["namespace"]:
                continue
        roots.update(_entry_roots(entry))
    return sorted(roots)


def approved_inspection_options(approved_namespaces, ref, namespace=None):
    """Return (allowed_roots, include_bundled_libs) for one coordinate and optional manifest namespace."""
    if not approved_namespaces:
        return (), False
    coord = ref.split("@", 1)[0]
    entry = approved_namespaces.get(coord)
    if not entry:
        return (), False
    if namespace is not None and namespace != entry["namespace"]:
        return (), False
    return _entry_roots(entry), bool(entry.get("includeBundledLibs", False))


def verify_release_additional_packages(module, records, *, prior_packages=(), approved_namespaces=None):
    """Enforce per-release authorization for every package referenced outside each release's namespace."""
    prior = set(prior_packages or ())
    approved = approved_namespaces or {}
    requested = requirements(module)
    authorized_for_any_ref = set(prior)
    for ref, record in sorted(records.items()):
        namespace = record.get("namespace") or ""
        ns_prefix = namespace + "."
        allowed_roots = approved_roots_for(approved, [ref], namespaces_by_ref={ref: namespace})
        classes = set()
        for fact in requested.get(ref, ()):
            classes.add(owner_class(fact))
        for fact in record.get("components", ()):
            classes.add(owner_class(fact))
        behavior = record.get("behavior")
        if isinstance(behavior, dict):
            for cls_name, digest in (behavior.get("classes") or {}).items():
                if digest is not None:
                    classes.add(cls_name)
        for cls_name in sorted(classes):
            if namespace and cls_name.startswith(ns_prefix):
                continue
            pkg = cls_name.rpartition(".")[0]
            if pkg in prior or package_in_roots(pkg, allowed_roots):
                authorized_for_any_ref.add(pkg)
            else:
                coord = ref.split("@", 1)[0]
                raise RuleError(
                    f"{ref}: unauthorized additionalPackage {pkg!r} for coordinate {coord}"
                )
    for pkg in module.get("additionalPackages", ()):
        if pkg not in authorized_for_any_ref:
            raise RuleError(
                f"{module['id']}: unauthorized additionalPackage {pkg!r} without matching approved coordinate"
            )


def _group_anchored(module, ref, record, all_of):
    if not all(fact.startswith("class:") for fact in all_of):
        return False
    group = ref.split(":", 1)[0]
    if not CLASS.fullmatch(group) or group in GENERIC_GROUPS or (group + ".").startswith(PLATFORM_PREFIXES):
        return False
    prefix = group + "."
    namespace = record["namespace"]
    if namespace != group and not namespace.startswith(prefix):
        return False
    markers = {owner_class(fact) for fact in all_of}
    if not all(name.startswith(prefix) for name in markers):
        return False
    exclusive = module.get("components", {})
    return any(
        (name := owner_class(fact)) in exclusive and name not in markers and name.startswith(prefix)
        for fact in record.get("components", [])
    )


def _approved_namespace_anchored(module, ref, record, all_of, approved_namespaces):
    if not approved_namespaces or not all(fact.startswith("class:") for fact in all_of):
        return False
    coord = ref.split("@", 1)[0]
    entry = approved_namespaces.get(coord)
    if not entry or record["namespace"] != entry["namespace"]:
        return False
    prefixes = tuple(root + "." for root in _entry_roots(entry))
    if not prefixes:
        return False
    markers = {owner_class(fact) for fact in all_of}
    if not all(name.startswith(prefixes) for name in markers):
        return False
    exclusive = module.get("components", {})
    return any(
        (name := owner_class(fact)) in exclusive and name not in markers and name.startswith(prefixes)
        for fact in record.get("components", [])
    )


def verify_evidence(module, records, *, approved_namespaces=None):
    """Check the saved declarations without downloading the original AARs."""
    requested = requirements(module)
    packages = set(module.get("additionalPackages", []))
    used = set()
    mapping(records, requested.keys(), set(), module["id"] + ".json")
    for ref, facts in requested.items():
        record = records[ref]
        mapping(record, {"aarSha256", "namespace", "declarations"}, {"components", "behavior"}, ref)
        namespace = record["namespace"]
        require(isinstance(namespace, str) and PACKAGE.fullmatch(namespace), f"{ref}: invalid AAR namespace")
        digest = record["aarSha256"]
        require(isinstance(digest, str) and SHA256.fullmatch(digest), f"{ref}: invalid digest")
        require(record["declarations"] == sorted(facts), f"{ref}: recheck declarations against the AAR")
        components = record.get("components", [])
        require(isinstance(components, list), f"{ref}: invalid components")
        for fact in components:
            require(isinstance(fact, str) and fact.startswith("component:") and valid_signal(fact),
                    f"{ref}: invalid component")
        require(components == sorted(set(components)), f"{ref}: expected sorted distinct components")
    anchored = set()
    for item in module["variants"].values():
        all_of = tuple(item["allOf"])
        if all(fact.startswith("class:") for fact in all_of):
            for ref in source_refs(item["sources"]):
                namespace = records[ref]["namespace"]
                if all(owner_class(fact).startswith(namespace + ".") for fact in all_of):
                    anchored.add((ref.split("@", 1)[0], all_of))
    identities = {}
    for item in module["variants"].values():
        all_of = tuple(item["allOf"])
        for ref in source_refs(item["sources"]):
            if (
                (ref.split("@", 1)[0], all_of) not in anchored
                and not _group_anchored(module, ref, records[ref], all_of)
                and not _approved_namespace_anchored(module, ref, records[ref], all_of, approved_namespaces)
            ):
                identities.setdefault(ref, set()).update(all_of)
    for ref, facts in requested.items():
        record = records[ref]
        namespace = record["namespace"]
        for fact in facts | set(record.get("components", [])):
            name = owner_class(fact)
            require(not name.startswith(PLATFORM_PREFIXES),
                    f"{ref}: declaration outside SDK namespace: {name}")
            if not name.startswith(namespace + "."):
                package = name.rpartition(".")[0]
                require(fact not in identities.get(ref, ()) and package in packages,
                        f"{ref}: declaration outside SDK namespace: {name}")
                used.add(package)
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
    sdk_count: int
    components: dict
    links: dict
    shared_components: set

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


def verify_sdk(root, module, records, *, approved_namespaces=None):
    if approved_namespaces is None:
        approved_namespaces = load_approved_namespaces(root)
    linked = verify_evidence(module, records, approved_namespaces=approved_namespaces)
    if "icon" in module:
        icon_file = Path(root) / "data/icons" / module["icon"].removeprefix("icon/")
        require(icon_file.is_file(), f"{module['id']}: missing icon {module['icon']!r}")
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
    return VerifiedSdk(rule, metadata, {ref.split("@")[0] for ref in records})


def load_sdks(root, rule_ids):
    approved_namespaces = load_approved_namespaces(root)
    catalog = {}
    for path in sorted((root / "data/sdks").glob("*.yaml")):
        module = read_module(path, rule_ids)
        records = read_evidence(root / "evidence/sdks" / (path.stem + ".json"))
        catalog[path.stem] = verify_sdk(root, module, records, approved_namespaces=approved_namespaces)
    proofs = {p.stem for p in (root / "evidence/sdks").glob("*.json")}
    require(proofs == catalog.keys(), "Orphan SDK evidence")
    return catalog


def compile_rules(root, rule_ids):
    return compile_catalog(load_sdks(root, rule_ids))


def compile_catalog(catalog):
    """Check ownership across modules before publishing or accepting a new analysis."""
    modules = []
    owners, classes = {}, {}
    descriptions, shared = {}, {}
    for key, sdk in sorted(catalog.items()):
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
            classes.setdefault(name, set()).add(module["id"])
        for item in module["variants"].values():
            for fact in declarations(item):
                owners.setdefault(fact, set()).add(module["id"])
                classes.setdefault(owner_class(fact), set()).add(module["id"])
        modules.append(module)
    for rule in modules:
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
    published_products, product_links, cross_product_shared = compile_products(modules)
    return CompiledSdks(encode_sdks(published_products), len(published_products), descriptions, product_links, cross_product_shared)


SOURCE_ONLY_SIGNALS = ("constructor:", "protected:", "registrar:")


def product_id_of(module):
    return f"rule-{module['v2RuleId']}" if "v2RuleId" in module else module["id"]


def product_category(members):
    """Choose one deterministic canonical published category across product members."""
    categories = {
        canonical_category(module["category"], module.get("capabilities", ()))
        for module in members
    }
    for category in CATEGORY_ORDER:
        if category in categories:
            return category
    return None


def compile_products(modules):
    """Aggregate validated Maven modules into product-level SDK records for v2/sdks.json."""
    grouped = {}
    for module in modules:
        if "v2RuleId" not in module:
            require(not RESERVED_PRODUCT_ID.fullmatch(module["id"]),
                    f"{module['id']}: reserved product ID namespace")
        pid = product_id_of(module)
        grouped.setdefault(pid, []).append(module)

    # Recompute component ownership across the complete validated universe before filtering so
    # dropping an unpublished co-owner never accidentally makes a shared component exclusive.
    component_owners = {}
    component_facts_by_class = {}
    product_facts = {}
    for pid, members in sorted(grouped.items()):
        facts = set()
        for module in members:
            for fact in (*module.get("components", ()), *module.get("sharedComponents", ())):
                cls = owner_class(fact)
                previous_fact = component_facts_by_class.setdefault(cls, fact)
                require(previous_fact == fact, f"Conflicting component type for {cls}")
                component_owners.setdefault(fact, set()).add(pid)
                facts.add(fact)
        product_facts[pid] = facts

    all_products = {}
    product_links = {}
    cross_product_shared = {
        owner_class(fact)
        for fact, owners in component_owners.items()
        if len(owners) >= 2
    }

    for pid, members in sorted(grouped.items()):
        rule_id = members[0].get("v2RuleId")
        clauses = {}
        for module in members:
            for item in module["variants"].values():
                key = tuple(item["allOf"])
                routes = clauses.setdefault(key, {})
                for entry in item.get("initialization", ()):
                    target = entry["entryPoint"]
                    if target.startswith(SOURCE_ONLY_SIGNALS):
                        continue
                    route = entry["route"]
                    previous_route = routes.get(target)
                    require(previous_route is None or previous_route == route,
                            f"{pid}: conflicting startup route for {target}")
                    routes[target] = route

        match = []
        for all_of, routes in sorted(clauses.items()):
            clause = {"allOf": list(all_of)}
            if routes:
                clause["initialization"] = [
                    {"route": routes[target], "entryPoint": target}
                    for target in sorted(routes)
                ]
            match.append(clause)

        exclusive = []
        shared = []
        for fact in sorted(product_facts[pid]):
            if len(component_owners[fact]) == 1:
                exclusive.append(fact)
            else:
                shared.append(fact)
        if rule_id is not None:
            for fact in exclusive:
                product_links[owner_class(fact)] = rule_id

        category = product_category(members)
        capability_kinds = sorted({
            item["kind"]
            for module in members
            for item in module.get("capabilities", ())
        })

        record = {"id": pid}
        if rule_id is not None:
            record["ruleId"] = rule_id
        else:
            record["name"] = members[0]["name"]
        if category is not None:
            record["category"] = category
        if capability_kinds:
            record["capabilities"] = capability_kinds
        if rule_id is None:
            member = members[0]
            if "icon" in member:
                record["icon"] = validate_sdk_icon(member["icon"], f"{pid}.icon")
            if "website" in member:
                record["website"] = validate_sdk_website(member["website"], f"{pid}.website")
            if "i18n" in member:
                record["i18n"] = validate_sdk_i18n(member["i18n"], f"{pid}.i18n")
        record["match"] = match
        if exclusive:
            record["components"] = exclusive
        if shared:
            record["sharedComponents"] = shared
        all_products[pid] = (record, any(is_published_module(m) for m in members))

    # Select published products and preserve shared-component co-owners via transitive closure.
    selected = {pid for pid, (_, publish) in all_products.items() if publish}
    queue = list(selected)
    while queue:
        record, _ = all_products[queue.pop()]
        for fact in record.get("sharedComponents", ()):
            for co_owner in component_owners[fact]:
                if co_owner not in selected:
                    selected.add(co_owner)
                    queue.append(co_owner)

    published = [all_products[pid][0] for pid in sorted(selected)]
    verify_compiled_products(published)
    return published, product_links, cross_product_shared


def verify_compiled_products(products):
    """Verify every client SdkRuleIndex invariant on the compiled product list."""
    seen_ids = set()
    seen_rule_ids = set()
    declarations_map = {}
    exclusive_classes = {}
    exclusive_component_classes = set()
    shared_components = {}
    unconfirmed_shared = set()
    identities = []

    for index, product in enumerate(products):
        mapping(
            product,
            {"id", "match"},
            {
                "ruleId", "name", "category", "capabilities", "icon", "website", "i18n",
                "components", "sharedComponents",
            },
            "sdk",
        )
        pid = product["id"]
        require(isinstance(pid, str) and SLUG.fullmatch(pid) and pid not in seen_ids,
                f"Duplicate or invalid product ID: {pid}")
        seen_ids.add(pid)
        has_rule_id = "ruleId" in product
        has_name = "name" in product
        require(has_rule_id != has_name, f"{pid}: expected exactly one of ruleId or name")
        if has_rule_id:
            rid = product["ruleId"]
            require(type(rid) is int and 0 < rid <= 2147483647 and rid not in seen_rule_ids,
                    f"{pid}: invalid or duplicate ruleId {rid}")
            require(pid == f"rule-{rid}", f"{pid}: linked product ID must match rule-{rid}")
            seen_rule_ids.add(rid)
            for field in ("icon", "website", "i18n"):
                require(field not in product, f"{pid}: linked SDK must not include {field}")
        else:
            require(not RESERVED_PRODUCT_ID.fullmatch(pid), f"{pid}: reserved product ID namespace")
            name = product["name"]
            require(isinstance(name, str) and name and name == name.strip(), f"{pid}: invalid product name")
            if "icon" in product:
                validate_sdk_icon(product["icon"], f"{pid}.icon")
            if "website" in product:
                validate_sdk_website(product["website"], f"{pid}.website")
            if "i18n" in product:
                normalized_i18n = validate_sdk_i18n(product["i18n"], f"{pid}.i18n")
                require(
                    list(product["i18n"]) == list(normalized_i18n)
                    and all(list(product["i18n"][lang]) == list(normalized_i18n[lang]) for lang in normalized_i18n),
                    f"{pid}.i18n: expected deterministic key order",
                )
        if "category" in product:
            cat = product["category"]
            require(isinstance(cat, str) and cat in PUBLISHED_CATEGORIES, f"{pid}: invalid category {cat!r}")
        if "capabilities" in product:
            caps = strings(product["capabilities"], f"{pid}.capabilities")
            require(product["capabilities"] == caps, f"{pid}.capabilities: expected sorted list")
            require(
                all(kind in CAPABILITY_REGISTRY for kind in caps),
                f"{pid}.capabilities: unknown capability",
            )

        if "components" in product:
            comps = strings(product["components"], f"{pid}.components")
            require(product["components"] == comps, f"{pid}.components: expected sorted list")
            for fact in comps:
                require(fact.startswith("component:") and valid_signal(fact),
                        f"{pid}: invalid component {fact}")
                cls = owner_class(fact)
                require(not cls.startswith(PLATFORM_PREFIXES), f"{pid}: platform component {cls}")
                require(cls not in exclusive_component_classes, f"{pid}: duplicate exclusive component class {cls}")
                exclusive_component_classes.add(cls)
                require(exclusive_classes.setdefault(cls, index) == index,
                        f"{pid}: shared exclusive component {cls}")
        if "sharedComponents" in product:
            shared = strings(product["sharedComponents"], f"{pid}.sharedComponents")
            require(product["sharedComponents"] == shared, f"{pid}.sharedComponents: expected sorted list")
            for fact in shared:
                require(fact.startswith("component:") and valid_signal(fact),
                        f"{pid}: invalid shared component {fact}")
                cls = owner_class(fact)
                require(not cls.startswith(PLATFORM_PREFIXES), f"{pid}: platform shared component {cls}")
                previous = shared_components.get(cls)
                require(previous is None or previous == fact, f"{pid}: conflicting shared component {cls}")
                if previous is None:
                    shared_components[cls] = fact
                    unconfirmed_shared.add(cls)
                else:
                    unconfirmed_shared.discard(cls)

        clauses = product["match"]
        require(isinstance(clauses, list) and clauses, f"{pid}: expected at least one match clause")
        clause_keys = []
        for clause in clauses:
            mapping(clause, {"allOf"}, {"initialization"}, f"{pid}.match")
            req = strings(clause["allOf"], f"{pid}.match.allOf")
            require(clause["allOf"] == req, f"{pid}.match.allOf: expected sorted list")
            for fact in req:
                require(fact.startswith(("class:", "method:")) and valid_signal(fact),
                        f"{pid}: invalid identity signal {fact}")
                cls = owner_class(fact)
                require(not cls.startswith(PLATFORM_PREFIXES), f"{pid}: platform identity signal {cls}")
                prev = declarations_map.get(fact)
                declarations_map[fact] = index if prev is None else (prev if prev == index else -1)
            clause_keys.append(tuple(req))
            identities.append((pid, req))
            if "initialization" in clause:
                init_entries = clause["initialization"]
                require(isinstance(init_entries, list) and init_entries,
                        f"{pid}.match.initialization: expected nonempty list")
                targets = []
                for entry in init_entries:
                    validated = validate_initialization(entry, f"{pid}.match.initialization")
                    target = validated["entryPoint"]
                    require(not target.startswith(SOURCE_ONLY_SIGNALS),
                            f"{pid}: source-only initialization signal {target}")
                    targets.append(target)
                    cls = owner_class(target)
                    require(not cls.startswith(PLATFORM_PREFIXES), f"{pid}: platform initialization owner {cls}")
                    require(exclusive_classes.setdefault(cls, index) == index,
                            f"{pid}: shared initialization owner {cls}")
                    key = f"class:{cls}" if validated["route"] == "automatic" else target
                    prev = declarations_map.get(key)
                    declarations_map[key] = index if prev is None else (prev if prev == index else -1)
                require(targets == sorted(set(targets)),
                        f"{pid}.match.initialization: expected sorted distinct entry points")
        require(clause_keys == sorted(set(clause_keys)), f"{pid}.match: expected sorted distinct clauses")

    require(not unconfirmed_shared, f"Unconfirmed shared components in compiled SDKs: {sorted(unconfirmed_shared)}")
    require(shared_components.keys().isdisjoint(exclusive_classes.keys()),
            "Shared component overlaps exclusive declaration in compiled SDKs")
    for pid, req in identities:
        require(any(declarations_map[fact] != -1 for fact in req),
                f"{pid}: recognition clause has no distinguishing declaration")
    for fact, pos in declarations_map.items():
        cls = owner_class(fact)
        require(cls not in shared_components, f"Shared component used as declaration: {cls}")
        if cls in exclusive_classes:
            require(exclusive_classes[cls] == pos, f"Conflicting exclusive class owner: {cls}")


def encode_sdks(products):
    return (json.dumps({"sdks": products}, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
