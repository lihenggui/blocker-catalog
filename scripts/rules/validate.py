#!/usr/bin/env python3
"""Validate catalog sources and optionally verify two clean builds."""

import argparse
import json
import re
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from build import (
    build, check_metadata, check_rule_icons, different_files, file_records, prepare_outputs, read_files,
    relative_files, release_files,
)
from rulelib import (
    COMPONENT_TEXT_FIELDS, LANGUAGES, ROOT, TEXT_FIELDS, RuleError, UniqueKeyLoader, load_sources,
)
from sdk_rules import load_sdk_archive, owner_class, verify_compiled_products

# The SVG tool is shared with the standalone normalizer.
sys.path.insert(0, str(ROOT))
from scripts.icons.normalize import SvgError, validate_svg

RULE_FIELDS = {
    "id": int, "icon": str, "website": str, "keywords": list,
    "safeToBlock": bool, "contributors": list, "i18n": dict,
}
SDK_V2_FIELDS = {
    "id": str, "ruleId": int, "name": str, "category": str, "capabilities": list,
    "icon": str, "website": str, "i18n": dict, "match": list,
    "components": list, "sharedComponents": list,
}
COMPONENT_FIELDS = {
    "name": str, "sdkRuleId": int, "recommendToBlock": bool,
    "contributor": str, "updatedAt": str, "i18n": dict,
}
MANIFEST_FIELDS = {"format": int, "sequence": int, "sourceCommit": str, "publishedAt": str, "files": list}
BRAND_ICON_FIELDS = dict.fromkeys(("icon", "iconSource", "iconLicense"), str)
PRODUCT_ICON_FIELDS = dict.fromkeys(("file", "source", "license"), str)


def check_fields(obj, fields, required, label):
    if type(obj) is not dict:
        raise RuleError(f"{label}: expected an object")
    missing = set(required) - obj.keys()
    if missing:
        raise RuleError(f"{label}: missing fields: {', '.join(sorted(missing))}")
    for field, value in obj.items():
        if field not in fields:
            raise RuleError(f"{label}: unexpected field {field}")
        if type(value) is not fields[field]:
            raise RuleError(f"{label}.{field}: expected {fields[field].__name__}")


def check_i18n(i18n, text_fields, required_en, label):
    check_fields(i18n, {"en": dict, "zh-CN": dict}, ("en",), label)
    fields = dict.fromkeys(text_fields, str)
    check_fields(i18n["en"], fields, (required_en,), f"{label}.en")
    if "zh-CN" in i18n:
        check_fields(i18n["zh-CN"], fields, (), f"{label}.zh-CN")
        if not i18n["zh-CN"]:
            raise RuleError(f"{label}.zh-CN: omit empty language objects")


def check_order(values, label):
    if values != sorted(set(values)):
        raise RuleError(f"{label} must be sorted and unique")


def load_list(path):
    try:
        value = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)
    except yaml.YAMLError as exc:
        raise RuleError(f"{path}: {exc}") from exc
    if not isinstance(value, list):
        raise RuleError(f"{path}: expected a list")
    return value


def check_brands(root):
    root = Path(root)
    brands = load_list(root / "config/brands.yaml")
    sources = [rule for _, rule in load_sources(root)]
    rules = {rule["id"]: rule["i18n"] for rule in sources}
    fields = {"id": str, "name": dict, "rules": list}
    languages = dict.fromkeys(LANGUAGES, str)
    brand_ids = []
    assigned = {}
    icons = []
    for brand in brands:
        check_fields(brand, fields | BRAND_ICON_FIELDS, fields, "brand")
        brand_id = brand["id"]
        label = f"brand {brand_id!r}"
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", brand_id):
            raise RuleError(f"{label}: id must be a lowercase kebab-case slug")
        brand_ids.append(brand_id)

        if BRAND_ICON_FIELDS.keys() & brand.keys():
            check_fields({key: brand[key] for key in BRAND_ICON_FIELDS if key in brand},
                         BRAND_ICON_FIELDS, BRAND_ICON_FIELDS, label)
            icons.append((brand["icon"], brand["iconSource"], brand["iconLicense"], label))

        names = brand["name"]
        check_fields(names, languages, languages, f"{label}.name")
        if any(not name.strip() for name in names.values()):
            raise RuleError(f"{label}: names must be nonempty")

        rule_ids = brand["rules"]
        if not rule_ids or any(type(rule_id) is not int or rule_id <= 0 for rule_id in rule_ids):
            raise RuleError(f"{label}.rules: expected a nonempty list of positive rule ids")
        check_order(rule_ids, f"{label} rule ids")
        for rule_id in rule_ids:
            if rule_id not in rules:
                raise RuleError(f"{label}: unknown rule id {rule_id}")
            if rule_id in assigned:
                raise RuleError(f"{label}: rule {rule_id} is already assigned to {assigned[rule_id]!r}")
            assigned[rule_id] = brand_id
            for lang, name in names.items():
                if rules[rule_id].get(lang, {}).get("company") != name:
                    raise RuleError(f"{label}: rule {rule_id} i18n.{lang}.company must equal {name!r}")

    check_order(brand_ids, "brand ids")
    for rule_id, i18n in rules.items():
        if rule_id not in assigned and any("company" in text for text in i18n.values()):
            raise RuleError(f"rule {rule_id} has a company but is missing from config/brands.yaml")
    check_icons(root, sources, icons)


def check_icons(root, rules, icons):
    products = load_list(root / "config/icons.yaml")
    entries = list(icons)
    for index, product in enumerate(products, start=1):
        label = f"config/icons.yaml entry {index}"
        check_fields(product, PRODUCT_ICON_FIELDS, PRODUCT_ICON_FIELDS, label)
        entries.append((product["file"], product["source"], product["license"], label))

    directory = root / "data/icons"
    files = {path.as_posix() for path in relative_files(directory)}
    listed = {}
    for file, source, license_text, label in entries:
        if not source.strip() or not license_text.strip():
            raise RuleError(f"{label}: icon source and license must be nonempty")
        if file not in files:
            raise RuleError(f"{label} references missing icon: {file!r}")
        if file in listed:
            raise RuleError(f"{label}: icon {file!r} is already listed by {listed[file]}")
        listed[file] = label
    if unlisted := files - listed.keys():
        raise RuleError("icons missing source metadata: " + ", ".join(sorted(unlisted)))

    check_rule_icons([{"id": rule["id"], "icon": rule["iconUrl"]}
                      for rule in rules if rule.get("iconUrl")],
                     {f"icon/{file}" for file in files})
    for file in sorted(files):
        if Path(file).suffix.lower() == ".svg":
            try:
                validate_svg((directory / file).read_bytes())
            except SvgError as exc:
                raise RuleError(f"{directory / file}: {exc}") from exc


def check_v2(directory):
    files = read_files(directory)
    manifest = json.loads(files.pop("catalog.json"))
    check_fields(manifest, MANIFEST_FIELDS, MANIFEST_FIELDS, "catalog.json")
    if manifest["format"] != 2:
        raise RuleError("catalog.json: format must be 2")
    check_metadata(manifest["sequence"], manifest["publishedAt"])
    entry_fields = {"path": str, "sha256": str, "size": int}
    for entry in manifest["files"]:
        check_fields(entry, entry_fields, entry_fields, "catalog.json file entry")
    if manifest["files"] != file_records(files):
        raise RuleError("catalog.json: file paths, hashes or sizes differ from the v2 payload")

    payload = json.loads(files["rules.json"])
    check_fields(payload, {"rules": list}, ("rules",), "rules.json")
    ids = []
    for row in payload["rules"]:
        check_fields(row, RULE_FIELDS, ("id", "keywords", "contributors", "i18n"), "rule")
        label = f"rule {row['id']}"
        check_i18n(row["i18n"], TEXT_FIELDS, "name", f"{label}.i18n")
        if row["id"] <= 0 or not row["i18n"]["en"]["name"].strip():
            raise RuleError(f"{label}: expected a positive id and a nonempty English name")
        for field in ("keywords", "contributors"):
            if any(type(value) is not str for value in row[field]):
                raise RuleError(f"{label}.{field}: expected an array of strings")
        ids.append(row["id"])
    check_order(ids, "rule ids")
    icon_paths = {path for path in files if path.startswith("icon/")}
    check_rule_icons(payload["rules"], icon_paths)

    valid_ids = set(ids)
    sdks_payload = json.loads(files["sdks.json"])
    check_fields(sdks_payload, {"sdks": list}, ("sdks",), "sdks.json")
    sdk_ids = []
    for row in sdks_payload["sdks"]:
        check_fields(row, SDK_V2_FIELDS, ("id", "match"), "sdk")
        if "ruleId" in row and row["ruleId"] not in valid_ids:
            raise RuleError(f"sdk {row['id']}: unknown ruleId {row['ruleId']}")
        if "icon" in row and row["icon"] not in icon_paths:
            raise RuleError(f"sdk {row['id']} references missing icon: {row['icon']!r}")
        sdk_ids.append(row["id"])
    check_order(sdk_ids, "sdk ids")
    verify_compiled_products(sdks_payload["sdks"])

    names = []
    component_rows = {}
    for index, line in enumerate(files["components.jsonl"].splitlines(), start=1):
        row = json.loads(line)
        label = f"components.jsonl line {index}"
        check_fields(row, COMPONENT_FIELDS, ("name", "recommendToBlock", "i18n"), label)
        if list(row) != [field for field in COMPONENT_FIELDS if field in row]:
            raise RuleError(f"{label}: unexpected field order")
        check_i18n(row["i18n"], COMPONENT_TEXT_FIELDS, "description", f"{label}.i18n")
        if "sdkRuleId" in row and row["sdkRuleId"] not in valid_ids:
            raise RuleError(f"{label}: unknown sdkRuleId {row['sdkRuleId']}")
        names.append(row["name"])
        component_rows[row["name"]] = row
    check_order(names, "component names")

    for sdk in sdks_payload["sdks"]:
        rule_id = sdk.get("ruleId")
        for fact in sdk.get("components", ()):
            name = owner_class(fact)
            if name not in component_rows:
                raise RuleError(f"sdk {sdk['id']}: missing component description for {name}")
            if rule_id is not None and component_rows[name].get("sdkRuleId") != rule_id:
                raise RuleError(f"sdk {sdk['id']}: component {name} must link to sdkRuleId {rule_id}")
        for fact in sdk.get("sharedComponents", ()):
            name = owner_class(fact)
            if name not in component_rows:
                raise RuleError(f"sdk {sdk['id']}: missing shared component description for {name}")
            if "sdkRuleId" in component_rows[name]:
                raise RuleError(f"sdk {sdk['id']}: shared component {name} must not have sdkRuleId")


def check_determinism(root):
    with TemporaryDirectory(prefix="catalog-validation-") as directory:
        first, second = Path(directory) / "first", Path(directory) / "second"
        build(root, output_dir=first)
        build(root, output_dir=second)
        changed = different_files(first, second)
        if changed:
            raise RuleError("builds differ: " + ", ".join(path.as_posix() for path in changed))
        check_v2(first / "v2")
        if read_files(first / "release") != release_files(read_files(first / "v2")):
            raise RuleError("release asset names or bytes differ from the v2 catalog")
    print("Two builds are byte-identical. V2 catalog and frozen components validated.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--check", action="store_true", help="compare two clean builds and verify the v2 catalog")
    args = parser.parse_args()
    try:
        check_brands(args.root)
        load_sdk_archive(args.root)
        if args.check:
            check_determinism(args.root)
        else:
            _, frozen, rules, sdks, components, _ = prepare_outputs(args.root)
            print(f"Validated {len(rules)} rules, {sdks.sdk_count} SDKs, {len(components)} v2 components, "
                  f"and {len(frozen)} frozen component files")
    except (KeyError, OSError, ValueError) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
