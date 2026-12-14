"""Read class and manifest declarations from an AAR without loading SDK code."""
import hashlib
import io
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile

from defusedxml import ElementTree as ET

from .evidence import ANDROID, parse_manifest, qualified_component_name

MAX_AAR = 50 * 1024 * 1024
MAX_CONTENT = 128 * 1024 * 1024
MAX_IDENTITY_HINTS = 256
CANDIDATE = re.compile(r"(?:preInit|init(?:ialize)?(?:[A-Z]\w*)?|start)$")


def _member(archive, entry, limit):
    if entry.file_size > limit:
        raise ValueError("AAR member exceeds size limit")
    with archive.open(entry) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or len(data) != entry.file_size:
        raise ValueError("Invalid AAR member length")
    return data


def _classes(archive, owners):
    """Read classes shipped with the app. Skip build tools, lint checks and multi-release overlays."""
    remaining = MAX_CONTENT
    jars, seen = set(), set()
    for item in archive.infolist():
        if item.filename != "classes.jar" and not re.fullmatch(r"libs/[^/]+\.jar", item.filename):
            continue
        if item.filename in jars:
            raise ValueError("Duplicate class archive")
        jars.add(item.filename)
        content = _member(archive, item, remaining)
        remaining -= len(content)
        with ZipFile(io.BytesIO(content)) as jar:
            for entry in jar.infolist():
                path = entry.filename
                if not path.endswith(".class") or path.startswith("META-INF/"):
                    continue
                if path.rsplit("/", 1)[-1] in {"module-info.class", "package-info.class"}:
                    continue
                name = path[:-6].replace("/", ".")
                if name in seen:
                    raise ValueError(f"Duplicate SDK class: {name}")
                seen.add(name)
                if len(seen) > 50000:
                    raise ValueError("Too many SDK classes")
                if owners is None or name in owners:
                    code = _member(jar, entry, min(remaining, 8 * 1024 * 1024))
                    remaining -= len(code)
                    yield name, code


def _public_methods(files):
    # Pass generated local paths to javap so the archive cannot choose the classpath.
    text = subprocess.run(["javap", "-J-Xmx256m", "-public", "-s", *files], check=True,
                          capture_output=True, text=True, timeout=60).stdout
    declarations = iter(files.values())
    owner = None
    method = None
    for line in text.splitlines():
        if line.endswith("{"):
            method = None
            match = re.search(r"\b(?:class|interface) ([\w.$]+)", line)
            if not match or match[1] != next(declarations, None):
                raise ValueError("Class name does not match its JAR path")
            owner = match[1] if line.startswith("public ") else None
        elif owner and line.startswith("  public static "):
            match = re.search(r" ([A-Za-z_$][A-Za-z0-9_$]*)\(", line)
            method = match[1] if match else None
        elif line.strip().startswith("descriptor:"):
            if owner and method:
                yield owner, method, line.split()[-1]
            method = None

    if next(declarations, None) is not None:
        raise ValueError("Missing class declaration")


def _manifest(raw, requested):
    root = ET.fromstring(raw, forbid_dtd=True)
    node = "{http://schemas.android.com/tools}node"
    for parent in root.iter():
        for child in list(parent):
            if child.get(node) in {"remove", "removeAll"}:
                parent.remove(child)
    for provider in root.findall("application/provider"):
        name = provider.get(ANDROID + "name")
        if requested and name and provider.get(ANDROID + "enabled") == "false":
            # Disabled providers still belong in the component inventory.
            target = "component:provider:" + qualified_component_name(root.get("package"), name)
            if target in requested:
                raise ValueError(f"Disabled automatic provider: {target}")
        if (name == "androidx.startup.InitializationProvider"
                and provider.get(ANDROID + "enabled", "true") == "true"):
            for meta in provider.findall("meta-data"):
                name = meta.get(ANDROID + "name")
                if name and meta.get(ANDROID + "value") in {"androidx.startup", "@string/androidx_startup"}:
                    yield "initializer:" + name
    for item in parse_manifest(ET.tostring(root)):
        yield f"component:{item['type']}:{item['name']}"


def inspect_aar(raw, requested=None, component_names=()):
    """List classes and possible startup methods, or verify the requested declarations on import."""
    if len(raw) > MAX_AAR:
        raise ValueError("Oversized AAR")
    owners = None
    if requested is not None:
        owners = {key[6:] for key in requested if key.startswith("class:")}
        owners.update(key[8:].split(";->")[0].replace("/", ".") for key in requested if key.startswith("method:"))
    facts = set()
    with ZipFile(io.BytesIO(raw)) as archive, tempfile.TemporaryDirectory() as temp:
        manifests = [item for item in archive.infolist() if item.filename == "AndroidManifest.xml"]
        if len(manifests) != 1 or manifests[0].file_size > 4 * 1024 * 1024:
            raise ValueError("Expected one AndroidManifest.xml file of at most 4 MiB")
        xml = _member(archive, manifests[0], 4 * 1024 * 1024)
        namespace = ET.fromstring(xml, forbid_dtd=True).get("package")
        facts.update(_manifest(xml, requested))
        batch = {}

        def inspect_batch():
            for cls, method, signature in _public_methods(batch):
                if owners is not None or CANDIDATE.fullmatch(method):
                    facts.add(f"method:L{cls.replace('.', '/')};->{method}{signature}")
            batch.clear()

        hints = 0
        for name, code in _classes(archive, owners):
            if owners is None and not re.search(rb"\x01..(?:init|preInit|start)", code, re.DOTALL):
                # Classes without startup methods can still identify the SDK.
                if hints >= MAX_IDENTITY_HINTS or not namespace or not name.startswith(namespace + ".") or "$" in name:
                    continue
                hints += 1
            facts.add("class:" + name)
            file = Path(temp) / f"{len(batch)}.class"
            file.write_bytes(code)
            batch[file] = name
            if len(batch) == 128:
                inspect_batch()
        if batch:
            inspect_batch()
    components = sorted(fact for fact in facts if fact.startswith("component:") and fact.rsplit(":", 1)[1] in component_names)
    if requested is not None:
        missing = requested - facts
        if missing:
            raise ValueError(f"Missing AAR declarations: {sorted(missing)}")
        facts = requested
    report = {"aarSha256": hashlib.sha256(raw).hexdigest(), "namespace": namespace, "declarations": sorted(facts)}
    if components:
        report["components"] = components
    return report
