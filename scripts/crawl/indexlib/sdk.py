"""Read class and manifest declarations from an AAR without loading SDK code."""
import hashlib
import io
import os
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZipFile

from defusedxml import ElementTree as ET

from .classfile import (
    ACC_ABSTRACT,
    ACC_ANNOTATION,
    ACC_BRIDGE,
    ACC_ENUM,
    ACC_INTERFACE,
    ACC_MODULE,
    ACC_NATIVE,
    ACC_PRIVATE,
    ACC_PROTECTED,
    ACC_PUBLIC,
    ACC_STATIC,
    ACC_SYNTHETIC,
    read_class,
    valid_internal_name as _valid_internal_name,
)
from .evidence import ANDROID, parse_manifest, qualified_component_name

MAX_AAR = 50 * 1024 * 1024
MAX_CONTENT = 128 * 1024 * 1024
MAX_IDENTITY_HINTS = 256
_SHA256 = re.compile(r"[0-9a-f]{64}")
CANDIDATE = re.compile(
    r"(?:preInit|init(?:ialize|ialise)?(?:[A-Z_]\w*)?|checkAndInit(?:ialize|ialise)?(?:[A-Z_]\w*)?|"
    r"start(?:[A-Z]\w*)?|"
    r"set[Uu]p|startup|configure(?:WithCallback)?|activate|launch|bootstrap|build|install|"
    r"sharedInstance|instanceWithConfig|get(?:OrCreate|Default)?(?:Client|Instance)|"
    r"on(?:[A-Z]\w*)?(?:Init(?:ialize|ialise)?|Register(?:ed)?|Start(?:ed)?|Activate(?:d)?|Create(?:d)?)(?:[A-Z]\w*)?|"
    r"create(?:Tracker)?|"
    r"register(?:[A-Z]\w*)?|enable(?:AutoTrack|Tracking)|trackAppLaunch)"
)
METHOD_HINT = re.compile(rb"\x01.." + CANDIDATE.pattern.encode("ascii"), re.DOTALL)
CONSTRUCTOR_PARAMS = (
    "Landroid/content/Context;",
    "Landroid/app/Application;",
    "Landroid/app/Activity;",
)
CONSTRUCTOR_HINT = re.compile(
    rb"\x01..\([^()]*(?:"
    + b"|".join(re.escape(param.encode("ascii")) for param in CONSTRUCTOR_PARAMS)
    + rb")[^()]*\)V",
    re.DOTALL,
)
KOTLIN_DEFAULT_MARKER = "Lkotlin/jvm/internal/DefaultConstructorMarker;"
_PLATFORM_PREFIXES = ("android.", "androidx.", "java.", "javax.", "kotlin.", "kotlinx.")
_FQCN = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+")
_CLASS_REJECT = ACC_INTERFACE | ACC_ABSTRACT | ACC_SYNTHETIC | ACC_ANNOTATION | ACC_ENUM | ACC_MODULE
_METHOD_PROTECTED = ACC_PROTECTED
_METHOD_REJECT = ACC_PUBLIC | ACC_PRIVATE | ACC_STATIC | ACC_BRIDGE | ACC_NATIVE | ACC_ABSTRACT | ACC_SYNTHETIC
_REGISTRAR_METHOD_REJECT = ACC_STATIC | ACC_ABSTRACT | ACC_SYNTHETIC | ACC_BRIDGE | ACC_NATIVE
_IDENTITY_METHOD_REJECT = ACC_ABSTRACT | ACC_SYNTHETIC | ACC_BRIDGE | ACC_NATIVE


@dataclass(frozen=True, slots=True)
class PinnedAar:
    """Verified SHA-256-pinned local AAR opened directly without buffering full archive bytes."""

    path: Path
    sha256: str
    size: int
    dev: int | None = None
    ino: int | None = None

    def __post_init__(self):
        if not isinstance(self.path, Path):
            raise TypeError("PinnedAar path must be a Path")
        if not self.path.is_absolute() or ".." in self.path.parts:
            raise ValueError("PinnedAar path must be an absolute normalized path")
        if not isinstance(self.sha256, str) or not _SHA256.fullmatch(self.sha256):
            raise ValueError("Invalid pinned AAR SHA-256 digest")
        if not isinstance(self.size, int) or isinstance(self.size, bool) or self.size < 0:
            raise ValueError("Invalid pinned AAR size")
        if (self.dev is None) != (self.ino is None):
            raise ValueError("PinnedAar dev and ino must be set together")
        if self.dev is not None and (
            not isinstance(self.dev, int) or isinstance(self.dev, bool)
            or not isinstance(self.ino, int) or isinstance(self.ino, bool)
        ):
            raise ValueError("Invalid pinned AAR file identity")


@contextmanager
def _open_pinned_stream(source: PinnedAar):
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(source.path, flags)
    try:
        stream = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with stream:
        st = os.fstat(stream.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("Pinned AAR is not a regular file")
        if st.st_size != source.size:
            raise ValueError("Pinned AAR size changed")
        if source.dev is not None and (st.st_dev != source.dev or st.st_ino != source.ino):
            raise ValueError("Pinned AAR file was replaced")
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
        if stream.tell() != source.size or actual != source.sha256:
            raise ValueError("Pinned AAR digest mismatch")
        stream.seek(0)
        yield stream


def verify_pinned_aar(source: PinnedAar) -> str:
    """Re-verify a pinned AAR file on disk and return its full SHA-256 digest."""
    if not isinstance(source, PinnedAar):
        raise TypeError("Expected PinnedAar")
    with _open_pinned_stream(source):
        return source.sha256


@contextmanager
def open_aar(source):
    """Open AAR bytes (size-bounded) or a verified PinnedAar as a ZipFile."""
    if isinstance(source, PinnedAar):
        with _open_pinned_stream(source) as stream, ZipFile(stream) as archive:
            yield archive
        return
    if not isinstance(source, (bytes, bytearray, memoryview)):
        raise TypeError("Expected AAR bytes or PinnedAar")
    if len(source) > MAX_AAR:
        raise ValueError("Oversized AAR")
    with ZipFile(io.BytesIO(source)) as archive:
        yield archive


def _member(archive, entry, limit):
    if entry.file_size > limit:
        raise ValueError("AAR member exceeds size limit")
    with archive.open(entry) as stream:
        data = stream.read(limit + 1)
    if len(data) > limit or len(data) != entry.file_size:
        raise ValueError("Invalid AAR member length")
    return data


def _classes(archive, owners, *, namespace=None, primary_only=False, bundled_label="capability owner"):
    """Read classes shipped with the app. Skip build tools, lint checks and multi-release overlays."""
    remaining = MAX_CONTENT
    jars, seen, bundled_owners = set(), set(), set()
    for item in archive.infolist():
        if item.filename != "classes.jar" and not re.fullmatch(r"libs/[^/]+\.jar", item.filename):
            continue
        if item.filename in jars:
            raise ValueError("Duplicate class archive")
        jars.add(item.filename)
        primary = item.filename == "classes.jar"
        content = _member(archive, item, remaining)
        remaining -= len(content)
        with ZipFile(io.BytesIO(content)) as jar:
            for entry in jar.infolist():
                path = entry.filename
                if not path.endswith(".class") or path.startswith("META-INF/"):
                    continue
                if path.rsplit("/", 1)[-1] in {"module-info.class", "package-info.class"}:
                    continue
                internal = path[:-6]
                if not _valid_internal_name(internal):
                    raise ValueError("Class name does not match its JAR path")
                name = internal.replace("/", ".")
                if name in seen:
                    raise ValueError(f"Duplicate SDK class: {name}")
                seen.add(name)
                if len(seen) > 50000:
                    raise ValueError("Too many SDK classes")
                if not primary:
                    if primary_only:
                        if owners is not None and name in owners:
                            bundled_owners.add(name)
                        continue
                    # Bundled dependencies cannot supply declarations from an additional package.
                    if namespace and not name.startswith(namespace + "."):
                        continue
                if owners is None or name in owners:
                    code = _member(jar, entry, min(remaining, 8 * 1024 * 1024))
                    remaining -= len(code)
                    yield internal, name, code, primary
    if bundled_owners:
        raise ValueError(f"Claimed {bundled_label} appears only in bundled libs: {sorted(bundled_owners)}")


def _parents(header):
    # Erase generic arguments before comparing the direct superclass and interfaces.
    while re.search(r"<[^<>]*>", header):
        header = re.sub(r"<[^<>]*>", "", header)
    return set(re.split(r"[, ]+", header)) - {"extends", "implements", "{", ""}


def _is_constructor_line(line, owner):
    prefix, sep, _ = line.partition("(")
    return bool(sep and prefix.endswith(" " + owner))


def _public_methods(files, *, implementations=False):
    # Pass generated local paths to javap so the archive cannot choose the classpath.
    text = subprocess.run(["javap", "-J-Xmx256m", "-public", "-s", *files], check=True,
                          capture_output=True, text=True, timeout=60).stdout
    declarations = iter(files.values())
    owner = None
    instantiable = False
    method = None
    for line in text.splitlines():
        if line.endswith("{"):
            method = None
            match = re.search(r"\b(class|interface) ([\w.$]+)", line)
            if not match or match[2] != next(declarations, None):
                raise ValueError("Class name does not match its JAR path")
            owner = match[2] if implementations or line.startswith("public ") else None
            instantiable = bool(
                owner
                and line.startswith("public ")
                and match[1] == "class"
                and not re.search(r"\babstract\b", line[:match.start()])
            )
            parents = _parents(line[match.end():]) if implementations else set()
        elif owner and line.startswith("  public "):
            if _is_constructor_line(line, owner):
                if instantiable:
                    method = "<init>"
                    kind = "constructor"
                    abstract = False
                else:
                    method = None
            else:
                match = re.search(r" ([A-Za-z_$][A-Za-z0-9_$]*)\(", line)
                method = match[1] if match else None
                kind = "method" if line.startswith("  public static ") else "instance"
                abstract = line.startswith("  public abstract ")
        elif line.strip().startswith("descriptor:"):
            if owner and method:
                descriptor = line.split()[-1]
                if kind == "constructor" and (
                    not descriptor.endswith(")V") or KOTLIN_DEFAULT_MARKER in descriptor
                ):
                    method = None
                    continue
                yield owner, kind, method, descriptor, abstract, parents
            method = None

    if next(declarations, None) is not None:
        raise ValueError("Missing class declaration")


def _methods(classes, temp, *, implementations=False):
    batch = {}
    for name, code in classes:
        file = Path(temp) / f"{len(batch)}.class"
        file.write_bytes(code)
        batch[file] = name
        if len(batch) == 128:
            yield from _public_methods(batch, implementations=implementations)
            batch.clear()
    if batch:
        yield from _public_methods(batch, implementations=implementations)


def _has_body_effect(code: bytes | None, *, reject_const_load: bool = False) -> bool:
    """Reject empty bodies and trivial no-op or constant-only return stubs without effects."""
    if not code:
        return False
    i = 0
    while i < len(code) and code[i] == 0x00:  # nop
        i += 1
    rest = code[i:]
    if not rest or rest == b"\xb1":  # bare return
        return False
    if len(rest) == 2 and 0x01 <= rest[0] <= 0x0F and 0xAC <= rest[1] <= 0xB0:
        return False
    if reject_const_load:
        if len(rest) == 3 and rest[0] in (0x10, 0x12) and 0xAC <= rest[2] <= 0xB0:
            return False
        if len(rest) == 4 and rest[0] in (0x11, 0x13, 0x14) and 0xAC <= rest[3] <= 0xB0:
            return False
    return True


def _read_manifest_xml(archive):
    manifests = [item for item in archive.infolist() if item.filename == "AndroidManifest.xml"]
    if len(manifests) != 1 or manifests[0].file_size > 4 * 1024 * 1024:
        raise ValueError("Expected one AndroidManifest.xml file of at most 4 MiB")
    return _member(archive, manifests[0], 4 * 1024 * 1024)


def inspect_identity_classes(raw, owners):
    """Validate reviewed primary identity classes and return their exact class-file SHA-256 digests."""
    targets = set(owners)
    if not targets:
        return {}
    digests = {}
    with open_aar(raw) as archive:
        for internal, name, code, _ in _classes(
            archive, targets, primary_only=True, bundled_label="identity class"
        ):
            parsed = read_class(internal, code)
            if not (parsed.flags & ACC_PUBLIC) or (parsed.flags & _CLASS_REJECT) or parsed.super_class is None:
                raise ValueError(f"Identity class must be public and concrete: {name}")
            has_method = any(
                method.name not in ("<init>", "<clinit>")
                and (method.flags & ACC_PUBLIC)
                and not (method.flags & _IDENTITY_METHOD_REJECT)
                and _has_body_effect(method.code, reject_const_load=True)
                for method in parsed.methods
            )
            if not has_method:
                raise ValueError(f"Identity class must define a non-trivial public method: {name}")
            digests[name] = hashlib.sha256(code).hexdigest()
    missing = sorted(targets - digests.keys())
    if missing:
        raise ValueError(f"Missing primary identity class in classes.jar: {missing}")
    return dict(sorted(digests.items()))


def _protected_methods(internal, name, code):
    """Return concrete protected instance methods with non-trivial bodies on a concrete non-platform owner."""
    if name.startswith(_PLATFORM_PREFIXES):
        return ()
    parsed = read_class(internal, code)
    if (parsed.flags & _CLASS_REJECT) or parsed.super_class is None:
        return ()
    if parsed.super_class.replace("/", ".").startswith(_PLATFORM_PREFIXES):
        return ()
    return [
        (method.name, method.descriptor)
        for method in parsed.methods
        if (
            _has_body_effect(method.code)
            and (method.flags & _METHOD_PROTECTED)
            and not (method.flags & _METHOD_REJECT)
            and method.name not in ("<init>", "<clinit>")
        )
    ]


def _verify_implementations(archive, temp, required):
    """Require a direct implementation of each abstract startup API in this AAR."""
    hints = [(owner.replace(".", "/").encode(), name.encode(), descriptor.encode())
             for owner, name, descriptor in required]
    candidates = ((name, code) for _, name, code, _ in _classes(archive, None)
                  if any(base in code and method in code and desc in code for base, method, desc in hints))
    for _, kind, name, descriptor, abstract, parents in _methods(candidates, temp, implementations=True):
        if kind == "instance" and not abstract:
            for parent in parents:
                required.discard((parent, name, descriptor))
    if required:
        raise ValueError(f"Missing AAR implementation for abstract method: {sorted(required)}")


def _matching_registrars(internal, name, code, candidates):
    """Return registrar signals whose interface is directly implemented by a public concrete owner."""
    if name.startswith(_PLATFORM_PREFIXES):
        return ()
    parsed = read_class(internal, code)
    if not (parsed.flags & ACC_PUBLIC) or (parsed.flags & _CLASS_REJECT):
        return ()
    has_ctor = any(
        method.name == "<init>"
        and method.descriptor == "()V"
        and (method.flags & ACC_PUBLIC)
        and not (method.flags & _REGISTRAR_METHOD_REJECT)
        and method.code is not None
        for method in parsed.methods
    )
    if not has_ctor:
        return ()
    has_method = any(
        method.name not in ("<init>", "<clinit>")
        and (method.flags & ACC_PUBLIC)
        and not (method.flags & _REGISTRAR_METHOD_REJECT)
        and _has_body_effect(method.code)
        for method in parsed.methods
    )
    if not has_method:
        return ()
    interfaces = set(parsed.interfaces)
    return [signal for iface, signal in candidates if iface.replace(".", "/") in interfaces]


def _manifest_registrars(root):
    """Return unambiguous enabled application service metadata registrar candidates by owner class."""
    package = root.get("package")
    disabled_services = set()
    entries = {}
    for application in root.findall("application"):
        app_enabled = application.get(ANDROID + "enabled", "true") == "true"
        for service in application.findall("service"):
            raw_name = service.get(ANDROID + "name")
            if not raw_name:
                continue
            service_name = qualified_component_name(package, raw_name)
            if not _FQCN.fullmatch(service_name):
                continue
            if not app_enabled or service.get(ANDROID + "enabled", "true") != "true":
                disabled_services.add(service_name)
                continue
            for meta in service.findall("meta-data"):
                meta_name = meta.get(ANDROID + "name")
                if not meta_name:
                    continue
                parts = meta_name.split(":")
                if len(parts) not in (1, 2) or not all(_FQCN.fullmatch(part) for part in parts):
                    continue
                if parts[-1].startswith(_PLATFORM_PREFIXES):
                    continue
                meta_value = meta.get(ANDROID + "value")
                valid_value = (
                    meta_value
                    if meta_value and meta.get(ANDROID + "resource") is None and _FQCN.fullmatch(meta_value)
                    else None
                )
                entries.setdefault((service_name, meta_name), set()).add(valid_value)
    candidates = {}
    for (service_name, meta_name), values in entries.items():
        if service_name in disabled_services or len(values) != 1:
            continue
        iface = next(iter(values))
        if iface is None:
            continue
        impl = meta_name.rsplit(":", 1)[-1]
        candidates.setdefault(impl, []).append((iface, f"registrar:{service_name}:{iface}:{meta_name}"))
    return candidates


def _manifest(raw, requested):
    root = ET.fromstring(raw, forbid_dtd=True)
    node = "{http://schemas.android.com/tools}node"
    for parent in root.iter():
        for child in list(parent):
            if child.get(node) in {"remove", "removeAll"}:
                parent.remove(child)
    facts = []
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
                    facts.append("initializer:" + name)
    for item in parse_manifest(ET.tostring(root)):
        facts.append(f"component:{item['type']}:{item['name']}")
    return facts, _manifest_registrars(root)


def inspect_aar(raw, requested=None, component_names=()):
    """List classes and possible startup methods, or verify the requested declarations on import."""
    owners = None
    protected_owners = set()
    if requested is not None:
        owners = {key[6:] for key in requested if key.startswith("class:")}
        owners.update(key.partition(":L")[2].split(";->")[0].replace("/", ".")
                      for key in requested if key.startswith(("method:", "instance:", "constructor:", "protected:")))
        owners.update(key.rsplit(":", 1)[1] for key in requested if key.startswith("registrar:"))
        protected_owners = {
            key.partition(":L")[2].split(";->")[0].replace("/", ".")
            for key in requested if key.startswith("protected:")
        }
    facts = set()
    with open_aar(raw) as archive, tempfile.TemporaryDirectory() as temp:
        xml = _read_manifest_xml(archive)
        namespace = ET.fromstring(xml, forbid_dtd=True).get("package")
        manifest_facts, registrar_candidates = _manifest(xml, requested)
        facts.update(manifest_facts)
        implemented = set()
        wanted = None if owners is None else owners.union(component_names)

        def selected_classes():
            hints = 0
            for internal, name, code, primary in _classes(archive, wanted, namespace=namespace):
                if name in component_names:
                    implemented.add(name)
                if primary and name in registrar_candidates:
                    matched = _matching_registrars(internal, name, code, registrar_candidates[name])
                    if matched:
                        facts.update(matched)
                        facts.add("class:" + name)
                method_hint = owners is None and bool(METHOD_HINT.search(code))
                if owners is None and not method_hint:
                    in_namespace = bool(namespace and name.startswith(namespace + "."))
                    if not (in_namespace and CONSTRUCTOR_HINT.search(code)):
                        # Classes without startup methods can still identify the SDK.
                        if hints >= MAX_IDENTITY_HINTS or not in_namespace or "$" in name:
                            continue
                        hints += 1
                if primary and (method_hint or name in protected_owners):
                    for method, signature in _protected_methods(internal, name, code):
                        if requested is not None or CANDIDATE.fullmatch(method):
                            facts.add(f"protected:L{internal};->{method}{signature}")
                facts.add("class:" + name)
                yield name, code

        contracts = set()
        for cls, kind, method, signature, abstract, _ in _methods(selected_classes(), temp):
            signal = f"{kind}:L{cls.replace('.', '/')};->{method}{signature}"
            if (
                requested is not None
                or CANDIDATE.fullmatch(method)
                or (kind == "constructor" and any(param in signature for param in CONSTRUCTOR_PARAMS))
            ):
                facts.add(signal)
            if abstract and requested and signal in requested:
                contracts.add((cls, method, signature))
        if contracts:
            _verify_implementations(archive, temp, contracts)
    components = sorted(fact for fact in facts if fact.startswith("component:") and fact.rsplit(":", 1)[1] in implemented)
    if requested is not None:
        missing = requested - facts
        if missing:
            raise ValueError(f"Missing AAR declarations: {sorted(missing)}")
        facts = requested
    digest = raw.sha256 if isinstance(raw, PinnedAar) else hashlib.sha256(raw).hexdigest()
    report = {"aarSha256": digest, "namespace": namespace, "declarations": sorted(facts)}
    if components:
        report["components"] = components
    return report
