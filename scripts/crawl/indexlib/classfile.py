"""Read JVM class-file headers, constant pools and method bodies without loading bytecode."""
from dataclasses import dataclass
import struct

# JVM class and method access flags (JVMS 4.1 / 4.6).
ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_PROTECTED = 0x0004
ACC_STATIC = 0x0008
ACC_BRIDGE = 0x0040
ACC_NATIVE = 0x0100
ACC_INTERFACE = 0x0200
ACC_ABSTRACT = 0x0400
ACC_SYNTHETIC = 0x1000
ACC_ANNOTATION = 0x2000
ACC_ENUM = 0x4000
ACC_MODULE = 0x8000


@dataclass(frozen=True, slots=True)
class MethodInfo:
    """Method declaration and optional Code attribute bytes from a JVM class file."""

    flags: int
    name: str
    descriptor: str
    code: bytes | None


@dataclass(frozen=True, slots=True)
class ClassFile:
    """Parsed JVM class header, constant pool and methods."""

    name: str
    flags: int
    super_class: str | None
    pool: list
    methods: tuple[MethodInfo, ...]
    interfaces: tuple[str, ...]


class _Reader:
    __slots__ = ("data", "pos", "end")

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.end = len(data)

    def u1(self) -> int:
        pos = self.pos
        if pos + 1 > self.end:
            raise ValueError("Truncated class file")
        self.pos = pos + 1
        return self.data[pos]

    def u2(self) -> int:
        pos = self.pos
        if pos + 2 > self.end:
            raise ValueError("Truncated class file")
        self.pos = pos + 2
        return struct.unpack_from(">H", self.data, pos)[0]

    def u4(self) -> int:
        pos = self.pos
        if pos + 4 > self.end:
            raise ValueError("Truncated class file")
        self.pos = pos + 4
        return struct.unpack_from(">I", self.data, pos)[0]

    def read(self, count: int) -> bytes:
        pos = self.pos
        if count < 0 or pos + count > self.end:
            raise ValueError("Truncated class file")
        self.pos = pos + count
        return self.data[pos : pos + count]

    def skip(self, count: int) -> None:
        pos = self.pos
        if count < 0 or pos + count > self.end:
            raise ValueError("Truncated class file")
        self.pos = pos + count


def valid_internal_name(name: str) -> bool:
    if not name or "\\" in name or "\x00" in name:
        return False
    return all(part and "." not in part and ";" not in part and "[" not in part for part in name.split("/"))


def _decode_mutf8(raw: bytes) -> str:
    """Decode JVM Modified UTF-8 (including 0xC0 0x80 null and CESU-8 surrogates)."""
    if b"\xc0\x80" not in raw:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            pass
    units = []
    i = 0
    n = len(raw)
    while i < n:
        b0 = raw[i]
        if b0 < 0x80:
            units.append(b0)
            i += 1
        elif (b0 & 0xE0) == 0xC0 and i + 1 < n:
            b1 = raw[i + 1]
            if (b1 & 0xC0) != 0x80:
                raise ValueError("Invalid Modified UTF-8 sequence")
            units.append(((b0 & 0x1F) << 6) | (b1 & 0x3F))
            i += 2
        elif (b0 & 0xF0) == 0xE0 and i + 2 < n:
            b1, b2 = raw[i + 1], raw[i + 2]
            if (b1 & 0xC0) != 0x80 or (b2 & 0xC0) != 0x80:
                raise ValueError("Invalid Modified UTF-8 sequence")
            units.append(((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F))
            i += 3
        else:
            raise ValueError("Invalid Modified UTF-8 sequence")
    return struct.pack(f">{len(units)}H", *units).decode("utf-16-be", errors="surrogatepass")


def cp_entry(pool, index: int, expected_tags):
    if index <= 0 or index >= len(pool) or pool[index] is None:
        raise ValueError(f"Invalid constant pool index: {index}")
    entry = pool[index]
    if entry[0] not in expected_tags:
        raise ValueError(f"Unexpected constant pool tag {entry[0]} at index {index}")
    return entry


def cp_utf8(pool, index: int) -> str:
    return cp_entry(pool, index, (1,))[1]


def cp_class(pool, index: int) -> str:
    name_index = cp_entry(pool, index, (7,))[1]
    return cp_utf8(pool, name_index)


def cp_method_ref(pool, index: int) -> tuple[str, str, str]:
    _, class_index, nat_index = cp_entry(pool, index, (10, 11))
    _, name_index, desc_index = cp_entry(pool, nat_index, (12,))
    return cp_class(pool, class_index), cp_utf8(pool, name_index), cp_utf8(pool, desc_index)


def read_class(expected_internal: str, data: bytes) -> ClassFile:
    """Parse and validate a JVM class file against its expected internal name."""
    if not valid_internal_name(expected_internal):
        raise ValueError("Class name does not match its JAR path")
    reader = _Reader(data)
    if reader.u4() != 0xCAFEBABE:
        raise ValueError("Invalid JVM class magic")
    reader.skip(4)  # minor_version, major_version

    cp_count = reader.u2()
    if cp_count < 1:
        raise ValueError("Invalid constant pool count")
    pool = [None] * cp_count
    index = 1
    while index < cp_count:
        tag = reader.u1()
        if tag == 1:
            pool[index] = (1, _decode_mutf8(reader.read(reader.u2())))
        elif tag in (3, 4):
            reader.skip(4)
        elif tag in (5, 6):
            reader.skip(8)
            index += 1
            if index >= cp_count:
                raise ValueError("Constant pool overflow for wide entry")
        elif tag == 7:
            pool[index] = (7, reader.u2())
        elif tag in (8, 16, 19, 20):
            reader.skip(2)
        elif tag in (10, 11, 12):
            pool[index] = (tag, reader.u2(), reader.u2())
        elif tag in (9, 17, 18):
            reader.skip(4)
        elif tag == 15:
            reader.skip(3)
        else:
            raise ValueError(f"Unsupported constant pool tag: {tag}")
        index += 1

    class_flags = reader.u2()
    this_class = cp_class(pool, reader.u2())
    if this_class != expected_internal:
        raise ValueError("Class name does not match its JAR path")
    super_index = reader.u2()
    super_class = cp_class(pool, super_index) if super_index != 0 else None
    interfaces = tuple(cp_class(pool, reader.u2()) for _ in range(reader.u2()))

    for _ in range(reader.u2()):  # fields
        reader.skip(6)
        for _ in range(reader.u2()):
            reader.skip(2)
            reader.skip(reader.u4())

    methods = []
    seen = set()
    for _ in range(reader.u2()):  # methods
        flags = reader.u2()
        method_name = cp_utf8(pool, reader.u2())
        method_desc = cp_utf8(pool, reader.u2())
        if not method_name or not method_desc:
            raise ValueError("Invalid method declaration")
        code_bytes = None
        for _ in range(reader.u2()):
            attr_name = cp_utf8(pool, reader.u2())
            attr_len = reader.u4()
            if attr_name == "Code":
                if code_bytes is not None:
                    raise ValueError("Duplicate Code attribute")
                if attr_len < 8:
                    raise ValueError("Invalid Code attribute")
                reader.skip(4)  # max_stack, max_locals
                code_len = reader.u4()
                if code_len > attr_len - 8:
                    raise ValueError("Invalid Code length")
                code_bytes = reader.read(code_len)
                reader.skip(attr_len - 8 - code_len)
            else:
                reader.skip(attr_len)
        key = (method_name, method_desc)
        if key in seen:
            raise ValueError(f"Duplicate method in class {this_class}: {method_name}{method_desc}")
        seen.add(key)
        methods.append(MethodInfo(flags, method_name, method_desc, code_bytes))

    for _ in range(reader.u2()):  # class attributes
        reader.skip(2)
        reader.skip(reader.u4())

    return ClassFile(this_class, class_flags, super_class, pool, tuple(methods), interfaces)
