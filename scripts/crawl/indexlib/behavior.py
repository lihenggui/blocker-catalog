"""Extract direct JVM invocation edges from AAR class files without loading them."""
import hashlib
import io
import struct
from zipfile import ZipFile

from .sdk import MAX_AAR, _classes, _valid_internal_name

# Instruction length in bytes for JVM opcodes 0x00..0xc9.
# Negative values mark variable-length opcodes: -1 tableswitch, -2 lookupswitch, -3 wide.
_OPCODE_LENGTHS = (
    # 0x00..0x0f: nop, constants
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x10..0x1f: bipush, sipush, ldc*, loads
    2, 3, 2, 3, 3, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    # 0x20..0x2f: loads, array loads
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x30..0x3f: array loads, stores
    1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1,
    # 0x40..0x4f: stores, array stores
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x50..0x5f: array stores, stack ops
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x60..0x6f: arithmetic
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x70..0x7f: arithmetic, shifts, bitwise
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x80..0x8f: bitwise, iinc, conversions
    1, 1, 1, 1, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    # 0x90..0x9f: conversions, comparisons, branches
    1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 3, 3, 3, 3, 3, 3,
    # 0xa0..0xaf: branches, goto, jsr, ret, switches, returns
    3, 3, 3, 3, 3, 3, 3, 3, 3, 2, -1, -2, 1, 1, 1, 1,
    # 0xb0..0xbf: returns, fields, invokes, new, arrays, athrow
    1, 1, 3, 3, 3, 3, 3, 3, 3, 5, 5, 3, 2, 3, 1, 1,
    # 0xc0..0xc9: checkcast, instanceof, monitors, wide, multianewarray, ifnull, goto_w, jsr_w
    3, 3, 1, 1, -3, 4, 3, 3, 5, 5,
)
_WIDE_LOCALS = frozenset((0x15, 0x16, 0x17, 0x18, 0x19, 0x36, 0x37, 0x38, 0x39, 0x3A, 0xA9))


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


def _cp_entry(pool, index: int, expected_tags):
    if index <= 0 or index >= len(pool) or pool[index] is None:
        raise ValueError(f"Invalid constant pool index: {index}")
    entry = pool[index]
    if entry[0] not in expected_tags:
        raise ValueError(f"Unexpected constant pool tag {entry[0]} at index {index}")
    return entry


def _cp_utf8(pool, index: int) -> str:
    return _cp_entry(pool, index, (1,))[1]


def _cp_class(pool, index: int) -> str:
    name_index = _cp_entry(pool, index, (7,))[1]
    return _cp_utf8(pool, name_index)


def _cp_method_ref(pool, index: int) -> tuple[str, str, str]:
    _, class_index, nat_index = _cp_entry(pool, index, (10, 11))
    _, name_index, desc_index = _cp_entry(pool, nat_index, (12,))
    return _cp_class(pool, class_index), _cp_utf8(pool, name_index), _cp_utf8(pool, desc_index)


def _format_target(owner: str, name: str, descriptor: str) -> str | None:
    if not owner or owner.startswith("[") or not name or not descriptor:
        return None
    return f"L{owner};->{name}{descriptor}"


def _extract_bytecode_calls(code: bytes, pool) -> list[str]:
    targets = set()
    pc = 0
    length = len(code)
    while pc < length:
        opcode = code[pc]
        if opcode >= len(_OPCODE_LENGTHS):
            raise ValueError(f"Unsupported JVM opcode: 0x{opcode:02x}")
        step = _OPCODE_LENGTHS[opcode]
        if step > 0:
            next_pc = pc + step
            if next_pc > length:
                raise ValueError("Truncated JVM instruction")
            if opcode in (0xB6, 0xB7, 0xB8, 0xB9):
                cp_index = struct.unpack_from(">H", code, pc + 1)[0]
                owner, name, descriptor = _cp_method_ref(pool, cp_index)
                target = _format_target(owner, name, descriptor)
                if target:
                    targets.add(target)
            pc = next_pc
        elif step == -1:  # tableswitch
            pos = (pc + 4) & ~3
            if pos + 12 > length:
                raise ValueError("Truncated tableswitch instruction")
            _, low, high = struct.unpack_from(">iii", code, pos)
            if low > high:
                raise ValueError("Invalid tableswitch bounds")
            next_pc = pos + 12 + (high - low + 1) * 4
            if next_pc > length:
                raise ValueError("Truncated tableswitch table")
            pc = next_pc
        elif step == -2:  # lookupswitch
            pos = (pc + 4) & ~3
            if pos + 8 > length:
                raise ValueError("Truncated lookupswitch instruction")
            _, npairs = struct.unpack_from(">ii", code, pos)
            if npairs < 0:
                raise ValueError("Invalid lookupswitch pair count")
            next_pc = pos + 8 + npairs * 8
            if next_pc > length:
                raise ValueError("Truncated lookupswitch table")
            pc = next_pc
        elif step == -3:  # wide
            if pc + 2 > length:
                raise ValueError("Truncated wide instruction")
            sub = code[pc + 1]
            if sub == 0x84:  # iinc
                next_pc = pc + 6
            elif sub in _WIDE_LOCALS:
                next_pc = pc + 4
            else:
                raise ValueError(f"Unsupported wide opcode: 0x{sub:02x}")
            if next_pc > length:
                raise ValueError("Truncated wide instruction")
            pc = next_pc
        else:
            raise ValueError(f"Unsupported JVM opcode: 0x{opcode:02x}")
    return sorted(targets)


def _parse_class(expected_internal: str, data: bytes) -> dict[str, list[str]]:
    if not _valid_internal_name(expected_internal):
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

    reader.skip(2)  # access_flags
    this_class = _cp_class(pool, reader.u2())
    if this_class != expected_internal:
        raise ValueError("Class name does not match its JAR path")
    reader.skip(2)  # super_class
    reader.skip(reader.u2() * 2)  # interfaces

    for _ in range(reader.u2()):  # fields
        reader.skip(6)
        for _ in range(reader.u2()):
            reader.skip(2)
            reader.skip(reader.u4())

    prefix = f"L{this_class};->"
    calls = {}
    for _ in range(reader.u2()):  # methods
        reader.skip(2)  # access_flags
        method_name = _cp_utf8(pool, reader.u2())
        method_desc = _cp_utf8(pool, reader.u2())
        if not method_name or not method_desc:
            raise ValueError("Invalid method declaration")
        code_bytes = None
        for _ in range(reader.u2()):
            attr_name = _cp_utf8(pool, reader.u2())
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
        identity = f"{prefix}{method_name}{method_desc}"
        if identity in calls:
            raise ValueError(f"Duplicate method in class {this_class}: {method_name}{method_desc}")
        calls[identity] = _extract_bytecode_calls(code_bytes, pool) if code_bytes else []

    for _ in range(reader.u2()):  # class attributes
        reader.skip(2)
        reader.skip(reader.u4())

    return dict(sorted(calls.items()))


def inspect_behavior(raw: bytes, owners: set[str] | None = None, *, namespace: str | None = None) -> dict:
    """Return hashes and direct invocation edges for primary classes in an AAR.

    ``owners`` limits inspected classes by dot-form class name. Call targets
    remain unrestricted so cross-package behavior is still visible.
    """
    if len(raw) > MAX_AAR:
        raise ValueError("Oversized AAR")
    report = {}
    with ZipFile(io.BytesIO(raw)) as archive:
        for internal, name, code in _classes(archive, owners, namespace=namespace, primary_only=True):
            report[name] = {
                "sha256": hashlib.sha256(code).hexdigest(),
                "calls": _parse_class(internal, code),
            }
    return dict(sorted(report.items()))
