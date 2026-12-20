"""Extract direct JVM invocation edges from AAR class files without loading them."""
import hashlib
import struct

from .classfile import cp_method_ref, read_class
from .sdk import PinnedAar, _classes, open_aar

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
                owner, name, descriptor = cp_method_ref(pool, cp_index)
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
    parsed = read_class(expected_internal, data)
    prefix = f"L{parsed.name};->"
    calls = {
        f"{prefix}{method.name}{method.descriptor}": (
            _extract_bytecode_calls(method.code, parsed.pool) if method.code else []
        )
        for method in parsed.methods
    }
    return dict(sorted(calls.items()))


def inspect_behavior(
    raw: bytes | PinnedAar,
    owners: set[str] | None = None,
    *,
    namespace: str | None = None,
    allowed_roots: tuple[str, ...] = (),
    include_bundled_libs: bool = False,
) -> dict:
    """Return hashes and direct invocation edges for SDK classes in an AAR.

    By default only primary ``classes.jar`` classes are inspected. When
    ``include_bundled_libs`` is True for an audited multi-jar SDK, classes in
    ``libs/*.jar`` whose package matches ``namespace`` or ``allowed_roots`` are
    also inspected while unrelated bundled libraries remain excluded.

    ``owners`` limits inspected classes by dot-form class name. Call targets
    remain unrestricted so cross-package behavior is still visible.
    """
    report = {}
    with open_aar(raw) as archive:
        for internal, name, code, _ in _classes(
            archive,
            owners,
            namespace=namespace,
            primary_only=True,
            allowed_roots=allowed_roots,
            include_bundled_libs=include_bundled_libs,
        ):
            report[name] = {
                "sha256": hashlib.sha256(code).hexdigest(),
                "calls": _parse_class(internal, code),
            }
    return dict(sorted(report.items()))
