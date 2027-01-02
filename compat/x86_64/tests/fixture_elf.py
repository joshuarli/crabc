"""Small ELF symbol-table fixture for physical reader tests."""

import struct


def fixture_elf(symbols, *, executable=True, undefined=()):
    """Construct a real x86-64 ELF symbol table without compiling or executing native code."""
    text_offset = 120 if executable else 64
    text_address = 0x400000 + text_offset if executable else 0
    names = b"\0"
    entries = [bytes(24)]
    for symbol in sorted(set(symbols) | set(undefined)):
        offset = len(names)
        names += symbol.encode() + b"\0"
        defined = symbol not in undefined
        entries.append(struct.pack("<IBBHQQ", offset, 0x12, 0, int(defined), text_address if defined else 0, 1))
    section_names = b"\0.text\0.strtab\0.symtab\0.shstrtab\0"
    body = b"\xc3" + names + b"".join(entries) + section_names
    section_offset = (text_offset + len(body) + 7) & ~7
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = ident + struct.pack("<HHIQQQIHHHHHH", 2 if executable else 1, 62, 1,
                                text_address, 64 if executable else 0, section_offset, 0, 64,
                                56 if executable else 0, 1 if executable else 0, 64, 5, 4)
    sections = [bytes(64),
                struct.pack("<IIQQQQIIQQ", 1, 1, 6, text_address, text_offset, 1, 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 7, 3, 0, 0, text_offset + 1, len(names), 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 15, 2, 0, 0, text_offset + 1 + len(names), 24 * len(entries), 2, 1, 8, 24),
                struct.pack("<IIQQQQIIQQ", 23, 3, 0, 0, text_offset + 1 + len(names) + 24 * len(entries),
                            len(section_names), 0, 0, 1, 0)]
    size = section_offset + 64 * len(sections)
    segment = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, size, size, 4096) if executable else b""
    return header + segment + body + bytes(section_offset - text_offset - len(body)) + b"".join(sections)

