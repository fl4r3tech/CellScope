"""Turn the synthetic executable into a synthetic PRX, the way a linker would.

Rather than hand-writing a second image, this takes the fully-linked EXEC built
by :mod:`synthetic` and *un-links* it:

1. Find every 4-byte word in data that holds a mapped address, emit an
   ``R_PPC64_ADDR32`` relocation describing it, and zero the word.
2. Find every ``lis rD, hi`` / ``addi rD, rD, lo`` pair in code that builds a
   mapped address, emit ``ADDR16_HA`` + ``ADDR16_LO`` relocations, and zero the
   immediates.
3. Mark the file ``ET_SCE_PPURELEXEC`` and append a ``PT_SCE_PPURELA`` segment.

That gives the strongest possible assertion for the relocation engine: applying
the relocations must reproduce the original image **byte for byte**. Anything
less than exact means a relocation type is encoded wrong.

Optionally a `.symtab`/`.strtab` pair is appended so the NID harvester's exact
symbol-table join has something to join against.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Sequence, Tuple

import synthetic as syn

SIZEOF_SCE_RELA = 0x18
PT_SCE_PPURELA = 0x700000A4
ET_SCE_PPURELEXEC = 0xFFA4

R_ADDR32 = 1
R_ADDR16_LO = 4
R_ADDR16_HA = 6

# Segment table of the synthetic image, in program-header order.
SEGMENTS: List[Tuple[int, int, int]] = [
    (syn.TEXT_VA, syn.TEXT_SIZE, 0),
    (syn.RODATA_VA, syn.RODATA_SIZE, 1),
    (syn.DATA_VA, syn.DATA_SIZE, 2),
]


def _segment_of(addr: int) -> Optional[Tuple[int, int]]:
    """``(index, base)`` of the segment containing *addr*."""
    for base, size, index in SEGMENTS:
        if base <= addr < base + size:
            return index, base
    return None


def _rela(offset: int, index_value: int, index_addr: int, rtype: int, ptr: int) -> bytes:
    out = bytearray(SIZEOF_SCE_RELA)
    struct.pack_into(">Q", out, 0x00, offset)
    struct.pack_into(">H", out, 0x08, 0)
    out[0x0A] = index_value
    out[0x0B] = index_addr
    struct.pack_into(">I", out, 0x0C, rtype)
    struct.pack_into(">Q", out, 0x10, ptr)
    return bytes(out)


def _file_offsets(data: bytes) -> Dict[int, Tuple[int, int, int]]:
    """Read the program headers back: ``seg index -> (vaddr, offset, filesz)``."""
    phoff = struct.unpack_from(">Q", data, 32)[0]
    phentsize = struct.unpack_from(">H", data, 54)[0]
    phnum = struct.unpack_from(">H", data, 56)[0]
    out: Dict[int, Tuple[int, int, int]] = {}
    idx = 0
    for i in range(phnum):
        base = phoff + i * phentsize
        p_type = struct.unpack_from(">I", data, base)[0]
        if p_type != 1:  # PT_LOAD
            continue
        p_offset = struct.unpack_from(">Q", data, base + 8)[0]
        p_vaddr = struct.unpack_from(">Q", data, base + 16)[0]
        p_filesz = struct.unpack_from(">Q", data, base + 32)[0]
        out[idx] = (p_vaddr, p_offset, p_filesz)
        idx += 1
    return out


def build_prx(with_symbols: bool = True, nid_variant=None) -> Tuple[bytes, bytes, Dict]:
    """Return ``(prx_bytes, expected_relocated_bytes, ground_truth)``.

    ``expected_relocated_bytes`` is the original linked image: applying the PRX's
    relocations must reproduce it exactly.
    """
    linked, truth = syn.build(nid_variant=nid_variant)
    segs = _file_offsets(linked)
    unlinked = bytearray(linked)
    relocs: List[bytes] = []

    # -- 1. data pointers ---------------------------------------------------
    for index in (1, 2):  # rodata, data
        vaddr, foff, filesz = segs[index]
        for off in range(0, filesz - 3, 4):
            word = struct.unpack_from(">I", unlinked, foff + off)[0]
            hit = _segment_of(word)
            if hit is None:
                continue
            target_index, target_base = hit
            relocs.append(
                _rela(off, target_index, index, R_ADDR32, word - target_base)
            )
            struct.pack_into(">I", unlinked, foff + off, 0)

    # -- 2. code address materialization ------------------------------------
    text_vaddr, text_foff, text_filesz = segs[0]
    off = 0
    while off + 8 <= text_filesz:
        w0 = struct.unpack_from(">I", unlinked, text_foff + off)[0]
        w1 = struct.unpack_from(">I", unlinked, text_foff + off + 4)[0]
        # lis rD, hi  == addis rD, r0, hi
        is_lis = (w0 >> 26) == 15 and ((w0 >> 16) & 0x1F) == 0
        # addi rD, rD, lo
        is_addi = (w1 >> 26) == 14 and ((w1 >> 21) & 0x1F) == ((w1 >> 16) & 0x1F)
        if is_lis and is_addi and ((w0 >> 21) & 0x1F) == ((w1 >> 21) & 0x1F):
            hi = w0 & 0xFFFF
            lo = w1 & 0xFFFF
            addr = ((hi << 16) + (lo - 0x10000 if lo & 0x8000 else lo)) & 0xFFFFFFFF
            hit = _segment_of(addr)
            if hit is not None:
                target_index, target_base = hit
                ptr = addr - target_base
                # The immediates sit in the low halfword of each instruction.
                relocs.append(_rela(off + 2, target_index, 0, R_ADDR16_HA, ptr))
                relocs.append(_rela(off + 6, target_index, 0, R_ADDR16_LO, ptr))
                struct.pack_into(">H", unlinked, text_foff + off + 2, 0)
                struct.pack_into(">H", unlinked, text_foff + off + 6, 0)
                off += 8
                continue
        off += 4

    # -- 3. rewrite the container -------------------------------------------
    prx = bytearray(unlinked)
    struct.pack_into(">H", prx, 16, ET_SCE_PPURELEXEC)  # e_type

    rela_blob = b"".join(relocs)
    rela_off = len(prx)
    prx.extend(rela_blob)

    sym_sections = b""
    shoff = 0
    shnum = 0
    shstrndx = 0
    if with_symbols:
        prx, shoff, shnum, shstrndx = _append_symbols(prx, truth)

    # Append a fourth program header for PT_SCE_PPURELA. The original image has
    # 4 phdrs with room reserved before the first segment at 0x200.
    phoff = struct.unpack_from(">Q", prx, 32)[0]
    phentsize = struct.unpack_from(">H", prx, 54)[0]
    phnum = struct.unpack_from(">H", prx, 56)[0]
    new_index = phnum
    base = phoff + new_index * phentsize
    assert base + phentsize <= 0x200, "no room for another program header"
    struct.pack_into(">I", prx, base + 0, PT_SCE_PPURELA)
    struct.pack_into(">I", prx, base + 4, 4)
    struct.pack_into(">Q", prx, base + 8, rela_off)
    struct.pack_into(">Q", prx, base + 16, 0)
    struct.pack_into(">Q", prx, base + 24, 0)
    struct.pack_into(">Q", prx, base + 32, len(rela_blob))
    struct.pack_into(">Q", prx, base + 40, len(rela_blob))
    struct.pack_into(">Q", prx, base + 48, 8)
    struct.pack_into(">H", prx, 56, phnum + 1)

    if with_symbols:
        struct.pack_into(">Q", prx, 40, shoff)
        struct.pack_into(">H", prx, 58, 64)  # e_shentsize
        struct.pack_into(">H", prx, 60, shnum)
        struct.pack_into(">H", prx, 62, shstrndx)

    truth = dict(truth)
    truth["relocation_count"] = len(relocs)
    truth["symbol_names"] = syn.IMPORT_NAMES + syn.EXPORT_NAMES
    return bytes(prx), linked, truth


def _append_symbols(prx: bytearray, truth: Dict) -> Tuple[bytearray, int, int, int]:
    """Append `.symtab`, `.strtab` and `.shstrtab`, naming the import/export stubs.

    These are the symbols the NID harvester joins against: each import stub gets
    the real function name, so `stub address -> name` combined with
    `stub address -> NID` from the libstub table yields exact NID<->name pairs.
    """
    functions = truth["functions"]
    named: List[Tuple[str, int]] = []
    for name in syn.IMPORT_NAMES:
        addr = functions.get(f"stub_{name}")
        if addr:
            named.append((name, addr))
    for name in syn.EXPORT_NAMES:
        addr = functions.get(f"impl_{name}")
        if addr:
            named.append((name, addr))
    # A couple of ordinary functions too, so the symtab is not suspiciously pure.
    for name in ("main", "FS_ReadFile"):
        addr = functions.get(name)
        if addr:
            named.append((name, addr))

    strtab = bytearray(b"\x00")
    name_offsets: List[int] = []
    for name, _ in named:
        name_offsets.append(len(strtab))
        strtab.extend(name.encode("ascii") + b"\x00")

    symtab = bytearray(24)  # index 0 is the reserved null symbol
    for (name, addr), noff in zip(named, name_offsets):
        entry = bytearray(24)
        struct.pack_into(">I", entry, 0, noff)
        entry[4] = (1 << 4) | 2  # STB_GLOBAL | STT_FUNC
        entry[5] = 0
        struct.pack_into(">H", entry, 6, 1)  # st_shndx: any non-zero = defined
        struct.pack_into(">Q", entry, 8, addr)
        struct.pack_into(">Q", entry, 16, 0x40)
        symtab.extend(entry)

    shstrtab = bytearray(b"\x00")
    sh_names: Dict[str, int] = {}
    for nm in (".symtab", ".strtab", ".shstrtab"):
        sh_names[nm] = len(shstrtab)
        shstrtab.extend(nm.encode("ascii") + b"\x00")

    def align8(v: int) -> int:
        return (v + 7) & ~7

    symtab_off = align8(len(prx))
    prx.extend(b"\x00" * (symtab_off - len(prx)))
    prx.extend(symtab)
    strtab_off = len(prx)
    prx.extend(strtab)
    shstrtab_off = len(prx)
    prx.extend(shstrtab)

    shoff = align8(len(prx))
    prx.extend(b"\x00" * (shoff - len(prx)))

    def shdr(name_off, sh_type, flags, addr, offset, size, link, info, align, entsize):
        out = bytearray(64)
        struct.pack_into(">I", out, 0, name_off)
        struct.pack_into(">I", out, 4, sh_type)
        struct.pack_into(">Q", out, 8, flags)
        struct.pack_into(">Q", out, 16, addr)
        struct.pack_into(">Q", out, 24, offset)
        struct.pack_into(">Q", out, 32, size)
        struct.pack_into(">I", out, 40, link)
        struct.pack_into(">I", out, 44, info)
        struct.pack_into(">Q", out, 48, align)
        struct.pack_into(">Q", out, 56, entsize)
        return bytes(out)

    # [0] null, [1] .symtab, [2] .strtab, [3] .shstrtab
    prx.extend(shdr(0, 0, 0, 0, 0, 0, 0, 0, 0, 0))
    prx.extend(shdr(sh_names[".symtab"], 2, 0, 0, symtab_off, len(symtab), 2, 1, 8, 24))
    prx.extend(shdr(sh_names[".strtab"], 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0))
    prx.extend(shdr(sh_names[".shstrtab"], 3, 0, 0, shstrtab_off, len(shstrtab), 0, 0, 1, 0))
    return prx, shoff, 4, 3
