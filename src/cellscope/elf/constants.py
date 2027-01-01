"""ELF and PS3-specific constants.

Kept as plain module-level constants (not IntEnum) so that unknown values from
a real file never blow up an enum lookup. Every place that consumes these uses
``NAMES.get(value, f"0x{value:X}")``.
"""

from __future__ import annotations

ELF_MAGIC = b"\x7fELF"

# e_ident indices
EI_CLASS = 4
EI_DATA = 5
EI_VERSION = 6
EI_OSABI = 7

ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2

# e_type
ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4
# Sony's own e_type values
ET_SCE_PPURELEXEC = 0xFFA4  # a PPU .prx / .sprx (relocatable executable)
ET_SCE_PPUREL = 0xFFA5

ET_NAMES = {
    ET_NONE: "ET_NONE",
    ET_REL: "ET_REL",
    ET_EXEC: "ET_EXEC",
    ET_DYN: "ET_DYN",
    ET_CORE: "ET_CORE",
    ET_SCE_PPURELEXEC: "ET_SCE_PPURELEXEC",
    ET_SCE_PPUREL: "ET_SCE_PPUREL",
}

# e_machine
EM_PPC = 20
EM_PPC64 = 21
EM_SPU = 23  # Sony/Toshiba/IBM SPU

EM_NAMES = {EM_PPC: "EM_PPC", EM_PPC64: "EM_PPC64", EM_SPU: "EM_SPU"}

# p_type
PT_NULL = 0
PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4
PT_SHLIB = 5
PT_PHDR = 6
PT_TLS = 7

# Sony process segments. These are the two that carry everything we care about
# in a main executable: PROC_PARAM holds the process' scheduling/heap params,
# PROC_PRX holds the import (libstub) and export (libent) table ranges.
PT_PROC_PARAM = 0x60000001
PT_PROC_PRX = 0x60000002
PT_SCE_PPURELA = 0x700000A4
PT_SCE_SEGSYM = 0x700000A8

PT_NAMES = {
    PT_NULL: "PT_NULL",
    PT_LOAD: "PT_LOAD",
    PT_DYNAMIC: "PT_DYNAMIC",
    PT_INTERP: "PT_INTERP",
    PT_NOTE: "PT_NOTE",
    PT_SHLIB: "PT_SHLIB",
    PT_PHDR: "PT_PHDR",
    PT_TLS: "PT_TLS",
    PT_PROC_PARAM: "PT_PROC_PARAM",
    PT_PROC_PRX: "PT_PROC_PRX",
    PT_SCE_PPURELA: "PT_SCE_PPURELA",
    PT_SCE_SEGSYM: "PT_SCE_SEGSYM",
}

# p_flags
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

# sh_type
SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_HASH = 5
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_NOBITS = 8
SHT_REL = 9
SHT_DYNSYM = 11
SHN_LORESERVE = 0xFF00  # from here up, st_shndx is not a section

SHT_NAMES = {
    SHT_NULL: "SHT_NULL",
    SHT_PROGBITS: "SHT_PROGBITS",
    SHT_SYMTAB: "SHT_SYMTAB",
    SHT_STRTAB: "SHT_STRTAB",
    SHT_RELA: "SHT_RELA",
    SHT_HASH: "SHT_HASH",
    SHT_DYNAMIC: "SHT_DYNAMIC",
    SHT_NOTE: "SHT_NOTE",
    SHT_NOBITS: "SHT_NOBITS",
    SHT_REL: "SHT_REL",
    SHT_DYNSYM: "SHT_DYNSYM",
}

# sh_flags
SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

# ---------------------------------------------------------------------------
# SCE container magics (used to detect an *encrypted* file and say so clearly)
# ---------------------------------------------------------------------------

SCE_MAGIC = b"SCE\x00"  # SELF / SELF-family header
SCE_TYPE_NAMES = {
    1: "SELF (signed executable)",
    2: "RVK (revoke list)",
    3: "PKG",
    4: "SPP",
}
NPDRM_MAGIC = b"NPD\x00"
PUP_MAGIC = b"SCEUF\x00"

# ---------------------------------------------------------------------------
# PS3 process-parameter magics (validated, not guessed from segment type alone)
# ---------------------------------------------------------------------------

PROC_PARAM_MAGIC = 0x13BCC5F6
PROC_PRX_MAGIC = 0x1B434CEC

# ---------------------------------------------------------------------------
# Sizes of the PS3 metadata structures (PPU, 32-bit pointers)
# ---------------------------------------------------------------------------

SIZEOF_MODULE_INFO_PPU32 = 0x34
SIZEOF_LIBENT_PPU32 = 0x1C
SIZEOF_LIBENT_PPU32_EXT = 0x20  # rare extended form seen on some SDKs
SIZEOF_LIBSTUB_PPU32 = 0x2C
SIZEOF_OPD_ENTRY = 8  # {u32 code_addr, u32 toc} on PPU32-in-PPC64 images
SIZEOF_OPD_ENTRY64 = 24  # {u64 entry, u64 toc, u64 env} true ELFv1

# Well-known section names we look for by name before falling back to heuristics.
SECTION_OPD = (".opd",)
SECTION_TOC = (".toc", ".got")
SECTION_MODULE_INFO = (".sceModuleInfo", ".rodata.sceModuleInfo")
SECTION_LIB_ENT = (".lib.ent", ".sceLib.ent", ".rodata.sceResident")
SECTION_LIB_STUB = (".lib.stub", ".sceLib.stub", ".sceStub.text")
