"""Build a synthetic PS3 PPU ELF for testing.

Testing a binary analysis toolkit against a real 30 MB game executable is
convenient but useless as a regression suite: you cannot check in the file, and
you cannot state ground truth. So we generate a small PPC64 big-endian
executable that contains, by construction, exactly the structures the toolkit is
supposed to find: a ``.opd`` table, a TOC, ``PT_PROC_PRX`` with import/export
tables, syscall stubs, a Dvar_Register-shaped registrar with call sites, and a
Cmd_AddCommand-shaped registrar. The tests then assert we find precisely what we
put there.

This doubles as executable documentation of the on-disk layouts.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# Minimal PPC assembler
# ---------------------------------------------------------------------------


def _u32(v: int) -> int:
    return v & 0xFFFFFFFF


def addi(d: int, a: int, imm: int) -> int:
    return _u32((14 << 26) | (d << 21) | (a << 16) | (imm & 0xFFFF))


def addis(d: int, a: int, imm: int) -> int:
    return _u32((15 << 26) | (d << 21) | (a << 16) | (imm & 0xFFFF))


def li(d: int, imm: int) -> int:
    return addi(d, 0, imm)


def lis(d: int, imm: int) -> int:
    return addis(d, 0, imm)


def ori(a: int, s: int, uimm: int) -> int:
    return _u32((24 << 26) | (s << 21) | (a << 16) | (uimm & 0xFFFF))


def mr(d: int, s: int) -> int:
    """``mr rD, rS`` is ``or rD, rS, rS``."""
    return _u32((31 << 26) | (s << 21) | (d << 16) | (s << 11) | (444 << 1))


def mflr(d: int) -> int:
    return _u32((31 << 26) | (d << 21) | (8 << 16) | (339 << 1))


def mtlr(s: int) -> int:
    return _u32((31 << 26) | (s << 21) | (8 << 16) | (467 << 1))


def stdu(s: int, a: int, off: int) -> int:
    return _u32((62 << 26) | (s << 21) | (a << 16) | (off & 0xFFFC) | 1)


def std(s: int, a: int, off: int) -> int:
    return _u32((62 << 26) | (s << 21) | (a << 16) | (off & 0xFFFC))


def ld(d: int, a: int, off: int) -> int:
    return _u32((58 << 26) | (d << 21) | (a << 16) | (off & 0xFFFC))


def lwz(d: int, a: int, off: int) -> int:
    return _u32((32 << 26) | (d << 21) | (a << 16) | (off & 0xFFFF))


def stw(s: int, a: int, off: int) -> int:
    return _u32((36 << 26) | (s << 21) | (a << 16) | (off & 0xFFFF))


def lbz(d: int, a: int, off: int) -> int:
    return _u32((34 << 26) | (d << 21) | (a << 16) | (off & 0xFFFF))


def lhz(d: int, a: int, off: int) -> int:
    return _u32((40 << 26) | (d << 21) | (a << 16) | (off & 0xFFFF))


def mulli(d: int, a: int, imm: int) -> int:
    return _u32((7 << 26) | (d << 21) | (a << 16) | (imm & 0xFFFF))


def add(d: int, a: int, b: int) -> int:
    return _u32((31 << 26) | (d << 21) | (a << 16) | (b << 11) | (266 << 1))


def cmpwi(a: int, imm: int) -> int:
    return _u32((11 << 26) | (0 << 21) | (a << 16) | (imm & 0xFFFF))


def bne(from_addr: int, to_addr: int) -> int:
    """Branch if cr0.EQ is false: BO=4, BI=2."""
    disp = (to_addr - from_addr) & 0xFFFC
    return _u32((16 << 26) | (4 << 21) | (2 << 16) | disp)


def bl(from_addr: int, to_addr: int) -> int:
    disp = (to_addr - from_addr) & 0x03FFFFFC
    return _u32((18 << 26) | disp | 1)


def b(from_addr: int, to_addr: int) -> int:
    disp = (to_addr - from_addr) & 0x03FFFFFC
    return _u32((18 << 26) | disp)


BLR = 0x4E800020
SC = 0x44000002
NOP = 0x60000000


def load_addr(reg: int, addr: int) -> List[int]:
    """``lis``/``addi`` pair, with the standard ``@ha`` adjustment."""
    lo = addr & 0xFFFF
    hi = (addr >> 16) & 0xFFFF
    if lo & 0x8000:  # addi sign-extends, so bump the high half
        hi = (hi + 1) & 0xFFFF
    return [lis(reg, hi), addi(reg, reg, lo - 0x10000 if lo & 0x8000 else lo)]


# ---------------------------------------------------------------------------
# Image layout
# ---------------------------------------------------------------------------

TEXT_VA = 0x00010000
TEXT_SIZE = 0xC000
RODATA_VA = 0x00020000
RODATA_SIZE = 0x8000
DATA_VA = 0x00030000
DATA_SIZE = 0x2000
TOC_BASE = 0x00030800

STRINGS_VA = RODATA_VA + 0x000
OPD_VA = RODATA_VA + 0x2000
PROCPRX_VA = RODATA_VA + 0x3000
LIBSTUB_VA = RODATA_VA + 0x3100
LIBENT_VA = RODATA_VA + 0x3200
NIDTAB_VA = RODATA_VA + 0x3300
ADDRTAB_VA = RODATA_VA + 0x3400
LIBNAME_VA = RODATA_VA + 0x3500
GSC_FUNC_TABLE_VA = RODATA_VA + 0x4000
GSC_METHOD_TABLE_VA = RODATA_VA + 0x4400
CMD_TABLE_VA = RODATA_VA + 0x4800
VM_DISPATCH_VA = RODATA_VA + 0x5000
ENTITY_ARRAY_VA = DATA_VA + 0x1000

VM_OPCODE_COUNT = 32

# ---------------------------------------------------------------------------
# Ground truth for the struct, dispatch-table and loop analyses
# ---------------------------------------------------------------------------

# A script-builtin-shaped {name, handler, flag} table. Exercises the generic
# table scanner and pointer-array detection with realistic-looking rows.
GSC_FUNCTIONS = [
    "getentarray", "getent", "spawn", "precachemodel", "precacheshader",
    "setdvar", "getdvar", "randomint", "isdefined", "println",
]
GSC_METHODS = [
    "setorigin", "setmodel", "playsound", "giveweapon", "takeallweapons",
    "setclientdvar", "iprintln", "setstance", "linkto", "playerlinkto",
]

# Commands registered by a static table rather than a Cmd_AddCommand call.
TABLE_COMMANDS = ["god", "noclip", "notarget", "give", "kill", "where", "setviewpos"]

# Cases handled by the ClientCommand-shaped string dispatcher.
DISPATCH_CASES = [
    "say", "say_team", "score", "team", "class", "vote", "callvote", "mr",
]

# The struct we will reconstruct. (offset, size, "r" | "w")
ENTITY_STRIDE = 0x274
GENTITY_ACCESSES = [
    (0x00, 4, "r"),
    (0x08, 4, "w"),
    (0x14, 2, "r"),
    (0x1B0, 1, "r"),
]
GENTITY_HELPER_ACCESSES = [
    (0x40, 4, "r"),
    (0x44, 4, "w"),
]
GENTITY_LOOP_ACCESSES = [
    (0x60, 4, "r"),
    (0x64, 4, "w"),
]
CLIENT_PTR_OFFSET = 0x158
GCLIENT_ACCESSES = [
    (0x00, 4, "r"),
    (0x20, 4, "w"),
    (0x34, 4, "r"),
]

# Ground truth the tests assert against.
DVARS: List[Tuple[str, int, int, str]] = [
    ("sv_cheats", 0, 0x004, "Enable cheats on the server"),
    ("sv_maxclients", 18, 0x001, "Maximum number of connected clients"),
    ("fs_game", 0, 0x001, "Active mod directory used by the filesystem"),
    ("fs_basepath", 0, 0x010, "Base path the filesystem reads game data from"),
    ("scr_showscript", 0, 0x004, "Log script file loads to the console"),
    ("cl_maxpackets", 30, 0x001, "Client packet rate limit"),
    ("r_fullscreen", 1, 0x001, "Run the renderer fullscreen"),
    ("g_gametype", 0, 0x008, "Current game mode identifier"),
]

COMMANDS: List[str] = ["exec", "writeconfig", "map", "quit", "scriptdump", "dir"]

FS_STRINGS = [
    "Couldn't open %s for reading",
    "maps/mp/gametypes/%s.gsc",
    "scripts/%s.gsc",
    "%s/%s",
    ".cfg",
]

IMPORT_NAMES = ["cellFsOpen", "cellFsRead", "cellFsClose", "sys_ppu_thread_create"]
EXPORT_NAMES = ["module_start", "module_stop"]


class Builder:
    def __init__(self) -> None:
        self.text = bytearray(TEXT_SIZE)
        self.rodata = bytearray(RODATA_SIZE)
        self.data = bytearray(DATA_SIZE)
        self.strings: Dict[str, int] = {}
        self._string_cursor = 0
        self.functions: Dict[str, int] = {}
        self.opd_entries: List[Tuple[int, int]] = []  # (descriptor, code)
        self._seed_counter = 0

    # -- primitives ---------------------------------------------------------

    def add_string(self, s: str) -> int:
        if s in self.strings:
            return self.strings[s]
        addr = STRINGS_VA + self._string_cursor
        raw = s.encode("ascii") + b"\x00"
        off = addr - RODATA_VA
        self.rodata[off : off + len(raw)] = raw
        self._string_cursor += len(raw)
        self.strings[s] = addr
        return addr

    def put_text(self, addr: int, words: List[int]) -> int:
        off = addr - TEXT_VA
        for i, w in enumerate(words):
            struct.pack_into(">I", self.text, off + i * 4, _u32(w))
        return addr + len(words) * 4

    def put_ro32(self, addr: int, values: List[int]) -> None:
        off = addr - RODATA_VA
        for i, v in enumerate(values):
            struct.pack_into(">I", self.rodata, off + i * 4, _u32(v))

    def put_ro_bytes(self, addr: int, raw: bytes) -> None:
        off = addr - RODATA_VA
        self.rodata[off : off + len(raw)] = raw

    # -- code ---------------------------------------------------------------

    def emit_leaf(self, addr: int, name: str, body_words: int = 6) -> int:
        """A recognizable non-leaf prologue followed by filler and ``blr``.

        The filler differs per function so signatures are unique, but it is keyed
        to *emission order*, not to the address. Otherwise shifting the code
        would change the bodies, which is a code change, not a rebuild.
        """
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80)]
        self._seed_counter += 1
        seed = (self._seed_counter * 0x1F1F) & 0xFFFF
        for i in range(body_words):
            words.append(ori(9, 9, (seed + i * 7) & 0xFFFF))
        words += [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    def emit_syscall_stub(self, addr: int, number: int, name: str) -> int:
        self.functions[name] = addr
        return self.put_text(addr, [li(11, number), SC, BLR])

    def emit_dvar_registrations(self, addr: int, registrar: int) -> int:
        """One function that registers every dvar in :data:`DVARS`."""
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x90)]
        pc = addr + len(words) * 4
        for name, default, flags, desc in DVARS:
            name_a = self.add_string(name)
            desc_a = self.add_string(desc)
            chunk = load_addr(3, name_a) + [li(4, default), li(5, flags)] + load_addr(6, desc_a)
            words.extend(chunk)
            pc = addr + len(words) * 4
            words.append(bl(pc, registrar))
        words += [addi(1, 1, 0x90), ld(0, 1, 16), mtlr(0), BLR]
        self.functions["RegisterAllDvars"] = addr
        return self.put_text(addr, words)

    def emit_command_registrations(
        self, addr: int, registrar: int, handlers: Dict[str, int]
    ) -> int:
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x90)]
        for name in COMMANDS:
            name_a = self.add_string(name)
            desc_a = handlers[name]  # descriptor address, ELFv1 style
            words.extend(load_addr(3, name_a) + load_addr(4, desc_a))
            pc = addr + len(words) * 4
            words.append(bl(pc, registrar))
        words += [addi(1, 1, 0x90), ld(0, 1, 16), mtlr(0), BLR]
        self.functions["RegisterAllCommands"] = addr
        return self.put_text(addr, words)

    def emit_fs_function(self, addr: int, name: str) -> int:
        """A function whose string references make it look like the FS layer."""
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80)]
        for s in FS_STRINGS:
            words.extend(load_addr(3, self.add_string(s)))
        words += [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    def emit_toc_string_user(self, addr: int, name: str, toc_slot: int) -> int:
        """A function that reaches a string only through the TOC.

        This is the case a disassembler without ``r2`` loses entirely, so the
        test asserting we recover it is the regression test for the whole
        TOC-aware reference engine.
        """
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80),
                 ld(3, 2, toc_slot - TOC_BASE),
                 addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    # -- struct access, dispatch, loops -------------------------------------

    @staticmethod
    def _access_words(base_reg: int, accesses: List[Tuple[int, int, str]]) -> List[int]:
        words = []
        for offset, size, mode in accesses:
            if mode == "w":
                words.append(stw(9, base_reg, offset) if size == 4 else stw(9, base_reg, offset))
            elif size == 4:
                words.append(lwz(9, base_reg, offset))
            elif size == 2:
                words.append(lhz(9, base_reg, offset))
            else:
                words.append(lbz(9, base_reg, offset))
        return words

    def emit_struct_user(
        self,
        addr: int,
        name: str,
        accesses: List[Tuple[int, int, str]],
        helper: Optional[int] = None,
        client_accesses: Optional[List[Tuple[int, int, str]]] = None,
        anchor_string: Optional[str] = None,
        stride: Optional[int] = None,
    ) -> int:
        """A function that takes a struct pointer in r3 and reads/writes fields."""
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x90), mr(31, 3)]
        if stride:
            words.append(mulli(8, 30, stride))
        words.extend(self._access_words(31, accesses))
        if anchor_string is not None:
            words.extend(load_addr(3, self.add_string(anchor_string)))
        if helper is not None:
            words.append(mr(3, 31))
            pc = addr + len(words) * 4
            words.append(bl(pc, helper))
        if client_accesses:
            words.append(lwz(7, 31, CLIENT_PTR_OFFSET))
            words.extend(self._access_words(7, client_accesses))
        words += [addi(1, 1, 0x90), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    def emit_entity_loop(self, addr: int, name: str, callee: int, stride: int) -> int:
        """``for (i = 0; i != 8; i++) callee(&array[i]);``: a real back edge."""
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80), li(30, 0)]
        loop_start = addr + len(words) * 4
        words.append(mulli(9, 30, stride))
        words.extend(load_addr(8, ENTITY_ARRAY_VA))
        words.append(add(3, 8, 9))
        pc = addr + len(words) * 4
        words.append(bl(pc, callee))
        words.append(addi(30, 30, 1))
        words.append(cmpwi(30, 8))
        pc = addr + len(words) * 4
        words.append(bne(pc, loop_start))
        words += [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    def emit_string_dispatcher(
        self, addr: int, name: str, comparator: int, cases: List[str], anchor: str
    ) -> int:
        """``if (!strcmp(argv0, "say")) ... else if (!strcmp(argv0, "score")) ...``"""
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x90)]
        words.extend(load_addr(3, self.add_string(anchor)))
        for case in cases:
            words.extend(load_addr(4, self.add_string(case)))
            pc = addr + len(words) * 4
            words.append(bl(pc, comparator))
        words += [addi(1, 1, 0x90), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    def emit_table(self, table_va: int, rows: List[Tuple[int, int, Optional[int]]]) -> None:
        """Write an array of ``{name_ptr, handler_ptr[, small_int]}`` records."""
        width = 3 if rows and rows[0][2] is not None else 2
        for i, row in enumerate(rows):
            values = [row[0], row[1]] + ([row[2]] if width == 3 else [])
            self.put_ro32(table_va + i * width * 4, values)

    def emit_toc_after_call(self, addr: int, name: str, callee: int, toc_slot: int) -> int:
        """The ABI's TOC save/restore around a cross-module call.

        ``bl`` to an import can clobber r2, so the compiler spills it to a fixed
        frame slot and reloads it afterwards. Any analysis that treats that
        reload as an ordinary load loses r2, and therefore every TOC-relative
        reference in the rest of the function.
        """
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80), std(2, 1, 40)]
        pc = addr + len(words) * 4
        words.append(bl(pc, callee))
        words.append(ld(2, 1, 40))  # <- the restore
        words.append(ld(3, 2, toc_slot - TOC_BASE))  # only resolvable if r2 survived
        words += [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    def emit_caller(self, addr: int, name: str, callees: List[int]) -> int:
        words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80)]
        for target in callees:
            pc = addr + len(words) * 4
            words.append(bl(pc, target))
        words += [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words)

    # -- metadata -----------------------------------------------------------

    def add_opd(self, code: int) -> int:
        descriptor = OPD_VA + len(self.opd_entries) * 8
        self.opd_entries.append((descriptor, code))
        self.put_ro32(descriptor, [code, TOC_BASE])
        return descriptor

    def build_metadata(self) -> None:
        # PT_PROC_PRX payload
        self.put_ro32(
            PROCPRX_VA,
            [
                0x30,  # size
                0x1B434CEC,  # magic
                1,  # version
                0,  # unk
                LIBENT_VA,
                LIBENT_VA + 0x1C,
                LIBSTUB_VA,
                LIBSTUB_VA + 0x2C,
                0,
                0,
                0,
                0,
            ],
        )

        libname = b"cellFsUtility\x00"
        self.put_ro_bytes(LIBNAME_VA, libname)

        # libstub (imports): 0x2C bytes
        header = bytearray(0x2C)
        header[0x00] = 0x2C  # struct size
        struct.pack_into(">H", header, 0x02, 1)  # version
        struct.pack_into(">H", header, 0x04, 0x0009)  # attributes
        struct.pack_into(">H", header, 0x06, len(IMPORT_NAMES))  # num_func
        struct.pack_into(">I", header, 0x10, LIBNAME_VA)
        struct.pack_into(">I", header, 0x14, NIDTAB_VA)
        struct.pack_into(">I", header, 0x18, ADDRTAB_VA)
        self.put_ro_bytes(LIBSTUB_VA, bytes(header))

        # libent (exports): 0x1C bytes
        ent = bytearray(0x1C)
        ent[0x00] = 0x1C
        struct.pack_into(">H", ent, 0x02, 1)
        struct.pack_into(">H", ent, 0x04, 0x8000)
        struct.pack_into(">H", ent, 0x06, len(EXPORT_NAMES))
        struct.pack_into(">I", ent, 0x10, 0)  # NONAME library
        struct.pack_into(">I", ent, 0x14, NIDTAB_VA + 0x40)
        struct.pack_into(">I", ent, 0x18, ADDRTAB_VA + 0x40)
        self.put_ro_bytes(LIBENT_VA, bytes(ent))

    def build_nid_tables(
        self, import_descs: List[int], export_descs: List[int], variant=None
    ) -> None:
        """Write the NID tables, hashing names with *variant*.

        The variant is a parameter so a test can generate the image with a
        deliberately non-default hashing scheme and check that the harvester's
        variant discovery finds it, proving discovery is measuring the data
        rather than restating its own default.
        """
        from cellscope.ps3.nid import DEFAULT_VARIANT

        variant = variant or DEFAULT_VARIANT
        self.put_ro32(NIDTAB_VA, [variant.compute(n) for n in IMPORT_NAMES])
        self.put_ro32(ADDRTAB_VA, import_descs)
        self.put_ro32(NIDTAB_VA + 0x40, [variant.compute(n) for n in EXPORT_NAMES])
        self.put_ro32(ADDRTAB_VA + 0x40, export_descs)

    def put_toc_slot(self, index: int, value: int) -> int:
        addr = TOC_BASE + index * 8
        off = addr - DATA_VA
        struct.pack_into(">I", self.data, off, 0)
        struct.pack_into(">I", self.data, off + 4, _u32(value))
        return addr


def build(code_shift: int = 0, string_shift: int = 0, nid_variant=None,
          empty_loads: int = 0) -> Tuple[bytes, Dict]:
    """Return ``(elf_bytes, ground_truth)``.

    ``code_shift`` / ``string_shift`` simulate a rebuild: the same code and data,
    at different addresses. Every branch displacement, TOC offset and materialized
    address changes, which is exactly what a signature and a cross-version differ
    have to survive.
    """
    bld = Builder()
    bld._string_cursor = string_shift

    cursor = TEXT_VA + code_shift
    dvar_registrar = cursor
    cursor = bld.emit_leaf(dvar_registrar, "Dvar_RegisterBool", body_words=4)
    cmd_registrar = cursor
    cursor = bld.emit_leaf(cmd_registrar, "Cmd_AddCommand", body_words=5)
    dvar_lookup = cursor
    cursor = bld.emit_leaf(dvar_lookup, "Dvar_FindVar", body_words=3)

    # Command handlers, one per command.
    handler_code: Dict[str, int] = {}
    for name in COMMANDS:
        handler_code[name] = cursor
        cursor = bld.emit_leaf(cursor, "Cmd_%s_f" % name, body_words=3)

    fs_read = cursor
    cursor = bld.emit_fs_function(fs_read, "FS_ReadFile")

    # Make the file-related commands actually reach the FS function.
    file_cmd_wrappers: Dict[str, int] = {}
    for name in ("exec", "writeconfig", "dir"):
        wrapper = cursor
        cursor = bld.emit_caller(wrapper, "Cmd_%s_wrapper" % name, [fs_read])
        file_cmd_wrappers[name] = wrapper
    # Rewire those handlers to call their wrapper.
    for name, wrapper in file_cmd_wrappers.items():
        handler_code[name] = cursor
        cursor = bld.emit_caller(cursor, "Cmd_%s_f2" % name, [wrapper])

    syscall_stub = cursor
    cursor = bld.emit_syscall_stub(syscall_stub, 801, "sys_fs_open_stub")
    cursor = bld.emit_syscall_stub(cursor, 3, "sys_process_exit_stub")

    # A string only reachable through the TOC.
    toc_only_string = bld.add_string("script runtime error: TOC-only anchor")
    toc_slot = bld.put_toc_slot(4, toc_only_string)
    toc_user = cursor
    cursor = bld.emit_toc_string_user(toc_user, "UsesTocString", toc_slot)

    # The same, but with a cross-module call and a TOC restore in between.
    toc_after_call_string = bld.add_string("post-call TOC anchor: %s")
    toc_slot2 = bld.put_toc_slot(6, toc_after_call_string)
    toc_after_call = cursor
    cursor = bld.emit_toc_after_call(
        toc_after_call, "UsesTocAfterCall", fs_read, toc_slot2
    )

    # Imports/exports need descriptors.
    import_stubs = []
    for name in IMPORT_NAMES:
        import_stubs.append(cursor)
        cursor = bld.emit_leaf(cursor, "stub_%s" % name, body_words=2)
    export_impls = []
    for name in EXPORT_NAMES:
        export_impls.append(cursor)
        cursor = bld.emit_leaf(cursor, "impl_%s" % name, body_words=3)

    dvar_init = cursor
    cursor = bld.emit_dvar_registrations(dvar_init, dvar_registrar)
    cmd_init = cursor
    cursor = bld.emit_command_registrations(
        cmd_init, cmd_registrar, {n: bld.add_opd(handler_code[n]) for n in COMMANDS}
    )

    # -- struct, dispatch and loop content ----------------------------------

    # GSC natives: two tables of handlers, referenced through .opd descriptors.
    gsc_func_rows = []
    for i, name in enumerate(GSC_FUNCTIONS):
        handler = cursor
        cursor = bld.emit_leaf(cursor, f"gsc_{name}", body_words=2)
        gsc_func_rows.append((bld.add_string(name), bld.add_opd(handler), i % 2))
    gsc_method_rows = []
    for i, name in enumerate(GSC_METHODS):
        handler = cursor
        cursor = bld.emit_leaf(cursor, f"gscm_{name}", body_words=2)
        gsc_method_rows.append((bld.add_string(name), bld.add_opd(handler), 0))
    bld.emit_table(GSC_FUNC_TABLE_VA, gsc_func_rows)
    bld.emit_table(GSC_METHOD_TABLE_VA, gsc_method_rows)

    # A statically-tabled command set (no Cmd_AddCommand call site at all).
    cmd_table_rows = []
    for name in TABLE_COMMANDS:
        handler = cursor
        cursor = bld.emit_leaf(cursor, f"Cmd_{name}_table_f", body_words=2)
        cmd_table_rows.append((bld.add_string(name), bld.add_opd(handler), None))
    bld.emit_table(CMD_TABLE_VA, cmd_table_rows)

    # A VM opcode dispatch table: raw code addresses, handlers emitted together.
    vm_handlers = []
    for i in range(VM_OPCODE_COUNT):
        vm_handlers.append(cursor)
        cursor = bld.emit_leaf(cursor, f"VM_op{i:02d}", body_words=2)
    bld.put_ro32(VM_DISPATCH_VA, vm_handlers)
    vm_execute = cursor
    _vm_words = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80)]
    _vm_words += load_addr(3, bld.add_string("script runtime error: %s"))
    _vm_words += load_addr(9, VM_DISPATCH_VA)  # the dispatch table base reference
    _vm_words += [lwz(8, 9, 0), addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]
    bld.functions["Scr_VM_Execute"] = vm_execute
    cursor = bld.put_text(vm_execute, _vm_words)

    # A ClientCommand-shaped string dispatcher.
    comparator = cursor
    cursor = bld.emit_leaf(comparator, "I_stricmp", body_words=2)
    client_command = cursor
    cursor = bld.emit_string_dispatcher(
        client_command, "ClientCommand", comparator, DISPATCH_CASES, "unknown cmd %s"
    )

    # Struct users: G_FreeEntity(ent) -> helper(ent), plus ent->client accesses.
    entity_helper = cursor
    cursor = bld.emit_struct_user(entity_helper, "G_EntityHelper", GENTITY_HELPER_ACCESSES)
    free_entity = cursor
    cursor = bld.emit_struct_user(
        free_entity,
        "G_FreeEntity",
        GENTITY_ACCESSES,
        helper=entity_helper,
        client_accesses=GCLIENT_ACCESSES,
        anchor_string="G_FreeEntity: tried to free free entity %i",
    )
    # A per-entity loop whose callee also touches the struct.
    loop_body = cursor
    cursor = bld.emit_struct_user(loop_body, "G_EntityLoopBody", GENTITY_LOOP_ACCESSES)
    run_frame = cursor
    cursor = bld.emit_entity_loop(run_frame, "G_RunFrame", loop_body, ENTITY_STRIDE)

    main_fn = cursor
    cursor = bld.emit_caller(
        main_fn,
        "main",
        [dvar_init, cmd_init, fs_read, toc_user, toc_after_call, syscall_stub,
         client_command, free_entity, run_frame],
    )

    bld.build_metadata()
    bld.build_nid_tables(
        [bld.add_opd(a) for a in import_stubs],
        [bld.add_opd(a) for a in export_impls],
        variant=nid_variant,
    )
    entry_descriptor = bld.add_opd(main_fn)

    elf = _assemble_elf(bld, entry_descriptor, empty_loads)
    truth = {
        "entry_descriptor": entry_descriptor,
        "entry_code": main_fn,
        "toc_base": TOC_BASE,
        "dvar_registrar": dvar_registrar,
        "cmd_registrar": cmd_registrar,
        "dvar_init": dvar_init,
        "cmd_init": cmd_init,
        "fs_read": fs_read,
        "toc_user": toc_user,
        "toc_only_string": toc_only_string,
        "toc_after_call": toc_after_call,
        "toc_after_call_string": toc_after_call_string,
        "syscall_stubs": {801: syscall_stub},
        "functions": dict(bld.functions),
        "dvars": DVARS,
        "commands": COMMANDS,
        "imports": IMPORT_NAMES,
        "exports": EXPORT_NAMES,
        "opd_count": len(bld.opd_entries),
        "nid_variant": nid_variant,
        # struct, dispatch and loop ground truth
        "gsc_functions": GSC_FUNCTIONS,
        "gsc_methods": GSC_METHODS,
        "gsc_func_table": GSC_FUNC_TABLE_VA,
        "gsc_method_table": GSC_METHOD_TABLE_VA,
        "table_commands": TABLE_COMMANDS,
        "cmd_table": CMD_TABLE_VA,
        "dispatch_cases": DISPATCH_CASES,
        "client_command": client_command,
        "comparator": comparator,
        "free_entity": free_entity,
        "entity_helper": entity_helper,
        "loop_body": loop_body,
        "run_frame": run_frame,
        "vm_execute": vm_execute,
        "vm_dispatch": VM_DISPATCH_VA,
        "vm_opcode_count": VM_OPCODE_COUNT,
        "entity_stride": ENTITY_STRIDE,
        "client_ptr_offset": CLIENT_PTR_OFFSET,
        "gentity_accesses": (
            GENTITY_ACCESSES + GENTITY_HELPER_ACCESSES + GENTITY_LOOP_ACCESSES
        ),
        "gclient_accesses": GCLIENT_ACCESSES,
        "text_used": cursor - TEXT_VA,
    }
    return elf, truth


def _assemble_elf(bld: Builder, entry_descriptor: int, empty_loads: int = 0) -> bytes:
    """Wrap the three segments in a PPC64 big-endian ET_EXEC ELF.

    *empty_loads* adds that many PT_LOAD entries with address 0 and size 0 at
    the end, as retail PS3 games have. Ghidra then reports image base 0 while
    the code still loads at 0x10000.
    """
    ehdr_size = 64
    phentsize = 56
    phnum = 4 + empty_loads  # text, rodata, data, PT_PROC_PRX, then the empty ones

    phoff = ehdr_size
    body_off = phoff + phnum * phentsize
    # Align each segment's file offset to 0x100 for readability.
    def align(v: int) -> int:
        return (v + 0xFF) & ~0xFF

    text_off = align(body_off)
    rodata_off = align(text_off + len(bld.text))
    data_off = align(rodata_off + len(bld.rodata))
    total = data_off + len(bld.data)

    out = bytearray(total)

    # ELF header
    out[0:4] = b"\x7fELF"
    out[4] = 2  # ELFCLASS64
    out[5] = 2  # ELFDATA2MSB
    out[6] = 1  # EV_CURRENT
    struct.pack_into(">H", out, 16, 2)  # e_type = ET_EXEC
    struct.pack_into(">H", out, 18, 21)  # e_machine = EM_PPC64
    struct.pack_into(">I", out, 20, 1)  # e_version
    struct.pack_into(">Q", out, 24, entry_descriptor)  # e_entry
    struct.pack_into(">Q", out, 32, phoff)  # e_phoff
    struct.pack_into(">Q", out, 40, 0)  # e_shoff (no sections: the hard case)
    struct.pack_into(">I", out, 48, 0)  # e_flags
    struct.pack_into(">H", out, 52, ehdr_size)
    struct.pack_into(">H", out, 54, phentsize)
    struct.pack_into(">H", out, 56, phnum)
    struct.pack_into(">H", out, 58, 0)  # e_shentsize
    struct.pack_into(">H", out, 60, 0)  # e_shnum
    struct.pack_into(">H", out, 62, 0)  # e_shstrndx

    def phdr(i: int, p_type: int, flags: int, offset: int, vaddr: int, size: int) -> None:
        base = phoff + i * phentsize
        struct.pack_into(">I", out, base + 0, p_type)
        struct.pack_into(">I", out, base + 4, flags)
        struct.pack_into(">Q", out, base + 8, offset)
        struct.pack_into(">Q", out, base + 16, vaddr)
        struct.pack_into(">Q", out, base + 24, vaddr)
        struct.pack_into(">Q", out, base + 32, size)
        struct.pack_into(">Q", out, base + 40, size)
        struct.pack_into(">Q", out, base + 48, 0x100)

    phdr(0, 1, 4 | 1, text_off, TEXT_VA, len(bld.text))  # PT_LOAD r-x
    phdr(1, 1, 4, rodata_off, RODATA_VA, len(bld.rodata))  # PT_LOAD r--
    phdr(2, 1, 4 | 2, data_off, DATA_VA, len(bld.data))  # PT_LOAD rw-
    phdr(3, 0x60000002, 4, 0, PROCPRX_VA, 0x30)  # PT_PROC_PRX
    for k in range(empty_loads):
        phdr(4 + k, 1, 4, total, 0, 0)  # PT_LOAD at 0, nothing in it

    out[text_off : text_off + len(bld.text)] = bld.text
    out[rodata_off : rodata_off + len(bld.rodata)] = bld.rodata
    out[data_off : data_off + len(bld.data)] = bld.data
    return bytes(out)


# ---------------------------------------------------------------------------
# A second image with two TOCs
# ---------------------------------------------------------------------------
#
# A large PS3 program can outgrow one TOC, and then the linker starts a second.
# Every descriptor carries the r2 its function expects, and a call from one
# group to the other goes through a stub that moves r2 by the distance
# between the two TOCs, here +/-0xFFB0 (addis 1 then addi -80, or the reverse).
#
# Both TOCs hold a slot at the same offsets (0x100, 0x108, 0x110, 0x118) with a
# different pointer in each, so which slot a load reaches shows which r2 the
# analysis used.

TOC_HIGH = TOC_BASE + 0xFFB0
TWO_TOC_DATA_SIZE = 0x12000  # the data segment has to reach the second TOC


class TwoTocBuilder(Builder):
    def __init__(self) -> None:
        super().__init__()
        self.data = bytearray(TWO_TOC_DATA_SIZE)

    def add_opd_toc(self, code: int, toc: int) -> int:
        descriptor = OPD_VA + len(self.opd_entries) * 8
        self.opd_entries.append((descriptor, code))
        self.put_ro32(descriptor, [code, toc])
        return descriptor

    def put_slot(self, toc: int, offset: int, value: int) -> int:
        addr = toc + offset
        off = addr - DATA_VA
        struct.pack_into(">I", self.data, off, 0)
        struct.pack_into(">I", self.data, off + 4, _u32(value))
        return addr

    def emit_words(self, addr: int, name: str, words: List[int]) -> int:
        self.functions[name] = addr
        return self.put_text(addr, words)


def build_two_toc() -> Tuple[bytes, Dict]:
    """Return ``(elf_bytes, ground_truth)`` for the two-TOC image."""
    bld = TwoTocBuilder()
    pro = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80)]
    epi = [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]

    # The same four offsets in each TOC point at different strings.
    offsets = (0x100, 0x108, 0x110, 0x118)
    slots = {}
    for toc, tag in ((TOC_BASE, "base"), (TOC_HIGH, "high")):
        for off in offsets:
            s = bld.add_string("%s slot +0x%X" % (tag, off))
            slots[(tag, off)] = bld.put_slot(toc, off, s)

    def reads(off):  # ld r9, off(r2)
        return ld(9, 2, off)

    cursor = TEXT_VA
    f = {}

    # Leaf functions that each read one slot through r2.
    f["base_leaf"] = cursor
    cursor = bld.emit_words(cursor, "base_leaf", pro + [reads(0x100)] + epi)
    f["high_leaf"] = cursor
    cursor = bld.emit_words(cursor, "high_leaf", pro + [reads(0x100)] + epi)

    # No descriptor; only ever called from HIGH code, so it inherits HIGH.
    f["high_helper"] = cursor
    cursor = bld.emit_words(cursor, "high_helper", pro + [reads(0x108)] + epi)
    f["high_calls_helper"] = cursor
    w = pro + [std(2, 1, 40)]
    w.append(bl(cursor + len(w) * 4, f["high_helper"]))
    w += [ld(2, 1, 40)] + epi
    cursor = bld.emit_words(cursor, "high_calls_helper", w)

    # Targets behind the stubs, with no descriptor of their own.
    f["high_target"] = cursor
    cursor = bld.emit_words(cursor, "high_target", pro + [reads(0x108)] + epi)
    f["base_target"] = cursor
    cursor = bld.emit_words(cursor, "base_target", pro + [reads(0x118)] + epi)

    # BASE -> HIGH stub: +0x10000 - 0x50 = +0xFFB0.
    f["stub_up"] = cursor
    w = [std(2, 1, 40), addis(2, 2, 1), addi(2, 2, -80)]
    w.append(b(cursor + len(w) * 4, f["high_target"]))
    cursor = bld.emit_words(cursor, "stub_up", w)
    # HIGH -> BASE stub: -0x10000 + 0x50 = -0xFFB0.
    f["stub_down"] = cursor
    w = [std(2, 1, 40), addis(2, 2, -1), addi(2, 2, 80)]
    w.append(b(cursor + len(w) * 4, f["base_target"]))
    cursor = bld.emit_words(cursor, "stub_down", w)

    # Callers that cross through a stub, restore r2, then read a slot.
    sites = {}
    for name, stub in (("base_caller", "stub_up"), ("high_caller", "stub_down")):
        f[name] = cursor
        w = pro + [std(2, 1, 40)]
        w.append(bl(cursor + len(w) * 4, f[stub]))
        w.append(ld(2, 1, 40))
        sites[name] = cursor + len(w) * 4  # the slot read after the restore
        w += [reads(0x110)] + epi
        cursor = bld.emit_words(cursor, name, w)

    f["main"] = cursor
    cursor = bld.emit_caller(cursor, "main", [f["base_leaf"], f["base_caller"]])

    # A dispatcher with no descriptor, only called from HIGH code. It calls
    # through a function pointer kept in HIGH's slot +0x120. BASE's slot +0x120
    # is empty, so with the main TOC's r2 the call goes nowhere and dyn_target
    # is never found: only a walk with the right r2 reaches it. dyn_target has
    # no .opd entry either, so its r2 has to come from the pointer call.
    f["dyn_target"] = cursor
    cursor = bld.emit_words(cursor, "dyn_target", pro + [reads(0x100)] + epi)
    dyn_descriptor = TOC_HIGH + 0x200  # {code, toc}, outside .opd
    struct.pack_into(">II", bld.data, dyn_descriptor - DATA_VA, f["dyn_target"], TOC_HIGH)
    slots[("high", 0x120)] = bld.put_slot(TOC_HIGH, 0x120, dyn_descriptor)
    f["high_dispatch"] = cursor
    w = pro + [std(2, 1, 40), ld(9, 2, 0x120), lwz(0, 9, 0), lwz(2, 9, 4),
               0x7C0903A6,  # mtctr r0
               0x4E800421]  # bctrl
    dispatch_site = cursor + (len(w) - 1) * 4
    w += [ld(2, 1, 40)] + epi
    cursor = bld.emit_words(cursor, "high_dispatch", w)
    f["high_calls_dispatch"] = cursor
    w = pro + [std(2, 1, 40)]
    w.append(bl(cursor + len(w) * 4, f["high_dispatch"]))
    w += [ld(2, 1, 40)] + epi
    cursor = bld.emit_words(cursor, "high_calls_dispatch", w)
    # One more BASE function with a descriptor, so the two groups stay the
    # same size and BASE (the lower address) stays the main TOC.
    f["base_extra"] = cursor
    cursor = bld.emit_words(cursor, "base_extra", pro + [reads(0x110)] + epi)

    base_with_desc = ("base_leaf", "base_caller", "base_extra", "main")
    high_with_desc = ("high_leaf", "high_calls_helper", "high_caller", "high_calls_dispatch")
    for name in base_with_desc[:-1]:
        bld.add_opd_toc(f[name], TOC_BASE)
    for name in high_with_desc:
        bld.add_opd_toc(f[name], TOC_HIGH)
    bld.build_metadata()
    bld.build_nid_tables([], [])
    entry_descriptor = bld.add_opd_toc(f["main"], TOC_BASE)
    elf = _assemble_elf(bld, entry_descriptor)

    def slot_read(name):
        return f[name] + 3 * 4  # the instruction right after the prologue

    return elf, {
        "functions": f,
        "slots": slots,
        "slot_reads": {n: slot_read(n) for n in (
            "base_leaf", "high_leaf", "high_helper", "high_target", "base_target")},
        "after_restore": sites,
        "dispatch_site": dispatch_site,
        "toc_base": TOC_BASE,
        "toc_high": TOC_HIGH,
        "descriptors": {"base": len(base_with_desc), "high": len(high_with_desc)},
        "expected_toc": {
            "base_leaf": TOC_BASE, "base_caller": TOC_BASE, "main": TOC_BASE,
            "stub_up": TOC_BASE, "base_target": TOC_BASE,
            "high_leaf": TOC_HIGH, "high_calls_helper": TOC_HIGH, "high_caller": TOC_HIGH,
            "high_helper": TOC_HIGH, "stub_down": TOC_HIGH, "high_target": TOC_HIGH,
            "high_calls_dispatch": TOC_HIGH, "high_dispatch": TOC_HIGH, "dyn_target": TOC_HIGH,
            "base_extra": TOC_BASE,
        },
    }
