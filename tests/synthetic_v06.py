"""A second synthetic PS3 executable, for switch tables and function pointers.

It is separate from ``synthetic.py`` on purpose: that image's layout, function
count and signatures are pinned by other tests and by the Ghidra smoke test, so
adding code to it would move everything. This one holds, by construction:

* an **absolute** jump table (code addresses), reached through a TOC slot and
  range-checked with ``cmplwi``, with two cases sharing one destination
* a **relative** jump table (signed offsets from the table, GCC's PPC64 shape:
  ``lwax`` then ``add``), built with ``lis``/``addi``
* an **unbounded** absolute table with no range check in front of it
* a **bad** table whose checked range runs into data, which must be rejected
* calls through function pointers: a descriptor in a TOC slot, an import stub
  in PSL1GHT's exact shape, a static object's vtable, and a tail call
* a virtual call through an unknown object, which must stay unresolved
* an update-form load, ``lwzu``, whose base register moves

``build()`` returns the image and the ground truth the tests check against.
"""

from __future__ import annotations

import struct
from typing import Dict, List, Tuple

import synthetic as S
from synthetic import (
    BLR,
    DATA_VA,
    RODATA_VA,
    TEXT_VA,
    TOC_BASE,
    _u32,
    addi,
    b,
    bl,
    ld,
    li,
    load_addr,
    lwz,
    mflr,
    mtlr,
    std,
    stdu,
)

# ---------------------------------------------------------------------------
# Extra assembler
# ---------------------------------------------------------------------------

BCTR = 0x4E800420
BCTRL = 0x4E800421


def cmplwi(crf: int, a: int, uimm: int) -> int:
    return _u32((10 << 26) | (crf << 23) | (a << 16) | (uimm & 0xFFFF))


def bgt(crf: int, from_addr: int, to_addr: int) -> int:
    """Branch if crF.GT is set: BO=12 (branch if true), BI=4*crF+1."""
    disp = (to_addr - from_addr) & 0xFFFC
    return _u32((16 << 26) | (12 << 21) | ((4 * crf + 1) << 16) | disp)


def bge(crf: int, from_addr: int, to_addr: int) -> int:
    """Branch if crF.LT is clear: BO=4 (branch if false), BI=4*crF+0."""
    disp = (to_addr - from_addr) & 0xFFFC
    return _u32((16 << 26) | (4 << 21) | ((4 * crf) << 16) | disp)


def rldic(a: int, s: int, sh: int, mb: int) -> int:
    """``rldic rA, rS, sh, mb`` (MD-form, XO 2). rldic r9, r24, 2, 30 is 0x7B091788."""
    mb_field = ((mb & 0x1F) << 1) | (mb >> 5)
    return _u32(
        (30 << 26) | (s << 21) | (a << 16) | ((sh & 0x1F) << 11)
        | (mb_field << 5) | (2 << 2) | ((sh >> 5) << 1)
    )


def extsw(a: int, s: int) -> int:
    """``extsw rA, rS`` (X-form, XO 986). extsw r0, r0 is 0x7C0007B4."""
    return _u32((31 << 26) | (s << 21) | (a << 16) | (986 << 1))


def _bc(bo: int, crf: int, bit: int, from_addr: int, to_addr: int) -> int:
    disp = (to_addr - from_addr) & 0xFFFC
    return _u32((16 << 26) | (bo << 21) | ((4 * crf + bit) << 16) | disp)


def ble(crf: int, from_addr: int, to_addr: int) -> int:
    """Branch if crF.GT is clear: BO=4, BI=4*crF+1."""
    return _bc(4, crf, 1, from_addr, to_addr)


def beq(crf: int, from_addr: int, to_addr: int) -> int:
    """Branch if crF.EQ is set: BO=12, BI=4*crF+2."""
    return _bc(12, crf, 2, from_addr, to_addr)


def cmpwi(crf: int, a: int, simm: int) -> int:
    return _u32((11 << 26) | (crf << 23) | (a << 16) | (simm & 0xFFFF))


def bne(crf: int, from_addr: int, to_addr: int) -> int:
    """Branch if crF.EQ is clear: BO=4, BI=4*crF+2."""
    return _bc(4, crf, 2, from_addr, to_addr)


def rlwinm(a: int, s: int, sh: int, mb: int, me: int) -> int:
    """``rlwinm rA, rS, sh, mb, me``. rlwinm r9, r9, 2, 22, 29 is 0x552915BA."""
    return _u32((21 << 26) | (s << 21) | (a << 16) | (sh << 11) | (mb << 6) | (me << 1))


def clrldi(a: int, s: int, n: int) -> int:
    """``clrldi rA, rS, n`` is ``rldicl rA, rS, 0, n``. clrldi r30, r3, 32 is 0x787E0020."""
    mb_field = ((n & 0x1F) << 1) | (n >> 5)
    return _u32((30 << 26) | (s << 21) | (a << 16) | (mb_field << 5))


def mr(a: int, s: int) -> int:
    """``mr rA, rS`` is ``or rA, rS, rS``."""
    return _u32((31 << 26) | (s << 21) | (a << 16) | (s << 11) | (444 << 1))


def sldi(a: int, s: int, n: int) -> int:
    """``sldi rA, rS, n`` is ``rldicr rA, rS, n, 63 - n``."""
    me = 63 - n
    me_field = ((me & 0x1F) << 1) | (me >> 5)
    return _u32(
        (30 << 26) | (s << 21) | (a << 16) | ((n & 0x1F) << 11)
        | (me_field << 5) | (1 << 2) | ((n >> 5) << 1)
    )


def _x31(d: int, a: int, bb: int, xo: int) -> int:
    return _u32((31 << 26) | (d << 21) | (a << 16) | (bb << 11) | (xo << 1))


def lwzx(d: int, a: int, bb: int) -> int:
    return _x31(d, a, bb, 23)


def lwax(d: int, a: int, bb: int) -> int:
    return _x31(d, a, bb, 341)


def add(d: int, a: int, bb: int) -> int:
    return _x31(d, a, bb, 266)


def mtctr(s: int) -> int:
    return _u32((31 << 26) | (s << 21) | (9 << 16) | (467 << 1))


def lwzu(d: int, a: int, off: int) -> int:
    return _u32((33 << 26) | (d << 21) | (a << 16) | (off & 0xFFFF))


PROLOGUE = [mflr(0), std(0, 1, 16), stdu(1, 1, -0x80)]
EPILOGUE = [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0), BLR]

# Data layout (all inside the segments synthetic.Builder already maps)
ABS_TABLE_VA = RODATA_VA + 0x6000
REL_TABLE_VA = RODATA_VA + 0x6100
UNB_TABLE_VA = RODATA_VA + 0x6200
BAD_TABLE_VA = RODATA_VA + 0x6300
STATIC_OBJ_VA = DATA_VA + 0x1000
VTABLE_VA = DATA_VA + 0x1040
STUB_SLOT_VA = DATA_VA + 0x1100
WORDS_VA = DATA_VA + 0x1200


class Builder(S.Builder):
    def put_data32(self, addr: int, values: List[int]) -> None:
        off = addr - DATA_VA
        for i, v in enumerate(values):
            struct.pack_into(">I", self.data, off + i * 4, _u32(v))

    def put_ro_s32(self, addr: int, values: List[int]) -> None:
        off = addr - RODATA_VA
        for i, v in enumerate(values):
            struct.pack_into(">i", self.rodata, off + i * 4, v)

    # -- switches -----------------------------------------------------------

    def emit_switch(self, addr: int, name: str, n_cases: int, table_va: int,
                    mode: str, dup: bool = False) -> Tuple[int, Dict]:
        """One switch on r3. ``mode`` is "abs", "rel", "unbounded" or "bad".

        Returns the end address and the ground truth for this function.
        """
        words: List[int] = list(PROLOGUE)
        pc = lambda: addr + len(words) * 4  # noqa: E731
        bound_at = None
        if mode != "unbounded":
            words.append(cmplwi(7, 3, n_cases - 1))
            bound_at = len(words)
            words.append(0)  # bgt default, patched below
        if mode == "rel":
            words += load_addr(9, table_va)
            words += [sldi(10, 3, 2), lwax(0, 9, 10), add(0, 0, 9)]
        else:
            # table address out of a TOC slot, the usual shape on PS3
            slot = self.put_toc_slot(10 + len(self.functions) % 40, table_va)
            words += [ld(11, 2, slot - TOC_BASE), sldi(0, 3, 2), lwzx(0, 11, 0)]
        words += [mtctr(0)]
        bctr_addr = pc()
        words.append(BCTR)

        case_addrs: List[int] = []
        end_branches: List[int] = []
        for i in range(n_cases):
            if dup and i == n_cases - 1:
                case_addrs.append(case_addrs[-1])  # last two indexes share a case
                break
            case_addrs.append(pc())
            words.append(li(3, 100 + i))
            end_branches.append(len(words))
            words.append(0)  # b end, patched below
        default_addr = pc()
        words.append(li(3, -1))
        end_addr = pc()
        words += EPILOGUE
        for idx in end_branches:
            words[idx] = b(addr + idx * 4, end_addr)
        if bound_at is not None:
            words[bound_at] = bgt(7, addr + bound_at * 4, default_addr)

        if mode == "rel":
            self.put_ro_s32(table_va, [c - table_va for c in case_addrs])
        elif mode == "bad":
            entries = list(case_addrs)
            entries[1] = RODATA_VA + 0x10  # points into data, not code
            self.put_ro32(table_va, entries)
        else:
            self.put_ro32(table_va, case_addrs)
            if mode == "unbounded":
                self.put_ro32(table_va + 4 * n_cases, [0])  # the scan stops here

        self.functions[name] = addr
        end = self.put_text(addr, words)
        return end, {
            "start": addr,
            "bctr": bctr_addr,
            "targets": case_addrs,
            "default": default_addr,
            "end": end,
            "table": table_va,
        }

    # -- function pointers --------------------------------------------------

    def emit_call_through(self, addr: int, name: str, setup: List[int],
                          tail: bool = False) -> Tuple[int, int]:
        """``setup`` leaves a descriptor address in r9; returns (end, call site)."""
        words = list(PROLOGUE) + [std(2, 1, 40)] + list(setup)
        words += [lwz(0, 9, 0), lwz(2, 9, 4), mtctr(0)]
        site = addr + len(words) * 4
        if tail:
            words += [addi(1, 1, 0x80), ld(0, 1, 16), mtlr(0)]
            site = addr + len(words) * 4
            words.append(BCTR)
        else:
            words += [BCTRL, ld(2, 1, 40)] + EPILOGUE
        self.functions[name] = addr
        return self.put_text(addr, words), site

    def emit_stub_call(self, addr: int, name: str, slot: int) -> Tuple[int, int]:
        """PSL1GHT's import stub, instruction for instruction (common/exports.S)."""
        hi = (slot >> 16) + (1 if slot & 0x8000 else 0)
        lo = slot & 0xFFFF
        words = [mflr(0), std(0, 1, 16), std(2, 1, 40), stdu(1, 1, -128),
                 S.lis(12, hi), lwz(12, 12, lo), lwz(0, 12, 0), lwz(2, 12, 4),
                 mtctr(0)]
        site = addr + len(words) * 4
        words += [BCTRL, addi(1, 1, 128), ld(2, 1, 40), ld(0, 1, 16), mtlr(0), BLR]
        self.functions[name] = addr
        return self.put_text(addr, words), site


def build() -> Tuple[bytes, Dict]:
    bld = Builder()
    cursor = TEXT_VA

    # Imports, so the import-signature work has something to attach to.
    import_stubs = []
    for nm in S.IMPORT_NAMES:
        import_stubs.append(cursor)
        cursor = bld.emit_leaf(cursor, "stub_%s" % nm, body_words=2)
    export_impls = []
    for nm in S.EXPORT_NAMES:
        export_impls.append(cursor)
        cursor = bld.emit_leaf(cursor, "impl_%s" % nm, body_words=3)

    # Targets for the function-pointer calls, each with a descriptor.
    targets = {}
    for nm in ("target_toc", "target_stub", "target_tail", "method0", "method1", "method2"):
        targets[nm] = cursor
        cursor = bld.emit_leaf(cursor, nm, body_words=3)
    desc = {nm: bld.add_opd(code) for nm, code in targets.items()}

    switches = {}
    cursor, switches["abs"] = bld.emit_switch(cursor, "switch_abs", 5, ABS_TABLE_VA, "abs", dup=True)
    cursor, switches["rel"] = bld.emit_switch(cursor, "switch_rel", 4, REL_TABLE_VA, "rel")
    cursor, switches["unbounded"] = bld.emit_switch(cursor, "switch_unbounded", 3, UNB_TABLE_VA, "unbounded")
    cursor, switches["bad"] = bld.emit_switch(cursor, "switch_bad", 4, BAD_TABLE_VA, "bad")

    # A descriptor out of a TOC slot.
    toc_slot = bld.put_toc_slot(60, desc["target_toc"])
    calls = {}
    fn = cursor
    cursor, site = bld.emit_call_through(fn, "call_via_toc", [ld(9, 2, toc_slot - TOC_BASE)])
    calls["toc"] = (fn, site, targets["target_toc"])

    # An import stub whose slot holds a descriptor.
    bld.put_data32(STUB_SLOT_VA, [desc["target_stub"]])
    fn = cursor
    cursor, site = bld.emit_stub_call(fn, "call_via_stub", STUB_SLOT_VA)
    calls["stub"] = (fn, site, targets["target_stub"])

    # A static object whose vtable pointer is set in the image: obj->vtbl[2]().
    bld.put_data32(STATIC_OBJ_VA, [VTABLE_VA])
    bld.put_data32(VTABLE_VA, [desc["method0"], desc["method1"], desc["method2"]])
    fn = cursor
    cursor, site = bld.emit_call_through(
        fn, "call_virtual_static", load_addr(3, STATIC_OBJ_VA) + [lwz(9, 3, 0), lwz(9, 9, 8)]
    )
    calls["vtable"] = (fn, site, targets["method2"])

    # A tail call through a pointer.
    tail_slot = bld.put_toc_slot(62, desc["target_tail"])
    fn = cursor
    cursor, site = bld.emit_call_through(
        fn, "tail_via_toc", [ld(9, 2, tail_slot - TOC_BASE)], tail=True
    )
    calls["tail"] = (fn, site, targets["target_tail"])

    # A virtual call on an object we know nothing about (r3 is an argument).
    unknown_fn = cursor
    cursor, unknown_site = bld.emit_call_through(
        unknown_fn, "call_virtual_unknown", [lwz(9, 3, 0), lwz(9, 9, 4)]
    )

    # lwzu: the load reads WORDS[0] and moves r11 onto it, so the next load
    # at 0(r11) reads WORDS[0] again, not the word in front of it.
    bld.put_data32(WORDS_VA, [0x11111111, 0x22222222])
    update_fn = cursor
    words = list(PROLOGUE) + load_addr(11, WORDS_VA - 4) + [lwzu(9, 11, 4)]
    update_second_load = update_fn + len(words) * 4
    words += [lwz(3, 11, 0)] + EPILOGUE
    bld.functions["update_form"] = update_fn
    cursor = bld.put_text(update_fn, words)

    main_fn = cursor
    cursor = bld.emit_caller(
        main_fn, "main",
        [switches[k]["start"] for k in ("abs", "rel", "unbounded", "bad")]
        + [calls[k][0] for k in ("toc", "stub", "vtable", "tail")]
        + [unknown_fn, update_fn],
    )

    bld.build_metadata()
    bld.build_nid_tables(
        [bld.add_opd(a) for a in import_stubs],
        [bld.add_opd(a) for a in export_impls],
    )
    entry_descriptor = bld.add_opd(main_fn)
    elf = S._assemble_elf(bld, entry_descriptor)
    return elf, {
        "switches": switches,
        "calls": calls,
        "targets": targets,
        "unknown_call": (unknown_fn, unknown_site),
        "update_fn": update_fn,
        "update_second_load": update_second_load,
        "words": WORDS_VA,
        "main": main_fn,
        "functions": dict(bld.functions),
        "import_stubs": import_stubs,
        "imports": S.IMPORT_NAMES,
    }


# ---------------------------------------------------------------------------
# Switch range-check edge cases (a separate image)
# ---------------------------------------------------------------------------
#
# Three switches, each with its own absolute table:
#
# * ``bge_first``: ``cmplwi cr7, r3, 3`` then ``bge cr7, default``, so indexes
#   0 to 2 and exactly 3 entries. Its table sits right against the table of
#   ``bgt_second``, whose entries are code addresses inside reach, so reading
#   one entry too many would add a fake fourth case.
# * ``bgt_second``: ``cmplwi cr7, r3, 2`` then ``bgt cr7, default``, 3 entries.
# * ``stale``: an unrelated ``cmplwi cr6, r4, 1`` / ``bgt cr6, default`` on r4,
#   then a switch on r3 with no range check of its own and 4 cases. The r4
#   check says nothing about r3, so the table is scanned to its end (a zero).

EDGE_TABLE_A = RODATA_VA + 0x6000
EDGE_TABLE_B = EDGE_TABLE_A + 3 * 4  # right after table A, no gap
EDGE_TABLE_C = RODATA_VA + 0x6100


def build_switch_edges() -> Tuple[bytes, Dict]:
    bld = Builder()
    cursor = TEXT_VA
    truth: Dict[str, Dict] = {}

    def switch(addr, name, n_cases, table_va, slot_index, check, pre_check=False):
        words: List[int] = list(PROLOGUE)
        pc = lambda: addr + len(words) * 4  # noqa: E731
        patch: List[Tuple[int, str]] = []
        if pre_check:
            words.append(cmplwi(6, 4, 1))
            patch.append((len(words), "bgt6"))
            words.append(0)
        if check == "bge":
            words.append(cmplwi(7, 3, n_cases))
            patch.append((len(words), "bge7"))
            words.append(0)
        elif check == "bgt":
            words.append(cmplwi(7, 3, n_cases - 1))
            patch.append((len(words), "bgt7"))
            words.append(0)
        elif check == "bgt_signed":
            words.append(cmpwi(7, 3, n_cases - 1))  # signed: a negative r3 passes
            patch.append((len(words), "bgt7"))
            words.append(0)
        slot = bld.put_toc_slot(slot_index, table_va)
        words += [ld(11, 2, slot - TOC_BASE), sldi(0, 3, 2), lwzx(0, 11, 0), mtctr(0)]
        bctr_addr = pc()
        words.append(BCTR)
        cases, ends = [], []
        for i in range(n_cases):
            cases.append(pc())
            words.append(li(3, 100 + i))
            ends.append(len(words))
            words.append(0)
        default_addr = pc()
        words.append(li(3, -1))
        end_addr = pc()
        words += EPILOGUE
        for idx in ends:
            words[idx] = b(addr + idx * 4, end_addr)
        for idx, kind in patch:
            at = addr + idx * 4
            words[idx] = bge(7, at, default_addr) if kind == "bge7" else (
                bgt(7, at, default_addr) if kind == "bgt7" else bgt(6, at, default_addr))
        bld.functions[name] = addr
        end = bld.put_text(addr, words)
        truth[name] = {"start": addr, "bctr": bctr_addr, "targets": cases,
                       "table": table_va, "end": end}
        return end

    # The shape a retail game's compiler emits: the table address comes out
    # of a TOC slot with lwz, rldic scales the index, the entry is a signed
    # offset that goes through extsw, and the table itself sits in .text right
    # after the bctr, with the cases after it.
    def snc_switch(addr, name, n_cases, slot_index):
        words: List[int] = list(PROLOGUE)
        pc = lambda: addr + len(words) * 4  # noqa: E731
        words.append(cmplwi(7, 24, n_cases - 1))
        check_at = len(words)
        words.append(0)  # bgt cr7, default
        table_va = addr + (len(words) + 7) * 4  # right after the bctr
        slot = bld.put_toc_slot(slot_index, table_va)
        # put_toc_slot writes 8 bytes, zero then the address: lwz reads the
        # address half, like a 32-bit TOC entry in a retail game.
        words += [lwz(11, 2, slot - TOC_BASE + 4), rldic(9, 24, 2, 30), lwzx(0, 9, 11),
                  extsw(0, 0), add(0, 0, 11), mtctr(0)]
        bctr_addr = pc()
        words.append(BCTR)
        assert pc() == table_va
        table_at = len(words)
        words += [0] * n_cases
        cases, ends = [], []
        for i in range(n_cases):
            cases.append(pc())
            words.append(li(3, 100 + i))
            ends.append(len(words))
            words.append(0)
        default_addr = pc()
        words.append(li(3, -1))
        end_addr = pc()
        words += EPILOGUE
        for idx in ends:
            words[idx] = b(addr + idx * 4, end_addr)
        words[check_at] = bgt(7, addr + check_at * 4, default_addr)
        for i, c in enumerate(cases):
            words[table_at + i] = _u32(c - table_va)
        bld.functions[name] = addr
        end = bld.put_text(addr, words)
        truth[name] = {"start": addr, "bctr": bctr_addr, "targets": cases,
                       "table": table_va, "end": end}
        return end

    cursor = switch(cursor, "bge_first", 3, EDGE_TABLE_A, 70, "bge")
    cursor = switch(cursor, "bgt_second", 3, EDGE_TABLE_B, 71, "bgt")
    cursor = switch(cursor, "stale", 4, EDGE_TABLE_C, 72, "none", pre_check=True)
    cursor = snc_switch(cursor, "snc_inline", 5, 73)
    cursor = switch(cursor, "signed_check", 4, EDGE_TABLE_C + 0x400, 84, "bgt_signed")
    bld.put_ro32(EDGE_TABLE_C + 0x400, truth["signed_check"]["targets"] + [0])

    # A leaf in the same shape, with the range check as a conditional return:
    # cmplwi cr6, r4, 7 then bgtlr cr6, so indexes 0 to 7 and 8 entries.
    def leaf_switch(addr, name, n_cases, slot_index):
        words: List[int] = [cmplwi(6, 4, n_cases - 1), 0x4D990020]  # bgtlr cr6
        pc = lambda: addr + len(words) * 4  # noqa: E731
        table_va = addr + (len(words) + 7) * 4
        slot = bld.put_toc_slot(slot_index, table_va)
        words += [lwz(8, 2, slot - TOC_BASE + 4), rldic(11, 4, 2, 30), lwzx(12, 11, 8),
                  extsw(7, 12), add(4, 7, 8), mtctr(4)]
        bctr_addr = pc()
        words.append(BCTR)
        assert pc() == table_va
        table_at = len(words)
        words += [0] * n_cases
        cases = []
        for i in range(n_cases):
            cases.append(pc())
            words += [li(3, 100 + i), BLR]
        for i, c in enumerate(cases):
            words[table_at + i] = _u32(c - table_va)
        bld.functions[name] = addr
        end = bld.put_text(addr, words)
        truth[name] = {"start": addr, "bctr": bctr_addr, "targets": cases,
                       "table": table_va, "end": end}
        return end

    cursor = leaf_switch(cursor, "leaf_bgtlr", 8, 74)

    # Range checks that jump TO the table code (ble cr7, L), so L is a merge
    # point. Absolute tables, each followed by a zero so a scan stops there.
    noreturn = cursor
    bld.functions["noreturn"] = noreturn
    cursor = bld.put_text(noreturn, [li(3, 0), BLR])

    def merge_switch(addr, name, n_cases, table_va, slot_index, variant):
        words: List[int] = list(PROLOGUE)
        pc = lambda: addr + len(words) * 4  # noqa: E731
        fix: List[Tuple[int, str]] = []  # (word index, what to branch to)
        if variant == "unchecked_way":
            # A way into L from before the range check: no bound holds there.
            words.append(cmplwi(6, 4, 0))
            fix.append((len(words), "beq_L")); words.append(0)
        words.append(cmplwi(7, 3, n_cases - 1))
        fix.append((len(words), "ble_L")); words.append(0)
        if variant == "assert":
            # out of range: call something that never returns, then fall into L
            words.append(bl(pc(), noreturn))
            words.append(0x60000000)  # nop
        elif variant in ("far", "loop_back", "loop_back_unknown"):
            words.append(li(3, -1))
            fix.append((len(words), "b_end")); words.append(0)
        else:  # unchecked_way
            fix.append((len(words), "b_default")); words.append(0)
        table_code = pc()
        slot = bld.put_toc_slot(slot_index, table_va)
        words += [ld(11, 2, slot - TOC_BASE), sldi(0, 3, 2), lwzx(0, 11, 0), mtctr(0)]
        bctr_addr = pc()
        words.append(BCTR)
        cases, ends = [], []
        for i in range(n_cases):
            cases.append(pc())
            if variant in ("loop_back", "loop_back_unknown") and i == 0:
                # case 0 starts over with a new index: a way back into L that
                # the walk only meets after it has merged facts at L. A known
                # constant (li) is in range; a value loaded from memory is not
                # known to be.
                words.append(li(3, 1) if variant == "loop_back" else lwz(3, 1, 0x70))
                fix.append((len(words), "b_L")); words.append(0)
                continue
            words.append(li(3, 100 + i))
            ends.append(len(words)); words.append(0)
        default_addr = pc()
        words.append(li(3, -1))
        end_addr = pc()
        words += EPILOGUE
        for idx in ends:
            words[idx] = b(addr + idx * 4, end_addr)
        for idx, what in fix:
            at = addr + idx * 4
            words[idx] = {
                "ble_L": lambda: ble(7, at, table_code),
                "beq_L": lambda: beq(6, at, table_code),
                "b_L": lambda: b(at, table_code),
                "b_end": lambda: b(at, end_addr),
                "b_default": lambda: b(at, default_addr),
            }[what]()
        bld.put_ro32(table_va, cases + [0])
        bld.functions[name] = addr
        end = bld.put_text(addr, words)
        truth[name] = {"start": addr, "bctr": bctr_addr, "targets": cases,
                       "table": table_va, "end": end, "merge": table_code}
        return end

    # Three more shapes seen in a retail game, each with a relative table
    # inline after the bctr, read through extsw like the compiler does.
    def retail_switch(addr, name, n_cases, slot_index, variant):
        words: List[int] = list(PROLOGUE)
        pc = lambda: addr + len(words) * 4  # noqa: E731
        fix: List[Tuple[int, str]] = []
        if variant == "masked":
            # the check is on r0 = r9 & 0xFF, the index on r9's low byte
            words += [addi(9, 3, -2), rlwinm(0, 9, 0, 24, 31), cmplwi(7, 0, n_cases - 1)]
            fix.append((len(words), "bgt_default")); words.append(0)
            index = [rlwinm(9, 9, 2, 22, 29)]
        elif variant == "copy_across_call":
            # r30 = r29's low half, made before a call that preserves both;
            # the check on r29 jumps to the table code, which comes after
            # dead code (a nop behind an always-taken branch)
            words += [clrldi(30, 29, 32)]
            words.append(bl(pc(), noreturn))
            words.append(cmplwi(7, 29, n_cases - 1))
            fix.append((len(words), "ble_L")); words.append(0)
            fix.append((len(words), "b_default")); words.append(0)
            words.append(0x60000000)  # nop, never run
            index = [sldi(9, 30, 2)]
        elif variant == "assert_case_masked":
            # r0 = r30 & 0xFF is checked; out of range calls an assert that
            # falls into the table code, and the last case jumps to that call
            words += [rlwinm(0, 30, 0, 24, 31), cmplwi(7, 0, n_cases - 1)]
            fix.append((len(words), "ble_L")); words.append(0)
            assert_call = pc()
            words.append(bl(pc(), noreturn))
            words.append(0x60000000)  # nop
            index = [rlwinm(9, 0, 2, 22, 29)]
        else:  # state_machine on r8
            words.append(mr(8, 3))
            words.append(cmplwi(6, 4, 0))
            fix.append((len(words), "bne_check")); words.append(0)
            words.append(li(8, 0))  # falls into the table code with r8 = 0
            index = [sldi(9, 8, 2)]
        table_code = pc()
        table_va = table_code + (len(index) + 6) * 4
        slot = bld.put_toc_slot(slot_index, table_va)
        words += [lwz(11, 2, slot - TOC_BASE + 4)] + index + [
            lwzx(0, 9, 11), extsw(0, 0), add(0, 0, 11), mtctr(0)]
        bctr_addr = pc()
        words.append(BCTR)
        assert pc() == table_va
        table_at = len(words)
        words += [0] * n_cases
        cases, ends = [], []
        for i in range(n_cases):
            if not (variant == "assert_case_masked" and i == n_cases - 1):
                cases.append(pc())
            if variant == "assert_case_masked" and i == n_cases - 1:
                cases.append(assert_call)
                break
            if variant == "state_machine" and i < 2:
                words.append(li(8, 2 - i))  # case 0 -> state 2, case 1 -> state 1
                fix.append((len(words), "b_L")); words.append(0)
                continue
            words.append(li(3, 100 + i))
            ends.append(len(words)); words.append(0)
        check_addr = None
        if variant == "state_machine":
            check_addr = pc()
            words.append(cmplwi(7, 8, n_cases - 1))
            fix.append((len(words), "ble_L")); words.append(0)
            fix.append((len(words), "b_default")); words.append(0)
        default_addr = pc()
        words.append(li(3, -1))
        end_addr = pc()
        words += EPILOGUE
        for idx in ends:
            words[idx] = b(addr + idx * 4, end_addr)
        for idx, what in fix:
            at = addr + idx * 4
            words[idx] = {
                "bgt_default": lambda: bgt(7, at, default_addr),
                "ble_L": lambda: ble(7, at, table_code),
                "b_L": lambda: b(at, table_code),
                "b_default": lambda: b(at, default_addr),
                "bne_check": lambda: bne(6, at, check_addr),
            }[what]()
        for i, c in enumerate(cases):
            words[table_at + i] = _u32(c - table_va)
        bld.functions[name] = addr
        end = bld.put_text(addr, words)
        truth[name] = {"start": addr, "bctr": bctr_addr, "targets": cases,
                       "table": table_va, "end": end, "merge": table_code}
        return end

    for k, variant in enumerate(("masked", "copy_across_call", "state_machine",
                                 "assert_case_masked")):
        cursor = retail_switch(cursor, "retail_" + variant, 5 + k, 85 + k, variant)

    for k, variant in enumerate(("assert", "far", "unchecked_way", "loop_back",
                                 "loop_back_unknown")):
        cursor = merge_switch(cursor, "merge_" + variant, 4 + k, EDGE_TABLE_C + 0x40 * (k + 1),
                              75 + k, variant)
    bld.put_ro32(EDGE_TABLE_A, truth["bge_first"]["targets"])
    bld.put_ro32(EDGE_TABLE_B, truth["bgt_second"]["targets"])
    bld.put_ro32(EDGE_TABLE_C, truth["stale"]["targets"] + [0])

    main_fn = cursor
    cursor = bld.emit_caller(main_fn, "main", [truth[k]["start"] for k in
                                                ("bge_first", "bgt_second", "stale",
                                                 "snc_inline", "leaf_bgtlr", "merge_assert",
                                                 "merge_far", "merge_unchecked_way",
                                                 "merge_loop_back",
                                                 "merge_loop_back_unknown", "retail_masked",
                                                 "retail_copy_across_call",
                                                 "retail_state_machine",
                                                 "retail_assert_case_masked",
                                                 "signed_check")])
    bld.build_metadata()
    bld.build_nid_tables([], [])
    # Every function gets a descriptor, as in a real program, so the .opd table
    # is found and each function is analyzed from its own start.
    for name in sorted(truth, key=lambda n: truth[n]["start"]):
        bld.add_opd(truth[name]["start"])
    entry_descriptor = bld.add_opd(main_fn)
    return S._assemble_elf(bld, entry_descriptor), {"switches": truth, "main": main_fn}
