"""Regressions found by running against a real retail PS3 executable.

Every test here exists because the toolkit was wrong on real data in a way the
synthetic image did not provoke. They are kept together so the lesson stays
visible: a clean synthetic suite proves the code does what you modelled, not that
you modelled the right thing.
"""

import struct

from cellscope import Options, analyze
from cellscope.analysis import ppc
from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import ElfFile
from cellscope.ps3.opd import find_opd_table, resolve_toc_base

import synthetic


# ---------------------------------------------------------------------------
# 1. The TOC save/restore idiom
# ---------------------------------------------------------------------------


def test_toc_survives_a_cross_module_call(program, truth):
    """`ld r2, N(r1)` after a call restores the TOC. It must not clear r2.

    Found on a real EBOOT: the compiler spills r2 before every call that may
    cross a module boundary and reloads it afterwards. Treating that reload as an
    ordinary load dropped r2, and with it every TOC-relative reference in the
    rest of the function, which on a real binary is most of them, since the
    first external call usually comes early.
    """
    fn = program.analyzer.functions[truth["toc_after_call"]]
    texts = {s for _, s in fn.string_refs}
    assert "post-call TOC anchor: %s" in texts, (
        "the TOC-relative string load after the call was not resolved"
    )


def test_toc_restore_measurably_increases_references(elf_bytes, truth):
    """Quantify it: disabling the fix must lose references, not gain them."""
    elf = ElfFile(elf_bytes)
    opd = find_opd_table(elf)
    toc, _, _ = resolve_toc_base(elf, opd)

    def run(with_fix):
        original = CodeAnalyzer._apply
        if not with_fix:
            def broken(self, ins, regs, fn):
                if ins.category == ppc.CAT_LOAD and ins.rt == 2 and ins.ra == 1:
                    regs.set(2, None)
                    return
                return original(self, ins, regs, fn)
            CodeAnalyzer._apply = broken
        try:
            an = CodeAnalyzer(elf.address_space, toc_base=toc)
            an.analyze_from_seeds([(e.code, "", "opd") for e in opd.entries])
            return an.stats()
        finally:
            CodeAnalyzer._apply = original

    without, with_ = run(False), run(True)
    assert with_["toc_refs"] > without["toc_refs"]
    assert with_["string_refs"] >= without["string_refs"]


def test_toc_restore_only_applies_to_the_stack_slot():
    """A load into r2 from anything other than r1 is not a TOC restore."""
    an = CodeAnalyzer.__new__(CodeAnalyzer)
    an.toc_base = 0x30800
    from cellscope.analysis.xrefs import RegisterFile

    regs = RegisterFile({2: 0x30800})
    CodeAnalyzer._apply(an, ppc.decode(synthetic.ld(2, 9, 0x10)), regs, _FakeFn())
    assert regs.get(2) is None, "only ld r2,N(r1) is the ABI restore"


class _FakeFn:
    start = 0
    data_refs = set()
    string_refs = []


# ---------------------------------------------------------------------------
# 2. Read-only data living inside the executable segment
# ---------------------------------------------------------------------------


def _tiny_elf_with_mixed_sections() -> bytes:
    """One r-x PT_LOAD holding an `AX` .text and an `A` .rodata."""
    text = b"\x4E\x80\x00\x20" * 16          # blr * 16
    rodata = b"a string that should be found\x00" + b"\x00" * 8
    body = text + rodata

    ehdr, phentsize, shentsize = 64, 56, 64
    phoff = ehdr
    body_off = 0x200
    shstr = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    shoff = body_off + len(body) + len(shstr)
    shstr_off = body_off + len(body)

    out = bytearray(shoff + 4 * shentsize)
    out[0:4] = b"\x7fELF"
    out[4], out[5], out[6] = 2, 2, 1
    struct.pack_into(">H", out, 16, 2)       # ET_EXEC
    struct.pack_into(">H", out, 18, 21)      # EM_PPC64
    struct.pack_into(">I", out, 20, 1)
    struct.pack_into(">Q", out, 24, 0x10000)
    struct.pack_into(">Q", out, 32, phoff)
    struct.pack_into(">Q", out, 40, shoff)
    struct.pack_into(">H", out, 52, ehdr)
    struct.pack_into(">H", out, 54, phentsize)
    struct.pack_into(">H", out, 56, 1)
    struct.pack_into(">H", out, 58, shentsize)
    struct.pack_into(">H", out, 60, 4)
    struct.pack_into(">H", out, 62, 3)

    struct.pack_into(">I", out, phoff + 0, 1)        # PT_LOAD
    struct.pack_into(">I", out, phoff + 4, 4 | 1)    # r-x
    struct.pack_into(">Q", out, phoff + 8, body_off)
    struct.pack_into(">Q", out, phoff + 16, 0x10000)
    struct.pack_into(">Q", out, phoff + 24, 0x10000)
    struct.pack_into(">Q", out, phoff + 32, len(body))
    struct.pack_into(">Q", out, phoff + 40, len(body))
    struct.pack_into(">Q", out, phoff + 48, 0x100)

    out[body_off:body_off + len(body)] = body
    out[shstr_off:shstr_off + len(shstr)] = shstr

    def shdr(i, name_off, sh_type, flags, addr, offset, size):
        base = shoff + i * shentsize
        struct.pack_into(">I", out, base + 0, name_off)
        struct.pack_into(">I", out, base + 4, sh_type)
        struct.pack_into(">Q", out, base + 8, flags)
        struct.pack_into(">Q", out, base + 16, addr)
        struct.pack_into(">Q", out, base + 24, offset)
        struct.pack_into(">Q", out, base + 32, size)

    shdr(0, 0, 0, 0, 0, 0, 0)
    shdr(1, 1, 1, 0x2 | 0x4, 0x10000, body_off, len(text))              # .text   AX
    shdr(2, 7, 1, 0x2, 0x10000 + len(text), body_off + len(text), len(rodata))  # .rodata A
    shdr(3, 15, 3, 0, 0, shstr_off, len(shstr))                         # .shstrtab
    return bytes(out)


def test_rodata_inside_an_executable_segment_is_treated_as_data():
    """Real PS3 executables put .rodata inside the r-x PT_LOAD.

    A segment-only view marks all of it executable, so every data-oriented scan
    skips it. On the real EBOOT that was the difference between finding one
    string and finding sixty-four.
    """
    elf = ElfFile(_tiny_elf_with_mixed_sections())
    space = elf.address_space
    rodata_addr = 0x10000 + 64

    assert space.is_executable(0x10000), ".text must stay executable"
    assert not space.is_executable(rodata_addr), ".rodata must not be executable"

    from cellscope.analysis.xrefs import extract_strings

    strings = extract_strings(space)
    assert rodata_addr in strings
    assert strings[rodata_addr] == "a string that should be found"


def test_section_refinement_is_a_no_op_without_sections(elf_bytes):
    """The synthetic image has no section table; nothing may change."""
    elf = ElfFile(elf_bytes)
    assert elf.sections == []
    names = [r.name for r in elf.address_space.regions]
    assert all(n.startswith("seg") for n in names)


# ---------------------------------------------------------------------------
# 3. The linear sweep starting on inter-function padding
# ---------------------------------------------------------------------------


def test_sweep_rejects_a_padding_nop_start(elf_bytes, truth):
    """`nop` padding before a real prologue is not a function start.

    `looks_like_prologue` scans a window, so starting one instruction early on
    the padding still sees the genuine prologue behind it. On the real binary
    that produced a duplicate, four-bytes-early function at most padded
    boundaries: 73 overlapping pairs out of 237 functions.
    """
    elf = ElfFile(elf_bytes)
    opd = find_opd_table(elf)
    toc, _, _ = resolve_toc_base(elf, opd)
    an = CodeAnalyzer(elf.address_space, toc_base=toc)

    real = truth["functions"]["FS_ReadFile"]
    head = ppc.decode_stream(elf.address_space.read(real, 32), real)
    assert an._sweep_start_is_sane(real, head)

    padding = [ppc.decode(ppc.NOP, real - 4)] + head[:-1]
    assert not an._sweep_start_is_sane(real - 4, padding)


def test_overlap_pruning_prefers_authoritative_discoveries(elf_bytes):
    elf = ElfFile(elf_bytes)
    opd = find_opd_table(elf)
    toc, _, _ = resolve_toc_base(elf, opd)
    an = CodeAnalyzer(elf.address_space, toc_base=toc)
    an.analyze_from_seeds([(e.code, "", "opd") for e in opd.entries])
    an.sweep_for_functions()

    # Force an overlap: a bogus sweep function starting inside a real one.
    real = next(f for f in an.functions.values() if f.source == "opd" and f.size > 16)
    an.analyze_function(real.start + 4, source="sweep")
    assert real.start + 4 in an.functions

    pruned = an.prune_overlaps()
    assert pruned >= 1
    assert real.start in an.functions, "the .opd discovery must survive"
    assert real.start + 4 not in an.functions, "the sweep duplicate must go"


def test_pipeline_reports_no_overlaps_on_the_synthetic_image(program):
    fns = sorted(program.analyzer.functions.values(), key=lambda f: f.start)
    overlaps = [(a.start, b.start) for a, b in zip(fns, fns[1:]) if b.start < a.end]
    assert not overlaps, f"overlapping functions: {[(hex(a), hex(b)) for a, b in overlaps]}"


def test_conditional_return_does_not_end_the_function():
    """bgtlr returns only when the condition holds. The code after it is still
    part of the function: only an always-taken blr or bctr ends one."""
    import synthetic as S
    from cellscope.analysis.xrefs import CodeAnalyzer
    from cellscope.elf.elffile import ElfFile

    bld = S.Builder()
    leaf = S.TEXT_VA
    words = [0x2B040007,  # cmplwi cr6, r4, 7
             0x4D990020,  # bgtlr cr6 (word for word from a retail game)
             S.li(3, 1), S.BLR]
    bld.functions["leaf"] = leaf
    main = bld.put_text(leaf, words)
    bld.emit_caller(main, "main", [leaf])
    bld.build_metadata()
    bld.build_nid_tables([], [])
    elf = S._assemble_elf(bld, bld.add_opd(main))
    an = CodeAnalyzer(ElfFile(elf).address_space)
    fn = an.analyze_function(leaf)
    assert fn.end == leaf + 4 * len(words)


def test_branch_to_another_functions_entry_is_a_tail_call():
    """b to the start of a function with its own descriptor is a tail call.
    Following it as an internal branch would swallow that function."""
    import synthetic as S
    from cellscope.analysis.xrefs import CodeAnalyzer
    from cellscope.elf.elffile import ElfFile

    bld = S.Builder()
    a = S.TEXT_VA
    b_fn = a + 8
    bld.functions["a"] = a
    bld.functions["b"] = b_fn
    end = bld.put_text(a, [S.li(3, 1), S.b(a + 4, b_fn), S.li(3, 2), S.BLR])
    bld.emit_caller(end, "main", [a])
    bld.build_metadata()
    bld.build_nid_tables([], [])
    elf = S._assemble_elf(bld, bld.add_opd(end))
    entries = {a: S.TOC_BASE, b_fn: S.TOC_BASE}
    an = CodeAnalyzer(ElfFile(elf).address_space, toc_base=S.TOC_BASE, toc_of=entries.get)
    fn = an.analyze_function(a)
    assert fn.end == b_fn, "a ends at its own b, not at the end of b"
    assert b_fn in fn.calls


def test_function_ends_where_the_next_one_starts():
    """A function whose last act is a call that never returns (an assert) has
    no return in front of its neighbour. The walk has to stop at the
    neighbour's own entry, not run on into it."""
    import synthetic as S
    from cellscope.analysis.xrefs import CodeAnalyzer
    from cellscope.elf.elffile import ElfFile

    bld = S.Builder()
    noreturn = S.TEXT_VA
    host = noreturn + 8
    neighbour = host + 12
    end = bld.put_text(noreturn, [S.li(3, 0), S.BLR])
    end = bld.put_text(host, [S.li(3, 1), S.bl(host + 4, noreturn), 0x60000000])  # nop
    assert end == neighbour
    end = bld.put_text(neighbour, [S.li(3, 2), S.BLR])
    bld.emit_caller(end, "main", [host])
    bld.build_metadata()
    bld.build_nid_tables([], [])
    elf = S._assemble_elf(bld, bld.add_opd(end))
    entries = {noreturn: S.TOC_BASE, host: S.TOC_BASE, neighbour: S.TOC_BASE}
    an = CodeAnalyzer(ElfFile(elf).address_space, toc_base=S.TOC_BASE, toc_of=entries.get)
    fn = an.analyze_function(host)
    assert fn.end == neighbour, "ends at its neighbour's entry"
    assert neighbour not in fn.calls

