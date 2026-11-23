"""Switch tables, calls through function pointers, and update-form loads."""

import synthetic_v06
from cellscope.analysis import ppc
from cellscope.analysis.xrefs import REF_DATA, REF_ICALL, REF_SWITCH

# Fixtures (conftest.py): v06_image is (bytes, truth), v06_program the analysis.


def _fn(pm, addr):
    fn = pm.analyzer.functions.get(addr)
    assert fn is not None, "no function at 0x%08X" % addr
    return fn


# ---------------------------------------------------------------- decoder


def test_indexed_loads_decode():
    for word, name, width in (
        (synthetic_v06.lwzx(0, 11, 0), "lwzx", 4),
        (synthetic_v06.lwax(0, 9, 10), "lwax", 4),
    ):
        ins = ppc.decode(word)
        assert (ins.mnemonic, ins.category, ins.width) == (name, ppc.CAT_LOAD_INDEXED, width)


def test_add_family_keeps_its_own_names():
    assert ppc.decode(synthetic_v06.add(0, 0, 9)).mnemonic == "add"
    addc = (31 << 26) | (3 << 21) | (4 << 16) | (5 << 11) | (10 << 1)
    assert ppc.decode(addc).mnemonic == "addc"


# ---------------------------------------------------------------- switches


def test_switch_recovered(v06_program, v06_image):
    pm, built = v06_program, v06_image
    for kind, relative, bounded in (
        ("abs", False, True),
        ("rel", True, True),
        ("unbounded", False, False),
    ):
        truth = built[1]["switches"][kind]
        fn = _fn(pm, truth["start"])
        assert len(fn.switches) == 1, kind
        sw = fn.switches[0]
        assert sw.addr == truth["bctr"], kind
        assert sw.table == truth["table"], kind
        assert sw.targets == truth["targets"], kind + ": one entry per index, in order"
        assert (sw.relative, sw.bounded) == (relative, bounded), kind
        refs = {r.to for r in pm.analyzer.refs if r.kind == REF_SWITCH and r.frm == sw.addr}
        assert refs == set(truth["targets"]), kind


def test_switch_shared_case_listed_once(v06_program, v06_image):
    pm, built = v06_program, v06_image
    truth = built[1]["switches"]["abs"]
    sw = _fn(pm, truth["start"]).switches[0]
    assert len(sw.targets) == 5 and len(sw.cases) == 4


def test_switch_keeps_the_whole_function(v06_program, v06_image):
    pm, built = v06_program, v06_image
    """The function must run past the bctr to its real end, cases included."""
    for kind in ("abs", "rel", "unbounded"):
        truth = built[1]["switches"][kind]
        assert _fn(pm, truth["start"]).end == truth["end"]


def test_unbounded_switch_without_cases_after_it_would_be_cut(v06_image):
    built = v06_image
    """The unbounded switch has no default branch past the bctr, so before
    v0.6 the walker stopped there. This pins the cut so the test above means
    something."""
    from cellscope.elf.elffile import ElfFile
    from cellscope.analysis.xrefs import CodeAnalyzer

    truth = built[1]["switches"]["unbounded"]
    elf = ElfFile(built[0])
    an = CodeAnalyzer(elf.address_space, toc_base=synthetic_v06.TOC_BASE)
    an._recover_switch = lambda *a, **k: None  # what v0.5 did
    fn = an.analyze_function(truth["start"])
    assert fn.end == truth["bctr"] + 4


def test_bad_table_is_rejected(v06_program, v06_image):
    pm, built = v06_program, v06_image
    truth = built[1]["switches"]["bad"]
    fn = _fn(pm, truth["start"])
    assert fn.switches == []
    assert not [r for r in pm.analyzer.refs if r.kind == REF_SWITCH and r.frm == truth["bctr"]]


# ---------------------------------------------------------------- function pointers


def test_call_through_pointer_resolved(v06_program, v06_image):
    pm = v06_program
    for kind in ("toc", "stub", "vtable", "tail"):
        fn_addr, site, target = v06_image[1]["calls"][kind]
        fn = _fn(pm, fn_addr)
        assert fn.indirect_calls == {site: target}, kind
        assert target in fn.calls, kind
        assert fn_addr in _fn(pm, target).callers, kind
        assert any(r.kind == REF_ICALL and r.frm == site and r.to == target
                   for r in pm.analyzer.refs), kind


def test_unknown_object_stays_unresolved(v06_program, v06_image):
    pm, built = v06_program, v06_image
    fn_addr, _ = built[1]["unknown_call"]
    fn = _fn(pm, fn_addr)
    assert fn.indirect_calls == {}


def test_toc_still_restored_after_pointer_call(v06_program, v06_image):
    pm, built = v06_program, v06_image
    """lwz r2, 4(r9) loads the callee's TOC; ld r2, 40(r1) puts ours back."""
    fn_addr, _, _ = built[1]["calls"]["toc"]
    # A later TOC-relative load in the same function would need r2. The
    # epilogue has none, so check the analyzer's own state machine instead:
    from cellscope.analysis.xrefs import CodeAnalyzer, RegisterFile

    an = pm.analyzer
    regs = RegisterFile({2: synthetic_v06.TOC_BASE})
    fn = _fn(pm, fn_addr)
    CodeAnalyzer._apply(an, ppc.decode(synthetic_v06.lwz(2, 9, 4)), regs, fn)
    CodeAnalyzer._apply(an, ppc.decode(synthetic_v06.ld(2, 1, 40)), regs, fn)
    assert regs.get(2) == synthetic_v06.TOC_BASE


# ---------------------------------------------------------------- update forms


def test_update_form_moves_the_base(v06_program, v06_image):
    pm, built = v06_program, v06_image
    t = built[1]
    refs = [r for r in pm.analyzer.refs
            if r.frm == t["update_second_load"] and r.kind == REF_DATA]
    assert [r.to for r in refs] == [t["words"]]


# ---------------------------------------------------------------- report


def test_report_counts(v06_program):
    pm = v06_program
    text = pm.report()
    assert "switch tables" in text and "pointer calls" in text
    st = pm.analyzer.stats()
    bounded = sum(1 for f in pm.analyzer.functions.values() for sw in f.switches if sw.bounded)
    assert st["switches_bounded"] == bounded
    assert "(%d with an exact count)" % bounded in text


# ---------------------------------------------------------------- range checks


def _edges():
    from cellscope.pipeline import Options, analyze

    data, truth = synthetic_v06.build_switch_edges()
    return analyze(data, Options()), truth["switches"]


def test_bge_range_check_reads_exactly_its_entries():
    """bge means index < N: N entries. The table right after it belongs to
    another switch and its first entry is a real code address in reach, so
    one entry too many would show up as a fake case."""
    pm, truth = _edges()
    for name in ("bge_first", "bgt_second"):
        t = truth[name]
        fn = _fn(pm, t["start"])
        assert len(fn.switches) == 1, name
        sw = fn.switches[0]
        assert sw.targets == t["targets"], name
        assert sw.bounded, name


def test_unrelated_compare_is_not_the_switch_bound():
    """A range check on r4 says nothing about a switch on r3."""
    pm, truth = _edges()
    t = truth["stale"]
    fn = _fn(pm, t["start"])
    assert len(fn.switches) == 1
    sw = fn.switches[0]
    assert sw.targets == t["targets"], "all 4 cases, not cut to the r4 check's 2"
    assert not sw.bounded
    assert fn.end == t["end"]


def test_range_check_needs_its_branch():
    """Each branch form gives the in-range side its count and marks the other
    side out of range (dead). A branch on another CR field limits nothing."""
    from cellscope.analysis.xrefs import CodeAnalyzer, _FlowState

    def bc(bo, crf, bit):  # bc BO, 4*crf+bit, +0x40
        return (16 << 26) | (bo << 21) | ((4 * crf + bit) << 16) | 0x40

    cases = (
        # form, BO, bit, count, in range on the taken side?
        ("bgt", 12, 1, 7, False),
        ("bge", 4, 0, 6, False),
        ("ble", 4, 1, 7, True),
        ("blt", 12, 0, 6, True),
    )
    for form, bo, bit, count, taken_in_range in cases:
        st = _FlowState()
        st.cmp[7] = (3, 6)
        CodeAnalyzer._range_check(ppc.decode(bc(bo, 7, bit)), st)
        taken_idx, taken_dead = st.taken[:2]
        r3 = (3, 0xFFFFFFFF)  # a fact about r3's low 32 bits
        if taken_in_range:
            assert taken_idx[r3][0] == count and r3 not in taken_dead, form
            assert r3 not in st.idx and r3 in st.dead, form + ": falls through out of range"
        else:
            assert r3 not in taken_idx and r3 in taken_dead, form
            assert st.idx[r3][0] == count and r3 not in st.dead, form + ": falls through in range"
    st = _FlowState()
    st.cmp[7] = (3, 6)
    CodeAnalyzer._range_check(ppc.decode(synthetic_v06.bgt(6, 0, 0x40)), st)
    assert st.idx == {} and st.taken is None, "a branch on another CR field"


def test_extsw_decodes_with_its_real_registers():
    """Checked against words from a retail binary."""
    ins = ppc.decode(0x7C0007B4)
    assert (ins.mnemonic, ins.rt, ins.ra) == ("extsw", 0, 0)
    ins = ppc.decode(synthetic_v06.extsw(3, 9))
    assert (ins.mnemonic, ins.rt, ins.ra) == ("extsw", 3, 9), "rt is the destination (RA field)"
    assert synthetic_v06.extsw(0, 0) == 0x7C0007B4
    assert synthetic_v06.rldic(9, 24, 2, 30) == 0x7B091788


def test_retail_switch_shape_recovered():
    """lwz table from the TOC, rldic, lwzx, extsw, add, mtctr, bctr, with the
    table inline in .text after the bctr. Before v0.6.0 shipped, this shape
    was missed in a real game because extsw was not decoded."""
    pm, truth = _edges()
    t = truth["snc_inline"]
    fn = _fn(pm, t["start"])
    assert len(fn.switches) == 1
    sw = fn.switches[0]
    assert (sw.addr, sw.table) == (t["bctr"], t["table"])
    assert sw.targets == t["targets"]
    assert sw.relative and sw.bounded
    assert fn.end == t["end"]


def test_conditional_return_is_a_range_check():
    """cmplwi cr6, r4, 7 then bgtlr cr6: the switch after it has 8 entries."""
    pm, truth = _edges()
    t = truth["leaf_bgtlr"]
    fn = _fn(pm, t["start"])
    assert len(fn.switches) == 1
    sw = fn.switches[0]
    assert sw.targets == t["targets"]
    assert sw.relative and sw.bounded
    assert fn.end == t["end"]


def test_range_check_that_jumps_to_the_table_gives_an_exact_count():
    """cmplwi cr7, r3, N then ble cr7, table_code. The out-of-range side either
    branches away or calls something that never returns and falls into the
    table code: that way in is not real, so the count still holds."""
    pm, truth = _edges()
    for name in ("merge_assert", "merge_far"):
        t = truth[name]
        fn = _fn(pm, t["start"])
        assert len(fn.switches) == 1, name
        sw = fn.switches[0]
        assert sw.targets == t["targets"], name
        assert sw.bounded, name + ": exact count, not a scan"
        assert {at for at, _ in sw.merges} == {t["merge"]}, name


def test_a_way_in_without_a_range_check_means_no_bound():
    """A second branch into the table code from before the range check: no
    count holds on that way in, so the table is read with the scan."""
    pm, truth = _edges()
    t = truth["merge_unchecked_way"]
    sw = _fn(pm, t["start"]).switches[0]
    assert sw.targets == t["targets"]
    assert not sw.bounded


def test_a_later_branch_back_into_the_table_code_is_caught():
    """A case that jumps back into the table code is only met after the walk
    merged facts there. The walk goes round again with that way in. With a
    known constant index (li r3, 1) the count still holds; with an index
    loaded from memory nothing does, and the table is read with the scan."""
    pm, truth = _edges()
    t = truth["merge_loop_back"]
    fn = _fn(pm, t["start"])
    assert len(fn.switches) == 1
    sw = fn.switches[0]
    assert sw.targets == t["targets"]
    assert sw.bounded and t["merge"] in {at for at, _ in sw.merges}
    assert fn.end == t["end"]

    t = truth["merge_loop_back_unknown"]
    fn = _fn(pm, t["start"])
    assert len(fn.switches) == 1
    sw = fn.switches[0]
    assert sw.targets == t["targets"]
    assert not sw.bounded and not sw.merges
    assert fn.end == t["end"]


def test_encoders_match_retail_words():
    assert synthetic_v06.rlwinm(9, 9, 2, 22, 29) == 0x552915BA
    assert synthetic_v06.clrldi(30, 3, 32) == 0x787E0020


def test_check_on_a_masked_copy_bounds_the_original():
    """rlwinm r0, r9, 0, 24, 31 then cmplwi cr7, r0, N: the index built from
    r9's low byte (rlwinm r9, r9, 2, 22, 29) is in range too."""
    pm, truth = _edges()
    t = truth["retail_masked"]
    sw = _fn(pm, t["start"]).switches[0]
    assert sw.targets == t["targets"] and sw.bounded


def test_copy_kept_across_a_call_and_dead_code_before_the_table():
    """clrldi r30, r29, 32 before a call: r29 and r30 are preserved, so the
    check on r29 still bounds an index built from r30. The nop between the
    always-taken branch and the table code never runs, so it is no way in."""
    pm, truth = _edges()
    t = truth["retail_copy_across_call"]
    fn = _fn(pm, t["start"])
    sw = fn.switches[0]
    assert sw.targets == t["targets"] and sw.bounded
    assert t["merge"] in {at for at, _ in sw.merges}


def test_state_machine_is_bounded_by_every_way_back_in():
    """The table code is reached with r8 = 0 (falling in), r8 = 2 and r8 = 1
    (two cases jumping back) and r8 checked (a later branch back). The walk
    only meets the last three afterwards, so it goes round again with them."""
    pm, truth = _edges()
    t = truth["retail_state_machine"]
    fn = _fn(pm, t["start"])
    sw = fn.switches[0]
    assert sw.targets == t["targets"]
    assert sw.bounded and t["merge"] in {at for at, _ in sw.merges}
    assert fn.end == t["end"]


def test_signed_compare_is_no_range_check():
    """cmpwi r3, N then bgt lets a negative r3 through, which would read in
    front of the table. Only unsigned compares bound a switch."""
    pm, truth = _edges()
    t = truth["signed_check"]
    sw = _fn(pm, t["start"]).switches[0]
    assert sw.targets == t["targets"]
    assert not sw.bounded


def test_case_into_the_assert_path_keeps_the_bound():
    """One of the switch's own cases jumps to the assert call that falls into
    the table code. Through that call the index register is clobbered, so it
    is no way in, and only the fact the switch used is checked."""
    pm, truth = _edges()
    t = truth["retail_assert_case_masked"]
    sw = _fn(pm, t["start"]).switches[0]
    assert sw.targets == t["targets"]
    assert sw.bounded

