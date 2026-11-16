"""Patch-site safety assessment.

These tests build tiny hand-assembled code images rather than using the
synthetic ELF, because the property under test is about *individual
instructions* at a patch site and the clearest way to state ground truth is to
write the four instructions out by hand.

The stakes: an unsafe verdict that should have been safe costs you a hook site;
a safe verdict that should have been unsafe costs you a crash in unrelated code
hours later, with no evidence pointing back at the hook. The bias throughout is
toward reporting the hazard.
"""

import struct

from cellscope.analysis import ppc
from cellscope.analysis.hooks import CARE, SAFE, UNSAFE, assess_many, assess_patch_site
from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import AddressSpace, Region

import synthetic as S

BASE = 0x00100000
PF_X = 1
PF_R = 4


def _image(words_at, base=BASE, size=0x1000):
    """Assemble ``{addr: [word, ...]}`` into a one-region executable image."""
    buf = bytearray(size)
    for addr, words in words_at.items():
        off = addr - base
        for i, w in enumerate(words):
            struct.pack_into(">I", buf, off + 4 * i, w & 0xFFFFFFFF)
    space = AddressSpace(
        bytes(buf),
        [Region(vaddr=base, memsz=size, offset=0, filesz=size, flags=PF_X | PF_R, name=".text")],
    )
    return space


def _analyzed(space, seeds):
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(a, n, "test") for a, n in seeds])
    return an


def _prologue():
    """The shape every one of the real retail hook targets starts with."""
    return [S.stdu(1, 1, -0x80), S.mflr(0), S.std(0, 1, 0x90), S.std(31, 1, 0x70)]


# ---------------------------------------------------------------------------
# The check that matters most: a branch into the middle of the patch
# ---------------------------------------------------------------------------


def test_a_branch_into_the_patch_interior_is_unsafe():
    """Something jumping to site+8 would land inside a 4-word jump sequence.

    This is the failure nobody catches by eye. The patch itself looks fine, the
    hook works when called through the front door, and then a loop somewhere
    else in the function branches back to what used to be an instruction and is
    now the second half of an ``ori``.
    """
    site = BASE + 0x40
    caller = BASE + 0x200
    space = _image({
        site: _prologue() + [S.BLR],
        caller: [S.b(caller, site + 8), S.BLR],
    })
    an = _analyzed(space, [(site, "victim"), (caller, "jumper")])

    a = assess_patch_site(space, an, site, width=4)
    assert a.verdict == UNSAFE
    assert site + 8 in a.inbound
    assert caller in a.inbound[site + 8]
    assert any("mid-sequence" in r for r in a.reasons)


def test_max_safe_width_backs_off_to_just_below_the_branch_target():
    """A branch to site+8 still permits a 2-instruction patch."""
    site = BASE + 0x40
    caller = BASE + 0x200
    space = _image({
        site: _prologue() + [S.BLR],
        caller: [S.b(caller, site + 8), S.BLR],
    })
    an = _analyzed(space, [(site, "victim"), (caller, "jumper")])

    assert assess_patch_site(space, an, site, width=4).max_safe_width == 2
    assert assess_patch_site(space, an, site, width=2).verdict == SAFE


def test_a_branch_to_the_site_itself_is_not_a_hazard():
    """Calls to the function entry are the whole point. They must not trip it.

    Off-by-one here would mark every hookable function unsafe, since every
    function worth hooking is called from somewhere.
    """
    site = BASE + 0x40
    caller = BASE + 0x200
    space = _image({
        site: _prologue() + [S.BLR],
        caller: [S.b(caller, site), S.BLR],
    })
    an = _analyzed(space, [(site, "victim"), (caller, "caller")])

    a = assess_patch_site(space, an, site, width=4)
    assert a.inbound == {}
    assert a.verdict == SAFE


# ---------------------------------------------------------------------------
# Position independence of the stolen instructions
# ---------------------------------------------------------------------------


def test_a_real_retail_prologue_shape_is_position_independent():
    """stdu/mflr/std/std: every hooked function on a real retail executable opened like this."""
    site = BASE + 0x40
    space = _image({site: _prologue() + [S.BLR]})
    an = _analyzed(space, [(site, "victim")])

    a = assess_patch_site(space, an, site, width=4)
    assert a.verdict == SAFE
    assert all(s.position_independent for s in a.stolen)
    assert [s.mnemonic for s in a.stolen] == ["stdu", "mflr", "std", "std"]


def test_a_stolen_relative_branch_needs_care_not_refusal():
    """A ``b``/``bl`` inside the patch is rewritable, so: needs-care.

    Reporting this as unsafe would be wrong. The trampoline can recompute the
    displacement. Reporting it as safe would be worse: copied verbatim it jumps
    to a wrong address that is still inside the text segment, so it does not
    even fault cleanly.
    """
    site = BASE + 0x40
    space = _image({site: [S.stdu(1, 1, -0x80), S.mflr(0), S.b(site + 8, BASE + 0x300), S.BLR],
                    BASE + 0x300: [S.BLR]})
    an = _analyzed(space, [(site, "victim")])

    a = assess_patch_site(space, an, site, width=4)
    assert a.verdict == CARE
    branch = a.stolen[2]
    assert not branch.position_independent and branch.relocatable
    assert any("rewritten for the trampoline" in r for r in a.reasons)


def test_a_toc_relative_load_is_position_independent():
    """``ld rN, off(r2)`` keeps working from a trampoline: r2 is unchanged."""
    site = BASE + 0x40
    space = _image({site: [S.stdu(1, 1, -0x80), S.ld(9, 2, 0x100), S.mflr(0), S.BLR]})
    an = _analyzed(space, [(site, "victim")])

    a = assess_patch_site(space, an, site, width=4)
    assert a.verdict == SAFE
    assert "TOC-relative" in a.stolen[1].note


# ---------------------------------------------------------------------------
# Scratch-register liveness for the lis/ori/mtctr/bctr return jump
# ---------------------------------------------------------------------------


def test_a_stolen_write_to_r12_is_flagged():
    """The long-jump sequence clobbers r12; the function may have set it first."""
    site = BASE + 0x40
    space = _image({site: [S.stdu(1, 1, -0x80), S.lis(12, 0x0012), S.mflr(0), S.BLR]})
    an = _analyzed(space, [(site, "victim")])

    a = assess_patch_site(space, an, site, width=4)
    assert a.verdict == CARE
    assert any("writes r12" in r for r in a.reasons)
    assert any("different scratch" in r for r in a.reasons)


def test_a_clean_prologue_records_that_r12_and_ctr_are_untouched():
    site = BASE + 0x40
    space = _image({site: _prologue() + [S.BLR]})
    an = _analyzed(space, [(site, "victim")])

    a = assess_patch_site(space, an, site, width=4)
    assert any("r12" in n for n in a.notes)
    assert not any("writes r12" in r for r in a.reasons)


# ---------------------------------------------------------------------------
# Degenerate inputs
# ---------------------------------------------------------------------------


def test_an_unmapped_site_is_unsafe_rather_than_an_exception():
    """A wrong address from a signature scan must not take the tool down."""
    space = _image({BASE + 0x40: _prologue()})
    an = _analyzed(space, [(BASE + 0x40, "victim")])

    a = assess_patch_site(space, an, 0x7F000000, width=4)
    assert a.verdict == UNSAFE
    assert any("cannot read" in r for r in a.reasons)


def test_assess_many_keys_by_name():
    site = BASE + 0x40
    other = BASE + 0x80
    space = _image({site: _prologue(), other: _prologue()})
    an = _analyzed(space, [(site, "a"), (other, "b")])

    got = assess_many(space, an, [("A", site), ("B", other)], width=4)
    assert set(got) == {"A", "B"}
    assert got["A"].addr == site


def test_to_dict_is_json_shaped():
    import json

    site = BASE + 0x40
    space = _image({site: _prologue()})
    an = _analyzed(space, [(site, "victim")])
    d = assess_patch_site(space, an, site, width=4).to_dict()
    json.dumps(d)  # must not raise
    assert d["addr"] == f"0x{site:08X}"
    assert d["max_safe_width"] == 4
