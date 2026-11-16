from cellscope.analysis import ppc
from cellscope.analysis.sigs import classify_instructions

import synthetic as syn


def d(word, addr=0x1000):
    return ppc.decode(word, addr)


def test_decode_blr_and_friends():
    assert d(ppc.BLR).is_return
    assert d(ppc.BLR).mnemonic == "blr"
    assert d(ppc.BCTRL).link
    assert d(ppc.SC).category == ppc.CAT_SYSCALL
    assert d(ppc.NOP).category == ppc.CAT_NOP


def test_decode_mflr_mtlr():
    assert d(ppc.MFLR_R0).mnemonic == "mflr"
    assert d(ppc.MTLR_R0).mnemonic == "mtlr"


def test_decode_branch_targets():
    word = syn.bl(0x1000, 0x1040)
    ins = d(word, 0x1000)
    assert ins.mnemonic == "bl" and ins.link and ins.target == 0x1040

    back = syn.b(0x2000, 0x1F00)
    ins = d(back, 0x2000)
    assert ins.target == 0x1F00 and not ins.link


def test_decode_immediates():
    ins = d(syn.lis(3, 0x0002))
    assert ins.mnemonic == "lis" and ins.rt == 3 and ins.imm == 2

    ins = d(syn.li(11, 801))
    assert ins.mnemonic == "li" and ins.rt == 11 and ins.imm == 801

    ins = d(syn.addi(1, 1, -0x80))
    assert ins.mnemonic == "addi" and ins.imm == -0x80

    # ori uses the S/A field order; the decoder must normalize it.
    ins = d(syn.ori(9, 9, 0x1234))
    assert ins.mnemonic == "ori" and ins.rt == 9 and ins.imm == 0x1234


def test_decode_ds_form_loads_and_stores():
    ins = d(syn.ld(3, 2, -0x7FF8))
    assert ins.mnemonic == "ld" and ins.ra == 2 and ins.imm == -0x7FF8 and ins.width == 8

    ins = d(syn.stdu(1, 1, -0x90))
    assert ins.mnemonic == "stdu" and ins.imm == -0x90

    ins = d(syn.std(0, 1, 16))
    assert ins.mnemonic == "std" and ins.imm == 16


def test_load_addr_roundtrip():
    for target in (0x00020000, 0x0002FFFF, 0x00028000, 0x0001FFFF):
        words = syn.load_addr(3, target)
        hi = ppc.decode(words[0])
        lo = ppc.decode(words[1])
        value = ((hi.imm << 16) + lo.imm) & 0xFFFFFFFF
        assert value == target, f"0x{value:08X} != 0x{target:08X}"


def test_prologue_recognition():
    good = ppc.decode_stream(
        b"".join(
            w.to_bytes(4, "big")
            for w in [syn.mflr(0), syn.std(0, 1, 16), syn.stdu(1, 1, -0x80), ppc.BLR]
        )
    )
    assert ppc.looks_like_prologue(good)

    junk = ppc.decode_stream(b"\x00" * 32)
    assert not ppc.looks_like_prologue(junk)


def test_signature_masking_policy():
    """Stack arithmetic stays fixed; address building gets wildcarded."""
    words = [
        syn.mflr(0),            # keep
        syn.stdu(1, 1, -0x80),  # keep: frame size is identity, not placement
        syn.lis(3, 0x0002),     # wildcard: address high half
        syn.addi(3, 3, 0x10),   # wildcard: address low half
        syn.ld(4, 2, -0x7FF8),  # wildcard: TOC displacement
        syn.bl(0x1010, 0x2000), # wildcard: branch displacement
        ppc.BLR,                # keep: no embedded address
    ]
    insns = ppc.decode_stream(b"".join(w.to_bytes(4, "big") for w in words), 0x1000)
    keep = classify_instructions(insns)
    assert keep == [True, True, False, False, False, False, True]
