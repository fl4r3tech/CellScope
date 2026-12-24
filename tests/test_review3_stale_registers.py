"""What registers hold does not carry over a jump (found by check_references.py, R3-5).

The code walk reads a function from top to bottom. Behind a `b` or a return it
went on with what the registers held there, until a place it knew as a target.
The body of a loop whose test comes last is no such place: only code further down
jumps to it. 22 references of two programs pointed at the wrong address.
"""

import struct

import synthetic as S
from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import AddressSpace, Region

F, DATA = 0x00100000, 0x00200000


def _refs(words):
    """{index of the instruction: addresses it refers to}"""
    code = b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in words).ljust(0x400, b"\0")
    data = b"".join(struct.pack(">I", DATA + 0x100 + 4 * i) for i in range(64))
    space = AddressSpace(code + data, [
        Region(vaddr=F, memsz=len(code), offset=0, filesz=len(code), flags=5, name=".text"),
        Region(vaddr=DATA, memsz=0x1000, offset=len(code), filesz=len(data), flags=6, name=".data")])
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(F, "", "test")])
    out = {}
    for r in an.refs:
        if r.kind not in ("branch", "call", "switch"):
            out.setdefault((r.frm - F) // 4, set()).add(r.to)
    return out


def _loop(before, body, test):
    """before; b test; body; test; bne body; blr"""
    words = list(before)
    jump = len(words)
    words += [0] + list(body)
    words[jump] = S.b(F + 4 * jump, F + 4 * len(words))
    words += list(test) + [S.cmpwi(5, 0)]
    words += [S.bne(F + 4 * len(words), F + 4 * (jump + 1)), S.BLR]
    return words, jump + 1


BASE = S.load_addr(9, DATA)


def test_a_register_the_test_writes_is_not_known_in_the_body():
    # r4 is another pointer each time the test has run.
    words, body = _loop(BASE + [S.lwz(4, 9, 0)], [S.lwz(6, 4, 0)], [S.lwz(4, 9, 8), S.lwz(5, 4, 0)])
    assert DATA + 0x100 not in _refs(words).get(body, ())


def test_a_register_only_a_call_changes_is_not_known_in_the_body():
    words, body = _loop(BASE, [S.lwz(6, 9, 0)], [S.bl(F + 0x20, F + 0x200), S.mr(5, 3)])
    assert body not in _refs(words)


def test_a_register_that_keeps_its_value_is_still_known():
    words, body = _loop(BASE, [S.lwz(6, 9, 4)], [S.lwz(5, 7, 0)])
    assert DATA + 4 in _refs(words)[body]
    # Padding in front of the body changes nothing.
    words, body = _loop(BASE, [S.NOP, S.lwz(6, 9, 4)], [S.lwz(5, 7, 0)])
    words[-2] = S.bne(F + 4 * (len(words) - 2), F + 4 * (body + 1))
    assert DATA + 4 in _refs(words)[body + 1]


def test_a_pointer_the_body_moves_has_its_first_value():
    # lwz r6, 4(r9); addi r9, r9, 0x10: the first element is a real one.
    words, body = _loop(BASE, [S.lwz(6, 9, 4), S.addi(9, 9, 0x10)], [S.lwz(5, 7, 0)])
    assert _refs(words)[body] >= {DATA + 4}


def test_a_jump_made_before_the_register_got_its_value_counts():
    # bne test; lis/addi r9; b test: on one way into the body r9 is unknown.
    words, body = _loop([S.cmpwi(3, 0), 0] + BASE, [S.lwz(6, 9, 4)], [S.lwz(5, 7, 0)])
    words[1] = S.bne(F + 4, F + 4 * (body + 1))
    assert body not in _refs(words)


def test_nothing_is_known_where_nothing_leads():
    words = BASE + [S.BLR, S.lwz(6, 9, 4), S.BLR]
    words.insert(0, S.bne(F, F + 4 * 5))  # so that the walk does not stop at the first blr
    assert len(words) == 6 and 4 not in _refs(words)


def test_the_arguments_of_a_call_do_not_come_from_before_a_jump():
    from cellscope.analysis.callsites import CallSiteScanner

    # li r4, 7; bctr; a case of it: bl callee. Every case starts with r4 unknown.
    words = [S.bne(F, F + 0x10), S.li(4, 7), 0x4E800420, S.bl(F + 0xC, F + 0x200), S.BLR]
    code = b"".join(struct.pack(">I", w & 0xFFFFFFFF) for w in words).ljust(0x200, b"\0")
    code += struct.pack(">I", S.BLR) + bytes(0x100)
    space = AddressSpace(code, [
        Region(vaddr=F, memsz=len(code), offset=0, filesz=len(code), flags=5, name=".text")])
    an = CodeAnalyzer(space)
    an.analyze_from_seeds([(F, "", "test")])
    (site,) = CallSiteScanner(space, an).scan().sites
    assert site.args == {}


def test_text_needs_its_0_in_memory():
    # The segment ends, and the file goes on with something else.
    raw = b"0000" + b"1111" + b"text\0\0\0\0"
    region = lambda va, at, size, mem: Region(  # noqa: E731
        vaddr=va, memsz=mem, offset=at, filesz=size, flags=4, name="")
    cut = AddressSpace(raw, [region(0x1000, 0, 4, 4), region(0x9000, 4, 12, 12)])
    assert cut.printable_cstring(0x1000) is None
    assert cut.printable_cstring(0x9000) == "1111text"
    # Two sections of one segment, with the 0 in the second one.
    joined = AddressSpace(raw, [region(0x1000, 0, 8, 8), region(0x1008, 8, 8, 8)])
    assert joined.printable_cstring(0x1000) == "00001111text"


def test_displacements_use_literal_zero_even_when_r0_holds_a_pointer():
    from cellscope.analysis.callsites import CallSiteScanner

    for load, store, low in ((S.lwz, S.stw, 8), (S.ld, S.std, 12)):
        words = [S.li(0, 0x100), load(3, 0, 8), store(4, 0, 8),
                 S.mr(4, 0), S.bl(F + 16, F + 24), S.BLR, S.BLR]
        code = b"".join(struct.pack(">I", w) for w in words).ljust(0x400, b"\0")
        data = bytearray(0x200)
        struct.pack_into(">I", data, low, 0x180)
        struct.pack_into(">I", data, low + 0x100, 0x190)
        space = AddressSpace(code + bytes(data), [
            Region(vaddr=F, memsz=len(code), offset=0, filesz=len(code), flags=5, name=".text"),
            Region(vaddr=0, memsz=len(data), offset=len(code), filesz=len(data), flags=6, name=".data")])
        an = CodeAnalyzer(space)
        an.analyze_from_seeds([(F, "", "test")])
        assert {r.to for r in an.refs if r.frm == F + 4} == {8, 0x180}
        assert {r.to for r in an.refs if r.frm == F + 8} == {8}
        (site,) = CallSiteScanner(space, an).scan().sites
        assert site.args == {3: 0x180, 4: 0x100}


def test_literal_zero_is_never_a_toc_register():
    from cellscope.analysis import ppc, sigs

    words = [S.lwz(3, 0, 8), S.stw(4, 0, 8), S.ld(5, 0, 8), S.std(6, 0, 8)]
    assert sigs.classify_instructions([ppc.decode(w) for w in words], toc_reg=0) == [True] * 4
