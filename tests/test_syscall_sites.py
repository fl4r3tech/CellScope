"""Syscall discovery on the shapes real PS3 code has.

Until v0.6.2 CellScope only recognized ``li r11, N`` / ``sc`` / ``blr`` written
back to back. Measured on a retail game and on PSL1GHT and Rust builds, not one
``sc`` had that shape: the ``li r11`` sits up to a dozen instructions earlier,
with argument setup in between, and the ``sc`` is followed by error handling or
a branch. So the old scan found no syscalls at all in real programs.

Each image below copies one of the measured shapes. The number has to come from
the value ``r11`` holds at the ``sc``, found by the code walk.
"""

import struct

from cellscope.analysis.xrefs import CodeAnalyzer
from cellscope.elf.elffile import AddressSpace, Region
from cellscope.ps3.syscalls import SyscallTable, annotate_functions, find_syscalls

import synthetic as S

BASE = 0x00100000
PF_X = 1
PF_R = 4

LD_R0 = S.ld(0, 1, 0x90)
EXTSW_R3 = 0x7C6307B4  # extsw r3, r3: the sign-extend after many sc


def _bc_always_false(frm, to):
    """``bne cr7`` style conditional branch from *frm* to *to*."""
    return S.bne(frm, to)


def _image(words_at, size=0x1000):
    buf = bytearray(size)
    for addr, words in words_at.items():
        for i, w in enumerate(words):
            struct.pack_into(">I", buf, addr - BASE + 4 * i, w & 0xFFFFFFFF)
    return AddressSpace(bytes(buf), [
        Region(vaddr=BASE, memsz=size, offset=0, filesz=size, flags=PF_X | PF_R, name=".text")
    ])


def _sites(words_at, seeds):
    an = CodeAnalyzer(_image(words_at))
    an.analyze_from_seeds([(a, "", "test") for a in seeds])
    return an, find_syscalls(an, SyscallTable())


def test_li_well_before_sc_with_argument_setup():
    # PSL1GHT __librt_read_r: li r11 three instructions before sc, then a
    # compare and the arguments read back, no blr after the sc.
    f = BASE + 0x100
    words = [S.li(11, 802), S.mr(3, 30), S.addi(6, 1, 0x70), S.SC,
             S.cmpwi(3, 0), S.lwz(9, 1, 0x74), S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [(s.addr, s.number, s.name, s.function) for s in sites] == [
        (f + 12, 802, "sys_fs_read", f)]


def test_sc_followed_by_a_branch_not_blr():
    # Retail game: li r11, then a load, then sc, then a branch back.
    f = BASE + 0x200
    loop = f + 4
    words = [S.stdu(1, 1, -0x80), S.li(11, 93), S.lwz(3, 31, 12), S.SC]
    words.append(S.b(f + 4 * len(words), loop))
    an, sites = _sites({f: words}, [f])
    assert [(s.addr, s.number) for s in sites] == [(f + 12, 93)]


def test_a_branch_over_the_sc_does_not_lose_r11():
    # Retail game: r11 is loaded, a conditional branch skips the sc, and the
    # fall-through path reaches it with r11 unchanged.
    f = BASE + 0x300
    words = [S.li(11, 90), S.cmpwi(3, 0)]
    skip = f + 4 * 5
    words.append(S.bne(f + 4 * len(words), skip))
    words += [S.lwz(3, 29, 0x100), S.SC, LD_R0, S.mtlr(0), S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [(s.number, s.name) for s in sites] == [(90, "sys_semaphore_create")]


def test_two_syscalls_in_one_function_are_both_found():
    # __librt_open_r makes sys_fs_open and then sys_fs_chmod.
    f = BASE + 0x400
    words = [S.li(11, 801), S.SC, S.cmpwi(3, 0), S.li(11, 834), S.mr(3, 30), S.SC, S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [(s.addr, s.number) for s in sites] == [(f + 4, 801), (f + 20, 834)]
    assert {s.function for s in sites} == {f}


def test_an_r11_set_on_another_path_is_reported_without_a_number():
    # r11 differs on the two ways into the sc: there is no single number, so
    # the site is listed with none rather than guessed.
    f = BASE + 0x500
    join = f + 4 * 4
    words = [S.li(11, 801), S.bne(f + 4, join), S.li(11, 802), S.NOP, S.SC, S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [(s.addr, s.number, s.display_name) for s in sites] == [
        (f + 16, None, "syscall_unknown")]


def test_a_value_that_is_not_a_syscall_number_is_not_one():
    # RPCS3's table has 1024 entries; r11 holding an address is not a number.
    f = BASE + 0x600
    words = S.load_addr(11, 0x00ABCD00) + [S.SC, S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [s.number for s in sites] == [None]


def test_a_wrapper_takes_the_syscall_name_and_a_bigger_function_does_not():
    wrapper = BASE + 0x700  # Sony's shape: li, sc, sign-extend, return
    caller = BASE + 0x800
    words_w = [S.li(11, 141), S.SC, EXTSW_R3, S.BLR]
    words_c = [S.stdu(1, 1, -0x80), S.mflr(0), S.std(0, 1, 0x90)]
    words_c.append(S.bl(caller + 4 * len(words_c), wrapper))
    words_c += [S.li(11, 403), S.SC, LD_R0, S.mtlr(0), S.addi(1, 1, 0x80), S.BLR]
    an, sites = _sites({wrapper: words_w, caller: words_c}, [caller])
    assert annotate_functions(sites, an) == 1
    assert an.functions[wrapper].name == "sys_timer_usleep"
    assert an.functions[caller].name == ""  # it calls something: not a wrapper
    assert {s.number for s in sites} == {141, 403}


def test_an_sc_outside_every_function_needs_its_li_in_straight_line_code():
    # Nobody calls these, so only the scan of executable memory sees them.
    stub = BASE + 0x900  # the textbook stub: number recovered
    data = BASE + 0x980  # an sc word after a branch: may be data, not reported
    an, sites = _sites({stub: [S.li(11, 3), S.SC, S.BLR],
                        data: [S.li(11, 4), S.b(data + 4, data), S.SC]}, [])
    assert [(s.addr, s.number, s.function) for s in sites] == [(stub + 4, 3, None)]


def test_paths_that_merge_with_the_same_r11_keep_the_number():
    # Retail game: li r11, then a branch straight to the sc and a fall-through
    # path that also reaches it. The walk forgets r11 at the merge; every path
    # still loads 141, so the site is numbered.
    f = BASE + 0xA00
    sc_at = f + 4 * 6
    words = [S.li(11, 141), S.cmpwi(3, 0)]
    words.append(S.bne(f + 4 * len(words), sc_at))
    words += [S.lwz(0, 26, 0x14), S.lwz(9, 26, 0x18), S.NOP, S.SC, S.BLR]
    an, sites = _sites({f: words}, [f])
    assert [(s.addr, s.number, s.name) for s in sites] == [(sc_at, 141, "sys_timer_usleep")]


def test_a_call_between_the_li_and_the_sc_leaves_it_unnumbered():
    # r11 is volatile across a call: the callee may change it.
    f = BASE + 0xB00
    other = BASE + 0xC00
    join = f + 4 * 4
    words = [S.li(11, 141), S.bne(f + 4, join)]
    words.append(S.bl(f + 4 * len(words), other))
    words += [S.NOP, S.SC, S.BLR]
    an, sites = _sites({f: words, other: [S.BLR]}, [f])
    assert [s.number for s in sites if s.function == f] == [None]


def test_a_shared_sc_entry_after_a_return_is_listed_without_a_number():
    # Retail game: `sc; extsw r0,r3; b <shared tail>` right after another
    # function's blr. Its callers load r11, so it has no number of its own.
    tramp = BASE + 0xD04
    tail = BASE + 0xD40
    an, sites = _sites({tramp - 4: [S.BLR, S.SC, 0x7C6007B4, S.b(tramp + 8, tail)],
                        tail: [S.BLR]}, [])
    assert [(s.addr, s.number, s.display_name) for s in sites] == [
        (tramp, None, "syscall_unknown")]


def test_an_sc_word_after_a_return_with_no_sign_extend_is_not_a_site():
    # Data or padding that happens to hold the sc word after a blr.
    an, sites = _sites({BASE + 0xE00: [S.BLR, S.SC, S.NOP, S.NOP]}, [])
    assert sites == []
