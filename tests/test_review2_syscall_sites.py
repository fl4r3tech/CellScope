"""Findings R2-1 and R2-3 of the second review: the number a function reports,
and ``sc`` words in places no path reaches."""

import synthetic as S
from test_review_syscalls import BASE, _sites

BCTR = 0x4E800420
F = BASE + 0x100


def _numbers(sites):
    return [(s.addr, s.number) for s in sites]


# R2-1: Function.syscall (the JSON field) must say what the sites say.
def test_a_function_forgets_the_number_its_site_lost():
    words = [S.li(11, 801), S.SC, S.li(11, 802), S.cmpwi(3, 0), S.bne(F + 16, F + 4), S.BLR]
    an, sites = _sites({F: words}, [F])
    assert _numbers(sites) == [(F + 4, None)]
    assert an.functions[F].syscall is None
    assert an.functions[F].syscall_sites == {F + 4: None}


def test_a_function_gets_the_number_the_all_paths_check_found():
    words = [S.cmpwi(3, 0), S.bne(F + 4, F + 16), S.li(11, 801), S.b(F + 12, F + 20),
             S.li(11, 801), S.SC, S.BLR]
    an, sites = _sites({F: words}, [F])
    assert _numbers(sites) == [(F + 20, 801)]
    assert an.functions[F].syscall == 801


def test_a_number_out_of_range_is_not_reported_by_the_function():
    an, sites = _sites({F: [S.li(11, 0x7000), S.SC, S.BLR]}, [F])
    assert _numbers(sites) == [(F + 4, None)]
    assert an.functions[F].syscall is None


def test_a_function_reports_its_first_numbered_site():
    words = [S.li(11, 801), S.SC, S.li(11, 802), S.SC, S.BLR]
    an, sites = _sites({F: words}, [F])
    assert [s.number for s in sites] == [801, 802]
    assert an.functions[F].syscall == 801


# R2-3: data jumped over is not code, whatever words it holds.
def test_an_sc_word_in_data_a_branch_jumps_over_is_not_a_site():
    words = [S.li(11, 801), S.b(F + 4, F + 16), S.SC, 0x12345678, S.BLR]
    an, sites = _sites({F: words}, [F])
    assert sites == []
    assert an.functions[F].syscall is None and an.functions[F].syscall_sites == {}


def test_a_jumped_over_sc_word_does_not_stop_the_wrapper_name():
    words = [S.li(11, 141), S.SC, S.b(F + 8, F + 16), S.SC, S.BLR]
    an, sites = _sites({F: words}, [F])
    assert _numbers(sites) == [(F + 4, 141)]
    assert an.functions[F].syscall == 141


# What must stay: code the walk only learns about later, or cannot rule out.
def test_a_loop_body_entered_by_a_later_branch_keeps_its_site():
    # b test; body: li; sc; test: cmpwi; bne body; blr
    words = [S.b(F, F + 12), S.li(11, 801), S.SC, S.cmpwi(3, 0), S.bne(F + 16, F + 4), S.BLR]
    an, sites = _sites({F: words}, [F])
    assert _numbers(sites) == [(F + 8, 801)]


def test_code_after_an_unresolved_computed_jump_keeps_its_site():
    words = [S.cmpwi(3, 0), S.bne(F + 4, F + 20), BCTR, S.li(11, 801), S.SC, S.BLR]
    an, sites = _sites({F: words}, [F])
    assert _numbers(sites) == [(F + 16, 801)]


def test_code_another_function_jumps_into_keeps_its_site():
    g = BASE + 0x400
    words = [S.cmpwi(3, 0), S.bne(F + 4, F + 20), S.BLR, S.li(11, 801), S.SC, S.BLR]
    an, sites = _sites({F: words, g: [S.b(g, F + 12)]}, [F, g])
    assert (F + 16, 801) in _numbers(sites)
