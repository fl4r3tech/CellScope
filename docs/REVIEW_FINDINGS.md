# Review findings for PR #4 (issue #3)

Three outside reviews of `review/issue-3` at `fe6f829` came back with 44 rows in all (the handoff said about 45). Review A has 26 rows, review B has 8 and review C has 10. Each row is listed here once, numbered in the reviewer's own order (review A numbers its rows by area, so A1 to A26 here count its rows top to bottom), with the severity the reviewer gave it.

Every row is checked on the branch head before anything changes. A row is **confirmed** when a test reproduces it, and it is fixed in the same commit with that test kept as a regression test. A row is **rejected** when the check shows the code or doc is already right, with the evidence. **Pending** rows have not been checked yet.

The work is split into chunks so a stop loses nothing:

1. Syscalls: propagation, sites, wrappers, the table and its checker, the psdevwiki and RPCS3 numbers.
2. Library tables: variable-only exports, table validation, entry sizes.
3. Claims about Ps3GhidraScripts, the tracker rows and the reply draft.
4. NID verification, coverage evidence, baseline test claims, reviewer access.

## Chunk 1: syscalls

| ID | Area | Finding | Severity given | Status | Evidence and fix |
|---|---|---|---|---|---|
| A1 | Syscall table | All 55 additions match, but 13 entries need a spelling alias, so "every name agreed" overstates it | minor | **confirmed** | Checked with RPCS3 `lv2.cpp` at `33afa21` (`tools/check_syscalls.py`: 112 of 112, 13 through `RPCS3_SPELLINGS`) and the psdevwiki rows for those 13 (3 `sys_process_exit`, 41 `sys_ppu_thread_exit`, 52 `sys_ppu_thread_create`, 341 `_sys_memory_container_create`, 480 to 496 `sys_prx_*` with no underscore). All 13 were already in v0.6.1, none of the 55 additions needs one. Fix: README and the claims file (and its copy in the packet) now say 99 spelled the same and 13 where RPCS3 adds a leading underscore or a version number. New `spelling_key` and a test that the 13 differ only that way. For Sean: the PR #4 body and the reply draft say "anything they disagree on is left out", still true (no entry is a different call), wording is yours. |
| A2 | Syscall tests | The table test pins 8 of 55 additions, and the checker swaps in the RPCS3 alias without checking the canonical name | should fix | **confirmed** | Reproduced: renaming 805 to `sys_fs_opendirX` left all 4 table tests green, and renaming 3 to `sys_wrong_name` passed `check_syscalls.py` against the real `lv2.cpp` (it compared RPCS3 only with the alias). Fix: the checker also requires the alias to be the same call (`spelling_key` equal) and every alias to be in the table, and `--write-snapshot` saves RPCS3's names (`lv2.cpp` at `33afa21`, sha256 `789c3694`) to `tests/data/rpcs3_syscalls.tsv`. New tests hold all 112 entries to the snapshot and check the alias rule. The 805 rename now fails 2 tests. |
| A3 | Numbering | A backward branch to an `sc` after `r11` changed keeps the first number | blocking | **confirmed** | Reproduced: `li r11,801; sc; li r11,802; bne` back to the `sc` gave 801. Fix: when a branch after the `sc` goes back to it or before it, the walk's number is kept only if the all paths check gives the same number, otherwise the site is unknown. Tests: `test_review_syscalls.py`, backward branch with another number (unknown) and with the same number (kept). |
| A4 | Numbering | Logical ops that write `r11` through the RA field (`xor r11,r3,r4`) are missed | blocking | **confirmed** | Reproduced: `li r11,801; xor r11,r3,r4; sc` gave 801 (the decoder read RT, which for `xor` is the source). Same for and, andc, nor, eqv, orc, nand, slw, srw, sraw, srawi, sld, srd, srad, sradi, cntlzw, cntlzd, popcntb, rlwimi and rlwnm. Fix: `ppc.decode` puts the RA destination in `rt` for these, so the code walk and the all paths check both see the write. Tests: decode of every listed op, and the `xor` case straight line and on one path into a merge. |
| A5 | Numbering | The all paths check does not treat a conditional call (`bnel`) as a call | blocking | **confirmed** | Reproduced: `li r11,801; bnel` to a function that sets `r11`, then a merge and `sc`: the all paths check gave 801. The code walk already clears `r11` at a conditional call, the all paths check did not. Fix: the all paths check stops at `bcl` like `bl` and `bctrl`. Test: conditional call between `li` and `sc` leaves the site unknown. |
| A6 | Sites | Every primary opcode 17 word is taken as `sc` inside functions | should fix | **confirmed** | Reproduced: inside a function, `0x44000000`, `0x44000022` (sc 1), `0x44000003` and `0x44000012` were each reported as a numbered syscall site, while the scan outside functions already required `0x44000002`. Fix: the code walk records a site only for `0x44000002`. Test: only the exact word is a site. |
| A7 | Wrappers | Any unnamed leaf of up to 24 instructions with one numbered `sc` is renamed | should fix | **confirmed** | Reproduced: a leaf with `li r11,141; sc` that then loads through an argument, adds and stores back was renamed `sys_timer_usleep`. Fix: a wrapper's other instructions may only set up the call (immediates, register moves, compares, branches, stack or `r13` memory). Tests: that leaf keeps no name, and Sony's `li; sc; extsw; blr` and an errno shaped wrapper still take the name. Measured on the 22 corpus ELFs of `v1.1`: no wrappers before or after. Pending: Sean's retail run (v0.6.2 named 24 wrappers there), any drop has to be checked by hand. |
| A8 | API | `find_syscall_stubs` is gone, `addr` moved to the `sc`, `number` can be None, and `analyze_code=False` skips syscalls | should fix | **confirmed** | Checked against `v0.6.1`: `find_syscall_stubs` was public and is gone, `addr` was the `li` and is now the `sc`, `number` can be None, and `analyze_code=False` returned before the syscall stage (v0.6.1 ran it regardless). Fix: `find_syscall_stubs` is back as a deprecated alias that warns, `find_syscalls_in_space` reports syscalls without code analysis by the straight-line rule, and `analyze_code=False` runs it. CHANGELOG v0.6.2 gains "For scripts that use the Python API" with the field changes. Tests: the old name warns and returns the site, and syscalls are reported without code analysis. |
| A26 | Verification | `allpaths.py` reuses CellScope's decoder and predecessor walk, so it shares their mistakes | should fix | **confirmed** | At `fe6f829` `allpaths.py` imported CellScope's `ppc.decode` and `_writes_r11` and skipped conditional calls, so it had the A4 and A5 bugs too (it did follow backward branches, so A3 was not shared). Fix: rewritten with no CellScope code: Capstone 6 decodes (operand write flags, anything that writes the link register is a call) and a 40 line loader reads the ELF. Tests: it shares no code with CellScope, and it calls the A3, A4 and A5 cases unsettled and a plain `li; sc` settled (skipped without Capstone 6). Measured on the 22 corpus ELFs of `v1.1`: 784 `sc` sites inside functions, 784 same number from the new script. Pending: the retail sites VERIFICATION section 5 checked with the old script need the new one (Sean, retail game on the PC). |
| B3 | Syscall table | Numbers and names not checked against psdevwiki and RPCS3 (reviewer could not open the branch) | blocking | rejected | The reviewer could not open the branch, so nothing specific was claimed wrong. Checked now: RPCS3 `lv2.cpp` at `33afa21` agrees on all 112 numbers (99 same spelling, 13 aliases, see A1), and the tests now hold every entry to that snapshot (A2). psdevwiki rows fetched this session: the 13 alias numbers and 324. The other 99 psdevwiki names were not fetched again (the page is 612,355 characters), they rest on the v0.6.1 and v0.6.2 checks and on review A, which matched all 55 additions against both sources. |
| C1 | Syscall table | Listed wrong mappings fixed, checked against RPCS3 | none | rejected | Review C reports no defect. Its sample (25, 141, 182, 330, 494, 817, 834, 871, 872) matches the RPCS3 snapshot, 494 through its alias. Covered by the snapshot test from A2. |
| C2 | Sites | Adjacent `li; sc; blr` no longer required, synthetic shapes covered | none | rejected | Review C reports no defect. Measured on the 22 corpus ELFs of `v1.1` (PSL1GHT and Rust, stripped and not): 982 `sc` sites, all numbered, the same addresses and numbers at `fe6f829` and after the A3 to A6 fixes. Pending: the same before and after count on the retail game (v0.6.2: 453 sites, 451 numbered). |
| C7 | Syscall tests | Unit tests pin a subset and use a stand-in `lv2.cpp`, so a drift of an unpinned entry is not caught | should fix | **confirmed** | Same gap as A2: the pinned subset and the stand-in `lv2.cpp` did not catch a drift of an unpinned entry (805 rename passed). Fixed by A2's snapshot, which every entry is now tested against. The live check against a fresh `lv2.cpp` stays a release step (`check_syscalls.py`, run this session at `33afa21`: 112 of 112). Not fixed: re-running the real retail and PSL1GHT binaries inside pytest, the binaries are not shipped with v0.6.x (the v1.1 line has the PSL1GHT corpus). |
| C8 | Syscall table | 341 is seeded while RPCS3 binds the same name at 324 and 341, and 324 is not in the table | minor | rejected | Not a defect. 324 and 341 are two syscalls: psdevwiki names 324 `sys_memory_container_create` and 341 `_sys_memory_container_create`, and RPCS3 binds its `sys_memory_container_create` at both, with 324 marked `DBG`. The table names 341 by psdevwiki and lists RPCS3's spelling as an alias (one of A1's 13). 324 is out because the table holds the numbers the test programs use and none uses 324 (0 sites in the 22 corpus ELFs of `v1.1`. The retail game was not re-run this session: its saved results list only where the two tools differ). Leaving a number out breaks no rule: unlisted numbers show as `syscall_324`. |

## Chunk 2: library tables

| ID | Area | Finding | Severity given | Status | Evidence and fix |
|---|---|---|---|---|---|
| A9 | Library tables | Validation checks only the first and last address, so a table over a gap or zeros passes | blocking | **confirmed** | Reproduced: an export table declaring 7 NIDs over an unmapped 0x10-byte gap, and one declaring 4 addresses running past `p_filesz`, each returned 2 symbols and no warning (both ends were mapped). Fix: `_table_problem` reads every word of both tables and rejects the entry with a warning naming the first unreadable word. Tests: `test_review_library_tables.py`, gap and past-file-bytes cases rejected, a whole table still read. |

## Later chunks

| ID | Area | Finding | Severity given | Chunk | Status |
|---|---|---|---|---|---|
| A10 | Library tables | The harvest filter drops every non-function symbol, losing variable names | blocking | 2 | pending |
| A11 | Library tables | Both malformed table tests break the NID and address tables together, and TLS validation is untested | should fix | 2 | pending |
| A12 | Entry sizes | The 0x28 export layout is unverified and the test only pads a 0x1C entry | blocking | 2 | pending |
| A13 | Entry sizes | `_walk` does not check that the declared header fits, and skips entries silently after a bad one | should fix | 2 | pending |
| A14 | Entry sizes | The rejection test does not cover the old 0x1C import size | should fix | 2 | pending |
| A15 | Claims | Data files said to be identical through history, but upstream `54ab5e9` added 28 NIDs, and the pinned commit date is ambiguous | should fix | 3 | pending |
| A16 | Tracker row 17 | Title counts cannot show root cause frequency, so the verdict should be unproven | should fix | 3 | pending |
| A17 | Tracker row 5 | Issues 5 and 41 hold real TOC evidence, and executables and PRXs need separating | should fix | 3 | pending |
| A18 | Tracker rows 12, 14 | Issue 10 contradicts the speculation about NID names and the claim about pointing at the file | should fix | 3 | pending |
| A19 | Tracker rows 3, 16 | Issue 22 was a wrong endianness choice and issue 24 a CTF binary with no root cause | should fix | 3 | pending |
| A20 | Claims | Absolute statements about all branches, 97 commits and 38 PRs have no published inventory | minor | 3 | pending |
| A21 | Reply draft | The reply says "replaces" is gone, but the changelog still has the word, and a README sentence is ambiguous | minor | 3 | pending |
| A22 | NID verification | `compare_imports.py` does not hash names both tools agree on | should fix | 4 | pending |
| A23 | NID harvest | Names are accepted against any of four hash variants, which makes variant discovery circular | should fix | 4 | pending |
| A24 | Coverage | The 203 versus 57 comparison iterates CellScope's own list and cannot find omissions | should fix | 4 | pending |
| A25 | Baseline tests | The new tests import `find_syscalls`, which v0.6.1 lacks, and the PR says 22 tests while 23 were added | should fix | 4 | pending |
| B1 | Access | Branch and head could not be opened by the reviewer | blocking | 4 | pending |
| B2 | Access | Issue #3 points could not be checked by the reviewer | blocking | 4 | pending |
| B4 | Claims | Packet claims and upstream issue 4 not readable by the reviewer | blocking | 3 | pending |
| B5 | Claims | Upstream issue 5 not readable by the reviewer | blocking | 3 | pending |
| B6 | Claims | Upstream issues 20, 41, 10, 22, 24 not readable by the reviewer | blocking | 3 | pending |
| B7 | Tests | Test files not readable by the reviewer | blocking | 4 | pending |
| B8 | Changelog | PSL1GHT TOC disclosure not checked by the reviewer | blocking | 4 | pending |
| C3 | Library tables | Variable-only exports kept, both tables sanity checked | none | 2 | pending |
| C4 | Entry sizes | Only documented sizes accepted | none | 2 | pending |
| C5 | Claims | Claims removed or reworded, issue evidence is title only | minor | 3 | pending |
| C6 | NID database | Coverage gap disclosed, "replaces" gone | none | 3 | pending |
| C9 | Edges | PSL1GHT TOC disclosed, real binaries with 0x28 exports and non 0x2C imports untested | minor | 2 | pending |
| C10 | Access | Upstream issue bodies were partly unreadable for the reviewer too | unverified | 3 | pending |
