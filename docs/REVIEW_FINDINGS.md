# Review findings for PR #4 (issue #3)

Three outside reviews of `review/issue-3` at `8bf7d1c` came back with 44 rows in all. Review A has 26 rows, review B has 8 and review C has 10. Each row is listed here once, numbered in the reviewer's own order (review A numbers its rows by area, so A1 to A26 here count its rows top to bottom), with the severity the reviewer gave it.

Every row is checked on the branch head before anything changes. A row is **confirmed** when a test reproduces it, and it is fixed in the same commit with that test kept as a regression test. A row is **rejected** when the check shows the code or doc is already right, with the evidence. All 44 rows are marked: 29 confirmed and fixed, 15 rejected.

The work is split into chunks so a stop loses nothing:

1. Syscalls: propagation, sites, wrappers, the table and its checker, the psdevwiki and RPCS3 numbers.
2. Library tables: variable-only exports, table validation, entry sizes.
3. Claims about Ps3GhidraScripts, the tracker rows, NID verification, coverage evidence, baseline test claims, reviewer access.
4. The CHANGELOG, the review packet and the reply draft, brought in line with the rows above.

## Chunk 1: syscalls

| ID | Area | Finding | Severity given | Status | Evidence and fix |
|---|---|---|---|---|---|
| A1 | Syscall table | All 55 additions match, but 13 entries need a spelling alias, so "every name agreed" overstates it | minor | **confirmed** | Checked with RPCS3 `lv2.cpp` at `33afa21` (`tools/check_syscalls.py`: 112 of 112, 13 through `RPCS3_SPELLINGS`) and the psdevwiki rows for those 13 (3 `sys_process_exit`, 41 `sys_ppu_thread_exit`, 52 `sys_ppu_thread_create`, 341 `_sys_memory_container_create`, 480 to 496 `sys_prx_*` with no underscore). All 13 were already in v0.6.1, none of the 55 additions needs one. Fix: README and the claims file (and its copy in the packet) now say 99 spelled the same and 13 where RPCS3 adds a leading underscore or a version number. New `spelling_key` and a test that the 13 differ only that way. The text of PR #4 and the reply draft say "anything they disagree on is left out", which is still true (no entry is a different call). |
| A2 | Syscall tests | The table test pins 8 of 55 additions, and the checker swaps in the RPCS3 alias without checking the canonical name | should fix | **confirmed** | Reproduced: renaming 805 to `sys_fs_opendirX` left all 4 table tests green, and renaming 3 to `sys_wrong_name` passed `check_syscalls.py` against the real `lv2.cpp` (it compared RPCS3 only with the alias). Fix: the checker also requires the alias to be the same call (`spelling_key` equal) and every alias to be in the table, and `--write-snapshot` saves RPCS3's names (`lv2.cpp` at `33afa21`, sha256 `789c3694`) to `tests/data/rpcs3_syscalls.tsv`. New tests hold all 112 entries to the snapshot and check the alias rule. The 805 rename now fails 2 tests. |
| A3 | Numbering | A backward branch to an `sc` after `r11` changed keeps the first number | blocking | **confirmed** | Reproduced: `li r11,801; sc; li r11,802; bne` back to the `sc` gave 801. Fix: when a branch after the `sc` goes back to it or before it, the walk's number is kept only if the all paths check gives the same number, otherwise the site is unknown. Tests: `test_review_syscalls.py`, backward branch with another number (unknown) and with the same number (kept). |
| A4 | Numbering | Logical ops that write `r11` through the RA field (`xor r11,r3,r4`) are missed | blocking | **confirmed** | Reproduced: `li r11,801; xor r11,r3,r4; sc` gave 801 (the decoder read RT, which for `xor` is the source). Same for and, andc, nor, eqv, orc, nand, slw, srw, sraw, srawi, sld, srd, srad, sradi, cntlzw, cntlzd, popcntb, rlwimi and rlwnm. Fix: `ppc.decode` puts the RA destination in `rt` for these, so the code walk and the all paths check both see the write. Tests: decode of every listed op, and the `xor` case straight line and on one path into a merge. |
| A5 | Numbering | The all paths check does not treat a conditional call (`bnel`) as a call | blocking | **confirmed** | Reproduced: `li r11,801; bnel` to a function that sets `r11`, then a merge and `sc`: the all paths check gave 801. The code walk already clears `r11` at a conditional call, the all paths check did not. Fix: the all paths check stops at `bcl` like `bl` and `bctrl`. Test: conditional call between `li` and `sc` leaves the site unknown. |
| A6 | Sites | Every primary opcode 17 word is taken as `sc` inside functions | should fix | **confirmed** | Reproduced: inside a function, `0x44000000`, `0x44000022` (sc 1), `0x44000003` and `0x44000012` were each reported as a numbered syscall site, while the scan outside functions already required `0x44000002`. Fix: the code walk records a site only for `0x44000002`. Test: only the exact word is a site. |
| A7 | Wrappers | Any unnamed leaf of up to 24 instructions with one numbered `sc` is renamed | should fix | **confirmed** | Reproduced: a leaf with `li r11,141; sc` that then loads through an argument, adds and stores back was renamed `sys_timer_usleep`. Fix: a wrapper's other instructions may only set up the call (immediates, register moves, compares, branches, stack or `r13` memory). Tests: that leaf keeps no name, and Sony's `li; sc; extsw; blr` and an errno shaped wrapper still take the name. Measured on the 22 corpus ELFs of `v1.1`: no wrappers before or after. Retail run (Dec 14, 2026): 24 wrappers named before, 8 now. Chunk 4a: the 16 dropped were each decoded with Capstone 6, sharing no code with CellScope. None is a function whose whole job is setting `r11`, running `sc` and returning. 3 only fetch the id from an object first. The other 13 do more: 5 change state in the object or a global around a call (2 mutex, 1 trylock, 1 join, 1 post), 2 do accounting on the memory size, 1 is a wait loop, 3 check for a null object and may skip the `sc`, and 2 turn the result into another form. Their `sc` sites keep their number and comment. Letting loads through an argument in would bring back 6 names, 3 of them wrong. Of the 8 still named, 5 pass that strict test: 2 multiply the sleep time by 1,000 first and 1 returns only part of the time. Decision: the rule stays. Chunk 4b: those 3 names were held to the same evidence and dropped, so 5 are named now. See "Chunk 4b". |
| A8 | API | `find_syscall_stubs` is gone, `addr` moved to the `sc`, `number` can be None, and `analyze_code=False` skips syscalls | should fix | **confirmed** | Checked against `v0.6.1`: `find_syscall_stubs` was public and is gone, `addr` was the `li` and is now the `sc`, `number` can be None, and `analyze_code=False` returned before the syscall stage (v0.6.1 ran it regardless). Fix: `find_syscall_stubs` is back as a deprecated alias that warns, `find_syscalls_in_space` reports syscalls without code analysis by the straight-line rule, and `analyze_code=False` runs it. CHANGELOG v0.6.2 gains "For scripts that use the Python API" with the field changes. Tests: the old name warns and returns the site, and syscalls are reported without code analysis. |
| A26 | Verification | `allpaths.py` reuses CellScope's decoder and predecessor walk, so it shares their mistakes | should fix | **confirmed** | At `8bf7d1c` `allpaths.py` imported CellScope's `ppc.decode` and `_writes_r11` and skipped conditional calls, so it had the A4 and A5 bugs too (it did follow backward branches, so A3 was not shared). Fix: rewritten with no CellScope code: Capstone 6 decodes (operand write flags, anything that writes the link register is a call) and a 40 line loader reads the ELF. Tests: it shares no code with CellScope, and it calls the A3, A4 and A5 cases unsettled and a plain `li; sc` settled (they fail without Capstone 6 since chunk 4b, they skipped before). Measured on the 22 corpus ELFs of `v1.1`: 784 `sc` sites inside functions, 784 same number from the new script. Retail game (chunk 4b): the new script gives CellScope's number on all 451 numbered sites and settles neither of the other 2. |
| B3 | Syscall table | Numbers and names not checked against psdevwiki and RPCS3 (reviewer could not open the branch) | blocking | rejected | The reviewer could not open the branch, so nothing specific was claimed wrong. Checked now: RPCS3 `lv2.cpp` at `33afa21` agrees on all 112 numbers (99 same spelling, 13 aliases, see A1), and the tests now hold every entry to that snapshot (A2). psdevwiki rows fetched this session: the 13 alias numbers and 324. The other 99 psdevwiki names were not fetched again (the page is 612,355 characters), they rest on the v0.6.1 and v0.6.2 checks and on review A, which matched all 55 additions against both sources. |
| C1 | Syscall table | Listed wrong mappings fixed, checked against RPCS3 | none | rejected | Review C reports no defect. Its sample (25, 141, 182, 330, 494, 817, 834, 871, 872) matches the RPCS3 snapshot, 494 through its alias. Covered by the snapshot test from A2. |
| C2 | Sites | Adjacent `li; sc; blr` no longer required, synthetic shapes covered | none | rejected | Review C reports no defect. Measured on the 22 corpus ELFs of `v1.1` (PSL1GHT and Rust, stripped and not): 982 `sc` sites, all numbered, the same addresses and numbers at `8bf7d1c` and after the A3 to A6 fixes. Pending: the same before and after count on the retail game (v0.6.2: 453 sites, 451 numbered). |
| C7 | Syscall tests | Unit tests pin a subset and use a stand-in `lv2.cpp`, so a drift of an unpinned entry is not caught | should fix | **confirmed** | Same gap as A2: the pinned subset and the stand-in `lv2.cpp` did not catch a drift of an unpinned entry (805 rename passed). Fixed by A2's snapshot, which every entry is now tested against. The live check against a fresh `lv2.cpp` stays a release step (`check_syscalls.py`, run this session at `33afa21`: 112 of 112). Not fixed: re-running the real retail and PSL1GHT binaries inside pytest, the binaries are not shipped with v0.6.x (the v1.1 line has the PSL1GHT corpus). |
| C8 | Syscall table | 341 is seeded while RPCS3 binds the same name at 324 and 341, and 324 is not in the table | minor | rejected | Not a defect. 324 and 341 are two syscalls: psdevwiki names 324 `sys_memory_container_create` and 341 `_sys_memory_container_create`, and RPCS3 binds its `sys_memory_container_create` at both, with 324 marked `DBG`. The table names 341 by psdevwiki and lists RPCS3's spelling as an alias (one of A1's 13). 324 is out because the table holds the numbers the test programs use and none uses 324 (0 sites in the 22 corpus ELFs of `v1.1`. The retail game was not re-run this session: its saved results list only where the two tools differ). Leaving a number out breaks no rule: unlisted numbers show as `syscall_324`. |

## Chunk 2: library tables

| ID | Area | Finding | Severity given | Status | Evidence and fix |
|---|---|---|---|---|---|
| A9 | Library tables | Validation checks only the first and last address, so a table over a gap or zeros passes | blocking | **confirmed** | Reproduced: an export table declaring 7 NIDs over an unmapped 0x10-byte gap, and one declaring 4 addresses running past `p_filesz`, each returned 2 symbols and no warning (both ends were mapped). Fix: `_table_problem` reads every word of both tables and rejects the entry with a warning naming the first unreadable word. Tests: `test_review_library_tables.py`, gap and past-file-bytes cases rejected, a whole table still read. |
| A10 | Library tables | The harvest filter drops every non-function symbol, losing variable names | blocking | **confirmed** | Reproduced: an exported variable with its own `STT_OBJECT` symbol got no name on head. The code before `203ad63` named it (`myTable`). The function-only filter that keeps local labels off PRX entry points also dropped variable names. Fix: data symbols (`STT_OBJECT`) go in their own index, used only for variable and TLS entries, so a data symbol never names a function and a label (`STT_NOTYPE`) still names nothing. Tests: `test_review_library_tables.py`, a variable named from its data symbol, a data symbol at a function's address ignored. |
| A11 | Library tables | Both malformed table tests break the NID and address tables together, and TLS validation is untested | should fix | **confirmed** | Reproduced by mutation on head: with every address-table check removed from `_table_problem`, `test_library_tables.py` still passed 9 of 9, and removing the import TLS check or the TLS count in an export's table length passed every test. Fix (tests only, the checks were right): `test_review_library_tables.py` breaks exactly one table per test (import function, variable and TLS address tables, the TLS NID table, the export address table unmapped and at its end, the TLS share of an export's length) and reads a valid import TLS table. The same four mutations now fail 5, 2, 1 and 2 tests. |
| A12 | Entry sizes | The 0x28 export layout is unverified and the test only pads a 0x1C entry | blocking | **confirmed** | Confirmed against the sources: psdevwiki's PRX page gives only the 0x1C export layout (`_scelibent_1C`) and says "?or 0x28 in 64bits?". RPCS3's loader (`PPUModule.cpp` at `33afa21`) reads every export with one 32-bit `ppu_prx_module_info` and only steps by the size byte, so it gives no 0x28 layout either. The old test only padded a 0x1C entry to 0x28 and found it read (reproduced: it passed on head). No program tested has a 0x28 export. Fix: `LIBENT_SIZES` is 0x1C only. A 0x28 entry is listed in the warnings, not decoded. Docstring and CHANGELOG say why. Test: `test_review_library_tables.py`, a 0x28 export is reported and gives no symbols. The size test now reads a real 0x1C export. |
| A13 | Entry sizes | `_walk` does not check that the declared header fits, and skips entries silently after a bad one | should fix | **confirmed** | Reproduced: a 0x1C export in a table that ends 0x10 bytes into it was read (1 symbol, no warning), and of two 0x20 entries in a row only the first was reported. The packet's reply (point 4) says such entries are reported, not skipped silently. Fix: `_walk` reports an entry that runs past the table end and stops. It steps over a rejected entry by its size and over an undocumented one by its size byte (when that is at least 0x10, a multiple of 4 and fits), so the next entry is checked and reported too. When it has to look 4 bytes at a time, it reports the bytes it passed over unless they are all zero padding. Tests: `test_review_library_tables.py`, 6 cases (past the end, two bad in a row, a good entry after a bad one, two rejected in a row, skipped bytes, zero padding). |
| A14 | Entry sizes | The rejection test does not cover the old 0x1C import size | should fix | **confirmed** | Reproduced by mutation: with 0x1C put back in `LIBSTUB_SIZES`, all 266 tests passed. Fix (test only, the code was right): `test_review_library_tables.py` checks that each size CellScope accepted before v0.6.2 and dropped (imports 0x1C and 0x30, exports 0x20, and now 0x28, see A12) is reported and gives no symbols. Putting back 0x1C imports or 0x20 exports now fails it. |
| C3 | Library tables | Variable-only exports kept, both tables sanity checked | none | rejected | Review C reports no defect, and the claim holds on head: `test_an_export_entry_with_only_variables_keeps_them` and the import twin pass. But "both tables sanity checked" was too generous: the checks looked only at each table's first and last word (A9), the tests could not tell the two tables apart (A11), and variable names from data symbols were lost (A10). All three are fixed with tests. The 22 corpus programs of `v1.1` have no export entries, so this is still covered by synthetic tables only. |
| C4 | Entry sizes | Only documented sizes accepted | none | rejected | Review C reports no defect. Its list (exports 0x1C and 0x28, imports 0x2C) was right about the code at `8bf7d1c`, but 0x28 has no documented layout, so it is now reported, not read (A12), and the dropped sizes are all tested (A14). Measured on the 22 corpus programs of `v1.1`, before (`d9aa8cd`) and after this chunk: every import entry is 0x2C, there are no exports, and the 3,396 symbols and 12 warnings are the same. |
| C9 | Edges | PSL1GHT TOC disclosed, real binaries with 0x28 exports and non 0x2C imports untested | minor | **confirmed** | Confirmed: the gaps are real. The PSL1GHT `r2` disclosure is in place (CHANGELOG Known limitations, VERIFICATION section 7). It is fixed in chunk 7b, so neither lists it now. No program tested has a 0x28 export or a non 0x2C import In the 22 corpus programs of `v1.1` all imports are 0x2C and there are no exports. Per `libraries.py`, the SDK-built PRX on the PC has 0x1C exports, and its imports and the retail game's are all 0x2C. Those sizes are now reported, not read (A12, A14), so a real file with one cannot be misread silently. The `r11` merge part was measured in chunk 1 (C2: 982 sites on the corpus). Fix: a Known limitations entry says the unusual entry checks are tested on hand-built tables only. Seen on the way, not from this row: the 3 Rust programs (and their stripped copies) each have 3 import entries with function address table 0 in the file, rejected with a warning at `d9aa8cd` and now alike, not looked into yet. |

## Chunk 3: claims, NID checks, baseline tests, reviewer access

| ID | Area | Finding | Severity given | Status | Evidence and fix |
|---|---|---|---|---|---|
| A15 | Claims | Data files said to be identical through history, but upstream `54ab5e9` added 28 NIDs, and the pinned commit date is ambiguous | should fix | **confirmed** | Reproduced with a new inventory of its history (`tools/verification/history_audit.py`, output in `tests/data/ps3ghidrascripts_history.tsv`): `nids.txt` has two versions on its branches, 9,072 entries until `54ab5e9` (Nov 5, 2021) added 28, and `syscall.txt` has two, the second only with comment spelling fixed (`d3d76fa`). The pinned `ea29835` was written Nov 7, 2026 and committed Nov 15, 2026. No result changes: the runs used `ea29835` and `d8893f6`, and both files are the same in those two. Fix: the claims file gives both changes and both dates. Tests hold those sentences to the inventory. The packet's copy of the claims file is resynced in chunk 4. |
| A16 | Tracker row 17 | Title counts cannot show root cause frequency, so the verdict should be unproven | should fix | **confirmed** | Right: the row compared two eboot titles with eight about loading or Ghidra versions and called the statement wrong, but a title does not give the cause, and several titles name none. Fix: the verdict is unproven again, and both tables say why. The statement itself was already removed from the code. The text of issues 1 and 19 could be read this time (neither user had fed it an encrypted file), the other 22 not. Test: row 17's verdict is `unproven` and neither table argues from title counts. Chunk 4a: five more issues were read (5, 10, 22, 24, 41), so 17 are left. None of the five is about an encrypted file: 22 says the program was decrypted first, and its cause was the endianness. The verdict stays unproven. |
| A17 | Tracker row 5 | Issues 5 and 41 hold real TOC evidence, and executables and PRXs need separating | should fix | **confirmed** | Checked in the source at `ea29835`: an executable gets the TOC of the first `.opd` descriptor (`handleExec`, lines 69 to 91), a PRX gets `gp_value` from its module information (`setR2FromModuleInfo`, lines 302 to 306), and `AssignPs3R2FromOpd` stops on a PRX (lines 78 to 82). The note described only the first case as if it were all of them, and the tracker row said nothing bore on it. Fix: the note separates the two, and the row says users did report TOC problems. Issues 5 and 41 could still not be opened here, so what their text says is given as this review's reading, not CellScope's. The verdict (wrong as written) stays: one value for the whole program is not every TOC reference disappearing. Tests hold both passages. Chunk 4a: issues 5 and 41 read in full, and this review's reading is **confirmed** for both. 5: clienthax answers with auto analysis and then the `.opd` script. 41: that script found 3 TOCs but left some functions with no `r2`, and clienthax closed it with "Mostly fixed by ghidra fixes now". Corrected in row 5: it now rests on the text, says both are prototype builds, and no longer reads as if missing values never happen. The verdict stays wrong as written. |
| A18 | Tracker rows 12, 14 | Issue 10 contradicts the speculation about NID names and the claim about pointing at the file | should fix | **confirmed** | Confirmed from the source history: every commit that holds the scripts calls `askFile("Locate nids.txt")` when the file is not found, so no version went on without names, and since `0eb1987` (Mar 22, 2021) the file ships inside the extension, which is why the script no longer asks. The row 14 guess was wrong, and issue 10 does not back row 12's "point the script at". Fix: both removed, row 14 now gives the code's behavior, and issue 1 (text read) is added: there the script had stopped on an earlier error. Issue 10's text could not be opened here, the answer given in it is cited as this review's reading. The verdicts on rows 12 and 14 stand. Test added. Chunk 4a: issue 10 read in full, reading **confirmed**: clienthax answers that the file is bundled in the extension now. Row 14 now cites the text. The verdicts on rows 12 and 14 stand. |
| A19 | Tracker rows 3, 16 | Issue 22 was a wrong endianness choice and issue 24 a CTF binary with no root cause | should fix | **confirmed** | Confirmed: row 3 used issue 24 as a sign of the Ghidra 9.2 API change and row 16 said issue 22 gave the failure part "support", from titles alone. Its README line 11 says the scripts throw an error when big endian is not selected, which fits what this review read in issue 22. Fix: row 3 no longer cites 24, and adds that issue 19 (text read) never had a cause found. Row 16 says neither 22 nor 24 is evidence of a failure on a normal PS3 program. The text of 22 and 24 could not be opened here, so it is cited as this review's reading. Row 3's four shown breaks rest on commits and a run, not on these issues. Test added. Chunk 4a: issues 22 and 24 read in full, reading **confirmed** for both. 22: the user had taken the PS3 for little endian. 24: a program from a CTF, "non compliant with some assumptions the script has" in clienthax's words. Added to row 16: both errors come from `Ps3ElfUtils.parseSections`, and 24 ends with an unanswered question about endianness and README change 39, so its cause is still not confirmed. Row 3 cites neither, which is right. |
| A20 | Claims | Absolute statements about all branches, 97 commits and 38 PRs have no published inventory | minor | **confirmed** | Right, and publishing the list found a mistake. Fix: `tools/verification/history_audit.py` writes every commit (97), every pull request (38) with where it landed, and the searches behind "no commit mentions" from a mirror clone, and its output is in `tests/data/ps3ghidrascripts_history.tsv`. `MakePpcSig` is in no commit on any branch or pull request. Pull request 38 was listed as not landed: its change is on `master` as `3794e27` (same git patch id, title "Ghidra 11.2 (#38)"). So 33 landed and 5 did not (2, 30, 40, 53, 60), not 32 and 6. The claims file gives the corrected counts and the date the inventory covers. Tests hold the counts and the list to the inventory. |
| A21 | Reply draft | The reply says "replaces" is gone, but the changelog still has the word, and a README sentence is ambiguous | minor | **confirmed** | Both points hold. The README's "which does not replace it" could be read either way round. Fix: it now says "CellScope does not replace `Ps3GhidraScripts`", with a test. CHANGELOG v0.6.2 says the word "replaces" is gone from the changelog in a sentence that holds the word, and the reply draft repeats that. What is true is that neither file claims any more that CellScope replaces it. Chunk 4b: the CHANGELOG sentence and the same line of the reply draft now say that. |
| A22 | NID verification | `compare_imports.py` does not hash names both tools agree on | should fix | **confirmed** | Reproduced: with one wrong name given by both tools, the script counted it as "same name" and reported nothing. Only names CellScope lacked were hashed. Fix: `compare_imports.py` hashes every name either tool gives, with its own copy of the hash and of RPCS3's fixed module NIDs, lists the ones that fail and exits with 1. Run again on Dec 14, 2026 with the saved Ps3GhidraScripts states: retail game 57 CellScope names and 203 Ps3GhidraScripts names, PSL1GHT sample 66 and 166, all hash. So the published numbers hold. Pending: the SDK-built PRX, whose file was not at hand. Test: `tests/test_review_nid_checks.py`, a wrong name both tools give is reported. |
| A23 | NID harvest | Names are accepted against any of four hash variants, which makes variant discovery circular | should fix | **confirmed** | Reproduced: an import stub whose name matches its NID only under plain SHA-1, with no PS3 suffix, was taken as the import's name, and four import names kept because they hash were then counted as proof of the hash. Fix: an import name must pass the PS3's hash, or another one only when the module's exports show it is in use. Hash discovery uses only names joined by address alone (exports), never import names or the fixed module NIDs. Two such pairs are enough to adopt a hash (it was four of any kind), and the "no hash explains the pairs" warning still needs four. A folder harvest works the same way. Measured before and after on the 22 corpus ELFs of `v1.1` and the retail game: the same names, syscalls and harvest counts, so no shipped result rested on this. README source 4 reworded. Three tests, the first two fail on the old code. The CHANGELOG line was added in chunk 4b. |
| A24 | Coverage | The 203 versus 57 comparison iterates CellScope's own list and cannot find omissions | should fix | **confirmed** | Right about the method: the script went through CellScope's own symbol list, took names from code addresses that Ghidra's analysis can also name, and could not see an entry CellScope leaves out. Fix: the entry list is now read from the ELF's import and export tables by a separate walker, and Ps3GhidraScripts' names come only from the `FNID_` labels it writes from `nids.txt`. Run again on Dec 14, 2026: retail game 203 entries, all imports and no exports, CellScope leaves out 0, 57 names against 203. PSL1GHT sample 166 entries, leaves out 0, 66 against 166. So 203 and 57 hold. What stays true: the retail game cannot be shipped, so a reader cannot repeat that column, and VERIFICATION section 4 now says so. Pending: the SDK-built PRX (file not at hand). Test: an entry removed from CellScope's list is reported, which the old script could not do. |
| A25 | Baseline tests | The new tests import `find_syscalls`, which v0.6.1 lacks, and the PR says 22 tests while 23 were added | should fix | **confirmed** | Reproduced: with v0.6.1's `src` under the tests of `8bf7d1c`, pytest stops at collection because `tests/test_syscall_sites.py` imports `find_syscalls`. 23 tests were added (206 to 229), not 22. The adapter used for the published "11 of 12 fail" was not kept. Fix: `tools/verification/baseline_tests.py` does the run with a published adapter that reports v0.6.1's own results the new way. With it, 18 of the 23 new tests fail on v0.6.1: 10 of 12 syscall discovery (not 11), 1 of 1 table, 6 of 9 library tables, 1 of 1 harvest. VERIFICATION section 2 gives these numbers, the adapter and the correction, and says the 8 hand mutations have no script. Test added. The CHANGELOG and the packet give the corrected numbers (chunk 4b). The PR #4 body still has the "22" until its text is updated. |
| B1 | Access | Branch and head could not be opened by the reviewer | blocking | rejected | Not a defect in the branch. Checked on Dec 14, 2026: `git ls-remote` of the public repository gives `8bf7d1c` for `review/issue-3` and for pull request 4's head, and `main` is still `ae0b2b3`. The raw packet and test files answer 200. Reviews A and C opened the same commit and quote its lines. This reviewer's tool could not load GitHub pages, so its row says nothing about the content. The fixes in this table are local commits on top of `8bf7d1c` and are not public yet. |
| B2 | Access | Issue #3 points could not be checked by the reviewer | blocking | rejected | No defect claimed: the reviewer could not open the issue. Issue #3 is public and quoted in section 1 of the packet. Each point checked again on this head. 1: all 14 wrong numbers in its table now have the name the issue gives, and the names it says belong elsewhere sit at the numbers it gives (228 is unlisted, 24 has no name). 2: sites are every `sc` in the code, numbered from `r11` (chunk 1). 3: variable-only exports are kept (C3, A9 to A11). 4: one documented size each, 0x1C for exports and 0x2C for imports (A12, A14). 5: a search of `src`, `ghidra_scripts`, README and CHANGELOG finds none of the listed statements. 6: the coverage gap is open and stated in the README (A24), since upstream's table has no license to copy it under. Of its three requests, 1 and 2 are done, and 3 is done except the wording left in A21. |
| B4 | Claims | Packet claims and upstream issue 4 not readable by the reviewer | blocking | rejected | No defect claimed: the reviewer could not open the packet (it answers 200, see B1). Its row does quote issue 4's error and says `7d72232` closed it. Checked in the source history: `7d72232` (Jan 7, 2021, on `master`) changes `applyProcessInfo`, the function in that error, to search for the program headers instead of assuming their place. That is now in the claims file under row 17, because it shows a title alone ("Issue with EBOOT.BIN") does not give the cause. Issue 4's text still could not be opened here. The claims the packet copies were all checked again in A15 to A21. |
| B5 | Claims | Upstream issue 5 not readable by the reviewer | blocking | rejected | No defect claimed: the reviewer saw only a snippet of issue 5. It could not be opened here either (the issue list was rate limited twice). What review A read in it is handled in A17, and the claim it bears on (row 5) now rests on the source at `ea29835`, with the reviewer's reading marked as such. Chunk 4a: closed. Issue 5 was read in full and confirms that reading (A17). |
| B6 | Claims | Upstream issues 20, 41, 10, 22, 24 not readable by the reviewer | blocking | rejected | No defect claimed: the reviewer could not open the issues, and they could not be opened here either. No statement in the claims file rests on their text now: 20 is listed by title only (rows 16 and 17), 41 is in row 5 (A17), 10 in row 14 (A18), 22 and 24 in row 16 (A19). Where review A read one, the row says it is a reviewer's reading. The verdicts rest on the source, the published history (A20) and the runs. Chunk 4a: 10, 22, 24 and 41 were read in full and confirm those readings (A17 to A19). Only 20 is still by title. |
| B7 | Tests | Test files not readable by the reviewer | blocking | rejected | Not a defect: the test files are public (200 for `tests/test_syscall_sites.py` at `review/issue-3`). Run again in a clean worktree of `8bf7d1c`: 229 passed. The reviewer's question, whether the tests check the fixed behavior, is answered by A25: 18 of the 23 new ones fail on v0.6.1's code, with a published script. Reviews A and C did find weak tests (A2, A3 to A7, A9 to A14), and those now have tests of their own. On this head both runners pass 283, none skipped. |
| B8 | Changelog | PSL1GHT TOC disclosure not checked by the reviewer | blocking | rejected | Not a defect: the disclosure was already in CHANGELOG v0.6.2 at `8bf7d1c` (Known limitations, "PSL1GHT programs still get the wrong `r2`") and in VERIFICATION section 7. Its facts were checked again by running it: this head gives 0x103F4 on the PSL1GHT sample, the saved Ps3GhidraScripts run has the same `r2`, and the private v1.1 line, where this is fixed, gives 0x4AA00. Reviews A and C found the same disclosure. |
| C5 | Claims | Claims removed or reworded, issue evidence is title only | minor | **confirmed** | The gap was real and is smaller now. The removed and reworded statements were checked again: none of the statements the issue lists is left in `src`, `ghidra_scripts`, README or CHANGELOG. The text of issues 1 and 19 was read this time (Dec 14, 2026), the other 22 could not be opened. Fix: VERIFICATION section 7 says which were read, rows 3, 5, 12, 14, 16 and 17 no longer argue from a title alone (A16 to A19), and a reviewer's reading is marked as one. Test: the two docs agree. Still open, as in B5 and B6: issues 5, 10, 20, 22, 24 and 41 in a browser. Chunk 4a: 5, 10, 22, 24 and 41 were read, so seven issues are read and 17 are by title only. Both docs say so, and the only reviewers' readings left in the claims file are about issue 4 (row 17). Of the issues named here, only 20 is open. |
| C6 | NID database | Coverage gap disclosed, "replaces" gone | none | rejected | No defect reported, and the parts that can be checked hold: the README gives 57 names against 203 and says CellScope does not replace `Ps3GhidraScripts`, the counts were measured again with an entry list read from the file (A24), and the repository holds no copy of `nids.txt` (its only NID list is CellScope's own seed, upstream has no license file at `ea29835`). One part was too generous: the word "replaces" is still in the CHANGELOG sentence that says it is gone (A21, left for chunk 4). |
| C10 | Access | Upstream issue bodies were partly unreadable for the reviewer too | unverified | rejected | Not a finding about the branch: this reviewer met the same limit. It is stated in the claims file and in VERIFICATION section 7, with the two issues that could be read (C5). Nothing in the claims file rests on an unread body (B6). Chunk 4a: seven issues are read now, and what the claims file says about 5, 10, 22, 24 and 41 rests on their text. |

## Chunk 4a: checks left open by chunks 1 to 3

### Import entries whose address table is 0 in the Rust programs

**Normal for those programs, not a CellScope bug.** It is 4 corpus files, not 6: the debug and release builds of one program (`rust-hello-world`) and their stripped copies, 3 entries each, which is all 12 warnings. The `rust-http-server` files have the same 3 entries with a real address table, and CellScope reads them.

* Read by hand from the files with no CellScope code: in all 12 entries the size (0x2C), the function count (4, 3 and 13), the library name and the NID table are filled in, and the word at +0x18, the address table, is 0.
* The toolchain leaves it so. In rust-ps3 at `476856b` (the commit the corpus was built from), `ps3/build.rs` writes every entry with that word as 0, and `moldier/src/main.rs` (lines 614 and 638 to 641) fills it after linking only when the program has a symbol `<library>_fstub_table`. With no such symbol it stays 0.
* The symbol tables agree. `rust-hello-world` has the three `_fnid_table` symbols and no `_fstub_table` symbol, and no `.sceStub.text` section, so it has no code that could call an import. `rust-http-server` has all three `_fstub_table` symbols at the addresses its entries hold, and its 20 import stubs are named.

CellScope's warning is right: there is no address to give those 20 names to. Not established: why the linker dropped the slots although the linker arguments ask for them (`--undefined-glob=*_fstub_table`), and what a console does with such an entry.

### The 198 syscall sites outside every function

**All 198 are in one function, `_start`, of the 2 Rust release programs and their stripped copies** (32 + 32 + 67 + 67). The sites and numbers are right. The missing function is a real gap in CellScope, not fixed here (**fixed in chunk 7a**):

* The toolchain writes the entry point's descriptor in the 32-bit form (code address in the first word, `r2` in the second) and every other descriptor in the 64-bit form (rust-ps3 `476856b`, `moldier/src/main.rs` lines 683 to 691). CellScope reads the whole `.opd` in one form, 64-bit, so it rejects that one entry (the warning ".opd: 1 entries failed validation").
* So `_start` is only found by the sweep, which counts as the least certain source. Its end comes out too far (past the next functions), it overlaps functions with a better source, and `prune_overlaps` drops it.
* Tried without changing the repo: giving the walk that one start address puts all 198 sites inside a function and leaves every number as it was.

**Checked independently: 198 of 198 agree.** The start is the first word of the entry descriptor and the end comes from the size of the ELF's own `_start` symbol (the stripped copies have the same `.text` bytes, so the same end). Within those bounds `allpaths.py` (Capstone 6, no CellScope code) gives CellScope's number on every path to each site, with `sc` taken as keeping `r11` and as changing it. `_start` holds exactly 198 `sc` words in the 4 files, so none was missed. With the 784 sites inside functions (A26), all 982 corpus sites are now checked.

### README.md against v0.6.1

Every removed line was traced to its commit (`3ba49de`, and `8d833c3` for the NID sources) and to the row that gives the reason. Two pieces went without one:

* **"inspired by" in the credit to Ps3GhidraScripts.** Claims row 7 finds only "and replaces" wrong, but the rewording took the credit out too ("started after working with"). Unintended. Put back in chunk 4b.
* **"They also inherit Ghidra's PPC64 weaknesses."** It sat between two statements that were checked and removed, and no row gives a verdict on it. Left out, with a row of its own (claims row 19, unproven).

The rest was meant: the replacement and "every API change" wording (rows 1 and 3), the stack trace (row 4), the lost TOC references and the strings that depend on them (row 5), `MakePpcSig.py` (row 6), the syscall shape and "cannot go stale" (row A), and the import pairs as ground truth (review A23). No section, command or install step was lost. README.md is not changed here.

## Chunk 4b: the three doubtful wrapper names, and the public text

### The three doubtful names A7 kept

**All three are dropped. 24 names in the first v0.6.2 draft, 8 after A7, 5 now.** Each function was decoded again with Capstone 6, with no CellScope code. A name stays only when the function does what the syscall of that name does:

| Name it had | What Capstone decodes | Verdict |
|---|---|---|
| `sys_timer_usleep` (two functions) | `mulli r3, r3, 0x3e8` before the `sc`: the argument is in milliseconds, the syscall takes microseconds | dropped |
| `sys_time_get_current_time` | `lwz r3, -0xc(r1)` after the `sc`: it returns the low 32 bits of the seconds, the syscall returns an error code and takes two pointers | dropped |

The rule now also refuses a multiplication and a load of `r3` from the stack after the `sc`. Nothing else was tightened. The 5 that stay (`sys_timer_usleep`, `sys_process_kill`, `sys_process_getpid`, `sys_ppu_thread_yield`, `sys_spu_thread_write_ls`) only load immediates, widen a value, and save and restore the link register around the call. The last one also fixes the fourth argument, the size, at 4.

Measured on the retail game before and after: 453 sites, 451 numbered, the same address and number at every site. Only the three function names went. Tests: one for each refused shape, both of which fail on the old rule, and one that a wrapper saving the link register keeps its name.

### The credit to Ps3GhidraScripts

v0.6.1 said "CellScope was inspired by, and replaces, clienthax's `Ps3GhidraScripts`". "inspired by" is back in README.md. "and replaces" stays out: claims row 7 finds it wrong, issue #3 asked for it to go, and the next sentence says CellScope does not replace it. A test holds both.

### The public text

The v0.6.2 CHANGELOG, README.md, VERIFICATION, the review packet and the reply draft now say the same things as the rows above:

* 0x28 exports are reported, not read (A12).
* Pull request 38 landed, 33 of 38 (A20). 23 new tests, 18 fail on v0.6.1, 10 of 12 for syscall discovery (A25).
* 5 functions on the retail game are named after their syscall, 24 in the first draft (A7), with the reason.
* Known limitations: the wrong `r2` on PSL1GHT programs (C9, fixed in chunk 7b) and the missed `_start` in some Rust programs (chunk 4a, fixed in chunk 7a).

The packet's copies of the claims file, VERIFICATION and the CHANGELOG were made by hand and had fallen behind. `tools/verification/build_packet.py` writes them now, with the table of findings in section 7, and a test fails when the packet differs from its sources. A second test holds the numbers above in the CHANGELOG and the packet.

### The retail game sites, checked with the new `allpaths.py`

All 453 sites were run through the Capstone 6 version, with `sc` taken as keeping `r11` and as changing it. It gives CellScope's number on all 451 numbered sites both ways, and settles neither of the 2 CellScope leaves unnumbered: both reach the function entry with no value. This closes what A26 left pending.

### The independent check cannot be skipped

The tests that run `allpaths.py` skipped when Capstone 6 was missing, so a run could pass with nothing independent checked. They fail now, with the install command in the message. `.github/workflows/tests.yml` is new (the repo had no workflow) and installs `capstone==6.0.0a11` before both test runners. The `dev` extra, README.md and CONTRIBUTING.md name the same version, and a test holds all four to it. The workflow's commands were run by hand on Linux with Python 3.10: 1 failure without Capstone, none with it. The workflow itself had not run on GitHub at that point.

### Every public statement about Ps3GhidraScripts has a row

All public text was searched for the project's name and for wording that points at it without the name. The claims file has a new section, "Statements v0.6.2 makes about Ps3GhidraScripts", with 16 rows, each checked again at `ea29835`, and two new rows for v0.6.1 statements:

* Row 19, "They also inherit Ghidra's PPC64 weaknesses": unproven, stays out.
* Row 20, "A stale table baked into a release is exactly the failure this toolkit exists to avoid": still in README.md and in the NID data README until now. It does not name Ps3GhidraScripts, but read beside row 12 it can only point at its table. Removed in both.

Two tests hold this: every quoted sentence must still be in its file, and no other public file may name the project without being added to the list.

## Chunk 5: the last runs at `bf3ca91`

Run on Dec 15, 2026, on Linux with Ghidra 12.2 and JDK 25, the same downloads as the runs at `8bf7d1c` (same SHA-256).

| Check | Recorded | Now |
|---|---|---|
| Tests, both runners | 293, 0 skipped | 293, 0 skipped |
| Ghidra smoke test | 53 of 53 | 53 of 53 |
| Retail game: `sc` sites, numbered, wrapper names | 453, 451, 5 | 453, 451, 5 |
| Retail game: imports, named by CellScope | 203, 57 | 203, 57 |
| Retail game: every count `ghidra-import` prints | at `8bf7d1c` | the same, except wrapper names, 24 then and 5 now (A7) |
| SDK-built PRX: `sc` sites, numbered | 7, 7 | 7, 7 |
| SDK-built PRX: imports, exports, all named | 8, 3 | 8, 3 |
| SDK-built PRX: functions | 847 | 847 |

* **SDK-built PRX, names.** `compare_imports.py` was run on the PRX for the first time since it was rewritten: 11 entries, 11 names from each tool, the same 11. This first said that all 11 hash: the 8 imports do, and the 3 exports are fixed NIDs (R2-10).
* **SDK-built PRX, one reference more than at `8bf7d1c`** (19,193, was 19,192). At `srawi r9, r8, 5` the old decoder took `r8` as the register written, so it lost the 0 in `r8`. The fix for operations that write RA keeps it, and the `addi r8, r8, 1` after it now gives a known value. No site, name or function changed.
* **SDK-built PRX, errors while applying.** `ghidra-import` finishes with exit code 0 but reports 29 errors, and 3 of 4 switch tables not applied. The run at `8bf7d1c` prints the same lines, so the review fixes did not cause it. The errors printed are overlaps and duplicate names at the import stubs. NOT fixed.
* **CI.** The workflow already had `windows-latest` next to `ubuntu-latest` and read-only permissions. Its two actions are now pinned to full commits.

## Second review: findings on `da3794e`

A second outside review of the branch at `da3794e` gave 18 findings, 3 of them blocking. They are numbered R2-1 to R2-18 in the reviewer's order and are not part of the 44 above. The area names the earlier row a finding is about. Chunk 6a settles the three blocking rows, R2-15 and R2-16, chunk 6b R2-4 to R2-9, and chunk 6c the other 7. All 18 are confirmed. 17 are fixed. R2-18 is a limit and not a defect: what cannot be reproduced is now listed.

| ID | Area | Finding | Severity given | Status | Evidence and fix |
|---|---|---|---|---|---|
| R2-1 | A3, numbering | The backward branch fix corrects the site but leaves `Function.syscall` with the old number, so the JSON can show an unknown site in a function that reports 801 | blocking | **confirmed** | Reproduced at `da3794e` with the 801/802 case of A3: the site is unknown and the function reports 801. The fault went the other way too: a number found by the all paths check, at a merge, left the function with none, and a number out of range was reported. Fix: `find_syscalls` writes its result back to `Function.syscall_sites` and `Function.syscall` (the first numbered site). Tests: `test_review2_syscall_sites.py`, 4 for this row, 3 fail at `da3794e`. Measured: the sites and their numbers are the same on the retail game, the SDK-built PRX and the 22 corpus ELFs. One count changed: 134 functions of the retail game report a number, 132 before. The 2 are functions whose site was numbered at a merge. The corpus stays at 624 and wrapper names at 5. |
| R2-2 | A4, register tracking | Several indexed update forms (lbzux, lhzux, lhaux, lwaux, stbux, sthux) are not recognized, so a stale number in `r11` survives | blocking | **confirmed** | Reproduced at `da3794e`: `li r11,801; lbzux r3,r11,r4; sc` gave 801. Capstone 6 was asked for every primary opcode 31 word and every displacement load and store: 27 forms write their base, and CellScope missed 14. Indexed: lbzux, lhzux, lhaux, lwaux, stbux, sthux, lfsux, lfdux, stfsux, stfdux (it knew only lwzux, ldux, stwux, stdux). Displacement, the same fault: lfsu, lfdu, stfsu, stfdu. Fix: `ppc.decode` names all 27 and `UPDATE_FORMS` lists them, so the code walk, the all paths check, the straight-line rule and the call argument pass all see the write. Tests: `test_review2_update_forms.py`, 7 tests, 6 fail at `da3794e`, and one holds the list to Capstone. Measured on the 22 corpus ELFs of `v1.1` before and after: 982 sites, all numbered, the same addresses and numbers, and the same functions, names, references and call arguments. `allpaths.py` agrees on 784 of 784 sites inside functions. One of the 14 forms appears in their functions, once (lbzux). The retail game (453 sites, 451 numbered) and the SDK-built PRX (7, 7) were run too: nothing changed, references and switch tables included. |
| R2-3 | Syscall discovery | The walk records `sc` after the code has become unreachable, so a branch over data that holds `0x44000002` makes a site that is not there | blocking | **confirmed** | Reproduced at `da3794e`: `li r11,801; b` over a data word `0x44000002` gave a site numbered 801, and a real wrapper with such a word kept no name. Fix: after the walk, `find_syscalls` follows every path from the start of the function, its recovered switch cases and every address in it that another function refers to, and drops an `sc` none of them reaches. Skipping code by the walk's own flag would be wrong: a loop body entered only by a later branch looks unreachable at that moment. When a reached computed jump has unknown targets, nothing is dropped. Tests: 5 for this row, 2 fail at `da3794e`, and 3 hold what must stay (the loop body, code after an unknown jump, code another function jumps into). Measured on the retail game, the SDK-built PRX and the 22 corpus ELFs: no site dropped (453, 7 and 982), and `allpaths.py` agrees on 458 of 458 and 784 of 784 sites inside functions. |
| R2-4 | A7, wrapper names | The rule still allows immediate arithmetic, rotates and conditional branches: `li r11,141; sc; li r3,0; blr` is named though it drops the result | should fix | **confirmed** | Reproduced at `22e0e01`: 12 shapes that do more than make the call were tried, and 11 were named, the reviewer's `li r11,141; sc; li r3,0; blr` among them. The others include `addi r3,r3,100` before the `sc`, a shift of the result, a branch around the `sc`, a loop back to it, and `li r3,-1` on one path. Fix: the rule now lists what is allowed instead of what is not, and follows the paths. Every path has to make the call, once, and return with `r3` as the kernel left it or widened from 32 bits. Before the call a register may be moved, widened or set to a constant. The text was too strong as well. "Only a real syscall wrapper" and "nothing but make that call" are gone from the CHANGELOG and README, which now give the rule and say that an argument may be a constant (`sys_spu_thread_write_ls` on the retail game always sends a size of 4). Tests: `test_review2_wrapper_names.py`, one with the 12 refused shapes, which fails at `22e0e01`, and one with 7 shapes that keep the name. Measured on the retail game: the same 5 names, 453 sites and 451 numbers. The SDK-built PRX and the 22 corpus programs have no such names before or after, and nothing else changed. |
| R2-5 | A26, independent check | `allpaths.py` leaves out a predecessor it cannot decode before its failure check sees it, and does not check that the address given holds an `sc` | should fix | **confirmed** | Both parts reproduced at `22e0e01`. With one good way into an `sc` and an undecodable word as the other, the script said "on every path". The same happened for a word missing from the file. Given the address of a `nop` it gave a verdict too. Fix: a way in that cannot be read fails the path and is named, and an address that does not hold `0x44000002` (or is not aligned, or lies before the first function) gets no verdict and exit code 1. One more silent gap turned up while checking this: Capstone does not mark `ba` and `bca` as relative branches, so the script had no target for them and lost that way in. Targets are now worked out from the word, and a test goes over every `b` and `bc` form. Tests: `test_review2_allpaths.py`, 9 for R2-5 and R2-6, 8 fail at `22e0e01`. Rerun with the new script: 451 of 451 numbered sites on the retail game and neither of the other 2, 7 of 7 on the SDK-built PRX, 784 of 784 corpus sites inside functions and 198 of 198 in the Rust `_start`. No count changed, so no earlier verdict rested on the gap. |
| R2-6 | A26, independence | The test only searches for the word cellscope, both tools find predecessors the same way and share a blind spot at computed jumps, and the reply overstates what agreement shows | should fix | **confirmed** | All three parts hold. The test only looked for a word in the source. Both tools find the ways into an instruction the same way: the one before it and the direct branches to it. So both would miss a computed jump (`bctr`) that lands before an `sc`, and the reply and the script's README ("cannot hide in both") said more than agreement shows. What the evidence supports: the script imports only Capstone and the standard library and runs with CellScope out of reach, so a wrong decode in CellScope shows up as a difference. It does not support that no path was missed. Fix: the README of the scripts, VERIFICATION section 3, the CHANGELOG and the reply now say that, and "independent" and "shares no code" are gone from them. The script names every computed jump in the function in its verdict. The test now checks the imports and runs the script with `python -I` in an empty folder. No test can show that code was not copied, and none claims to. How much the blind spot matters, measured: 0 of the 453 retail sites, 0 of 7 on the SDK-built PRX and 0 of the 982 corpus sites sit in a function with a computed jump. Jumps in from another function are still not looked for. Older text in this file that calls the script independent (A26, chunks 4a and 4b) is left as it was written and should be read with this row. |
| R2-7 | A10, exported symbols | The data symbol index takes only `STT_OBJECT`, not `STT_TLS`, even for TLS entries | should fix | **confirmed** | Reproduced at `22e0e01`: a TLS entry with an `STT_TLS` symbol at its address got no name. Taking `STT_TLS` the way `STT_OBJECT` is taken would not have fixed it, because the value of an `STT_TLS` symbol in a linked file is an offset into the TLS template and not an address (ELF TLS rules, for example Oracle's Linker and Libraries Guide, "Thread-Local Storage Section"). The PSL1GHT programs show it: `t_reentp` is at 0 and `t_reent` at 8, with `PT_TLS` at 0x43278 in `sys/threadtest`. Fix: TLS symbols have their own index, by offset and by `PT_TLS` address plus offset, with offset 0 allowed. No reference found says which of the two a TLS entry's address word holds, so both are tried and the name counts only when it hashes to the NID. A TLS symbol never names a function or variable entry. An ordinary data symbol no longer names a TLS entry, which had no source either. Tests: `test_review2_tls_symbols.py`, 6, of which 3 fail at `22e0e01`. Measured: none of the 24 programs (retail game, SDK-built PRX, 22 corpus) has a TLS entry, so this rests on hand-built tables only, and the names harvested from all 24 are the same before and after. |
| R2-8 | A13, table walk | `_walk` stops after 8,192 steps with no warning about what it did not read | should fix | **confirmed** | Reproduced at `22e0e01`: a good export entry after 32 KB of other bytes was lost. When the bytes were not zero there was a warning about the bytes passed over, but none saying that the rest of the table was never read. When they were zero there was no warning at all. Fix: the walk still stops after 8,192 steps, so a damaged range cannot keep it busy, and now it reports the address range it did not read. The entries in that range are still not found, so the CHANGELOG now gives the limit next to the promise that skipped entries are reported, and says that zero padding is passed over without a word. Tests: `test_review2_table_walk.py`, 2: one for the report, with zero and nonzero bytes, which fails at `22e0e01`, and one that an entry on the last allowed step is still read. Measured: the same libraries, names and warnings on the retail game, the SDK-built PRX and the 22 corpus programs, and no table there comes near the limit. |
| R2-9 | A22 and A24, import comparison | `compare_imports.py` matches by NID alone, so a missing and a duplicate entry can cancel out. Extra CellScope names are not hashed, and a missing entry alone does not fail the run | should fix | **confirmed** | All four parts reproduced at `22e0e01`. One import was removed from CellScope's list and a second copy of another entry was added with its NID: the script found nothing wrong. A wrong library, kind or direction went unseen too. A surplus name was never hashed, and a missing entry left the exit code at 0. Fix: an entry is now the NID word at one address. The script's own walker gives each one's NID, library, kind, direction and address slot, and all of them are compared. Every CellScope name is hashed, the surplus ones too, and an entry left out, listed twice, added or described differently makes the exit code 1. For a PRX the script still has only the NID labels, so there it compares the NID at each address and no more. Tests: `test_review2_compare_imports.py`, 6, and the exit code in the A24 test. All 7 fail at `22e0e01`. Rerun: retail game 203 entries (57 and 203 names), PSL1GHT sample 166 (66 and 166), SDK-built PRX 11 (11 and 11), every entry matched and every count as before. The new walker was also held against CellScope on the 22 corpus programs, without Ps3GhidraScripts' labels: 3,476 entries, 3,396 listed by CellScope with the same details. The other 80 are the imports with a zero address table in the 4 `rust-hello-world` files, 20 in each, which CellScope rejects with a warning (chunk 4a). |
| R2-10 | A22, fixed NIDs | Nine upstream names are fixed NIDs and the script knows six (`module_stop_level`, `fini` and `init` are missing). The text says all 11 PRX names hash, but 3 are fixed NIDs | should fix | **confirmed** | All three parts hold. Hashing all 9,100 entries of `nids.txt` at `ea29835` gives 9 that do not hash: lines 1009, 1383, 2596, 3731, 4707, 5992, 7136, 7187 and 7470. `compare_imports.py` at `10c3173` rejects 3 of them, `module_stop_level`, `fini` and `init`. On the SDK-built PRX 8 of the 11 names hash and 3 are fixed NIDs (`module_start`, `module_stop`, `module_info`), so "all of them hash" was wrong. Fix: the script knows all 9, accepts all 9,100 entries, and counts names of a fixed NID apart from names that hash. Six are RPCS3's. The other 3 have no source but `nids.txt`, and the script says so, and CellScope itself does not give those names. VERIFICATION section 4, claims row 13 and the chunk 5 note are corrected. Tests: `test_review2_fixed_nids.py`, 3 tests, 2 fail at `10c3173`, 1 holds that CellScope leaves the 3 names alone. No result of the earlier runs changes, only how 3 names of the PRX are counted. |
| R2-11 | A23, harvest | `HarvestResult.merge()` drops an export when the same name was seen as an import first, so the result can depend on file order | should fix | **confirmed** | Reproduced at `10c3173` with the same names once as imports and once as exports. With the exports first, two names are enough to settle the PS3's hash. With the imports first, the exports were dropped and no hash variant was found. A name guessed from strings hid an export the same way. One more cause turned up: `harvest_corpus` took folders in the order the disk lists them, which differs between systems. Fix: of two pairs with the same NID and name, `merge` keeps the one that is better evidence (a symbol before a guess, an export before an import whose name had to hash), and folders are read in name order. Tests: `test_review2_harvest_order.py`, 4 tests, 3 fail at `10c3173`. The effect was small: it only touches runs with `--nid-corpus`, and without a settled variant CellScope uses the PS3's hash anyway, and none of the recorded runs used that option. NOT changed: when two files export different names under one NID, the order they are read in still decides which is used, but that order is now the same on every system. |
| R2-12 | A20, history claims | The history audit does not search for SELF handling, license files or other signature scripts, so the claims that none ever existed are not shown | should fix | **confirmed** | Confirmed for what was published: the audit searched for 4 words, so nothing in the repo showed the absence of a license file, of any SELF handling or of a signature script under another name. The audit now also lists every file that any branch, tag or pull request has held (26), opens the one `.zip` that was committed for a time (21 files), and searches for SELF as a word, decrypt, signature, FidDb and license. Run again on a fresh mirror on Dec 15, 2026: the 97 commits and 38 pull requests are unchanged. The absences hold: no license or copying file, SELF nowhere, and one Python script, which finds switch targets. The wording was still too strong in places. Row 6 now says no such script was found and what is not covered, row N8 names the Apache headers two sets of scripts have or had, and the method section says what a search cannot show. Two more statements did not hold as written: README line 5 was line 6 in older commits, and the letters EBOOT are in NID names only. Tests: `test_review_claims.py`, 2 for this row, both fail at `10c3173`. |
| R2-13 | Claims row 16 | The claims file says Ps3GhidraScripts finds `.opd` by name. Its source searches section addresses with the entry pointer | should fix | **confirmed** | Read again at `ea29835`: `AnalyzePs3Binary.java` lines 51 to 62 go through the section addresses and take the section before the first one that starts after the entry pointer. No name is compared. The explanation of the synthetic file was incomplete too. The log of that run shows "Could not find OPD" (line 64), then an exception at line 71, where the script goes on with address 0. The cause is still that the file has no section headers, because the section list the search uses is built from them (`Ps3ElfUtils.parseSections`). Claims rows 16 and N11 and VERIFICATION section 5 are corrected. The verdicts do not change. A test in `test_review_claims.py` holds the wording and fails at `10c3173`. |
| R2-14 | A1, A2 and C7, spelling | At 341 RPCS3 drops the leading underscore, it does not add one, and `spelling_key()` strips any trailing digits, so some wrong names could pass | minor | **confirmed** | Both parts hold. The snapshot and `RPCS3_SPELLINGS` show three kinds among the 13: RPCS3 has a leading underscore more on 11, one less at 341 (`sys_memory_container_create`, psdevwiki `_sys_memory_container_create`), and a version number at 3. README, CHANGELOG, the claims file and the code comment spoke of adding only. `spelling_key` at `10c3173` takes `sys_process_exit9` for `sys_process_exit3` and `___sys_ppu_thread_exit77` for `_sys_ppu_thread_exit`, so a wrong name at one of the 13 numbers could pass the snapshot check. The other 99 have to match letter for letter. Fix: `same_call` replaces it and allows one leading underscore more or less, or a version number that only RPCS3's name has. The text now says the 13 differ by one leading underscore or a version number. The reply already said it without a direction. No entry of the table was wrong: 112 of 112 agree with `lv2.cpp` at `33afa21`, checked again Dec 15. Tests: `test_syscall_table.py`, 2 for this row. |
| R2-15 | CHANGELOG | The SDK-built PRX limitation is missing, and the reply names only two open problems | should fix | **confirmed** | Chunk 5 recorded 29 errors, 3 of 4 switch tables not applied and exit code 0, only in this file. Fix: a Known limitations entry in the v0.6.2 CHANGELOG, and the reply lists three. The behavior itself is NOT fixed. *(Fixed in chunk 7c. The entry and the list in the reply are gone.)* |
| R2-16 | Reply draft | "Every `sc` still keeps its number" contradicts the two unknown sites, "every place the two tools disagree" is more than VERIFICATION covers, and the order of events around the X post is not shown | minor | **confirmed** | All three were in the reply and are corrected: 451 numbered and 2 unknown, what VERIFICATION covers and what it does not, and the X post was taken out. It is back since chunk 6b, and since chunk 6c it links the post, which is clienthax's and not mine, and gives the order: the issue was opened at 20:50:12 UTC on Dec 12, 2026 (GitHub), the post went up at 20:51:15 (worked out from the number in its link, the page itself could not be opened by a script), and v0.6.1 was released at 21:11:44 (GitHub). The first sentence was in the CHANGELOG too, corrected there. Reading the whole reply against this file, VERIFICATION and the claims file gave five more corrections: the 13 names RPCS3 spells differently are mentioned (A1), the variable-only and entry size fixes are said to be tested on hand-built tables only (C9, VERIFICATION section 5), "All 20 rows" is now 20 and 16, three things are still wrong and not two, and "Both come from CellScope reading the whole `.opd` table in one form" is true only of the Rust programs. |
| R2-17 | A25, PR text | The PR #4 text is out of date: 0x28 exports read, 229 tests, 22 new tests, all names identical, Linux only | should fix | **confirmed** | Read on Dec 15, 2026, the description of PR #4 still says what the reviewer lists. I post it separately from the branch, and a new text for the current branch is written. It says that 0x28 exports are reported and not read, gives the current test count, names the 13 spelling differences, gives both reviews, and says the tests run on Linux and Windows. The description on GitHub is out of date until then. |
| R2-18 | Reproducibility | The retail and SDK results, the v0.6.1 baseline run and the detailed CI logs could not be checked by the reviewer, who has neither the binaries nor the logs | minor | **confirmed** | True, and it cannot be fixed: the retail game and the SDK-built PRX, and the dumps made from them, cannot be shared. The packet now has section 8, "What outsiders can't reproduce", with what rests on those files and what anyone can rerun. The v0.6.1 baseline is on the second list: `baseline_tests.py` needs only this repository. CI logs need a GitHub sign-in, and the same tests can be run locally. |

**Seen on the way to R2-2, NOT fixed and not from the review.** `lfs` and `lfd` name a float register, but the code walk treats it as the general register with the same number, so `lfs f9` makes it forget `r9`, or take a pointer read from memory as `r9`. The walk that recovers structs ignores the base write of every update form, the ones known before included, so field offsets after one can be wrong.

## Chunk 6c: the last runs for the second review

Run on Dec 15, 2026 at `c6423a5`, the last commit that changes code or scripts, and compared with the run at `10c3173` and with the numbers recorded in chunk 5. Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1, Capstone 6.0.0a11.

* **22 corpus programs.** 982 sites, all numbered. `allpaths.py` agrees on 784 of 784 inside functions and on 198 of 198 in the Rust `_start`.
* **Retail game.** 453 sites, 451 numbered, 5 functions named after their syscall, 134 that report a number, 57 of 203 imports named. `allpaths.py` agrees on 451 of 451 and settles neither of the other 2.
* **SDK-built PRX.** 7 sites, all numbered, `allpaths.py` agrees on 7 of 7. 11 names: 8 hash and 3 are fixed NIDs, counted apart since R2-10.
* **`compare_imports.py`.** 166 entries in the PSL1GHT sample, 203 in the retail game and 11 in the PRX, none left out, added or described differently.
* **Ghidra.** Smoke test 53 of 53. `ghidra-import` of the retail game and of the PRX prints the same counts as in chunk 5, line for line, the PRX's 29 errors included.

No site, number, name or function differs from `10c3173`.

## Chunk 7a: the entry point's descriptor, and `_start`

Found in chunk 4a while checking A26. It was listed as a known limitation. I decided on Dec 15, 2026 that v0.6.2 fixes it.

| Where | Finding | Status | Evidence and fix |
|---|---|---|---|
| `_start` in Rust programs | The entry point's descriptor is rejected, so `_start` is not a function and its 198 syscall sites belong to none | **confirmed, fixed** | Reproduced at `a5ba586`. The entry point's slot is now also tried in the 32-bit form. Tests: `tests/test_entry_descriptor.py`, 8, of which 7 fail at `a5ba586`. The other one holds the rejection of 6 kinds of bad descriptor. |

**The check that rejects it**, at `a5ba586`: `src/cellscope/ps3/opd.py` line 106, `and space.is_executable(code)`, in `_plausible_descriptor_pair`. `_read_table` (lines 113 to 142) reads every slot of a 24-byte table as `{u64 code, u64 toc, u64 env}`, calls the check at line 135, and counts the slot as bad at line 140.

**The values**, from `rust-hello-world-release.elf` (`.opd` at 0x30088, 17 slots of 24 bytes, `e_entry` 0x30208):

| Slot | First doubleword | Second | Third |
|---|---|---|---|
| 0x301F0, the one before | `00000000 000152A0` | `00000000 00028558` | `000152A0 00028558` |
| 0x30208, the entry point | `00010854 00028558` | `00000000 00028558` | `00010854 00028558` |

Every slot holds the 32-bit pair `{u32 code, u32 toc}` in its third doubleword. In the entry point's slot the same pair also replaces the first doubleword. Read as 64-bit, its code address is 0x1085400028558, which is mapped nowhere, so the check is right about that number and wrong about the slot. The pair in it is good: 0x10854 is `_start` and 0x28558 is the `r2` of the other 16 descriptors.

With no descriptor for it, `_start` is left to the sweep and then dropped as an overlap, as chunk 4a describes.

**The fix.** The check itself is unchanged. When a 24-byte table has a rejected slot and `e_entry` points at the start of it, the slot's first two words are tried as `{u32 code, u32 toc}`. They must pass the same check, and the `r2` must be one that another descriptor of the table uses. In any other case the slot stays rejected and is reported. The tests cover a code address in data, nowhere, or not aligned, an `r2` that is nowhere, zero, or used by no other descriptor, and the same bytes in a slot that is not the entry point's.

**Also found: the same fault without a section table.** There the table is found by growing from `e_entry`, which stopped at the rejected slot and gave no warning. Both are fixed. That path also judged the entry size from the entry point's slot on, where this form looks like an 8-byte table, so 24 bytes is now tried when 8 finds nothing.

**The test program.** `rust-hello-world-release.elf` (open source, MIT or Apache-2.0) is now in `tests/corpus`, with its source, checksum and license notices. `release_check.py` accepts a binary only when that manifest lists it with its checksum.

### The runs, before (`a5ba586`) and after

Every site, number, name, function, reference, descriptor, library entry and warning was compared, not only the totals.

| | Before | After |
|---|---|---|
| 22 corpus programs, sites | 982, all numbered | the same |
| Inside functions | 784 | 982 |
| `allpaths.py` agrees, inside functions | 784 of 784 | 982 of 982 |
| Retail game | 453 sites, 451 numbered, 5 names | no difference in any field |
| SDK-built PRX | 7 sites, 847 functions | no difference in any field |

18 of the 22 corpus programs do not differ in any field. The other 4 are the Rust release programs and their stripped copies:

* All 198 sites moved from no function to `_start`. No address, number or name changed.
* Each has one descriptor more, reports `_start` as its entry point, and no longer warns about a rejected entry.
* The 2 with symbols gain one function, `_start`, and no reference changes.
* The 2 stripped copies now have exactly the function starts and the references of the copies with symbols. Before, `rust-hello-world-release` was short of 2 functions and 13 references. `rust-http-server-release` was short of 5 functions and 100 references, and had 3 functions and 1 reference that the copy with symbols does not have. Those 3 were guesses of the sweep inside real functions.

No function that holds one of the 982 sites has a computed jump, `_start` included.

**Ghidra 12.2**, `ghidra-import` of the 4 programs before and after: exit code 0 each time, every site inside a function, no function lost apart from the 3 wrong guesses. The 2 programs with symbols print 12 errors where they printed 10. Two of the 12 are about the body of `_start`, which overlaps the functions after it, and for which Ghidra keeps its own. Smoke test 53 of 53.

**Seen, not fixed:**

* The end of `_start` is too far, past 5 small functions after it in `rust-hello-world-release`. The walk runs on after a last call that never returns. 10 other functions of that program overlap the next one in the same way at `a5ba586`, so it is not about the descriptor.
* The 4 Rust debug programs have no descriptor table in CellScope. Their `r2` lies past the end of the mapped data, so every descriptor fails the check. Their 4 sites each are inside functions.

## Chunk 7b: the wrong `r2` on PSL1GHT programs

Listed as a known limitation since v0.6.2 was first drafted (C9, B8). I decided on Dec 15, 2026 that v0.6.2 fixes it.

| Where | Finding | Status | Evidence and fix |
|---|---|---|---|
| TOC (`r2`) | All 14 PSL1GHT programs of the corpus get `r2` 0x103F4, which is the address of `_start` | **confirmed, fixed** | Reproduced at `22e571c`, with and without a section table. All 14 now get the `r2` of their own descriptors. Tests: `tests/test_toc_past_the_end.py`, 9, of which 6 fail at `22e571c`. The other 3 hold the `r2` of programs shaped like the retail game and the SDK-built PRX, and the rejection of an `r2` with nothing mapped 0x8000 before it. |

**Which programs.** An `r2` points 0x8000 past the start of the TOC. When the TOC and what follows it in its segment are smaller than that, `r2` lies past the end of the mapped data. That is so in every PSL1GHT program of the corpus: 7 programs and their stripped copies. The 4 Rust debug programs have the same fault with another result. Their `r2` is 0x82A48 (`hello-world`) and 0x929F8 (`http-server`) in every descriptor, and CellScope says 0x82A50 and 0x92A00.

**The check that rejects them**, at `22e571c`: `src/cellscope/ps3/opd.py` line 109, `and space.is_mapped(toc)`, in `_plausible_descriptor_pair`. All descriptors of the table fail it, so the good table is thrown away.

**Where the wrong value comes from.** `resolve_toc_base`, lines 341 to 346:

```
entry = elf.header.e_entry
if entry and not space.is_executable(entry):
    toc = space.try_u32(entry + 4)
    if toc and space.is_mapped(toc):
        votes.append((toc, "entry point descriptor +4", 0.85))
```

A PSL1GHT program's entry point is a descriptor of its own, outside `.opd`, and holds the code address twice. It has no `r2` in it. `_start` loads `r2` itself. The check asks only whether the address is mapped, and code is mapped. In the Rust debug programs the value is the last resort, `.toc` + 0x8000 at 50%, and is 8 too high because the 8 bytes of `.got` come before `.toc`.

**The values**, from `psl1ght-sys-threadtest.elf` (data ends at 0x43278):

| | Wrong | Right |
|---|---|---|
| `r2` | 0x103F4 | 0x4AA00 |
| Read from | the second word of the entry point's descriptor at 0x10000000, `000103F4 000103F4` | all 426 slots of `.opd` at 0x402D8, the first `00000000 00010200 00000000 0004AA00 00010200 0004AA00` |
| What is there | `._start`, the first instruction the program runs | 0x8000 past 0x42A00, where `.got` starts at 0x42AC8 |
| The program itself | `_start` overwrites it with its first instruction, `li r2, 0` | `_start` loads it at 0x10434, `ld r2, 8(r2)` from 0x40370, which holds 0x4AA00 |
| `ld rX, off(r2)` in the code that land in `.got` | 0 of 372 | 371 of 372, the other one is that load in `_start` |

**The explanation given until now was wrong.** The CHANGELOG, README.md and VERIFICATION said that CellScope reads the 64-bit descriptors as 32-bit ones, and that 0x103F4 is the low half of the first descriptor's code address. The first descriptor's code address is 0x10200. The value comes from the entry point's own descriptor, which is a 32-bit one.

**Also found: without a section table the fault has a second cause.** The table is then looked for by a scan (`find_opd_table`, strategy 3) that steps 24 bytes at a time from the start of the segment. `.opd` starts 0x2D8 bytes in, which is not a multiple of 24, so the scan steps past every descriptor. Accepting the `r2` alone would fix 1 of the 7 programs there.

**The fix.** Three changes in `src/cellscope/ps3/opd.py`:

* A descriptor's `r2` is accepted when it is mapped, or when the address 0x8000 before it is.
* The second word of the entry point's descriptor counts as evidence for `r2` only when it is not an address in code.
* Outside a run of good descriptors, the scan tries every 8-byte boundary.

I decided on Dec 15, 2026 that the 4 Rust debug programs, which are not PSL1GHT, are corrected by the same rule.

**The test program.** `psl1ght-sys-threadtest.elf` (open source, MIT, with newlib's BSD-style licenses) is now in `tests/corpus` beside the Rust one, with its source, checksum and license notices. It is the PSL1GHT sample of VERIFICATION. The retail game and the PRX cannot be shipped, so the tests hold the value, the evidence and the confidence on hand-built programs of the same shape. On the real files the runs below hold them.

### The runs, before (`22e571c`) and after (`d8fd862`)

Every field of every site, function, reference, descriptor, library entry, name, string, call site and warning was compared.

| | Before | After |
|---|---|---|
| Retail game | `r2` 0x724C38, 453 sites, 451 numbered, 18,349 functions, 255,600 references | no difference in any field |
| SDK-built PRX | `r2` 0x6E280, 7 sites, 847 functions, 19,193 references | no difference in any field |
| 4 Rust release programs | | no difference in any field |
| 22 corpus programs, sites | 982, all numbered, all inside functions | the same addresses and numbers |
| `allpaths.py` agrees | 982 of 982 | 982 of 982, retail game 451 of 451, PRX 7 of 7 |

The other 18 programs differ. All of it follows from the table being read. The symbols of the programs, which CellScope does not need for this, say which side is right.

| Program | Wrong `r2` | Right `r2` | Functions | Wrong starts gone | True starts found | References |
|---|---|---|---|---|---|---|
| `audio-audiosync` | 0x103F4 | 0x4A700 | 340 to 391 | 173 | 224 | 4,606 to 6,194 |
| `graphics-blitting` | 0x103F4 | 0x5DD00 | 746 to 937 | 366 | 557 | 6,261 to 8,478 |
| `network-httptest` | 0x103F4 | 0x4BC00 | 537 to 587 | 189 | 239 | 5,611 to 7,270 |
| `spu-spurs` | 0x103F4 | 0x4B400 | 467 to 518 | 180 | 231 | 5,174 to 6,745 |
| `spu-sputhread` | 0x103F4 | 0x4A500 | 324 to 375 | 174 | 225 | 4,523 to 6,062 |
| `sys-msgdialog` | 0x103F4 | 0x5DA00 | 715 to 902 | 337 | 524 | 5,752 to 7,584 |
| `sys-threadtest` | 0x103F4 | 0x4AA00 | 375 to 426 | 178 | 229 | 4,726 to 6,264 |
| Rust `hello-world`, debug | 0x82A50 | 0x82A48 | 1,373 to 1,722 | 183 | 532 | 14,643 to 17,826 |
| Rust `http-server`, debug | 0x92A00 | 0x929F8 | 1,398 to 1,753 | 191 | 546 | 15,310 to 18,558 |

These are the stripped copies. With symbols the code functions and their references are now the same as in the stripped copy.

* **Descriptors.** PSL1GHT programs had 59 to 167 false ones, pairs of import stub pointers read as `{code, r2}`, each giving one stub a wrong `r2` of its own. They are gone, and 375 to 937 real ones are read. The Rust debug programs had none and have 132 and 131.
* **Functions.** Every address that has a descriptor is now a function, in all 9 programs. In the PSL1GHT programs there is no other code function. No function that went was at such an address: the old ones were guesses of the sweep, most of them inside real functions. 15 functions of the 2 Rust debug programs with symbols end earlier, each now where a symbol says a function ends.
* **Sites.** 45 to 57 sites in each PSL1GHT program move to another function. All 370 sites of the 7 programs with symbols are now in the function whose symbol covers them. Before, 36 were.
* **References.** The only TOC references were 17 to 24 per program, all to 0x103F4, the address of `_start`. They are gone. New are 332 to 495 TOC loads, the data and the 36 to 82 strings behind them, 11 to 14 switch tables with the branches in their cases, and 4 to 7 calls through pointers. In the Rust debug programs each TOC load moved down by one 8-byte slot, and what was read through it changed with it: 50 strings instead of 31, and 52 instead of 31.
* **5 references of `graphics-blitting` are gone and not replaced.** They are loads through `r30` at 0x14998 to 0x149A8, and its step at 0x14C70, which adds 0x10 on each turn of a loop. The cases of the switch in that function were not followed before, so `r30` looked constant.
* **Names.** Functions of programs with symbols now have their symbol's name. Before, a symbol only named its descriptor. That includes the import stubs: one called `imp_sys_prx_stop_module` is now `sysPrxStopModule`, PSL1GHT's name for it. The import list keeps the NID name. 27 more imports have a NID name: `sys_config_start` and 5 others in 3 programs, and 9 `inet_` names in `network-httptest`. Each hashes to its NID. No NID name was lost or changed. `compare_imports.py` on the PSL1GHT sample: 72 names, was 66, all the same as Ps3GhidraScripts gives.
* **Entry point.** The Rust debug programs now report `_start`'s code, as the release ones do since chunk 7a.
* **Warnings.** 2 are gone: "no .opd section and entry point did not land in a descriptor table" (PSL1GHT), and "no descriptor table located" (Rust debug). None is new.

**Without a section table** the 7 PSL1GHT programs and the 2 Rust debug programs get the same `r2` as with one.

**Ghidra 12.2**, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1. Smoke test 53 of 53. `ghidra-import` of 4 of the changed programs, before and after, exit code 0 each time. In the PSL1GHT sample `r2` was 0x103F4 at 842 of 925 functions and a wrong value of its own at the other 83. It is 0x4AA00 at all 851 now. The PRX prints the same lines as before. The retail game was not imported again, because the analysis that goes in is the same in every field.

**Seen, not fixed:**

* In a PSL1GHT program with symbols, CellScope also lists a function at each descriptor that has a symbol, 425 in the sample, because it takes the symbol's address for code. Ghidra prints 424 errors about them, before and after.
* The entry point of a PSL1GHT program is still given as the address of its descriptor, 0x10000000, not as the code at 0x103F4.

## Chunk 7c: the errors on the SDK-built PRX, and `ghidra-import`'s exit code

Listed as a known limitation since chunk 6a (R2-15). `ghidra-import` of the PRX built with Sony's SDK printed 29 errors, applied 1 of 4 switch tables and exited with code 0.

### The 29 errors have one cause

**A PRX from Sony's linker keeps its symbol values as offsets into their sections**, the way an object file does. CellScope and Ghidra's ELF loader both read them as addresses. `.text` starts at address 0, so symbols there are right by luck, and every other one lands somewhere in the code.

How it was checked: a symbol whose value and size fit its section in only one of the two readings tells them apart. 1,447 symbols of the PRX do. 1,446 fit as offsets and none as an address. The one left, `__global_base__`, marks the TOC base 0x8000 past its section and fits neither. In the 11 corpus programs with symbols, all ordinary executables, none fits only as an offset. The NIDs agree: read as offsets, the names of the 8 import stubs hash to the NIDs of the 8 stubs they land on.

| Cause at `39d7186` | Errors | Example | Reported at |
|---|---|---|---|
| **1. A function's body runs into a function that is not there.** CellScope made 6 functions in the middle of others, at the import stubs' offsets. Ghidra's loader made functions at the offsets of the `.opd` symbols. | 6 | `body 0x00000060`: overlap with 0x80. `.cellFsStat` is at 0x3FC98, offset 0x60 of `.sceStub.text` | `ghidra/compat.py:168` |
| **2. The name is already at that address.** Ghidra put another symbol with the same number first and made the real name a second label. 7 of these are import stub names on code that is not a stub. The other 13 are the right name on the right function, which Ghidra had given a variable's name. | 20 | `function 0x00000040 .cellFsOpen`. The stub is at 0x3FC78 | `ghidra/compat.py:135` |
| **3. No code at the switch.** Ghidra laid a variable over it as data, and did not disassemble what the data covers. | 3 | `switch 0x000232E8` | `ghidra/compat.py:260` |

They start in two places: `elf/symbols.py:163`, where CellScope takes `st_value` as it is (and `pipeline.py:419`, where that becomes a function), and `ghidra/importer.py:89`, where the copy for Ghidra is written with the values unchanged.

### The 4 switch tables

| Switch | Applied | Why |
|---|---|---|
| 0x25B5C | yes | No variable's offset falls on it |
| 0x232E8 | no | Under a 0x500 byte variable of `.bss`. Its offset is 0x23188, its address 0x8B6C8 |
| 0x16BF0 | no | Under a 0x1040 byte variable of `.bss`. Its offset is 0x15FB0, its address 0x7E4F0 |
| 0x2374 | no | Under a 12 byte constant of `.data`. Its offset is 0x2370, its address 0x63910 |

All 3 failed again after auto-analysis, for the same reason.

**The errors were the small part.** 1,199 data items, 151,619 bytes, lay over the code, and nothing said so. After `ghidra-import`, Ghidra had 27,008 instructions in this program where there are 65,260.

### The fix

Reading the values the wrong way is CellScope's fault in its own analysis, and fixed there. In Ghidra it is a limitation of the loader, worked around.

* **CellScope** (`elf/symbols.py`). In a PRX, each symbol table is read for what it holds: the symbols that fit their section in only one reading vote, and when offsets win, the section's address is added. A PRX that stores addresses is left alone, and no other kind of file is touched. Thread-local symbols keep their offsets into `PT_TLS`.
* **Ghidra limitation: its ELF loader adds a section's address to a symbol only in an object file (`ET_REL`).** A PRX has Sony's own type, 0xFFA4, so Ghidra takes the offsets as addresses. (Ghidra 12.2's own source: `ElfHeader.isRelocatable()`, line 1533, tests for `ET_REL` alone, and `ElfLoadAdapter.getSectionSymbolRelativeOffset`, line 563, decides by it.) Worked around in the relocated copy that CellScope already writes for Ghidra: the symbol values in it are addresses. Nothing else in the copy changes. `analyze --write-relocated` and `relocs --out` write the same copy.
* **Not covered:** a PRX loaded into Ghidra by hand, not through one of those copies, still gets Ghidra's misplaced symbols, and `PS3_Analyze` does not move them.

* **Seen on the way, and fixed:** with its symbol in the right place, the export `module_info` was harvested under the SDK's name for it, `__psp_moduleinfo`, and `--write-nids` wrote that down as the name of a NID that is the same in every module. A module's own exports now keep their fixed names there.

Tests: `tests/test_prx_section_symbols.py`, 8, on a hand-built PRX (`tests/synthetic_prx_symbols.py`) whose stubs' offsets are the addresses of real functions and whose variable's offset is on the switch. 7 fail at `39d7186`, 2 of those only because the function they call is new. The other one holds that an ordinary executable is taken at its word. At `39d7186` the same program loses its switch in Ghidra with the real one's message.

### The exit codes

| Code | When |
|---|---|
| 0 | Finished, and every part worked. Also with `--allow-errors` when parts failed |
| 1 | Finished and saved, but parts failed. The last lines say how many and list each one |
| 2 | Not done: bad arguments, a missing file, no Ghidra, a file it cannot import (an encrypted one was 3 here), or it stopped before the project was saved. `--allow-errors` does not change it |

What counts as a failed part: everything the Ghidra side reports as an error, a switch table by its last attempt (after auto-analysis, when that runs), an extension that stops, a relocation that was not applied, and auto-analysis stopping with an exception, after which the program is now still saved. A function that Ghidra refuses to create without giving a reason was skipped without a word and is now an error too.

Tests: `tests/test_ghidra_import_exit.py`, 14, all four cases and the rules above. 3 hold behavior that `39d7186` already had. `tools/ghidra_smoke.py` runs the command in Ghidra on the hand-built PRX, 6 more checks: exit code 1, 0 with `--allow-errors` and 0, each with the summary it should have, and the functions, the switch and a variable at their right places.

### The runs, before (`39d7186`) and after (`9382d53`)

Two dumps of each of the 24 files. From CellScope: every field of every site, function, reference, descriptor, library entry, name, string, call site and warning. From Ghidra 12.2, after `ghidra-import`: every function with its body and signature, symbol, reference, instruction, data item, comment, bookmark and `r2` range. Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1.

| | Before | After |
|---|---|---|
| 22 corpus programs, CellScope | 982 sites | no difference in any field |
| 22 corpus programs, Ghidra | | no difference in any line, and the same errors |
| Retail game, CellScope | 453 sites, 451 numbered, 5 named after their syscall | no difference in any field |
| Retail game, Ghidra | 2,090,024 lines, 204 switch tables, 0 errors, exit code 0 | no difference in any line, exit code 0 |
| SDK-built PRX, errors | 29, and 3 again after auto-analysis | 0 |
| SDK-built PRX, switch tables | 1 of 4 | 4 of 4 |
| SDK-built PRX, exit code | 0 | 0, now because nothing failed |
| Ghidra smoke test | 53 of 53 | 59 of 59, the same 53 and 6 new |

**What changed in the SDK-built PRX, in CellScope.** Sites, strings, descriptors, `r2`, call sites, libraries and warnings are the same.

* **Functions, 847 to 841.** The 6 that went were at 0x20, 0x60, 0x80, 0xA0, 0xC0 and 0xE0, the offsets of 6 import stubs, each in the middle of a real function.
* **Names.** Those 6 took their import names with them. The function at 0x40 was called `.cellFsOpen` and has its own name back. The 8 real stubs are now known by their symbols as well as by NID.
* **References, 19,193 to 19,182.** The 11 that went are all branches counted a second time for one of the 6.
* **Harvested names, 2 to 11.** The 8 imports and `module_info` can now be read from the symbol table. All 8 import names hash to their NIDs.

**And in Ghidra.**

* **Instructions after `ghidra-import`, 27,008 to 65,260.** None was lost. 37,818 of the 38,252 new ones were under misplaced data. The other 434 each follow one of those, or are jumped to from one.
* **Data.** The 1,199 items in code are gone, and none is left there. Outside the code 323 items made way for 1,417, the variables at their right places among them.
* **Symbols.** 1,487 imported ones went from their offsets, and 1,480 are new, every one at its section's address plus its offset. That is 7 fewer: the labels of the 10 imported and exported functions now give way to CellScope's names for them (`imp_cellFsOpen`), and 3 variables whose labels had given way by mistake are back. New are 41 labels on the 3 switch tables, and 2,951 that Ghidra makes itself against 946 that went. The `OPD_` and `_slot` labels are the same, only some are no longer the first or second name at their address.
* **Functions.** The 6 are gone. 15 have their own name instead of a variable's. 7 have another body: 4 that were cut short or had a hole, and the 3 with a switch, whose table is now left out of the body, as in the one that worked before.
* **References.** 15,964 are new, 15,852 from the new instructions and the rest from analysis that now gets further. 108 went: 93 pointers that Ghidra had guessed inside data, nearly all of which now has a symbol that says how it is laid out, and 15 in code, from plain numbers such as 1500 that Ghidra took for addresses while data lay there.
* **Bookmarks.** All 159 "Bad Instruction" marks are gone.
* Comments and `r2` ranges are the same.

**Seen, not fixed: the 11 corpus programs with symbols now exit with code 1.** CellScope takes a symbol that points at a descriptor for code and makes a function there (first noted in chunk 7b). The errors are the same as before: 12 to 935 in each program, all of them `body` overlaps. Stripped programs have none. Version 1.1 has a fix (`21a54ff`). *(Corrected in chunk 7c2: that is the cause in the 7 PSL1GHT programs only. The 4 Rust programs have another one.)*

A function at address 0 does not get its name from its symbol in CellScope, which takes the value 0 for "undefined". Ghidra does name it. There is one in the PRX.

## Chunk 7c2: programs with symbols that exit with code 1

Found through the new exit codes of chunk 7c. The errors were printed before, but the command ended with code 0.

### There are two causes, not one

Chunk 7c put all 11 programs down to the first. Counting the functions that start at a descriptor at `bd94d1c` shows otherwise.

| Programs with symbols | Errors | Functions at a descriptor | Cause |
|---|---|---|---|
| 7 PSL1GHT | 373 to 935 | 374 to 936, one for each function symbol | **1.** Every function symbol points at a descriptor. CellScope walked the descriptor as code (`pipeline.py:435`) |
| 4 Rust | 12 to 181 | 0 | **2.** A function that ends in a call that never returns (a panic) has no return, so its walk runs on into the next function |

In the Rust programs `.opd` is not executable, so a function was never made there.

Stripped copies of the Rust programs have the same overlaps, but Ghidra has no symbol to make the second function from first, and nothing is reported.

### Which v1.1 commit fixes which

`ghidra-import` on Ghidra 12.2 at four commits of the private line, errors printed:

| v1.1 commit | PSL1GHT sample | Rust release | Rust debug |
|---|---|---|---|
| `21a54ff` | 0 | 10 | 176 |
| `d2831fd`, the parent of `479bb48` | 0 | 10 | 176 |
| `479bb48` | 0 | 0 | 0 |
| `af3812f`, the head | 0 | 0 | 0 |

**Cause 1, `21a54ff`.** The change in `pipeline.py`: a symbol on a descriptor is a starting point at the descriptor's code only. The symbol's own address is one only when it is executable and not a descriptor. It applies to v0.6.2 as it is: the same lines are at `pipeline.py:433` to `438`, and `opd.lookup`, `opd.code_for` and `space.is_executable` are already there. Its other parts are not needed: the `r2` past the end is in since chunk 7b, and the `symbol_seeds` option is for v1.1's corpus check.

Test: `tests/test_symbols_on_descriptors.py`, one plain test on `psl1ght-sys-threadtest.elf`, the PSL1GHT program in `tests/corpus`. It fails at `bd94d1c` with exit code 1 and 424 errors. The tests run without Ghidra, so a stand-in refuses a body that holds another function's start. At `bd94d1c` it reports exactly the functions that Ghidra does in 9 of the 11 programs, this one and both Rust release programs among them. In the 2 Rust debug programs it reports 9 more than Ghidra.

### The runs, before (`bd94d1c`) and after (`7dae820`)

The same 24 files and the same two kinds of dump as in chunk 7c. Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1.

| | Before | After |
|---|---|---|
| 7 PSL1GHT programs with symbols | exit code 1, 373 to 935 errors | **exit code 0, 0 errors** |
| 4 Rust programs with symbols | exit code 1, 12, 12, 178 and 181 errors | **no difference: still exit code 1, the same errors** |
| 11 stripped programs | exit code 0 | exit code 0, no difference in any field or line |
| Retail game | 453 sites, 451 numbered, 18,349 functions, exit code 0 | no difference in any field or line, exit code 0 |
| SDK-built PRX | 841 functions, 0 errors, exit code 0 | no difference in any field or line, exit code 0 |
| Syscall sites in the 22 programs | 982, all numbered, all inside functions | the same |
| Ghidra smoke test | 59 of 59 | 59 of 59 |

**Every difference, all in the 7 PSL1GHT programs with symbols.**

* **Functions and names, in CellScope.** The ones at descriptors are gone, one for each function symbol: 390, 936, 584, 517, 374, 901 and 425. Nothing else went and nothing is new. The real functions are the same in every field, names included. Each program now has as many functions as its stripped copy.
* **References, in `graphics-blitting` only: 936 fewer.** One word of the descriptor table reads as a branch, and it was counted once for each of the 936 false functions.
* **Ghidra: one line in each program.** The last function in the table, `__do_global_ctors_aux`, had nothing after it to run into, so Ghidra had accepted the false body at its descriptor, 0x234 to 0xA00 bytes long. It is one address long again, as Ghidra's own loader makes it. Ghidra's loader still puts a function of one address at each descriptor that has a symbol. CellScope does not remove those.

### NOT fixed here: the 4 Rust programs

The fix for cause 2 is other v1.1 code, so it was not brought over. It is one of several changes in `479bb48`:

| Part of `479bb48` | Needed here? |
|---|---|
| `split_overruns` with its stop list in `analysis/xrefs.py`, called twice in `pipeline.py`: a function that runs into another one's start is walked again and stops there | **yes, and it is enough** |
| A walk stops at a zero word after a call that does not return | no |
| `sweep_gaps`, which finds small functions that nothing calls | no |
| A stricter start for functions found by the sweep | no |

Tried in a throwaway copy on top of `7dae820`'s change, about 55 lines, nothing committed. All 4 programs import into Ghidra with 0 errors and exit code 0. CellScope's functions stay 44, 1,722, 66 and 1,753, with 11, 177, 11 and 180 of them no longer running into the next. References that were counted in two functions are counted once: 987 to 749, 17,826 to 15,043, 1,495 to 1,073 and 18,558 to 15,730. The retail game and the SDK-built PRX are the same in every field. All 386 earlier tests pass.

## Chunk 7c3: the 4 Rust programs with symbols

My decision: bring over `split_overruns`, the one part of `479bb48` that chunk 7c2 found to be needed.

Start: `2b09e38`, restored from its bundle, 387 tests with both runners, 0 skipped.

### The test

`tests/test_calls_that_never_return.py`, one plain test on `rust-hello-world-release.elf`, the Rust program in `tests/corpus`. The program's own symbols give the end of each of its 44 functions. 14 of them end in a call, with only `nop` and zero words after it. The test wants three things:

* each of the 14 ends after that call and no later than its symbol does,
* no function holds another one's start,
* the import ends with exit code 0, with the stand-in for Ghidra from chunk 7c2.

At `2b09e38` it fails on all three: 11 of the 14 run on into the next function, and the exit code is 1. The other 3 stop already, because a descriptor marks the function after them.

### The port

`split_overruns` and its stop list in `analysis/xrefs.py`, and the two calls in `pipeline.py`: 56 lines, taken from `479bb48` as they are there. It needed no other v1.1 code. Once every call target is known, a function that holds another one's start is walked again and stops there, as it already did at a descriptor. Functions found only by the sweep are not stops. The other parts of `479bb48`, listed under chunk 7c2, were left out.

The new test passes. `test_entry_descriptor.py` said that it did not check where `_start` ends, because the walk ran on. It ends where its symbol does now, with and without the symbol table, and the test checks that.

### The runs, before (`2b09e38`) and after (`7b9c970`)

The same 24 files as in chunk 7c2 and the same two kinds of dump, with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0 and JPype 1.7.1.

| | Before | After |
|---|---|---|
| 4 Rust programs with symbols | exit code 1, 12, 12, 178 and 181 errors | **exit code 0, 0 errors** |
| 18 other corpus programs | exit code 0 | exit code 0 |
| 14 PSL1GHT programs | | no difference in any field or line |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 255,600 references, 2,090,024 lines from Ghidra, exit code 0 | no difference in any field or line, exit code 0 |
| SDK-built PRX | 841 functions, 19,182 references, 0 errors, exit code 0 | no difference in any field or line, exit code 0 |
| Syscall sites in the 22 programs | 982, all numbered, all inside functions | the same |
| Ghidra smoke test | 59 of 59 | 59 of 59 |

**Every difference is in the 8 Rust programs, the 4 with symbols and their 4 stripped copies.** A copy has the same numbers in CellScope as its twin.

| Program | Functions | Ran into the next one, before and after | References | Call sites dropped |
|---|---|---|---|---|
| hello-world, release | 44 | 11, 0 | 987 to 749 | 52 |
| http-server, release | 66 | 11, 0 | 1,495 to 1,073 | 67 |
| hello-world, debug | 1,722 | 177, 0 | 17,826 to 15,043 | 866 |
| http-server, debug | 1,753 | 180, 0 | 18,558 to 15,730 | 875 |

**In CellScope.**

* **Functions.** None was found or lost. Each one that is shorter held the next one's start before, and ends exactly there now. Its count of instructions and its calls, data and string references lose what belonged to the functions after it. In each debug build one function also no longer counts as having a prologue: the one seen was in a later function.
* **References and call sites.** Every one that went lies past the new end of its function, and the function it belongs to still has it. The set of different references is the same before and after. None is new.
* **Callers.** A function no longer lists the ones that only reached its call by running on: 46, 50, 444 and 448 fewer. None is new.
* **Order.** The shortened functions are walked last, so some lists of callers are in another order.

**In Ghidra.** No symbol, reference, instruction, comment, bookmark or `r2` range is different, apart from the one string below.

* **Bodies of functions**, 8, 6, 21 and 25 in the programs with symbols and 7, 6, 13 and 14 in the stripped copies. Only zero words after a function's code were added or taken away, never an instruction. Each of these bodies is now one piece that ends where CellScope's function does. In the programs with symbols Ghidra had refused the longer body and kept its own, without the zero words. In the stripped copies 8 functions had also been given the zero words behind later functions. Two that CellScope did not change got their own back that way.
* **One more string**, in the stripped debug http-server, at 0x2790D, with its label. The result was the same in 4 runs of each version. Rust stores its texts one after another with nothing between them. CellScope makes a string at each one it finds, in the order of the references, and Ghidra refuses one that runs into a string already made. The first text of this run used to come after a later one and was refused. Now it comes first, and Ghidra's own Rust analysis cuts it to its 42 bytes. The strings after it are the same.

**Not a difference, but seen:** which of such texts become strings still depends on that order.

## Chunk 7d: the public text, the version and the last runs

### The public text

Start: `2d39e0b`, restored from its bundle, 388 tests with both runners, 0 skipped. No code changes in this chunk.

* **Version.** `pyproject.toml` and `src/cellscope/__init__.py` both say 0.6.2. The CHANGELOG heading has the form RELEASING.md step 2 asks for, dated 2026-12-15.
* **CHANGELOG v0.6.2** was written again as one entry. "Fixed" goes through the six points of the issue, the names, the programs that were analyzed or imported wrong (chunks 7a to 7c3), and what the two reviews corrected. "Changed" has the exit codes and the 0x28 exports. Every number in it is in this file.
* **The reply, the packet and VERIFICATION** no longer say that `_start`, the PSL1GHT `r2` and the errors on the SDK-built PRX are open. The packet's section 8 now says that two of the 22 corpus programs are in `tests/corpus`, and README.md gives 388 tests, not 125.
* **Statements about Ps3GhidraScripts.** Public text was searched again and 11 rows were added for statements that had none of their own, N17 to N27, so there are 27. Each was checked again in a clone at `ea29835`. One row about CellScope itself, B, still said that v0.6.1 had taken the PRX's entry point names from symbols at the same address. They were somewhere else (chunk 7c), corrected.

### What earlier chunks left open, and where it stands

| Seen in | What | Now |
|---|---|---|
| Chunk 4a | `_start` missed in Rust programs | fixed, chunk 7a |
| Chunk 5, R2-15 | 29 errors and 3 of 4 switch tables on the SDK-built PRX | fixed, chunk 7c |
| Chunk 7a | Functions run on after a call that never returns | fixed, chunk 7c3 |
| Chunk 7a | No descriptor table in the Rust debug programs | fixed, chunk 7b |
| Chunk 7b | A second function at each descriptor with a symbol | fixed, chunk 7c2 |
| Chunk 7b | The entry point of a PSL1GHT program is given as its descriptor | **open**, in Known limitations |
| Chunk 7c | A PRX loaded into Ghidra by hand keeps Ghidra's misplaced symbols | **open**, in Known limitations |
| Second review, after R2-18 | Float loads write the general register in the code walk, and `struct` ignores the base write of update forms | **open**, in Known limitations. Read again in the code at `2d39e0b` |

The open ones were only in this file until now.

### The last runs

On Linux at `2d39e0b`, the last commit that changes code, with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11. The commits after it change text only.

| Check | Recorded | Now |
|---|---|---|
| Tests, both runners | 388, 0 skipped | 388, 0 skipped |
| 22 corpus programs, sites | 982, all numbered, all inside functions | the same |
| `allpaths.py`, corpus | 982 of 982 | 982 of 982 |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 255,600 references, 204 switch tables | the same |
| `allpaths.py`, retail game | 451 of 451, the other 2 not settled | the same |
| SDK-built PRX | 7 sites, 841 functions, 19,182 references, 4 of 4 switch tables | the same |
| `allpaths.py`, SDK-built PRX | 7 of 7 | 7 of 7 |
| `compare_imports.py`, named by CellScope of all entries | retail game 57 of 203, PSL1GHT sample 72 of 166, PRX 11 of 11 | the same, none left out or described differently |
| `ghidra-import`, all 24 files | exit code 0, 0 errors | exit code 0, 0 errors |
| Ghidra smoke test | 59 of 59 | 59 of 59 |

What `ghidra-import` prints for the retail game and the PRX is the same as in chunk 7c, line for line, apart from times and file names.

## Chunk 7e: every known limitation, fixed

Start: `4b00fe0`, 388 tests with both runners, 0 skipped. My decision: v0.6.2 ships with its known limitations fixed. Only what no code can change stays, stated as a fact.

### The six, reproduced at `4b00fe0` before any fix

Measured on the 22 corpus programs, the retail game and the SDK-built PRX. In the order of the CHANGELOG.

| # | Limitation | What it does | How common | Root cause | State |
|---|---|---|---|---|---|
| L1 | Others can't check the retail game and SDK-built PRX numbers | Nothing wrong in the tool | Those two files, always | The files are commercial or built with a licensed SDK. No code can change it | a fact |
| L2 | Unusual library entries are tested on hand-built tables only | No wrong output known. No real program shows that the reading is right | 0 of the 24 files have one, and 0 of the 33 ELFs in RPCS3's `ps3autotests` (`b5cff06`). The PRX has the one export entry, 0x1C bytes, with functions and a variable | No such program to test with. The code for them is `_header_is_sane` (`ps3/libraries.py`) and the size lists above it | a fact |
| L3 | An SDK-built PRX loaded into Ghidra by hand | Wrong output. After `PS3_Analyze.py` and auto-analysis: 20 errors, 1 of 4 switch tables, 27,008 instructions where `ghidra-import` gets 65,260 | Every PRX whose symbols are offsets (the one tested) | Ghidra's loader takes the offsets for addresses. `ghidra_import` loads a corrected copy (`ghidra/importer.py`, `image_to_load`). `PS3_Analyze.py` works on what is loaded and never moves them (`ghidra/apply.py`, `apply_program_map`) | **fixed** |
| L4 | The entry point of a PSL1GHT program is given as its descriptor | Wrong output: 0x10000000, which is data, in the report and as `entry_code` in the JSON. Functions and references are not affected, since the code has a descriptor in `.opd` too | 14 of the 14 PSL1GHT programs | `ProgramMap.entry_point` (`pipeline.py` line 108) only looks in the descriptor table. This descriptor is in `.rodata` | **fixed** |
| L5 | Float loads can hide a reference | Wrong and missing output, and not only for float loads. Any instruction whose register field names a float or vector register, or no register, wipes the general register of that number, or puts a float's bits in it | Retail game: 129,626 instructions, 3,909 of them while that register held a known value. SDK-built PRX: 3,599 and 94 | No rule for which instructions write a general register. `_WRITES_RT` goes by category (`analysis/xrefs.py` line 373), and `lfs` is a plain load (`analysis/ppc.py` line 118). The same guess is made in `callsites.py` (237), `sigs.py` (161, 164), `hooks.py` (179) and `ps3/syscalls.py` (298) | **fixed** |
| L6 | `struct` can give wrong field offsets after a load or store that moves its base | Wrong output: fields at offsets they do not have, true ones missing | Retail game, the struct behind `r3`, `r4` and `r5` of every function: 2,485 of 26,832 accesses at a wrong offset | `_walk_insns` (`analysis/structs.py` line 476) never moves the base. It also keeps the offset of a saved register after a loop that moves it, so it is right for the first round only | **fixed** |

Fixed in the order L5, L6, L4, L3, L2: wrong analysis first.

### L5: which register an instruction writes

**Fix.** `ppc.writes_rt` (`ppc.writes` since chunk 8) answers it in one place, from the opcode, and all six parts that track registers ask it: the code walk, call arguments, syscall numbers, signatures, hook sites and (L6) `struct`. Nothing from v1.1 was needed. An instruction the decoder does not know still counts as a write. `lfsu`, `stfdu`, `lfsx` and the others are now read as the loads and stores they are, so their address is a reference too. The other way around, `mflr r3` was not taken as a write by the argument walk, and is now.

**Test.** `tests/test_registers_an_instruction_writes.py`, 9 plain tests, all failing at `4b00fe0`. One asked Capstone, for each opcode, whether the one register the rule named is written. That could not show a second register that was missed (R3-7), and chunk 8 replaced it. A test of chunk 6a said that `lfsu r11` before an `sc` makes `r11` unknown. The displacement is a constant, so it is known, and the test says so now.

**Runs, `4b00fe0` and after.** Every new and every removed data reference was worked out again by a script that decodes with Capstone and shares no code with CellScope.

| | Before | After |
|---|---|---|
| Corpus, sites, `allpaths.py` | 982 of 982 | the same |
| Retail game, sites | 453, 451 numbered, `allpaths.py` 451 of 451 | the same |
| Retail game, references | 255,600 | 270,210. 14,285 new ones from data, all right. 362 new branches, calls and cases, from the switch tables below. 37 gone, all wrong |
| Retail game, references to strings | 10,843 | 13,612 |
| Retail game, switch tables | 204 | 211, the 7 new ones bounded by a compare |
| Retail game, known call arguments | | 3,677 more, none lost, none changed |
| Retail game, `r2` | | right on 17 more functions. They had the main TOC, and every one of their callers uses the other one |
| SDK-built PRX, references | 19,182 | 20,037, all 855 new ones right |
| SDK-built PRX, sites, functions, switch tables | 7, 841, 4 of 4 | the same |
| The 14 PSL1GHT programs | | 111 or 112 more references each (106 or 107 from data, all right), and 1 more switch table |
| Rust `http-server`, release | | 18 more references. The script can't follow the `r2` there, checked by hand. The other 6 Rust programs: no difference |

Functions, names and import counts are the same in all 24 files. `ghidra-import` of the retail game, the PRX, the PSL1GHT sample and the Rust server: exit code 0, 0 errors. Ghidra gains 3,777 instructions in the retail game, the cases of the 7 switch tables. In the retail game 27 of 18,349 signatures now hide 41 low halves of addresses they used to keep.

### L6: `struct` after a load or store that moves its base

**Fix** (`analysis/structs.py`, `_walk_insns`). The base takes its new offset, also when it is the parent in `--via-field`. Forms with an index register move it by an unknown amount, so it is dropped. Every other write of a register now clears all that was known about it, by the rule of L5: `stwx r3` was taken for a write of `r3`, and `mflr r0` was not taken for one of `r0`. After a loop that moves a saved register, or where a path with the move meets one without it, there is no one offset any more, so the register is dropped there. What the first round reads is kept. Nothing from v1.1 was needed.

**Test.** `tests/test_struct_moving_base.py`, 8 plain tests. 7 fail before the fix. The other one guards the first round of a loop.

**Runs.** The struct behind `r3`, `r4` and `r5` of every function, before and after, each changed access worked out again from the instructions with Capstone.

| | Gone | New |
|---|---|---|
| Retail game, 26,832 accesses before, 29,807 after | 2,657: 2,485 had a wrong offset, 172 hang on how often a loop ran or which path was taken | 5,632, all right |
| SDK-built PRX | 8, all wrong | 40, all right |
| Each PSL1GHT program | 9, all wrong | 2, all right |
| Rust programs | 0 | 0 |

Fields marked as pointers: 50 more in the retail game, 1 or 8 in each Rust program. `lwz r3, 0(r3)` lost the mark, because the load replaced its own base. Nothing outside `struct` uses this walk: every other field of all 24 files is the same as after L5, sites and `allpaths.py` too, so Ghidra gets the same.

### L4: the entry point of a PSL1GHT program

**Cause.** The kernel reads a pair of 32-bit words at `e_entry`, wherever that is. PSL1GHT puts the pair in `.rodata` and writes the code address in both words, because its `_start` loads `r2` itself. `.opd` does not have it.

**Fix.** `entry_code_outside_table` (`ps3/opd.py`) reads the pair when `e_entry` is in no slot of the descriptor table. The code address must be aligned and in code, and the second word must be the same address. A real `r2` in the second word counts only when the file has no table at all, as in a very small program without sections. A slot that the table rejected still gives no code address. Nothing from v1.1 was needed.

**Test.** `tests/test_entry_point_outside_opd.py`, 4 plain tests, one on the PSL1GHT program in `tests/corpus`. 3 fail before the fix. The other one makes sure that no address is made up.

**Runs.** The 14 PSL1GHT programs now give 0x000103F4, with the descriptor 0x10000000 next to it. That one line is the only difference in any field of the 24 files. For all 23 files with an entry point, it is the first word at `e_entry`, read by a separate script. Sites and `allpaths.py` are as recorded. Ghidra gets the same: it had the function at 0x103F4 from `.opd`.

### L3: an SDK-built PRX loaded into Ghidra by hand

**Fix.** Both scripts that work on an open program now move what the loader misplaced before they apply anything. `misplaced_symbols` (`elf/symbols.py`) lists it from the file itself. `PS3_Analyze.py` uses `GhidraFacade.move_symbols`. `PS3_ImportSymbols.py`, which may not import CellScope, reads the list from `# MISPLACED` lines that `analyze --symbols` writes, and older copies of the script skip those as comments. Only what the loader made is removed: its labels, its functions and its undefined data. Names and types set by hand stay. If auto-analysis ran first, disassembly goes on from where it had stopped at the misplaced data, and those "Bad Instruction" marks go. A corrected copy, or a second run, has nothing to move and is left alone. Nothing from v1.1 was needed.

CellScope can't change what Ghidra's own loader does when it opens the file. It is put right when one of the two scripts runs.

**Test.** `tests/test_misplaced_symbols.py`, 7 plain tests on a small stand-in for a Ghidra program, for both scripts. All fail before the fix. The smoke test has 8 new checks in the real Ghidra, for both scripts, before and after auto-analysis. All 8 fail with the old scripts. 67 of 67 pass now.

**Runs on the SDK-built PRX**, loaded by hand into Ghidra 12.2:

| | Before | After | For comparison |
|---|---|---|---|
| `PS3_Analyze.py`, then auto-analysis | 20 errors, 1 of 4 switch tables, 27,008 instructions, 848 functions | 0 errors, 4 of 4, 65,260, 841 | `ghidra-import`: every line of the dump is the same, and 8 import stubs keep a second label |
| Auto-analysis, then `PS3_Analyze.py` | 21 errors, 1 of 4, 27,008, 159 "Bad Instruction" marks | 1 error, 4 of 4, 65,260, no marks | The corrected copy, in the same order: the same 1 error. Ghidra had made functions of labels inside one written in assembly |
| `PS3_ImportSymbols.py`, then auto-analysis | 14 names failed, 26,878 instructions | 0 failed, 64,982 | The corrected copy with the same script: the same, and 10 more labels |

1,446 of the 1,447 listed symbols were moved. The other one shares its name with a symbol that belongs at that address. In the 23 other files there is nothing to move, and every field of all 24 is the same as after L4.

### L2: stated as a fact

There is no wrong output to fix. No program at hand has an export with only variables, a TLS entry or another entry size, and a program made for the purpose would only show our own reading of the layout again. I decided to state it as a fact. The CHANGELOG says what was searched.

### The public text

"Known limitations" is out of the CHANGELOG. In its place are two facts about the test files, L1 and L2. The four fixes are under "Fixed". The reply, the PR text, the packet, VERIFICATION and README.md have the same, with the new counts: 416 tests and 67 smoke checks.

### The last runs

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11, at `ff9b500`, the last commit that changes code. The commits after it change text only.

| Check | Recorded at `4b00fe0` | Now |
|---|---|---|
| Tests, both runners | 388, 0 skipped | 416, 0 skipped |
| 22 corpus programs, sites | 982, all numbered, all inside functions | the same |
| `allpaths.py`, corpus | 982 of 982 | 982 of 982 |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 255,600 references, 204 switch tables | 270,210 references and 211 switch tables (L5), the rest the same |
| `allpaths.py`, retail game | 451 of 451, the other 2 not settled | the same |
| SDK-built PRX | 7 sites, 841 functions, 19,182 references, 4 of 4 switch tables | 20,037 references (L5), the rest the same |
| `allpaths.py`, SDK-built PRX | 7 of 7 | 7 of 7 |
| Import and export entries and their names, all 24 files | 203 entries in the retail game, 11 in the PRX | no difference in any field |
| `ghidra-import`, all 24 files | exit code 0, 0 errors | exit code 0, 0 errors |
| Ghidra smoke test | 59 of 59 | 67 of 67 |

In Ghidra, 6 of the 8 Rust programs are the same in every line. The differences in the others come from L5: more references, the cases of the new switch tables (17 instructions in each PSL1GHT program, 3,777 in the retail game), strings that now have a reference, and the `r2` of 17 retail functions. `compare_imports.py` was not run again, because nothing it compares has changed.

## Third review: findings on `0935934`

A third outside review, of the branch at `0935934`, gave 17 findings, 4 of them blocking, numbered R3-1 to R3-17 in the reviewer's order. Two are regressions of chunk 7e. The faults kept coming back because each fix had covered the case that was reported. So chunk 8 takes them by class, and fixes what each class has in common: which registers an instruction writes (A), what makes code reachable (B), and what the PRX repair may delete (C). The rest are in chunk 9, at the end of this file.

| ID | Area | Finding | Severity given | Status | Evidence and fix |
|---|---|---|---|---|---|
| R3-1 | A3, switch tables | A float load or store that also moves its base (`lfsu`) between the compare and the branch leaves the old bound on the index, so a switch keeps too few cases. A regression of chunk 7e | blocking | **confirmed**, fixed | Reproduced at `0935934`: `cmplwi cr7,r3,1; lfsu f1,4(r3); bgt cr7` gave a switch with 2 cases, exact, where the count is not known. Cause: the part that drops a range check looked at one register per instruction, and for `lfsu` that one is a float register. The same held for `lwzu`, `stwu`, `lmw` and `lswi`, and for a second write of the condition field (`fcmpu cr7`, `mcrf`, `crxor`, `mtcrf`), which the review did not name. Fix: class A below |
| R3-2 | R2-3, syscall discovery | A data reference from another function makes a data word between instructions count as reached, so `0x44000002` there becomes a site. A regression of chunk 7e | blocking | **confirmed**, fixed | Reproduced at `0935934`: `b` over the word, and an `lfsu` in another function that reads it, gave a site. Chunk 7e did not cause the rule, it made the reference: any data reference from another function counted as a way in. Fix: class B below |
| R3-3 | R2-2, register tracking | `lmw` and `lswi` load several registers, and only the first one was dropped. `li r11,801; lmw r10,0(r3); sc` is numbered 801 | blocking | **confirmed**, fixed | Reproduced at `0935934` with `lmw r10,0(r3)` and `lswi r10,r3,8`, both for the syscall number and for what `r11` pointed at, and `lswx` does the same. `struct` and the hook check missed them too. So did `tools/verification/allpaths.py`, our second check, because Capstone names only the first register of these. Fix: class A below, and the two instructions are spelled out in `allpaths.py` |
| R3-4 | L3, PRX symbols | Both scripts clear data whose type name starts with `undefined`, so a type of the user's named `undefined_custom` is deleted | blocking | **confirmed**, fixed | Reproduced at `0935934` in both scripts, on the stand-in for a Ghidra program. Fix: class C below |
| R3-5 | L5, references | The new references and switch tables of chunk 7e are checked by a script and dumps the reviewer does not have | should fix | **confirmed**, fixed | Right, so there is a script for it now that anyone can run: `tools/verification/check_references.py` works out each data reference of a program again without CellScope's code. It found 84 wrong ones in the 24 programs at `ca80d5a`. They are fixed. See R3-5 below |
| R3-6 | L5, references | `stfsx` and `stfsux` give no reference when both address registers are known, and `stfsux` drops a base that can be worked out | should fix | **confirmed**, fixed | Reproduced at `0935934`. It was not only float stores: no indexed store gave a reference, `stwx` and `stdx` included. Fix: indexed stores are read as the indexed loads are, and a base that moves by a known amount keeps its value. Counts below |
| R3-7 | L5, test | The Capstone test only asks whether one register is among the ones written. It can't see a missing second register or one too many | should fix | **confirmed**, fixed | Right, and the sentence about it under L5 said more than the test did. Replaced: the table is now compared with the complete set, both ways. See class A below. A second test sends the same words through both register walks and checks all 32 registers after each. It finds 52 wrong instruction and walk pairs at `0935934` |
| R3-8 | L6, `struct` | A register set from another one on one path only keeps the last offset after the paths meet | should fix | **confirmed**, fixed | Reproduced at `ca80d5a`: `mr r31,r3`, a branch over `addi r31,r3,4`, then `lwz r5,16(r31)` gave +20 only. Cause: the walk read a function from top to bottom as one path, with a rule for each case someone had thought of. Fix: it follows the function's own paths. See R3-8 below |
| R3-9 | 7b, `r2` | A descriptor whose `r2` less 0x8000 is in code is accepted | should fix | **confirmed**, fixed | Reproduced at `ca80d5a`: descriptors that all give `TEXT + 0x8000` made `r2` 0x18000 with 100% agreement, though 0x8000 before it is code. Cause: the check asked whether anything is mapped there, not what. Fix: one question, `plausible_r2`, for every `r2` read from the file. See R3-9 below |
| R3-10 | L4, entry point | A valid entry descriptor outside `.opd` is rejected when its second word is the real TOC | should fix | **confirmed**, fixed | Reproduced at `ca80d5a`: `{code, r2}` away from `.opd`, with the `r2` all 20 descriptors use, gave the descriptor's address as the entry point. Cause: a real `r2` there was believed only in a file with no table at all. Fix: it is believed when a descriptor in the table uses the same one, and the entry function gets that `r2`. See R3-10 and R3-11 below |
| R3-11 | 7a, `_start` | Without sections, the 32-bit entry descriptor is found at the end of the table only | should fix | **confirmed**, fixed | Reproduced at `ca80d5a`: with the entry at the first or a middle position, `_start` was found and the other four descriptors and their syscall owners were not. Cause: the table was grown from the entry point with one slot at a time, and the odd slot ended it on both sides. Fix: one way of growing a table, for every position and every odd slot. See below |
| R3-12 | L3, PRX symbols | Both scripts remove "Bad Instruction" marks in the whole program, also where nothing was moved | should fix | **confirmed**, fixed | Reproduced at `0935934` in both scripts: a mark at 0x300 went, though nothing near it was moved. Fix: class C below |
| R3-13 | 7c, exit codes | An `OSError` that names a file leaves `ghidra-import` as a traceback | should fix | **confirmed**, fixed | Reproduced at `ca80d5a`: `OSError(28, "No space left on device", "sample.relocated.elf")` left `ghidra-import` as a traceback, which gives exit code 1, and that says "finished". Cause: `main` caught four kinds of `OSError` by name. Fix: it catches all of them, for every command. See R3-13 below |
| R3-14 | 7c3, `split_overruns` | `bl .+4` followed by `mflr` is taken for a call, so the function is cut in two | should fix | **confirmed**, fixed | Reproduced at `ca80d5a`: a 20-byte function that starts with `bl .+4; mflr r9` became one of 4 bytes and one of 16. Cause: every `bl` was a call. Fix: one that only reads its own address is a jump inside the function, for every part that follows code. See R3-14 below |
| R3-15 | R2-17, PR text | The text of pull request 4 is out of date | should fix | **confirmed**, text ready, not posted | I post the text in pull request 4 separately from the branch. The new one is written and has the numbers of chunk 9. Nothing in the repository can settle this row |
| R3-16 | Public claims | README, CHANGELOG and the reply say more than was measured | should fix | **confirmed**, fixed | Right. The syscall and reference claims in the v0.6.2 section, the feature list of the README and the reply now give a count and the number of programs it comes from: 1,442 sites, 1,440 numbered, 24 programs. `tests/test_review3_claims.py` fails when "all" or "every" comes back into those three texts. Three quotes in the claims file changed with them |
| R3-17 | R2-18, evidence | The PRX, the 20 corpus programs that are not in the repository and the Ghidra runs can't be repeated by a reviewer | minor | **confirmed**, a limit | The PRX and the retail game can't be shared, and the other 20 corpus programs are not in this branch, so this can't be fixed here. The same limit as R2-18. What can be repeated grew: `check_references.py` on the two open source programs (R3-5), with the expected numbers in VERIFICATION, section 8. The Ghidra smoke test needs only Ghidra |

### Class A: which registers an instruction writes

**Cause.** `writes_rt` answered for one register per instruction. Update forms had a rule of their own, multiple loads and condition fields had none, and each part that tracks registers put the pieces together in its own way.

**Fix.** One table in `analysis/ppc.py` has an entry for each instruction of the PPU: general, float and vector registers, condition fields, `lr`, `ctr` and `xer`. `ppc.writes` reads it. The parts that track registers (the code walk with its switch bounds, call arguments, syscall numbers, `struct`, signatures, hook sites) no longer decide what is written. Each works out the values it can, and everything else in the table's answer is dropped for it, so an instruction it has no rule for can't leave an old value behind. A word that is no PPU instruction counts as a write of whatever its fields could name. FPSCR, VSCR and MSR are not in the table, because nothing here tracks them.

**Test.** `tests/test_review3_register_writes.py`, 12 plain tests. All fail at `0935934`: 10 on a wrong result, and 2 because there was no `ppc.writes` to ask. One compares the table with Capstone 6.0.0a11 over every primary and extended opcode, 14 sets of register fields for the plain opcodes and 8 for the others, 101,588 words: the sets are equal for each word both know, none missing and none extra. `tests/capstone_writes.py` lists the six places where Capstone's own answer is completed from the manual. Capstone can't decode 12 of the table's instructions (`lvlx`, `lvrx`, `stvlx`, `stvrx` and their `l` forms, `lswx`, `stswx`, `eciwx`, `ecowx`). Their registers are in the test by hand, from the manuals listed in chunk 9. The 491 names Capstone knows and the table does not are in `tests/data/not_on_the_ppu.txt`, and the test fails when one is added or lost.

**Runs, `0935934` and after**, every field of the analysis of all 24 files.

| | Before | After |
|---|---|---|
| Corpus, sites, `allpaths.py` | 982 of 982 | the same |
| Retail game, sites | 453, 451 numbered, `allpaths.py` 451 of 451 | the same |
| Retail game, references | 270,210 | 270,216. The 6 new ones are indexed stores: 4 `stfiwx`, 1 `sthx`, 1 `stbx` |
| Retail game, switch tables | 211 | the same 211, with the same bounds |
| SDK-built PRX, references | 20,037 | the same |
| The 14 PSL1GHT programs, references | | 3 more each, the `stbx` that fill a table in newlib's `__hexdig_init` |
| The 8 Rust programs | | no difference in any field |
| Calls whose list of float registers written before them grew | | 4,553 in the retail game, 204 in the PRX, 12 to 32 in each PSL1GHT program |
| `struct` behind `r3`, `r4`, `r5` of every function, and the words a signature hides | | the same in all 24 files |

Every new reference was worked out again with Capstone by a script that shares no code with CellScope, and is right. The float lists grew because only `lfs` and `lfd` used to count, and `fmr`, `lfsx` and float math write a register too. Nothing else about those calls changed, and no other part reads the list.

The general registers in the table were also compared once with a second decoder, the p-code of Ghidra 12.2, on 15,620 of those words, with no script kept. They are the same for 510 of Ghidra's instruction names, the vector loads that Capstone can't read among them. The rest is explained: update forms with base 0, which are invalid and where Ghidra writes `r0`, the no-ops `ori 0,0,0` and `xori 0,0,0`, `lswx`, whose count is known only when it runs, the two `slbmf` instructions, where Ghidra's p-code has no output, and `addc r0,r0,r0`, which Ghidra reads as `msgclru`.

None of the faults in R3-1 and R3-3 changed a result in these 24 files. They were real, but no program at hand has the pattern.

The table has every word of code at hand. In the 1,277,110 words inside functions of the retail game, 3,859 are not in it. Capstone can't decode 3,845 of those, and reads the other 14 as `attn` and as an instruction of POWER10, so they are data, such as jump tables, between the code.

The hook check warns in more places: where `bdnz` counts `ctr` down (it only knew `mtctr`), and where the patch would cover a word that is no PPU instruction. Checked at each address of the PRX, one PSL1GHT program and one Rust program.

**Seen, not changed.** `lwz r4, 8(0)` reads from address 8, and the walk takes the base from `r0`. After an `sc` the walk still holds what `r3` had, though the kernel puts its result there. Both are about what is read or what a call returns, not about this table.

### Class B: what makes code reachable

**Cause.** `find_syscalls` drops an `sc` no path gets to. It took every reference from another function as a way in, and a data reference is not one.

**Fix.** `CONTROL_FLOW` in `analysis/xrefs.py` names the kinds that can make a place run: branch, call, switch case, and a resolved call through a pointer. `_reached_code` uses those only, and the branch has to run itself: a word that looks like a branch, in data that another function jumps over, does not count either. Functions that are known only because something calls them follow the same rule. The hook check has the same list now. It had left out switch cases, so a patch over the start of a case could be called safe.

**Test.** `tests/test_review3_reachability.py`, 4 plain tests, 3 fail at `0935934`: five ways of reading the word, a branch that never runs, and a switch case inside a patch. The other one makes sure that code reached through two other functions keeps its site.

**Runs, after class A and after class B.** All 24 files are the same in every field: 982 sites in the corpus, 453 in the retail game, 7 in the PRX, `allpaths.py` 982, 451 and 7. None of them has an `sc` word in data that another function reads. In the hook check, 128 places in the PRX and 553 in the PSL1GHT program now list a switch case as a way in.

Finding the sites of the retail game takes 2.4 seconds, 0.3 before.

**What it can't see.** A computed jump whose target is not known, from another function into the middle of this one.

### Class C: what the PRX repair may delete

**Cause.** Both scripts guessed what the loader had made. Any data at an address a symbol was moved from went when the name of its type began with `undefined`, and every "Bad Instruction" mark in the program that mentioned conflicting data was retried and removed.

**Fix, in both scripts** (`GhidraFacade.move_symbols` for `PS3_Analyze.py`, and its copy in `PS3_ImportSymbols.py`). Ghidra's loader makes data only at a variable's address, of the type `Undefined.getUndefinedDataType(size)` with the size in the symbol table (`ElfProgramBuilder.java`, Ghidra 12.2). So data goes only where a variable was moved from, and only when its type and length are still exactly that. The type itself is compared, not its name. The address range of each piece removed is recorded. Disassembly goes on, and a mark goes, only where the 4 bytes of the instruction touch one of those ranges. Labels and functions were already removed by address, name and source.

One case can't be told apart: plain undefined data you set yourself, of exactly the size and at exactly the address the loader would have used.

**Test.** `tests/test_review3_prx_repair.py`, 4 plain tests, each on both scripts, all failing at `0935934`. The smoke test has 4 new checks in the real Ghidra: a typedef named `undefined_custom` at a moved variable stays, and so does a mark at 0x300. 71 of 71 pass on Ghidra 12.2.

**Runs.** The SDK-built PRX loaded by hand, each script before and after auto-analysis: the dump of the Ghidra program is the same in every line as at `0935934`, all four times. With `PS3_Analyze.py` first that is 65,260 instructions, 841 functions and no marks. 1,446 of 1,447 symbols are moved, as before. Nothing in this class touches the analysis, so the 24 files, the sites and `allpaths.py` stay as after class B.

### The release text (R3-16)

The v0.6.2 section of the CHANGELOG, the feature list in the README and the reply no longer say "all" or "every". Where they claimed a result they now give a count and what it was counted on. The other rows about public text, R3-5, R3-15 and R3-17, are not settled by this.

### The last runs of chunk 8

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11, at the commit of class C, the last one that changes code. The commit after it changes text and adds one test.

| Check | Recorded at `0935934` | Now |
|---|---|---|
| Tests, both runners | 416, 0 skipped | 436, 0 skipped. 21 are new and 1 was replaced |
| 22 corpus programs, sites | 982, 982 numbered | the same |
| `allpaths.py`, corpus | 982 of 982 | the same |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 270,210 references, 211 switch tables | 270,216 references (class A), the rest the same |
| `allpaths.py`, retail game | 451 of 451, the other 2 not settled | the same |
| SDK-built PRX | 7 sites, 841 functions, 20,037 references, 4 of 4 switch tables | the same |
| `allpaths.py`, SDK-built PRX | 7 of 7 | the same |
| `ghidra-import`, the 24 files | exit code 0, 0 errors | exit code 0, 0 errors. For the retail game each line of the Ghidra program's dump is the same as at `0935934` |
| Ghidra smoke test | 67 of 67 | 71 of 71, 4 of them new |
| Time to analyze the retail game | 20 seconds | 25 to 26 seconds |

## Chunk 9: the rest of the third review

### R3-8: `struct` where two paths meet

**Cause.** The walk went from the top of a function to the bottom and carried what it knew from one instruction to the next, also past a return and over a label. Rules on top of that covered single cases: volatile registers were dropped at every branch target, and a register moved by `lwzu` or `addi r9,r9,8` was dropped where a jump passed over the move. A register set from another one had no rule.

**Fix.** `_Flow` in `analysis/structs.py` splits the function into blocks, with the cases of a known switch table as edges. Each block starts with what the blocks that lead into it agree on, and the accesses are written down only when nothing changes any more. In a loop a pointer that moves along keeps its first value, which is a real element, and is dropped where the loop ends. Padding and other code nothing leads to has no say. The two old rules are gone. A struct returned by a call (`recover_returns`) is followed the same way, so it is not assumed on a path around the call.

**Test.** `tests/test_review3_struct_paths.py`, 10 plain tests, 6 fail at `ca80d5a`. The other four hold what was right before: the same offset on both paths, padding, a loop that leaves the pointer alone, and an outer loop that moves it.

**Runs, `ca80d5a` and after,** every access behind `r3`, `r4` and `r5` of every function:

| | Before | After | Gone | New |
|---|---|---|---|---|
| Retail game | 29,807 | 53,348 | 67 | 23,608 |
| SDK-built PRX | 466 | 813 | 5 | 352 |
| The 7 PSL1GHT programs with symbols | 338 to 1,286 | 1,011 to 2,045 | 13 each | 686 to 776 |
| `rust-hello-world-release`, `rust-http-server-release` | 69, 48 | 105, 109 | 0 | 36, 61 |
| The 2 Rust debug programs | 513, 507 | the same | 0 | 0 |

The stripped copies give the same as their twins. The new ones were lost before at a branch target or after a return in the middle of a function. A script on Capstone, with no CellScope code, worked out each access that came or went again, from the sets of values each register can have: each new one has the only offset possible there. Of those gone, 29 in the retail game had an offset no path gives and 33 were right on one path only, like the 13 in each PSL1GHT program. The last 5 there and the 5 in the PRX are right in the first round of a loop and come after it, or in a loop entered at two places. Pointer fields: 593 more in the retail game, none gone.

Nothing else uses this walk, so the sites, references and `allpaths.py` are as before.

### R3-9: an `r2` is the address of data

**Cause.** A descriptor's `r2` had to be mapped, or the address 0x8000 before it had to be. Neither check asked if that memory is code. The other sources of `r2` each had their own check or none: the module information and a `.toc` section were believed as they were, and the entry point's descriptor was refused when its `r2` was past the end of the data.

**Fix.** `plausible_r2` in `ps3/opd.py`: what is mapped at the address has to be data, and when nothing is mapped there, what is 0x8000 before it has to be. The descriptor tables, the entry point's descriptor, the module information and the `.toc` section all ask it.

The first run showed a second fault behind it. GNU ld marks `.opd` executable (`AWX`) though it lies in a data segment, and CellScope took the section's word, so the start of the sample program's TOC counted as code. The loader goes by the segment. A section can now say that a part of a code segment is data, and no longer that a part of a data segment is code.

**Test.** `tests/test_review3_r2_is_data.py`, 5 plain tests, all failing at `ca80d5a`.

**Runs.** 20 of the 24 files are the same in every field. In the 4 Rust debug programs one line differs: the entry point's descriptor now backs up the `r2` the table gave, which is the same as before. Sites, references and `allpaths.py` results do not change.

### R3-10 and R3-11: descriptors outside the table, and tables without a section

Both are in the code that finds the descriptor table (`ps3/opd.py`), so they are one commit.

**R3-10.** `{u32 code, u32 r2}` at `e_entry` is what the kernel reads, wherever it is. `entry_descriptor_outside_table` believes it when the table has a descriptor with the same `r2`. An `r2` nothing else uses is still refused. The entry function now also gets the `r2` of that descriptor. In a program with two TOCs it got the main one before, also when its own descriptor named the second.

**R3-11.** Without a section table, `_grow` reads the table outward from the entry point's slot, or from the longest run of descriptors when the entry point is somewhere else. One slot that is no descriptor does not end the table when the slot behind it is one and uses an `r2` the table has. That covers the entry point's own 32-bit form at any position, a bad entry descriptor, padding, and a bad slot that cuts a table in two. Slots of 8 and of 24 bytes are both tried and the one that finds more is taken. Two odd slots in a row still end a table.

**Test.** `tests/test_review3_descriptor_positions.py`, 8 plain tests, 6 fail at `ca80d5a`. The entry descriptor is tried at all five positions with and without the section table, good and bad. The other two tests check what must stay refused, and where a table ends.

**Runs.** All 24 files are the same in every field, so the sites and the `allpaths.py` results are too. The 22 corpus programs and the retail game were also read with their section table removed: each gives the same descriptors as with it, as at `ca80d5a`. In the Rust programs at hand the entry point's slot is the last one, so none of them had the fault.

### R3-13: every `OSError` gives exit code 2

**Fix.** `main` in `cli.py` catches `OSError` itself, with or without a file name, and one function words the message. The messages for a missing file, a folder and a refused permission are as before. `ghidra-import` no longer sorts them in advance. The same holds for output: text still in the buffer is written before `main` returns, so a full disk behind `>` and a pipe that closes early (`| head`) give 2 and one line, where they gave a traceback or exit code 120.

**Test.** `tests/test_review3_os_errors.py`, 4 plain tests, all failing at `ca80d5a`: 15 errors through `ghidra-import` with and without `--allow-errors` and through another command, a stdout that can't be written, and a real closed pipe.

**Runs.** The analysis code is not touched, so the counts, the sites and the `allpaths.py` results of the 24 files are as after R3-11.

### R3-14: a `bl` that is no call

**Fix.** `bl` is the one way to get the address of running code on PowerPC, with `mflr` at the next instruction or behind a little data. `loads_own_address` in `analysis/ppc.py` tells that from a call by what the code at the target does with `lr`: a function stores it where the ABI keeps a return address, or goes back through it. Such a `bl` is then read as a jump: no call, no new function, no cut in `split_overruns`, data between it and the `mflr` is not code, and what `r3` to `r12` hold is kept. The code walk, `struct`, the call sites, the syscall sites and the hook check all see it that way, and the hook check refuses to move one. A target that has a descriptor or a symbol, or that something else calls, stays a function.

`bcl 20,31`, the other form compilers use, was never taken for a call.

`allpaths.py` still counts such a `bl` as a call, so it would leave a number in front of one unsettled.

**Test.** `tests/test_review3_own_address.py`, 7 plain tests, 4 fail at `ca80d5a`. The other three hold calls that must stay calls: of the very next function, saved in four ways, of a small function that returns its caller's address, and of a target known as a function. The Rust test of chunk 7c3 passes as before.

**Runs.** All 24 files are the same in every field, and `struct` gives the same accesses as after R3-8. A search of their code for a `bl` with an `mflr` at most 1 KB ahead found only real calls, so none of them has this form. Sites and `allpaths.py` results are unchanged.

### R3-5: a second check of every data reference

**The script.** `python3 tools/verification/check_references.py src PROGRAM`. CellScope runs in another process and hands over its functions, references and switch tables. The script imports nothing of it. It reads the ELF itself, decodes with Capstone 6, and pushes the constants each register can hold through the function along its branches, joined where paths meet. CellScope reads from top to bottom and forgets at branch targets, so the two get to an address by different ways. For each reference it says "same", "one path" (right on one way there, and another way gives something else), "not settled" or "DIFFERENT". It also looks up each function's `r2` in the file and reads each switch table again. It takes over from CellScope where a function starts and ends, and the relocated copy of a PRX.

**What it found.** References that were wrong at `ca80d5a`:

| | References | same | one path | not settled | DIFFERENT |
|---|---|---|---|---|---|
| Retail game | 107,306 | 107,143 | 130 | 14 | **19** |
| SDK-built PRX | 8,536 | 8,519 | 14 | 0 | **3** |
| 14 PSL1GHT programs | 29,722 | 29,492 | 168 | 0 | **62** |
| 8 Rust programs | 18,376 | 18,376 | 0 | 0 | 0 |

Every one was CellScope's fault. There were two causes:

* **22 in the retail game and the PRX.** Behind a `b` or a return the walk went on with what the registers held there. Compilers put the body of a loop in front of its test and jump over it, so only code further down leads to the body, and the walk had not seen that yet. Where the test changes the register, the reference pointed at the wrong place. Now the walk looks at the rest of the function there. A register keeps its value when each jump over the place that can end up there had it, and one way there leaves it alone. Facts for switch bounds are dropped. The list of call arguments had the same fault behind a `bctr`.
* **62 in the PSL1GHT programs.** Text at the very end of a segment has no 0 behind it in memory. CellScope read on in the file, found a 0 in what comes next there, and called it a string. The address was right and the kind was not.

**After the fix:**

| | References | same | one path | not settled | DIFFERENT | Switch tables |
|---|---|---|---|---|---|---|
| Retail game | 107,249 | 107,121 | 128 | 0 | 0 | 211 of 211 |
| SDK-built PRX | 8,525 | 8,511 | 14 | 0 | 0 | 4 of 4 |
| 14 PSL1GHT programs | 29,722 | 29,554 | 168 | 0 | 0 | 178 of 178 |
| 8 Rust programs | 18,376 | 18,376 | 0 | 0 | 0 | none |

Each `r2` is in the file: in the retail game 17,311 functions have it in their own descriptor, and the other 1,038 use one that stands in another function's.

The script works out more than CellScope does: 13,781 addresses in the retail game that CellScope does not give, most of them behind a place where paths meet. That is a limit of CellScope's walk and no error.

**Counts that changed.** Retail game, all kinds of references: 270,216 to 270,159. Of the 57 that went, 19 were wrong, 14 could not be settled by the script either, 2 were right on one path, and 22 were right but rest on a register that the rest of the function writes on some way there. 109 of its 64,795 calls changed: 61 known arguments are gone, of which 3 were wrong, 4 right, 2 right on one path and 52 could not be settled, and 63 lists of float registers are shorter. SDK-built PRX: 20,037 to 20,026, 3 of the 11 wrong and 8 right. PSL1GHT programs: the same number, 4 or 7 in each with another kind. Rust programs: no difference. Sites, `allpaths.py` results, functions, names and switch tables are the same in all 24 files.

**Tests.** `tests/test_review3_stale_registers.py`, 8 plain tests, 6 fail at `ca80d5a`. `tests/test_review3_check_references.py`, 4 tests of the script: it imports nothing of CellScope, the two open source programs in the repository agree, and it sees a moved address, a wrong kind, a wrong `r2` and a wrong switch table.

### The 12 instructions Capstone can't decode, and where they are documented

The opcodes and registers in the table of `analysis/ppc.py` were compared with these pages. The primary opcode is 31 for each. They agree.

| Instruction | Extended opcode | Writes | Manual, section and page |
|---|---|---|---|
| `lvlx` | 519 | `vD` | VMX, 6.2, page 123 |
| `lvlxl` | 775 | `vD` | VMX, 6.2, page 124 |
| `lvrx` | 551 | `vD` | VMX, 6.2, page 125 |
| `lvrxl` | 807 | `vD` | VMX, 6.2, page 126 |
| `stvlx` | 647 | no register | VMX, 6.2, page 137 |
| `stvlxl` | 903 | no register | VMX, 6.2, page 138 |
| `stvrx` | 679 | no register | VMX, 6.2, page 139 |
| `stvrxl` | 935 | no register | VMX, 6.2, page 140 |
| `lswx` | 533 | as many registers from `rD` on as `XER` says, so the table counts all 32 | Book I, 3.3.6, page 48 |
| `stswx` | 661 | no register | Book I, 3.3.6, page 49 |
| `eciwx` | 310 | `rD` | Book II, 5.1.1, page 34 |
| `ecowx` | 438 | no register | Book II, 5.1.1, page 34 |

* VMX: IBM, *PowerPC Microprocessor Family: Vector/SIMD Multimedia Extension Technology Programming Environments Manual*, version 2.07c, October 26, 2006 ([PDF](https://arcb.csc.ncsu.edu/~mueller/cluster/ps3/SDK3.0/docs/arch/vector_simd_pem_v_2.07c_26Oct2006_cell.pdf)). It says these eight exist on the Cell Broadband Engine only.
* Book I: IBM, *PowerPC User Instruction Set Architecture*, version 2.02, January 28, 2005 ([PDF](https://arcb.csc.ncsu.edu/~mueller/cluster/ps3/SDK3.0/docs/arch/PPC_Vers202_Book1_public.pdf)).
* Book II: IBM, *PowerPC Virtual Environment Architecture*, version 2.02, January 28, 2005 ([PDF](https://wiki.raptorcs.com/w/images/b/be/PPC_Vers202_Book2_public.pdf)).

The pages are the ones printed on them.

### The last runs of chunk 9

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11, at the commit of R3-5, the last one that changes code. The commits after it change text only.

| Check | Recorded at `ca80d5a` | Now |
|---|---|---|
| Tests, both runners | 436, 0 skipped | 482, 0 skipped. 46 are new |
| 22 corpus programs, sites | 982, 982 numbered | the same |
| `allpaths.py`, corpus | 982 of 982 | the same |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 270,216 references, 211 switch tables | 270,159 references (R3-5), the rest the same |
| `allpaths.py`, retail game | 451 of 451, the other 2 not settled | the same |
| SDK-built PRX | 7 sites, 841 functions, 20,037 references, 4 of 4 switch tables | 20,026 references (R3-5), the rest the same |
| `allpaths.py`, SDK-built PRX | 7 of 7 | the same |
| `check_references.py`, the 24 files | 84 different, 14 not settled | 0 different, 0 not settled. 163,562 of 163,872 the same, 310 right on one path |
| `ghidra-import`, the 24 files | exit code 0, 0 errors | the same. In the retail game 81,956 references are put into Ghidra, 81,959 before: the 1 string and the 2 pointers among the 57 that R3-5 took out |
| Ghidra smoke test | 71 of 71 | the same |

Of the 17 findings, 15 are fixed with tests. R3-15 waits for the new text to be posted, and R3-17 is a limit.

## Fourth review: findings on `4c2e8ca`

15 rows, 4 of them blocking (R4-1 to R4-4). The reviewer wrote a patch with a test for each of the four. Every patch was checked the same way: its new test has to fail at `4c2e8ca` and pass with the patch, every other test has to pass, and the 24 files are run again. That took two rounds: one patch was sent back, and two more followed up on what the first round found. A third round did the same for R4-5 to R4-11 and R4-13, with a follow-up to R4-3. The first version of the R4-5 patch was sent back because its test could not pass. The other eight and the new R4-5 went in as they came. What turned up while the open cases were traced was fixed in the same round.

| ID | Follows | Finding | Severity given | Status |
|---|---|---|---|---|
| R4-1 | R3-2, reachability | `bc 20,0,+12` is a branch that always goes, and the word behind it still counts as reached | blocking | **confirmed**, fixed |
| R4-2 | R3-1, switch bounds | An `sc` writes nothing, so a bound on `r3` from before it outlives it | blocking | **confirmed**, fixed with the second version of the patch |
| R4-3 | R3-14, own address | A function right behind its caller that keeps `lr` in a register, calls something and puts `lr` back is taken for a read of the own address | blocking | **confirmed**, fixed |
| R4-4 | R3-4, PRX repair | Undefined data a user made goes when it looks exactly like what the loader would have made | blocking | **confirmed**, fixed by keeping it. Clearing is an option now, and loading a PRX by hand pays for it, see below |
| R4-5 | R3-5, data references | `check_references.py` joins the values of each register by itself where paths meet, so it can accept an address that no path gives | should fix | **confirmed**, fixed with the second version of the patch |
| R4-6 | R3-5, data references | A reference counts as "one path" also when the other value is unknown, which does not show a different address | should fix | **confirmed**, fixed |
| R4-7 | R3-5, data references | The switch check reads as many targets as CellScope gives, so a table cut short passes | should fix | **confirmed**, fixed, and made to read two more forms (see below) |
| R4-8 | R3-5, data references | The check takes function bounds, `r2`, switch targets and the relocated image from CellScope, so "runs without CellScope" is too much | should fix | **confirmed**, the text is fixed |
| R4-9 | R3-8, `struct` | A conditional call does not clear the volatile registers, in `struct` and in the call arguments | should fix | **confirmed**, fixed |
| R4-10 | R3-6, references | A load or store with RA 0 uses the value held in `r0`, where the PPU takes zero | should fix | **confirmed**, fixed |
| R4-11 | R3-7, write table | The test's coverage groups encodings, so one that Capstone can't read is excused when another of its group was compared | should fix | **confirmed**, fixed. No word is left unverified |
| R4-12 | R3-15, pull request text | The text on GitHub is out of date | should fix | new text ready, posted separately from the branch |
| R4-13 | R3-16, release text | The test looks for two words and three numbers, and can't tell when a count is read for more than it shows | should fix | **confirmed**, fixed |
| R4-14 | R3-17, reproducing | The retail game, the SDK-built PRX and 20 corpus programs are not available to others | minor | a limit, as R2-18 and R3-17 |
| R4-15 | the reviewer's runs | The reviewer could not run the code or the tests | should fix | no fault named. The four CI jobs run the tests in public |

### R4-1: a `bc` that always branches

**Cause.** `decode` called every B-form branch conditional, also when its BO field tests neither the condition nor the counter.

**Fix.** Such a branch has the category of `b` now, so the code walk, the search for sites, `struct` and the rest see it without a rule of their own. `bcl`, which returns, stays as it was.

**Test.** `test_branch_always_skips_syscall_data` in `tests/test_review3_reachability.py`: an `sc` word that `bc 20` or `bc 21` jumps over is no site, and one behind a real condition still is. It fails at `4c2e8ca`. Also tried by hand: BO 28 and the absolute form (`bca`) give no site, `bdnz` still goes on to the next word, and a `bc 20` out of a function gives the same functions and references as a `b`.

**Runs.** All 24 files are the same in every field, function ends and tail calls included. The retail game has 71,950 `bc` words inside functions and the SDK-built PRX 5,306, and none of them branches always. Compilers write `b`.

### R4-2: what a syscall leaves in the registers

**Confirmed.** `cmplwi r3,1; sc; bgt` keeps the bound of the old `r3` at `4c2e8ca`.

**Which registers.** RPCS3 at `33afa21`: every result goes to `r3` (`PPUFunction.h`, `put_result`), and some calls write more. `sys_event_queue_receive` returns its event in `r4` to `r7` (`lv2/sys_event.cpp:184` and `:507`), `sys_spu_thread_group_join` writes `r4` and `r5` (`lv2/sys_spu.cpp:1734`), `sys_event_flag_wait` writes `r4` to `r6` (`lv2/sys_event_flag.cpp:135`). So `r3` alone is not enough, and the decision for the fix is to drop every volatile register, `r0` and `r3` to `r12`.

**Why the first patch was not taken.** As written, for `r3` alone, its own test passes and `test_both_register_walks_change_those_registers_and_no_other` fails, because that test holds an `sc` to writing nothing. With the volatile registers `test_an_update_of_r11_before_the_sc_drops_the_old_number` fails too: the code walk reads the syscall number from `r11` after it has applied the `sc`, so the number is gone by then. It went back to its author with both.

**Fix, second version.** `ppc.flow_writes` is what the register walks ask now. For the word `0x44000002` it names `r0` and `r3` to `r12`, and for every other word it is `ppc.writes`, which still says what the instruction itself writes and is still held to Capstone. The call arguments, `struct`, the signatures, the code walk and the second syscall check all use it. The code walk reads `r11` before it applies the `sc`. After an `sc` the number in `r11` counts as unknown, though RPCS3 leaves `r11` alone, so a second `sc` behind one `li r11` has no number.

**Test.** In `tests/test_review3_register_writes.py`: `test_syscall_result_loses_pending_and_established_bounds` and `test_two_syscalls_cannot_share_one_load_of_r11` fail at `382978a` and pass with the patch, and so does `test_both_register_walks_change_those_registers_and_no_other`, which now expects an `sc` to leave exactly those 11 registers changed. `test_code_walk_reads_r11_before_sc` passes at both. It is there for the fault of the first version, and it fails when the walk reads `r11` after the `sc` again (tried).

**Runs, `382978a` against the patch, the 24 files.** The 1,442 sites and 1,440 numbers are the same, address by address, and no number became unknown. Functions, references, switch tables and their bounds, names, `struct` accesses and signatures are the same too. One thing changes: 107 calls have fewer known arguments, 329 arguments in all. 35 of the calls and 59 of the arguments are in the retail game, the others are in the PSL1GHT and Rust release programs. One call in the retail game also loses the string an argument pointed to. Those were values set before an `sc` and still shown at a call behind it. No argument is new and none has another value.

### R4-3: a nearby callee that calls something

**Cause.** Any later write of `lr` counted as proof that the return address was thrown away. A nested call writes `lr` as well, and the function puts its own back afterwards.

**Fix.** A call behind the `mflr` ends the question with "this is a function", for `bl`, `bctrl` and the conditional ones.

**Test.** `test_nearby_callee_can_keep_lr_across_a_nested_call` in `tests/test_review3_own_address.py`, with a direct call and one through `ctr`. It fails at `4c2e8ca`.

**What it costs.** `bl` over a little data to an `mflr` that really reads the own address, with a call behind it, is cut in two now (tried by hand: 44 bytes became 20 and 24). Before it stayed whole. `bl .+4` is not affected. Losing a function that is called is the worse of the two.

**Second patch.** The look ahead passes over nested calls now and goes on to what is put into `lr` behind them. `mtlr` from the register of the `mflr` means a function, another write of `lr` means a read of the own address. `test_lr_restore_after_a_helper_distinguishes_a_call_from_inline_data` has both cases. It fails at `382978a`, where the 44 bytes are cut into 20 and 24, and passes with the patch: one function of 44 bytes again, and the helper beside it. With two nested calls it is the same (tried by hand).

**Third patch.** A callee that puts its return address back through a second register (`mflr r30; bl helper; mr r0,r30; mtlr r0; blr`) was taken for a read of the own address, and `382978a` had that one right. The look ahead follows the saved value through `mr` now, and drops a copy that something else is written over. The test has five cases: direct, another value, one copy, two copies with the first register cleared, and a copy that is written over. It fails at `aa68d2e`. None of the 24 files has the form.

**Runs.** All 24 files are the same in every field, with the first patch and with the second. The retail game and the SDK-built PRX have no `bl` that lands on an `mflr` within 0x80 bytes.

### R4-4: the PRX repair keeps data

**Confirmed.** Class C of the third review named this case as the one that can't be told apart. Data of the loader's size and type, at an address a variable was moved from, went at `4c2e8ca`, whoever had made it.

**My decision.** Keep such data, and clear it only when asked.

**Fix, in both scripts and in `ghidra-import`.** Labels and functions are moved as before. The data under them stays, and each piece is printed with its address and length. `--clean-conflicting-data` clears what matches the loader's type and length exactly, as before. Disassembly goes on, and an error mark goes, only where something was cleared. `ghidra-import` no longer takes shortened options, so `--clean` can't be read as the long one by accident.

**Test.** `test_matching_user_data_needs_explicit_cleanup` in `tests/test_misplaced_symbols.py`, on both scripts, with and without the option. At `4c2e8ca` the data is gone. Four older tests now ask for the cleanup, and so does the smoke test: 71 of 71 on Ghidra 12.2. The smoke test did not run the scripts without the option then. It does now, see the second patch below.

**Runs on Ghidra 12.2, the SDK-built PRX.**

| How | Instructions | Functions | Error marks | Data kept |
|---|---|---|---|---|
| `ghidra-import`, before and after | 65,260 | 841 | 0 | none, nothing is misplaced there. The dump is the same in every line |
| Loaded by hand, `PS3_Analyze.py --clean-conflicting-data`, then auto-analysis | 65,260 | 841 | 0 | none. The dump is the same in every line as at `4c2e8ca` |
| Loaded by hand, `PS3_Analyze.py`, then auto-analysis | 27,005 | 825 | 158 | 1,199 pieces |
| Loaded by hand, auto-analysis, then `PS3_Analyze.py` | 27,008 | 829 | 159 | 1,199 pieces |
| Loaded by hand, `PS3_ImportSymbols.py` with the option, then auto-analysis | 64,982 | 844 | 0 | none |
| Loaded by hand, `PS3_ImportSymbols.py`, then auto-analysis | 26,874 | 827 | 154 | 1,199 pieces |

The first version of this table did not name the order of the two steps. I ran each row again to fill it in, see "The 3 instructions between 27,005 and 27,008" under the sixth review.

**What it costs.** Without the option, a PRX loaded by hand is about where it was before L3 was fixed: `PS3_Analyze.py` prints 24 errors and sets up 1 of 4 switch tables. The option is a script argument, and the Script Manager in the Ghidra window has no field for one. The second patch asks there instead. The cleanup has to be chosen on the first run, because afterwards nothing says where the data was misplaced.

**Second patch.** In the Ghidra window both scripts ask, before they move anything, whether to delete the matching data. "No" keeps it. Without a window they still go by `--clean-conflicting-data` alone. Both end with one line that gives the number of pieces kept, the option, and `ghidra-import`.

**Test.** `test_gui_cleanup_requires_yes_and_reports_the_count_last` runs both scripts with both answers on the stand-in for Ghidra, each time with a script argument that says the opposite, and the answer decides. It fails at `382978a`, where nothing is asked. The smoke test has 6 new checks on Ghidra 12.2 for the two scripts without the option: no error, the data is kept and the symbol moved, and the summary is the last line. 77 of 77 pass.

**Runs on Ghidra 12.2, the SDK-built PRX loaded by hand.** Both scripts, with and without the option, then auto-analysis: the four programs are the same in every line of the dump as before this patch, so the table above still holds. Without the option both scripts end with `kept 1199 data units`.

**Not run then.** The question was answered on the stand-in and not by a click in a Ghidra window. It has been clicked since, at `506bcce`: see "On a PS3 and in a Ghidra window" at the end. The summary is also printed when nothing was kept, and then it says `kept 0 data units` and still names the option.

### The last runs of the first round

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11, at the commit of R4-4, the last one that changes code. The commit after it changes text only.

| Check | Recorded at `4c2e8ca` | Now |
|---|---|---|
| Tests, both runners | 482, 0 skipped | 485, 0 skipped. 3 are new |
| The 24 files, each field of the analysis | | the same in all 24, so no count changed: functions and their ends, tail calls, references, sites, switch tables, names, call arguments |
| 22 corpus programs, sites | 982, 982 numbered | the same |
| `allpaths.py` | 982 of 982, retail game 451 of 451 with the other 2 not settled, SDK-built PRX 7 of 7 | the same |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 270,159 references, 211 switch tables | the same |
| SDK-built PRX | 7 sites, 841 functions, 20,026 references, 4 of 4 switch tables | the same |
| `check_references.py`, the 24 files | 0 different, 0 not settled, 163,562 of 163,872 the same, 310 right on one path | the same |
| `ghidra-import`, the 24 files | exit code 0, 0 errors | the same |
| SDK-built PRX loaded by hand, `PS3_Analyze.py`, then auto-analysis | 65,260 instructions | 65,260 with `--clean-conflicting-data`, 27,005 without it (R4-4) |
| Ghidra smoke test | 71 of 71 | the same |

R4-1 and R4-3 change nothing here because no file has the pattern: none has a `bc` that always branches inside a function, and none has a `bl` that the own address rule answers for.

R4-2 was open after this round.

### The last runs of the second round

The second patches for R4-2, R4-3 and R4-4, on the same tools, at the commit of R4-4's, the last one that changes code. The commit after it changes text only.

| Check | Recorded at `382978a` | Now |
|---|---|---|
| Tests, both runners | 485, 0 skipped | 490, 0 skipped. 5 are new: 3 for R4-2, 1 for R4-3, 1 for R4-4 |
| 22 corpus programs, sites | 982, 982 numbered | the same |
| `allpaths.py` | 982 of 982, retail game 451 of 451 with the other 2 not settled, SDK-built PRX 7 of 7 | the same |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 270,159 references, 211 switch tables | the same |
| SDK-built PRX | 7 sites, 841 functions, 20,026 references, 4 of 4 switch tables | the same |
| Calls with fewer known arguments, the 24 files | | 107, and 35 of them in the retail game, 0 in the SDK-built PRX |
| `check_references.py`, the 24 files | 0 different, 0 not settled, 163,562 of 163,872 the same, 310 right on one path | the same |
| `ghidra-import`, the 24 files | exit code 0, 0 errors | the same |
| SDK-built PRX loaded by hand, `PS3_Analyze.py`, then auto-analysis | 65,260 instructions with the cleanup, 27,005 without it | the same |
| Ghidra smoke test | 71 of 71 | 77 of 77, 6 of them new |

The call arguments are the only thing in the analysis that changed, and R4-2 is the cause: a value set before an `sc` is not shown at a call behind it any more.

### R4-5 to R4-8: what `check_references.py` proves

**R4-5, confirmed.** With `(base, index)` of (100, 4) on one path and (200, 8) on the other, the checker took 108 and 204 for possible addresses. Whole register states are followed now, and only the finished addresses are put together. More than 16 states at one place are cut down to what they share. `test_merged_registers_stay_on_their_own_path` fails at `aa68d2e`.

**R4-6, confirmed.** A reference counted as "one path" when the other value was unknown. "One path" needs a second known address now, and the rest is "not settled". Two tests fail without the fix.

**R4-7, confirmed.** A table cut short by one row passed. The checker finds the compare in front of the jump and works out the number of rows itself, or reads an unguarded table up to its first bad row. Two tests fail without the fix.

**R4-8, confirmed.** The script imports nothing of CellScope, but it starts it and takes over the function bounds, the switch targets, `r2` and the relocated image. The script, the changelog, the README and the verification say so.

**Follow-up to R4-7: the checker was too narrow.** With the patch it verified none of the 211 tables of the retail game and none of the 4 of the SDK-built PRX. Sony's compilers write `lwzx r0, index, table`, then `extsw r0, r0`, then the `add`. The checker wanted the table first and nothing in between. The sum is the same either way round, and sign extension does not change the low 32 bits, which are all a PPU address has. It reads both forms now. `test_a_guarded_switch_with_the_index_first_and_a_sign_extended_row` fails without that, and tables that are too short, too long or wrong are still refused.

**The 24 files, at the last commit that changes code:**

| Program | Same | One path | Not settled | Different | Switch tables verified | Unverified |
|---|---:|---:|---:|---:|---:|---:|
| retail game | 107,121 | 118 | 10 | 0 | 163 | 48 |
| SDK-built PRX | 8,511 | 9 | 5 | 0 | 2 | 2 |
| `psl1ght-audio-audiosync`, and stripped, each | 1,584 | 9 | 3 | 0 | 12 | 0 |
| `psl1ght-graphics-blitting`, and stripped, each | 3,027 | 9 | 3 | 0 | 13 | 2 |
| `psl1ght-network-httptest`, and stripped, each | 2,344 | 9 | 3 | 0 | 12 | 0 |
| `psl1ght-spu-spurs`, and stripped, each | 2,049 | 9 | 3 | 0 | 12 | 0 |
| `psl1ght-spu-sputhread`, and stripped, each | 1,473 | 9 | 3 | 0 | 12 | 0 |
| `psl1ght-sys-msgdialog`, and stripped, each | 2,639 | 9 | 3 | 0 | 12 | 2 |
| `psl1ght-sys-threadtest`, and stripped, each | 1,661 | 9 | 3 | 0 | 12 | 0 |
| `rust-hello-world-release`, and stripped, each | 161 | 0 | 0 | 0 | none | 0 |
| `rust-hello-world`, and stripped, each | 4,267 | 0 | 0 | 0 | none | 0 |
| `rust-http-server-release`, and stripped, each | 301 | 0 | 0 | 0 | none | 0 |
| `rust-http-server`, and stripped, each | 4,459 | 0 | 0 | 0 | none | 0 |
| all 24 | 163,562 | 253 | 57 | 0 | 335 | 58 |

The script gives exit code 1 when a table is unverified, so it does for the retail game, the PRX, `psl1ght-graphics-blitting` and `psl1ght-sys-msgdialog`.

### Each open case, traced by hand

The addresses of the retail game and the PRX are in a private file, because neither can be shared. Their cases are given here without them.

**The 57 references that are "not settled".** For each one, every instruction that can have set the base register was found, over all branches of the function. Verdict for all 57: CellScope's address is right on one way there, and on the other ways the register is loaded or worked out while the program runs, so no second address can be given. No fault of CellScope.

| Where | Cases | Reasoning |
|---|---:|---|
| PSL1GHT programs, `_malloc_r` of newlib | 42, 3 in each of 14 | At `0x13dc0` and `0x13dc4` in `psl1ght-sys-threadtest` (`0x13ea0` in `audio-audiosync`, `0x25fc8` in `graphics-blitting`, `0x16b58` in `network-httptest`, `0x140c8` in `spu-spurs`, `0x13cc0` in `spu-sputhread`, `0x24360` in `sys-msgdialog`, and 4 further on in each). `r9` is `r28` plus an offset, and `r28` comes from the TOC. For a small request the offset is `li r9, 0x50` (`0x13db0`), which gives 0x100107E0, 0x100107F8 and the pointer stored there. For others it is worked out from the size (`0x14338` to `0x14348`) |
| Retail game | 7 | One way loads the base from a TOC slot of the file, the others load a pointer from memory, take the result of a call or a buffer on the stack, or add an index from memory |
| Retail game | 2 | The base is the one of the case before it, with the same two ways |
| Retail game | 1 | `ctr` is used as a spare register. One `mtctr` puts the constant there, another a value from memory |
| SDK-built PRX | 5, at 4 instructions | The base is a TOC slot plus 0x10 on one way and the result of a call on the other. In 3 of them more than 16 states meet, so the checker keeps only what they share and loses the constant. The word one of them reads was looked up in the file too |

**The switch tables.** With the patch alone 223 were unverified: 211, 4 and 8. Each was traced: the index was followed back from the table load over all edges of the function, and the limit that a compare puts on it on every way to the jump was worked out. A table is right when its rows are that limit plus 1. Verdict for all 223: CellScope is right. The checker reads 165 of them since the follow-up, so it verifies 335 of the 393 tables in the 24 files. Why it can't read the other 58:

| Cases | Why the checker stops | What decides |
|---:|---|---|
| 45 | The compare jumps to the block with the table load, and other code stands in between, or the compared value was copied or loaded again. The checker only reads straight back | The limit on every way in is the number of rows minus 1 |
| 3, retail game | Above the limit a function is called that ends the program and never returns | The compare in front of that call, with 0xC, and 13 rows |
| 1, retail game | The compare is on one copy of a byte and the index is another | 9, and 10 rows |
| 1, retail game | One way in has the compare, three set the index to 1, 3 or 6 | 9, and 10 rows |
| 8, PSL1GHT | `rsxSetFragmentProgramParameter` (`0x1e448` in `graphics-blitting`, `0x1d008` in `sys-msgdialog`) and its `Unsafe` form (`0x14314`, `0x12ed4`), with symbols and stripped. The index byte is compared with 13 (`0x1e3fc`) and loaded a second time (`0x1e434`), after the function wrote only to its own stack frame | 13, and 14 rows. CellScope has the 14 and calls the table not bounded, which is only careful |

### R4-9: a conditional call

**Confirmed.** `bnel`, `bclrl` and `bcctrl` left `r3` and the others as they were in `struct` and in the call arguments. One property of an instruction says now whether it is a call in that sense. The `bcl 20,31` that only reads its own address is none. `test_conditional_calls_drop_volatile_pointers_and_arguments` fails without the fix.

**Runs.** Two calls of the 24 files changed, one in the retail game and one in the PRX. Each has a `bctrl` between the place where a float register was set and the call, and the list of float arguments is shorter by what was set before the `bctrl`. That is right, because a call may change those registers.

### R4-10: base 0 is the number 0

**Confirmed.** `lwz r3, 8(r0)` reads address 8. The walks took the value of `r0`, and gave the wrong address when they knew it. Two tests fail without the fix. Nothing changed in the 24 files.

### R4-11: the write table, word by word

**Confirmed.** A word that Capstone can't read passed when another word with the same opcode had been compared. With the patch each word counts for itself, and that left 8,130 of the 32,546 words of the table with nobody to vouch for them.

**They are settled.** Two sources do it:

* **Reserved bits.** In most of them some reserved bit is set. Capstone and Ghidra refuse such a word, but the PPU does not: Book I, version 2.02, section 1.5.2, page 3, says that the processor ignores reserved fields in instructions. The vector manual draws the same fields as shaded zeros (table iii, page 22). So the word does what the one without those bits does. `tests/data/reserved_fields.tsv` has the reserved bits of 174 instructions with the manual and page of each. The pages were read in the PDFs. 39 of them came from the index that Ghidra ships at first. Those were looked up in the manuals later, see "The 39 pages that came from an index" below.
* **The manuals.** The 12 instructions above with any registers, and `tlbiel` with its L bit, `dssall` with a stream number, `mtfsb0.` and `mtfsb1.`

| Words of the table | |
|---|---:|
| all | 32,502 |
| read by Capstone | 24,390 |
| read by Capstone without the reserved bits | 7,896 |
| from the manuals | 216 |
| unverified | 0 |

**Two faults of the table came out, fixed.**

* 44 words are not PPU instructions and were in the table. `sc` has a fixed 1 in bit 30 (Book I, page 26), and `stwcx.` and `stdcx.` have one in bit 31 (Book II, page 25). 14 of the 44 had counted as checked, because Capstone reads them as `scv`, which came years after the PPU. A word that is no instruction makes CellScope forget what its fields could name, so the fix is on the careful side.
* An update form with RA 0 (`lwzu r5, 4(r0)`) kept what was known of `r0`. The form is invalid, but the formula in Book I (page 37) writes RA, and so does Ghidra's p-code. `r0` is unknown behind it now, in the checker too.

Tests: `test_a_fixed_one_bit_is_part_of_the_instruction` and `test_an_update_form_with_ra_0_leaves_r0_unknown`, both fail without the fixes. Nothing changed in the 24 files.

**Ghidra as a third opinion.** `tools/verification/check_sleigh.py` asks Ghidra 12.2's SLEIGH description (`PowerPC:BE:64:A2ALT-32addr`) what the p-code of each of the 32,502 words writes, without the reserved bits where it refuses them.

| | Words | Decoded | Same | Different, with a reason | Different, without |
|---|---:|---:|---:|---:|---:|
| read by Capstone | 24,390 | 24,296 | 21,451 | 2,845 | 0 |
| not read by Capstone | 8,112 | 8,008 | 4,599 | 3,409 | 0 |

Ghidra decodes 116 of the 8,112 as they are, and 7,892 without the reserved bits. The other 104 are `lvlx`, `lvrx`, `stvlx`, `stvrx`, `stvlxl` and `stvrxl`, which only the Cell has, and `mftb` with reserved bits. Those have the manual, and `mftb` has Capstone too.

Where the two differ, Ghidra is the one that is off, or the form is invalid:

| Words | Difference | Evidence |
|---:|---|---|
| 5,998 | Float record forms write `cr3` beside `cr1` | `cr1flags` in Ghidra's `ppc_common.sinc`, line 1665, says `cr3` where it means `cr1`. Book I, pages 111 and on: CR1 |
| 104 | A vector compare with the record bit does not write `cr6` | `altivec.sinc` says "TODO change CR6". Vector manual, table 4-12, page 74. Capstone has `cr6` |
| 32 | `lvlxl` and `lvrxl` are taken for `stvepxl` and `stvepx` | Vector manual, pages 124 and 126 |
| 32 | `slbmfee` and `slbmfev` do not write `rt` | Book III, version 2.02, page 52. Capstone has it |
| 22 | `mtcrf` writes all 8 fields | The others get their own value back. Book I, page 83 |
| 16 | `lswx` writes one register | Book I, page 48: as many as XER counts |
| 16 | `sradi.` does not write `cr0` | Book I, page 79. Capstone has it |
| 12 | `bcctr` that counts down: CellScope counts `ctr`, and `lr` with the link bit | An invalid form, Book I, page 25. Counting more is the careful side |
| 10 | `mtfsb1.` and one form of `mtfsf.` do not write `cr1` | Book I, pages 121 and 122 |
| 8 | `divw.` writes XER with the overflow bit clear | Book I, page 58. Capstone has no XER there |
| 2 | `nop` writes `r0` | It gets its own value back |
| 2 | `addc r0,r0,rB` is taken for `msgclru` | Book I, page 53 |

`tests/test_review4_sleigh.py` runs it where `GHIDRA_INSTALL_DIR` names a Ghidra folder. Elsewhere it is skipped, so CI has 1 skipped test.

### The 39 pages that came from an index

For 39 instructions the manual and page in `reserved_fields.tsv` were copied from the index in Ghidra 12.2, and the pages had not been opened. Each instruction was looked up in a manual now. The opcode, the extended opcode and the reserved bits drawn there are the ones in the table for all 39, so no bit changed and the table of what each instruction writes did not either.

The citations did change:

* **25 vector instructions** cited the AltiVec manual, revision 0.1 of 1998, and no copy of that revision was found. They cite IBM's vector manual now, which covers the Cell.
* **11 supervisor instructions** cited version 2.3 of IBM's Programming Environments Manual, which could not be opened either. 9 cite Book III now, and `slbia` and `slbmte` cite version 3.0 of that manual.
* **`ldbrx` and `stdbrx` had a wrong page.** They are on page 70 of Power ISA 3.1 and not on page 95. The index does not give the number printed on the page. `hrfid`, which cited the same manual, cites Book III now.
* **`vrefp`**, not one of the 39, is drawn on page 235 of the vector manual and not on page 236. Corrected too.
* Four reasons in `tools/verification/check_sleigh.py` cited version 2.3 as well. They cite Book I and Book III now.

| Instruction | Extended opcode | Reserved bits | Manual | Page |
|---|---:|---|---|---:|
| `dss` | 822 | 7-8, 11-20, 31 | VMX, version 2.07c | 114 |
| `dst` | 342 | 7-8, 31 | VMX, version 2.07c | 115 |
| `dstst` | 374 | 7-8, 31 | VMX, version 2.07c | 117 |
| `lvebx` | 7 | 31 | VMX, version 2.07c | 119 |
| `lvehx` | 39 | 31 | VMX, version 2.07c | 121 |
| `lvewx` | 71 | 31 | VMX, version 2.07c | 122 |
| `lvsl` | 6 | 31 | VMX, version 2.07c | 127 |
| `lvsr` | 38 | 31 | VMX, version 2.07c | 129 |
| `lvx` | 103 | 31 | VMX, version 2.07c | 130 |
| `lvxl` | 359 | 31 | VMX, version 2.07c | 131 |
| `mfvscr` | 1540 | 11-20 | VMX, version 2.07c | 132 |
| `mtvscr` | 1604 | 6-15 | VMX, version 2.07c | 133 |
| `stvebx` | 135 | 31 | VMX, version 2.07c | 134 |
| `stvehx` | 167 | 31 | VMX, version 2.07c | 135 |
| `stvewx` | 199 | 31 | VMX, version 2.07c | 136 |
| `stvx` | 231 | 31 | VMX, version 2.07c | 141 |
| `stvxl` | 487 | 31 | VMX, version 2.07c | 142 |
| `vexptefp` | 394 | 11-15 | VMX, version 2.07c | 180 |
| `vlogefp` | 458 | 11-15 | VMX, version 2.07c | 182 |
| `vupkhpx` | 846 | 11-15 | VMX, version 2.06 | 275 |
| `vupkhsb` | 526 | 11-15 | VMX, version 2.06 | 276 |
| `vupkhsh` | 590 | 11-15 | VMX, version 2.06 | 277 |
| `vupklpx` | 974 | 11-15 | VMX, version 2.06 | 278 |
| `vupklsb` | 654 | 11-15 | VMX, version 2.06 | 279 |
| `vupklsh` | 718 | 11-15 | VMX, version 2.06 | 280 |
| `hrfid` | 274 | 6-20, 31 | Book III, version 2.02 | 13 |
| `rfid` | 18 | 6-20, 31 | Book III, version 2.02 | 13 |
| `mfmsr` | 83 | 11-20, 31 | Book III, version 2.02 | 23 |
| `slbie` | 434 | 6-15, 31 | Book III, version 2.02 | 49 |
| `slbmfee` | 915 | 11-15, 31 | Book III, version 2.02 | 52 |
| `slbmfev` | 851 | 11-15, 31 | Book III, version 2.02 | 52 |
| `tlbie` | 306 | 6-9, 11-15, 31 | Book III, version 2.02 | 53 |
| `tlbiel` | 274 | 6-9, 11-15, 31 | Book III, version 2.02 | 54 |
| `tlbia` | 370 | 6-20, 31 | Book III, version 2.02 | 55 |
| `tlbsync` | 566 | 6-20, 31 | Book III, version 2.02 | 56 |
| `slbia` | 498 | 6-20, 31 | PEM, version 3.0 | 479 |
| `slbmte` | 402 | 11-15, 31 | PEM, version 3.0 | 483 |
| `ldbrx` | 532 | 31 | Power ISA, version 3.1 | 70 |
| `stdbrx` | 660 | 31 | Power ISA, version 3.1 | 70 |

* VMX, version 2.07c, and Book I: the manuals linked under "The 12 instructions Capstone can't decode" above. Section 6.2 of VMX describes the instructions.
* VMX, version 2.06: IBM, *PowerPC Microprocessor Family: Vector/SIMD Multimedia Extension Technology Programming Environments Manual*, August 22, 2005 ([PDF](https://math-atlas.sourceforge.net/devel/assembly/vector_simd_pem.ppc.2005AUG23.pdf)). Only part of the text of 2.07c could be read, up to page 282, so the 6 `vupk` instructions are cited from this one.
* Book III: IBM, *PowerPC Operating Environment Architecture*, version 2.02, January 28, 2005 ([PDF](https://kib.kiev.ua/x86docs/POWER/PPC_Vers202_Book3_public.pdf)).
* PEM: IBM, *PowerPC Microprocessor Family: The Programming Environments Manual for 64-bit Microprocessors*, version 3.0, July 15, 2005 ([PDF](https://ftp.kaist.ac.kr/NetBSD/misc/macallan/pem_64bit_v3.0.2005jul15.pdf)).
* Power ISA: *Power ISA*, version 3.1, May 1, 2020 ([PDF](https://kib.kiev.ua/x86docs/POWER/ISA/OPF_PowerISA_v3.1.pdf)). `ldbrx` and `stdbrx` are not in version 2.02 of the architecture.

### R4-13: numbers in the release text

**Confirmed.** An invented count in the changelog passed the test. Now each number of the v0.6.2 section has to be in this file, and six figures without a record are out of the changelog. A number that is here can still be read for more than it shows, and no test can tell that.

### The last runs of the third round

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11, at the commit of the follow-up to R4-7, the last one that changes code. The commit after it changes text only.

| Check | Recorded at `aa68d2e` | Now |
|---|---|---|
| Tests, both runners | 490, 0 skipped | 505: 504 and 1 skipped without Ghidra, 505 with it. 11 came with the patches, 4 with the follow-ups |
| 22 corpus programs, sites | 982, 982 numbered | the same |
| `allpaths.py` | 982 of 982, retail game 451 of 451 with the other 2 not settled, SDK-built PRX 7 of 7 | the same |
| Retail game | 453 sites, 451 numbered, 18,349 functions, 270,159 references, 211 switch tables | the same |
| SDK-built PRX | 7 sites, 841 functions, 20,026 references, 4 of 4 switch tables | the same |
| Calls, the 24 files | | 2 changed, with fewer float arguments (R4-9) |
| `check_references.py`, the 24 files | 0 different, 310 "one path" | 0 different, 253 "one path", 57 "not settled" and traced |
| Write table | 8,130 words unverified | 0 unverified |
| `ghidra-import`, the 24 files | exit code 0, 0 errors | the same |
| Ghidra smoke test | 77 of 77 | the same |

Those two calls are the only difference between the dumps of the 24 files at `aa68d2e` and now: each address, number, function, reference, name and string is the same, and so are `struct`, the signatures and the hook site check.

## After the fourth review: text, sources and the checker

Three things were tidied up on top of the fourth review. No code of CellScope changed beyond comments and the first line of the header files that `sig` and `struct` write.

* **Wording and commit ids.** Comments and docs were reworded in places. The commits of this branch were written again with the same content and dates, and some of their messages were reworded, so the commit ids in this file are the ones of the branch as it is now. `tests/test_public_wording.py` checks the wording.
* **Sources.** The 39 pages that had come from an index were looked up in the manuals, see R4-11.
* **The checker's exit code.** `check_references.py` gives 1 on 6 of the 24 programs because of the 58 switch tables it can't read. Neither of the two programs in `tests/corpus/bin` is among them: both give 0. VERIFICATION, section 8, and `tools/verification/README.md` list the 6 now.

The 22 PSL1GHT and Rust programs were run through `check_references.py` again: the same 4 of them give 1, with the same 8 tables, and nothing is different. The retail game and the SDK-built PRX were not run again.

| Check | Recorded before | Now |
|---|---|---|
| Tests, both runners | 504 and 1 skipped without Ghidra | 506 and 1 skipped. 2 are new |

## Fifth review: findings on `6b4c2a4`

11 rows. The reviewer sent one patch for all of them with 8 tests. Each of the 8 fails at `6b4c2a4` and passes with the patch, which went in as it came (`feb97e4` and `44044cc`). Every result below was then measured again, and two more things were found and fixed on the way.

| ID | Finding | Status | Test that fails without the fix |
|---|---|---|---|
| R5-1 | A store through `r13` after the `sc` was taken for `errno`, so the function got the syscall's name. The base register does not show what the data is | **confirmed**, fixed. Any thread-local access stops the naming. The site keeps its number | `test_unidentified_thread_data_stops_naming` |
| R5-2 | The README and the roadmap listed features of v0.6 as plans | **confirmed**, fixed | `test_the_roadmap_does_not_promise_what_v06_has` |
| R5-3 | `check_references.py` kept the volatile registers over an `sc` | **confirmed**, fixed | `test_checker_forgets_volatile_registers_at_sc` |
| R5-4 | A callee that copies its return address with `addi r0, r30, 0` was taken for code that reads its own address | **confirmed**, fixed, and widened (see below) | `test_return_address_copies` |
| R5-5 | A `bcl` that always branches, to a real callee, kept the argument registers in `struct` and in the call arguments | **confirmed**, fixed. Only the one to the next instruction keeps them | `test_bcl_to_a_callee_clobbers_arguments` |
| R5-6 | `judge` counted an unknown pointer before it looked at the kind of the reference, so a wrong load slot was "not settled" and not "different" | **confirmed**, fixed | `test_unknown_pointee_cannot_hide_wrong_slot` |
| R5-7 | The switch check took a value of the index for the address of the table | **confirmed**, fixed | `test_scaled_index_is_not_the_table` |
| R5-8 | The switch check did not see a branch that enters below the compare and skips the limit | **confirmed**, fixed | `test_guard_cannot_be_entered_below_compare` |
| R5-9 | `check_sleigh.py` passed when Ghidra decoded fewer words, or none | **confirmed**, fixed. It wants the 24,296 and 8,008 of Ghidra 12.2 | `test_sleigh_cannot_lose_its_decodes_silently` |
| R5-10 | The text did not say that Capstone's register lists are corrected in `tests/capstone_writes.py`, nor that some of the 57 open addresses are worked out and not loaded | **confirmed**, the text is fixed | `test_the_text_says_where_capstone_is_corrected_and_that_addresses_are_worked_out` |
| R5-11 | The totals of the 24 programs were older than the checker they describe | **confirmed**. They are measured again | `test_the_totals_of_the_24_programs_are_the_same_in_every_text` |

The check of R5-9 sees a lower count. It can't see one word lost and another gained.

### The older tests the patch changed

* `test_review2_wrapper_names.py`: a store through `r13` is a new case that must get no name. The case "checks and returns on both paths" has a `nop` where that store was, so the branch and both returns are still tested.
* `test_review_syscalls.py`: the function with the `errno` shape must have no name now, where it had to have one. Sony's shape must still have one, and both sites must be found.

Run against the old code, the new versions fail on the `r13` case and on nothing else. The old versions fail on the new code for the same case and nothing else.

### Found next to them, fixed

* **More ways to copy the return address (R5-4).** The patch knew the six forms with an immediate of 0. `and`, `addic`, `rldicl`, `rldicr`, `rlwinm` and `extsw` can copy an address too, and so can a store to the stack and a load from it. Each was still taken for a read of its own address. `test_every_way_to_copy_the_return_address_keeps_the_call` fails without the fix, and `test_a_changed_address_is_no_copy` holds the other side. No program tested has one.
* **`check_references.py --list` named only the first 20 unverified tables.** It names them all now.

### The runs, `6b4c2a4` against now

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11.

| Check | `6b4c2a4` | Now |
|---|---|---|
| Tests, both runners | 506 and 1 skipped without Ghidra | 519 and 1 skipped. With Ghidra 520 |
| Sites in the 24 programs | 1,442, 1,440 numbered | the same, address by address |
| Functions named after their syscall | 5 | the same 5. None of them touches thread-local data |
| Functions | 34,632 | the same starts and ends |
| References, by kind | 454,203 | the same |
| Call arguments, `struct`, signatures, hook sites, names, strings | | the same |
| Switch tables | 393 | the same limits and targets |
| `check_references.py` | 0 different, 253 "one path", 57 "not settled", 58 tables unverified | the same answer for each reference, 59 tables unverified |
| `check_sleigh.py` | 32,304 decoded, 26,050 the same, 6,254 with a reason, 0 without | the same |
| `allpaths.py` | the same number on the 1,440 numbered sites | the same |
| SDK-built PRX by hand, auto-analysis, then `PS3_Analyze.py`, default and with `--clean-conflicting-data` | 27,008 and 65,260 instructions | the same, line by line |
| `ghidra-import`, the 24 programs | exit code 0, 0 errors | the same |
| Ghidra smoke test | 77 of 77 | the same |

The dumps of the 24 programs are the same byte for byte.

**The 59th table.** It is in the retail game and has 25 rows. Two arms of the function lead to its load. The first has the compare the checker reads. The second has its own `cmplwi` with the same limit, 0x18, on the same low byte of its own index, loads the table's address from the same TOC slot, scales the index the same way and then jumps in behind the first one's scaling. So the limit holds on both ways in, and 25 rows is right. The targets are the 25 rows of the file, and the word behind them is no address in the function. The checker wants one compare and is right to leave this one open. The 57 references and the other 58 tables are the ones that were traced before, with the same code around them.

### Against v0.6.1

| Programs | Sites | Functions | References | Switch tables | `struct` accesses |
|---|---|---|---|---|---|
| retail game | 0 to 453 | 18,349, the same | 255,600 to 270,159 | 204 to 211 | 26,826 to 53,348 |
| SDK-built PRX | 0 to 7 | 847 to 841, 6 were false | 19,192 to 20,026 | 4, the same | 434 to 813 |
| 22 PSL1GHT and Rust programs | 0 to 982 | see below | see the chunks above | 0 to 178 | more in each |

Both were given the same 22 programs, and the function starts were held to the symbols of the program, the stripped ones to the symbols of their twin. v0.6.1 missed up to 556 functions in one program. Now none is missing in any of the 22, and no start that went away was a function: each was a descriptor or a place in the code where no symbol starts.


## Sixth review: findings on `506d24d`

10 rows, 3 of them blocking. The reviewer sent one patch for all of them. I checked each row on `506d24d` first, with the sequences of the review run through the code as it was. Each one was there. The patch went in as it came (`f07e7e5`), and each of its tests fails when its own fix is taken out, with three parts of the fix that no test held alone (below). Then I looked for every other way to copy, reload or overwrite a return address (`e6eb670`).

| ID | Finding | Status | Test that fails without the fix |
|---|---|---|---|
| R6-1 | A return address copied with `lwa`, `mulli` by 1, `rldic`, `rldimi` or a full-word `rlwimi` was taken for code that reads its own address, so a callee could be merged into its caller | **confirmed**, all 5 gave the wrong answer at `506d24d`. Fixed, and widened (see below) | `test_every_way_to_copy_the_return_address_keeps_the_call`, `test_a_copy_keeps_the_call` |
| R6-2 | A byte stored inside a saved address left it trusted, and r1 moved by an update form with another source register was not followed | **confirmed**, both gave the wrong answer. Fixed, and widened (see below) | `test_a_changed_address_is_no_copy`, `test_a_change_is_no_copy` |
| R6-3 | An unguarded switch passed `check_references.py` when a case changes the index and jumps back into the load, past the scaling | **confirmed**, fixed | `test_scaled_index_is_not_the_table` |
| R6-4 | A copy in a volatile register was kept over a call | **confirmed**, fixed | `test_a_changed_address_is_no_copy` |
| R6-5 | An absolute switch with index and table the other way round was refused | **confirmed**, fixed | `test_scaled_index_is_not_the_table` |
| R6-6 | `mr r12, r1; mr r1, r13; stw r3, 32(r1); mr r1, r12` got a wrapper past the thread-local rule, and the function got the syscall's name | **confirmed**, fixed. A wrapper may move r1 only with `addi r1, r1` and update forms | `test_unidentified_thread_data_stops_naming` |
| R6-7 | The test of R5-9 passed with the minimum number of decodes taken out: its one word failed the word count first | **confirmed**, fixed | `test_sleigh_cannot_lose_its_decodes_silently` |
| R6-8 | The test of R5-11 failed on `6b4c2a4` because a heading was missing there, and it passed with the same wrong total in every text | **confirmed**, fixed. It holds the totals to the numbers recorded here | `test_the_totals_of_the_24_programs_are_the_same_in_every_text` |
| R6-9 | The changed `errno` test no longer showed that the second site keeps 141, and had no case with the same store through r1 | **confirmed**, fixed | `test_only_the_wrapper_without_an_unidentified_tls_store_takes_the_name` |
| R6-10 | The CHANGELOG mixed counts of v0.6.1 with counts from between the reviews | **confirmed**, the text is fixed. Measured on v0.6.1 itself (`ae0b2b3`): the PRX has 19,192 references and the retail game 26,826 `struct` accesses. 19,182 and 26,832 are the counts after chunk 7c and after L5 | `test_the_totals_of_the_24_programs_are_the_same_in_every_text` |

R6-7, R6-8 and R6-9 are about tests. Their new tests fail on the text or the data the old ones let through: a total changed in two texts the same way (107,121 to 107,122 and 163,562 to 163,563), the second number of the `errno` wrapper changed to 999, and a rule made too strict for the case through r1.

### Parts of the patch no test held

* An update form whose RS is not r1, and r1 replaced by another register: either one alone fixes the patch's `stdu r29, -112(r1)` case, so neither had a test of its own.
* An indexed store through r1 had no test.
* The byte store was at 55 only. With the patch's new slot formula the old code also hit the word there by chance, so the overlap rule was tested at its last byte only.

`test_review6.py` has a case for each.

### Found next to R6-1 and R6-2, fixed

The patch knew some forms, and its last line said so: it does not show that every copy or every way into the stack is covered. So I checked the whole instruction set.

* **Every one-word copy.** Ghidra's p-code for the PPU words with r0 and r30 in the RT/RS and RA fields both ways round, and every value of the low 16 bits, was run from 8 states each (r30 0, all ones, 0x55.., 0xAA.. and 4 random values, every other register random): 9,549,600 PPU words, 4,567,662 of them write r0. The script shares no code with CellScope. The words that leave the low word of r30 in r0 every time are the forms `_copy_source` knows, and four more it did not: `rlwinm` and `rlwimi` with no rotation and a mask that wraps round (MB is ME + 1, 31 of each), `srawi 0` and `sradi 0`. They are in now, and the two lists agree word for word both ways. The only other words `_copy_source` takes are 62 `extsw` words with reserved bits set, which Ghidra refuses to decode and the PPU ignores. Ghidra's SLEIGH loads the masks of `rldic`, `rldimi` and `rldcr` from its constant space. The script reads that space as numbers.
* **Every store.** CellScope knew the stores through the decoder's two store groups only. `stmw`, `stswi`, `stswx`, the byte-reversed stores, `stwcx.` and `stdcx.`, every vector store and `dcbz` write memory too and were not seen. There is one table now, 44 entries with their size and alignment. Ghidra's p-code agrees on each of the 2,520 words with RA r1 that write memory, except where Ghidra is wrong: its `stvepx` and `stvepxl` are the Cell's `lvlxl` and `lvrxl`, which load, and its `stswi` writes a whole word for a short count (Book I says NB bytes). Ghidra does not decode the Cell's `stvlx`, `stvrx`, `stvlxl` and `stvrxl`. They write inside the quadword of their address (Vector/SIMD Multimedia Extension Technology Programming Environments Manual 2.07c, Cell edition, section 3.1.4.4, page 48), and the table gives them that quadword.
* **Every load that brings the word back.** Ghidra's p-code agrees with the table on `lwz`, `lwzu`, `lwzx`, `lwzux`, `lwa`, `lwax`, `lwaux`, `ld`, `ldu`, `ldx`, `ldux`, `lmw`, `lswi`, `lfd`, `lfdu`, `lfdx` and `lfdux`, and found `lwarx` and `ldarx`, which are in now.
* **Other places the address can be.** `ctr`, the condition fields one by one or all 8 at once, VRSAVE, `lr` until a call, and the float registers through `lfd`, `stfd`, `fmr` and `stfiwx`.
* **The stack.** Memory is followed byte by byte from r1 at the `mflr`, so a store over any byte ends the copy and a store of the same byte does not. r1 is followed through copies, `addi`, update forms and the back chain, and a store through r1 once it is unknown wipes the stack. A pointer into the stack that goes anywhere not followed (`add r4, r3, r9`, a call or an `sc` that gets it) makes every later call and store through another pointer wipe the stack too.
* **Calls.** A call keeps what the 64-bit PowerPC ELF ABI Supplement 1.7.1 says it keeps (3.2.1 and 3.2.2): r14 to r31, f14 to f31, CR2 to CR4 and VRSAVE. It may write the first 48 + 64 bytes of the frame and the 288 bytes below r1, and through a pointer it was given the caller's data 112 bytes and more above the entry r1.

`tests/test_review6.py` holds 41 copies that must keep the call and 39 changes that must not, and 42 of them give the wrong answer with the patch alone. Each of 43 parts of the new code taken out alone makes at least one of them fail. None of the 24 programs reaches this part of the check: the first part decides every `bl` there, so no result changed.

### The runs, `506d24d` against now

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 and Capstone 6.0.0a11.

| Check | `506d24d` | Now |
|---|---|---|
| Tests, both runners | 519 and 1 skipped without Ghidra, 520 with it | 522 and 1 skipped, 523 with it, at `f444543`. The final count of this review is 536, at `2764445`: 13 came with "The same result in either order" below |
| Sites in the 24 programs | 1,442, 1,440 numbered | the same, address by address |
| Functions named after their syscall | 5 | the same 5 |
| Functions | 34,632 | the same starts and ends |
| References, by kind | 454,203 | the same |
| Call arguments, `struct`, signatures, hook sites, names, strings | | the same |
| Switch tables | 393 | the same limits and targets |
| `check_references.py` | 0 different, 253 "one path", 57 "not settled", 59 tables unverified, exit code 1 on 6 programs | the same, line by line |
| `check_sleigh.py` | 32,304 decoded, 26,050 the same, 6,254 with a reason, 0 without | the same |
| `allpaths.py` | the same number on the 1,440 numbered sites | the same |
| SDK-built PRX by hand, `PS3_Analyze.py` then auto-analysis, default and with `--clean-conflicting-data` | 27,005 and 65,260 instructions, 825 and 841 functions | the same, line by line |
| SDK-built PRX by hand, `PS3_Analyze.py` alone, both ways | 26,882 and 65,260 instructions | the same, line by line |
| `ghidra-import`, the 24 programs | exit code 0, 0 errors | the same, line by line |
| Ghidra smoke test | 77 of 77 | the same |

The fifth review's row gives 27,008 for the PRX by hand without the cleanup, and this one 27,005. Both are right. They are two orders of the same two steps, and the next part names the 3 instructions.

The dumps of the 24 programs are the same byte for byte.

### The 3 instructions between 27,005 and 27,008

The two counts come from the same two steps in a different order. `PS3_Analyze.py` and then auto-analysis gives 27,005. Auto-analysis and then `PS3_Analyze.py` gives 27,008. A second auto-analysis adds nothing to either.

I ran the SDK-built PRX on fresh imports, on Ghidra 12.2 and Temurin 25.0.5.1, at `506d24d` and at `f444543`. Both commits give the same dump byte for byte in every row.

| Loaded by hand, then | Instructions, functions, error marks | With `--clean-conflicting-data` |
|---|---|---|
| `PS3_Analyze.py` | 26,882, 825, 156 | 65,260, 841, 0 |
| `PS3_Analyze.py`, auto-analysis | 27,005, 825, 158 | 65,260, 841, 0 |
| `PS3_Analyze.py`, auto-analysis twice | 27,005, 825, 158 | 65,260, 841, 0 |
| Auto-analysis, `PS3_Analyze.py` | 27,008, 829, 159 | 65,260, 845, 0 |

`35c9342`, the commit of R4-4, gives the same rows. `4c2e8ca`, the one before the fourth review's fixes, has no such option and always clears the data. Each run there gives the dump of the column with the cleanup, byte for byte. The 27,008 run gave the same dump byte for byte three times.

**The 3.** Every instruction of the 27,005 run is in the 27,008 run too, and these are the only ones more:

| Address | Instruction | What it is |
|---|---|---|
| 0x20 | `cmpw cr7, r0, r9` | The end of the loop in the function at 0x0 |
| 0x24 | `beq cr7, 0x0` | The branch back to the start of that loop |
| 0x88 | `blr` | The return at the end of the function at 0x40 |

All three are real code. Capstone decodes the file's bytes the same way, and the run with the cleanup has them too.

**Where they come from.** Ghidra's loader takes the offsets in the PRX's symbol table for addresses, so it makes a function at 0x20 and marks 0x88 as an entry point, both for symbols that belong somewhere else. Ghidra's analyzer "Disassemble Entry Points" starts at such places. Run alone it makes all 3, and auto-analysis without it makes none of them. When `PS3_Analyze.py` runs first, it has removed both before auto-analysis looks for a place to start. The data that was kept stops the way in from the real starts at 0x0 and 0x40, so nothing gets to the 3. When auto-analysis runs first, the 3 are already there, and `PS3_Analyze.py` takes the false starts away and leaves the instructions. The one error mark more is at 0x28, where the way on from 0x24 runs into data that was kept.

**The 4 functions.** They are labels inside one function written in assembly, and Ghidra makes functions of them when auto-analysis runs first. It does that on the corrected copy too (L3). That is also why `PS3_Analyze.py` prints one error more in this order. Both are fixed, see the next part. The table above is from before that.

**The older counts.** v0.6.1 gives 27,008 in both orders and with `ghidra-import`, because it left the false starts where they were. So does the last commit before L3 was fixed, in both orders. The instructions are the same ones in all of these runs. L3 names its orders and is right.

**What was wrong.** Only labels, so no code changed. R4-4's table did not name the order of the steps, and the fifth review's row did not either. The order I put there comes from the count: `6b4c2a4` and `506d24d` give 27,008 with auto-analysis first and 27,005 the other way round. The sentence that stood here said R4-4 had recorded 27,005 right after `PS3_Analyze.py`. Right after it the count is 26,882. The CHANGELOG also set the 20 errors from just before L3 against this release. v0.6.1 gives 29, and it says so now.

### The same result in either order

The runs above left two things that depend on which step comes first. Both have one kind of cause: auto-analysis works on what is there at the time, and does not come back.

**1. Functions cut into pieces.** With auto-analysis first there were 845 functions and not 841 in the SDK-built PRX, and `PS3_Analyze.py` printed one error more.

* **Where they come from.** One function written in assembly has 4 more global labels inside. The symbols are of type `NOTYPE`, and they are at the right address: the loader's misplaced symbols have no part in this. The loader marks each global symbol as an entry point. The analyzer "Disassemble Entry Points" (`EntryPointAnalyzer.java`, `doDisassembly`) makes a function at every entry point with code that is in no function yet. At that time nobody has said how far the function around them goes, so it ends at the first label.
* **The extra error.** `PS3_Analyze.py` wants to give the function around them its whole body, and Ghidra refuses it: `body ... Unable to create function ... due to overlap`.
* **What tells them from yours: nothing.** Each has source `IMPORTED`, signature source `DEFAULT` and the plain signature. I deleted each one and made it again with the command behind the F key (`CreateFunctionCmd` with `USER_DEFINED`, as `CreateFunctionAction.java` calls it). It takes the label's name and source, and the new function is the same as Ghidra's in the 18 properties I compared, the body among them.
* **A second form.** I ran auto-analysis first on the other 23 programs too. 4 Rust programs, `hello-world` and `http-server` in the debug build with and without symbols, had 11 more functions and 11 errors each. A Rust function that does nothing can begin with a branch to its next instruction. Ghidra takes that instruction for a thunk and makes a function of the rest, with source `DEFAULT`.

**Fix, in both scripts.** `functions_inside` in `ghidra/compat.py` finds every function that starts inside one of CellScope's, whatever made it. By default these stay and are listed, and the function around them keeps the body Ghidra gave it, which is no error. With `--clean-conflicting-data`, or "Yes" in the Ghidra window, they go and the function gets its whole body. Some are kept then too: one with a name, signature, variable, flag, comment or tag of yours, with a body Ghidra would not find, with a thunk, a call or a jump from outside, at a label that is no entry point, or in a program that was never analyzed. If one piece of a function stays, its other pieces stay. This works on any run, not only on the first.

So without the option the count stays at 829 with auto-analysis first, against 825. That is the rule of R4-4: what I can't tell from your work stays, and it is printed.

**The three paths.**

| Path | Before | Now |
|---|---|---|
| Auto-analysis, then `PS3_Analyze.py` | cut, with errors | whole with the option, listed without it |
| Auto-analysis, then `PS3_ImportSymbols.py` | cut | the same |
| `PS3_ImportSymbols.py`, then auto-analysis | cut, because the script made no function there, or let Ghidra find the body | whole. The symbol file has `# BODY` lines now, with the start and end of each function with a name and of each with a global label inside, and the script makes them with that body |
| `PS3_Analyze.py`, then auto-analysis | whole | the same |
| `ghidra-import`, then auto-analysis once more | whole | the same. The bodies are there before auto-analysis runs. A smoke check holds it now |

**2. `PS3_ImportSymbols.py` with the cleanup, after auto-analysis.** It showed 38,629 instructions, and 65,004 after auto-analysis ran again. 620 functions start in the middle of a piece of the data that was cleared. The script went on only from Ghidra's error marks, and 473 of the 620 have none. So 415 stayed without code, and all 620 stayed functions of one byte, as the loader makes them.

**Fix.** After the cleanup the script disassembles the named functions that start in what it cleared, and then the labels there that still have no code, with the test Ghidra's own analyzer uses for a label (`PseudoDisassembler.isValidSubroutine`). It starts nowhere else, as class C of the third review asks. That gives 65,004 by itself. Auto-analysis once more adds no instruction and no function, and no body changes. It does add Ghidra's own references to that code (stack variables, address tables). After `PS3_Analyze.py` it does the same, and both scripts say so in one line.

**The gap between 65,004 and 65,260.** 256 instructions, and it is expected. They are in 4 functions, the 4 with a switch: 71 + 36 + 41 + 108. A walk with Capstone from the start of each function reaches none of the 256 without the cases of its switch, and all of them with those. `PS3_ImportSymbols.py` brings no switch tables, and Ghidra can't read these 4 by itself. Every one of the 65,004 is in the 65,260 too, with the same text. R4-4's 64,982 is 22 less: the start of the assembly function, which nothing had made a function of. With its `# BODY` line it is there. The README and the head of the script say what the script leaves out.

**Found next to it, fixed.** The function at address 0 lost its name in CellScope: a symbol with the value 0 was taken for an undefined one, and the code of a PRX starts at 0. After the cleanup `PS3_ImportSymbols.py` also left no function there until auto-analysis ran again. The PRX has 375 functions named from symbols now, 374 before.

**Tests.** `tests/test_functions_in_pieces.py`, 13 plain tests on the stand-in for Ghidra, most of them for both scripts. 51 changes to the new code, one at a time, each make at least one fail. The smoke test has 37 new checks in the real Ghidra on a hand-built PRX with all of these cases: each script before and after auto-analysis, by hand and on the corrected copy, with and without the option, functions of yours, and `ghidra-import` with auto-analysis once more. 20 of the 37 fail at `92f9aac`. The older tests are as they were. Only the stand-in learned more of Ghidra. `PS3_ImportSymbols.py` was also run under Jython on the same PRX, and gives the same instructions and functions.

**The SDK-built PRX, every order.** Instructions, functions, error marks, on Ghidra 12.2 and Temurin 25.0.5.1, each on a fresh import.

| Loaded by hand, then | `PS3_Analyze.py` | with the option | `PS3_ImportSymbols.py` | with the option |
|---|---|---|---|---|
| Script | 26,882, 825, 156 | 65,260, 841, 0 | 145, 825, 1 | 58,915, 841, 0 |
| Script, auto-analysis | 27,005, 825, 158 | 65,260, 841, 0 | 26,897, 825, 155 | 65,004, 841, 0 |
| Script, auto-analysis twice | 27,005, 825, 158 | 65,260, 841, 0 | 26,897, 825, 155 | 65,004, 841, 0 |
| Auto-analysis, script | 27,008, 829, 159 | 65,260, 841, 0 | 26,900, 829, 156 | 65,004, 841, 0 |
| Auto-analysis, script, auto-analysis | 27,008, 829, 159 | 65,260, 841, 0 | 26,900, 829, 156 | 65,004, 841, 0 |

Errors from `PS3_Analyze.py`: 24 without the option in both orders (25 with auto-analysis first before), 0 with it in both orders (1 before). Before, the last two rows had 845 functions with the option, and `PS3_ImportSymbols.py` had 38,629, 844, 0 in the row "Auto-analysis, script". A script alone, before any auto-analysis, is not a finished state for `PS3_ImportSymbols.py`: it starts only what it brings and leaves the rest to Ghidra. Without the option it has 23 instructions more after auto-analysis than before (26,874), the 22 above and the one at address 0, and that one runs into kept data, which is the one mark more.

The same on the corrected copy (what `relocs --out` writes), where nothing is misplaced and no data is in the way:

| Corrected copy, then | `PS3_Analyze.py` | with the option | `PS3_ImportSymbols.py` | with the option |
|---|---|---|---|---|
| Script, auto-analysis | 65,260, 841, 0 | 65,260, 841, 0 | 65,004, 841, 0 | 65,004, 841, 0 |
| Auto-analysis, script | 65,260, 845, 0 | 65,260, 841, 0 | 65,004, 845, 0 | 65,004, 841, 0 |

`ghidra-import` gives 65,260, 841, 0, before and after one more auto-analysis. The script without the option and then again with it, after auto-analysis, ends at 825 functions: the pieces go on a second run too, the data does not.

**The other 23 programs, auto-analysis first and then `PS3_Analyze.py` with the option.** 0 errors in all of them, and no function inside another. On the 22 corpus programs the functions are the same in either order. Some function bodies still differ, in the 8 Rust programs and the 7 PSL1GHT ones with symbols. I compared one of each line by line. With auto-analysis first the bodies are CellScope's. With it second Ghidra takes the filler `nop`s behind calls that never return out of them. In the PSL1GHT ones that is also 5 to 8 `nop`s that are instructions in one order and bytes in the other. On the retail game Ghidra finds 30 small pieces of code when it runs first that CellScope makes no function of. They lie in gaps between functions, joined by jumps. They are inside nothing, so they are in nobody's way, and stay. When it runs second, as in `ghidra-import`, it makes one function of its own inside another, where code outside jumps into it. That is the 18,350 against 18,349 in the verification, as before. Such a function stays with the option too.

**What did not change.** CellScope's own dumps of the 24 programs are the same byte for byte, apart from the name at address 0 in the PRX. `ghidra-import` on the 24 gives the same Ghidra dump byte for byte as `92f9aac`, exit code 0 and 0 errors. 536 tests pass with Ghidra, 535 and 1 skipped without, on both runners. The smoke test passes 114 of 114.

## Seventh review: findings on `4903629`

The reviewer read the diff `506d24d` to `4903629` and did not run it. Four findings are confirmed and fixed. Two are rejected, with the evidence below, so that nobody has to look at them again.

| ID | Finding | Status | Test that fails without the fix |
|---|---|---|---|
| R7-1 | A return address copied through a vector register was taken for code that reads its own address: `std r30,48(r1); li r9,48; lvx v0,r1,r9; li r9,64; stvx v0,r1,r9; ld r0,64(r1); mtlr r0` | **confirmed**, the sequence gave the wrong answer at `4903629`. Fixed (`1daa7f2`), and widened (see below) | `test_the_return_address_in_a_vector_register_or_in_pieces`, `test_what_only_looks_like_a_copy`, `test_the_registers_a_call_keeps`, `test_every_alignment_of_the_cells_own_loads_and_stores`, `test_results_from_qemu` |
| R7-2 | A copy in r2 was kept over a call. r2 is the caller's own only when the call stays in its module, and the code does not say which calls do | **confirmed**, fixed (`1daa7f2`). Every call loses it, local or not | `test_r2_is_lost_in_every_call` |
| R7-3 | With `--clean-conflicting-data` both scripts deleted a function inside another one that had a bookmark of yours, or a user-defined reference to or from its body | **confirmed**, both fixed (`fea513d`) | `test_a_function_with_your_bookmark_stays`, `test_a_function_with_a_reference_of_yours_stays`, and four next to them |
| R7-4 | The row "522 and 1 skipped, 523 with it" in the sixth review's table does not say that it is the count at `f444543` | **confirmed**. The row says so now, and names the final count of that review, 536 | text only |
| NEW-1 | The stack is forgotten wrongly over calls and writes through a pointer | **rejected**, see below | |
| XER and FPSCR | A copy through XER or FPSCR is missed | **rejected**, see below | |

### R7-1: every register is a row of bits

The sixth review gave the tracker a rule for each way to copy an address, and that list had no vector registers. A longer list would have the next hole. So `src/cellscope/analysis/bitflow.py` takes its place. It holds every general, float and vector register, the condition register, XER, `ctr`, `lr` and VRSAVE as a row of bits, and the stack by the byte. A bit is 0, 1, or one bit of a value the code started with. An instruction puts bits somewhere else, and nothing has to say which ones are copies.

* **VMX.** `lvx`, `lvxl`, the element loads and stores, `lvlx`, `lvrx` and their stores, `lvsl`, `lvsr`, `vperm`, `vsel`, `vsldoi`, the merges, packs, unpacks, splats, shifts, rotates and the logical instructions. Those that compute are in where a known number makes them a move, such as `vadduwm` with 0. Float math is not: it can turn a small number into 0.
* **Calls.** v0 to v19 are lost in a call and v20 to v31 are kept, as the ABI says.
* **In pieces.** An address copied byte by byte with `lbz` and `stb`, in halves, with `lfs` and `stfs`, or with `rlwinm` and `or` was missed too. So was one that went through the caller's memory, or `addi` by 4 and by -4.

**Two answers were wrong the other way round.** `dcbz` clears a line of 128 bytes, and r1 is only a multiple of 16. The old code took the line to begin at a multiple of 128 from r1, so an address just above the cleared bytes counted as safe. And a pointer into the stack that a store may have replaced was a pointer like any other once it was read back. Also, a call now leaves the back chain at `0(r1)` alone, which the ABI gives to the caller.

**`lvebx`, `lvehx` and `lvewx` load the whole line on a PS3.** The manual leaves the bytes around the element undefined, and Ghidra's `lvebx` puts 0 there. The results that [ps3autotests](https://github.com/RPCS3/ps3autotests) recorded (`tests/cpu/ppu_vpu/ppu_vpu.expected` at `b5cff06`, lines 142995 to 142997) show the other bytes of the line, and RPCS3 does the same (`PPUInterpreter.cpp` at `33afa21`, lines 3787 and 4191). So a saved address survives these too.

**The check.** The review asked for Ghidra's semantics as the second opinion. For VMX that is not enough: Ghidra 12.2 gives 136 of the 151 instructions in this check only a name and does not say what they do, `vperm`, `vsel`, the merges, the packs and most shifts among them. So QEMU 8.2.2 runs the instructions as well, on real values. `tools/verification/check_bitflow.py` does both. It works out every bit that `bitflow.py` says it knows from the same values and compares.

| Check | Size | Wrong |
|---|---|---|
| VMX words in QEMU: every value of the low 11 bits and of vA, 4 registers as vB, 7 starts each | 73,656 words of 155 forms, 66,368,512 known bits | 0 |
| The same words, and the vector loads and stores, in Ghidra's p-code | 3,089 words of the 15 instructions it has a meaning for, 50,470,869 known bits | 0, but for `lvebx` (above) |
| Every instruction form of the PPU that QEMU has, a dozen words of each, 11 starts each | 4,658 words of 392 forms, 43,733,376 known bits | 0 |
| Random sequences of 2 to 14 instructions in QEMU | 7,481 sequences, 126,733,694 known bits, 5,215 copies of the address found | 0, and no copy missed |
| The same with a call in the middle, to a function that overwrites everything the ABI lets it | 6,726 sequences, 114,121,020 known bits, 2,741 copies found behind the call | 0 |
| `lvlx`, `lvrx`, `stvlx` and `stvrx` at every alignment, against RPCS3's formulas, and the element loads | 352 cases | 0 |
| The one-word copies of the sixth review, over the same 4,567,662 words that write r0 | 409 copies in both | 0 |

The last row found one mistake in the new code, fixed before it was committed: an update form with RA 0 (`ldux r29, r0, r30`) is invalid, and its formula reads r0, not the number 0.

The check looks the other way as well. A byte that `bitflow.py` calls unknown, but that is one byte of the source each time, is listed. That gave three moves I had not thought of (`vsel` between all zeros and all ones, an average with all ones, `mulhd` by a power of 2), which are in now. What is still listed is arithmetic that happens to leave the upper bytes alone, and float math.

`tests/test_review7.py` holds 54 copies that must keep the call and 26 changes that must not. At `4903629` every one of the copies is wrong, and 2 of the changes. `tests/data/qemu_results.tsv` has 2,947 of QEMU's results, 471 of them sequences, so the tests need no QEMU. The rest of the file holds each load and store, the integer instructions on known numbers, and what a call, `dcbz` and a store through a pointer leave alone.

I also changed `bitflow.py` itself in random places, one at a time, to see which changes no test notices: a few shorter rounds, and a last one with 300 places. They found gaps in the tests, and no mistake in the code: known numbers in the shifts, the carry of `srawi`, the condition fields over a call, the line of `dcbz` above r1, and the width of a register, which the comparison with QEMU did not look at. Those have tests now, and I ran the whole comparison again with them. What is still not noticed makes no difference to an answer, or only makes it more careful.

**Where it stops.** Arithmetic on two values that are both unknown, float math, and memory off the stack behind an address that nobody can compare. There the answer is "reads its own address", as before. None of the 24 programs reaches this check.

### R7-3: what shows your hand

A bookmark counts anywhere in the body, and of any type but Analysis, Error, Info and Warning. Those four are the ones that Ghidra 12.2's loaders and analyzers set. The bookmark dialog makes a Note, and a script can make a type of its own. A user-defined reference counts at any place in the body, to or from it, with a flow or without one.

`PS3_Analyze.py` adds references too, and Ghidra keeps them as user-defined. Without more, a second run with the option would have taken them for yours and kept every piece. `ProgramMap.ghidra_references()` lists what the script adds, and a test holds the list to what it really applies. `PS3_ImportSymbols.py` can't work that out by itself, so the symbol file has `# REFERENCE` lines for the functions that Ghidra may cut. A reference of another type at the same place is still yours.

26 changes to the new code, one at a time, each make a test fail. The smoke test has 18 new checks for this in the real Ghidra.

### Rejected: NEW-1, the stack over calls and pointer writes

The finding reads `forget()` as if its argument named the bytes to throw away. It named the bytes to keep. The three places it lists were right, and `test_review6.py` has had a case for each since the sixth review. I ran them one by one at `4903629`:

| Case | Reads its own address | Expected |
|---|---|---|
| a slot in the frame, over a call | no | no |
| the caller's parameter area, over a call | no | no |
| a store through a pointer, below 112 | no | no |
| the red zone over a call | yes | yes |
| the parameter area, which a callee may write | yes | yes |
| a pointer into the stack given to a callee | yes | yes |
| a store through a pointer, at 112 and above | yes | yes |

All 7 pass, and they pass with `bitflow.py` too, where the function is called `_keep` so that nobody reads it that way again.

### Rejected: a copy through XER or FPSCR

No whole address goes through either of them.

* **XER.** Book I, version 2.02, page 32: bits 32 to 34 are SO, OV and CA, bits 57 to 63 are the byte count, and bits 0 to 31 and 35 to 56 are reserved. Page 3 says what happens to a reserved bit of XER or FPSCR: it depends on the processor, and a read after a 1 was written gives an undefined value. So no code can count on getting an address back. RPCS3 keeps SO, OV, CA and the count and reads the rest as 0 (`PPUInterpreter.cpp` at `33afa21`, lines 4805 and 5042). The Cell handbook (*Cell Broadband Engine Programming Handbook*, version 1.1, page 54) names the carry and overflow bits and the byte count, and no others.
* **FPSCR.** Book I, version 2.02, page 87: FEX and VX are the OR of other bits, and `mtfsf` can't set them. Page 121 says it again for `mtfsf`. Bit 20 is reserved (page 88).
* **VSCR**, for the same reason: the handbook gives it 2 defined bits.

`bitflow.py` holds the bits that are defined, and calls the reserved ones unknown. None of the programs in ps3autotests writes the reserved bits, so this was read back on a console afterwards: a PS3 keeps exactly the defined bits. See "On a PS3 and in a Ghidra window" below.

### The runs, `4903629` against now

On Linux with Ghidra 12.2, Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1, Capstone 6.0.0a11 and QEMU 8.2.2.

| Check | `4903629` | Now |
|---|---|---|
| Tests, both runners | 535 and 1 skipped without Ghidra, 536 with it | 562 and 1 skipped, 563 with it. None of the older ones changed |
| CellScope's dumps of the 24 programs, every field, `struct`, signatures | 1,442 sites, 34,632 functions, 454,203 references | the same byte for byte |
| `check_references.py` | 0 different, 253 "one path", 57 "not settled", 59 tables unverified, exit code 1 on 6 programs | the same, line by line |
| `check_sleigh.py` | 32,304 decoded, 26,050 the same, 6,254 with a reason, 0 without | the same |
| `allpaths.py` | the same number on the 1,440 numbered sites | the same |
| `ghidra-import`, the 24 programs | exit code 0, 0 errors | the same dump of each, byte for byte |
| SDK-built PRX by hand and corrected, every order of the steps, both scripts, with and without the option (32 runs) | the two tables of "The same result in either order" | the same dump of each, byte for byte |
| Ghidra smoke test | 114 of 114 | 132 of 132 |

No number of an earlier review changed. Three of the 32 orders run a script twice, first without the option and then with it. CellScope's own references are there by the second run, 6 of them at the 4 pieces of the PRX, and the pieces still go.

## On a PS3 and in a Ghidra window, before the release

Two things the runs above could not cover, done on Jan 1, 2027 (2027-01-01, the date of the release) at `506bcce`.

### XER on the console

A small PRX loaded on a PS3 writes a value to XER, reads it back and puts the old value back, all in one `asm` block, then writes what it read to a file. The same code, built for Linux, ran under QEMU first.

| Written | Read back on the PS3 |
|---|---|
| `00000000FFFFFFFF` | `00000000E000007F` |
| `0000000012345678` | `0000000000000078` |
| `000000001FFFFF80` | `0000000000000000` |
| `0000000000010200` | `0000000000000000` |
| `00000000E000007F` | `00000000E000007F` |
| `FFFFFFFFFFFFFFFF` | `00000000E000007F` |
| `0123456789ABCDEF` | `000000008000006F` |
| its own return address, `025C0218` | `00000018` |

The file the PRX wrote is [evidence/xertest_ps3.log](evidence/xertest_ps3.log), as it came off the console. Every value comes back as what was written AND `E000007F`: SO, OV, CA and the byte count, and nothing else, with the upper 32 bits gone too. A return address put through XER does not come back. The PPU does what Book I describes, and the rejection above holds.

RPCS3 reads the reserved bits as 0, the same as the console. QEMU 8.2.2 does not: set to the POWER9 CPU it kept all 32 bits, and set to the POWER7 all but 2, so QEMU is no guide for XER. FPSCR on the console changed each pattern that had bits set (`FFFFFF07` read back as `BFFFF703`, `12345600` as `32345600`), as page 87 says. The patterns never set the five enable bits.

### The yes/no question in Ghidra

Ghidra 12.2 with PyGhidra on Windows, the SDK-built PRX imported by hand as `PowerPC:BE:64:64-32addr`, scripts from `506bcce`. The interpreter confirmed the copy in use: `0.6.2`, from that tree.

| Order, answer | The question | What the script printed |
|---|---|---|
| Auto-analysis, `PS3_Analyze.py`, No | both parts: the data at misplaced symbols, and "Delete 4 functions inside other functions?" | 24 errors, 1 switch table, kept 4 functions inside other functions, kept 1199 data units |
| Auto-analysis, `PS3_Analyze.py`, Yes | the same two parts | 841 functions, no errors, 4 switch tables, kept 0 data units, and the note that the code under the deleted data is in place |
| `PS3_Analyze.py` alone, No | the data part only | 1446 of 1447 symbols moved, 825 functions, 24 errors, 1 switch table, kept 1199 data units |
| `PS3_Analyze.py` alone, Yes | the data part only | 1446 of 1447 symbols moved, 841 functions, no errors, 4 switch tables, kept 0 data units |

Each count is the one in "The same result in either order". With auto-analysis first, Ghidra's own summary says `Failed to create "no return" function longjmp at 000003b8` before the script runs: the loader put `longjmp` at its offset, and it is one of the symbols the script then moves.

### Run again from a fresh clone

`506bcce`, on another machine: 562 passed and 1 skipped, and `build_packet.py --check` passes. Each fix of the seventh review was taken out in turn, and its tests fail: 4 in `test_review7.py` without the new tracker, 11 without the new preservation rules. A separate harness ran 110,000 random sequences of 1 to 6 instructions, with return addresses that are 4-aligned, through `returns_through` and through qemu-ppc64, 6 times each with random registers, stack and address. CellScope never took a changed address for a copy. It missed 2 copies, and both xor the same unknown value in twice, which is the limit `bitflow.py` states for two unknown values. A third case it did not call a copy (`slw r0,r30,r10 ; slw r0,r30,r0`) is not one for every input: the 6 random runs only happened to shift by 0.
