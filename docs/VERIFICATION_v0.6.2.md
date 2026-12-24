# Verifying v0.6.2 end to end, beside Ps3GhidraScripts

This is what was run to check the issue #3 fixes, the numbers it gave, and every
place CellScope and Ps3GhidraScripts disagree, with which one is right and why.
The statements about Ps3GhidraScripts themselves are checked in
[PS3GHIDRASCRIPTS_CLAIMS.md](PS3GHIDRASCRIPTS_CLAIMS.md).

The first runs were on Dec 14, 2026, on Linux, on my own setup, and they
were repeated the same way on Dec 15 and Dec 16 after the review fixes and the fixes
that came after them. Only the tests have also run on Windows, in CI. Nobody else has repeated the runs on real programs.

## 1. What was run

| | |
|---|---|
| CellScope | this branch, version 0.6.2, against v0.6.1 (`ae0b2b3`) for the before numbers |
| Ps3GhidraScripts | commit `ea29835ae0d1412d8a7795dc49142ed51acb72cd`, unmodified |
| Ghidra for CellScope | 12.2 (`ghidra_12.2_PUBLIC_20261016.zip`, sha256 `2c2cd776...a7be67`), Temurin 25.0.5.1, PyGhidra 3.2.0, JPype 1.7.1 |
| Ghidra for Ps3GhidraScripts | 11.4.2 (`ghidra_11.4.2_PUBLIC_20250826.zip`, sha256 `795a0207...e037a6`), OpenJDK 21. Its `DefinePS3Syscalls.java` does not compile on 12.2 (claims file, row 3). 11.4.2 is in its CI matrix. |
| Ghidra change | `<register name="r2"/>` added to the `<unaffected>` list of `ppc_64_32.cspec` in both Ghidras, as both projects' READMEs ask |

Ps3GhidraScripts was run the way its README's "Headless mode" section says
(`tools/verification/run_ps3ghidrascripts.sh`), then
`tools/verification/DumpPs3State.java` wrote out what each program held, read
only. `tools/verification/compare.py` and `compare_imports.py` line the two up.
`allpaths.py` is a second check of the syscall numbers that runs without CellScope.
Section 3 says what it can and cannot show.

**Test binaries.** The same file went to both tools each time.

| Name here | What it is | Why |
|---|---|---|
| retail game | the main executable of a commercial PS3 game, decrypted from my own disc copy. Not named and not shipped: CellScope keeps game files out of the repository. | the case that matters |
| PSL1GHT sample | `sys/threadtest` from PSL1GHT, built for CellScope's test corpus (sha256 `c4914474...f97796`) | open source homebrew, with symbols to check answers against |
| SDK-built PRX | a PRX I built with Sony's SDK for a private project, with symbols. Not shipped. | exports, variables, relocations |
| synthetic export file | `tests/synthetic_varexport.py`: CellScope's synthetic executable plus an export entry with only variables | no real binary at hand has one |

## 2. CellScope's own tests

```
python3 -m pytest -q
229 passed in 19.35s

python3 run_tests.py   (pytest blocked, the built-in runner)
229 passed, 0 failed, 0 skipped
```

These counts are for the issue #3 fixes as first reviewed (`8bf7d1c`). The fixes
after that added more tests. There are 563 now. With Ghidra installed they pass.
Without it, as in CI, both runners pass 562 and skip 1, the one that asks Ghidra
([REVIEW_FINDINGS.md](REVIEW_FINDINGS.md)).

v0.6.1 had 206 tests, so there are 23 new tests: 12 for syscall discovery, 1 for
the syscall table, 9 for the library tables and 1 for the harvest. They were also
run against the v0.6.1 code, where 18 of them fail:

| | new tests | fail on v0.6.1 | pass on v0.6.1 |
|---|---|---|---|
| syscall discovery | 12 | 10 | 2 |
| syscall table | 1 | 1 | 0 |
| library tables | 9 | 6 | 3 |
| harvest | 1 | 1 | 0 |

The 5 that pass pin behavior v0.6.1 already had right (a stray `sc` word is not
reported, and an `li` and `sc` together outside every function are found, among
them).

As committed, `tests/test_syscall_sites.py` cannot be collected on v0.6.1, because
it imports `find_syscalls`, which is new. `tools/verification/baseline_tests.py
8bf7d1c` does the run above: it puts v0.6.1's `src` under these tests with a small
adapter that calls v0.6.1's `find_syscall_stubs` and reports its results the new
way. An earlier version of this section gave 11 of 12 for syscall discovery from a
run whose adapter was not kept. With the published one it is 10 of 12.

Each of the 8 pieces of the new syscall code was also broken in turn by hand, and a
test caught every one. That was done once, at `8bf7d1c`, and has no script.

Ghidra smoke test on Ghidra 12.2, `python tools/ghidra_smoke.py --ghidra ...`:
`132/132 checks passed`, `GHIDRA SMOKE TEST: PASS`. It had 53 checks at `8bf7d1c`, and 79
came later, for the exit codes, for PRX symbols, for each script before and after
auto-analysis, and for functions with a bookmark or a reference of yours. The Ghidra runs here and in section
6 were first made at `8bf7d1c` and repeated between Dec 15 and 24, 2026 after each round of fixes,
with the same results for the retail game, apart from the three counts in section 6.

## 3. Syscalls

| | retail game | PSL1GHT sample | SDK-built PRX |
|---|---|---|---|
| `sc` instructions in the code | 453 | 53 | 7 |
| CellScope v0.6.1: sites found | 0 | 0 | 0 |
| CellScope v0.6.2: sites found, numbered | 453, 451 | 53, 53 | 7, 7 |
| Ps3GhidraScripts: sites seen, numbered | 453, 451 | 53, 53 | 1, 1 |
| same number in both | 451 | 53 | 1 |
| different number | 0 | 0 | 0 |
| numbered by one tool only | 0 | 0 | 6 (CellScope) |
| numbered by neither | 2 | 0 | 0 |
| distinct numbers seen, same name in both | 70 of 70 | 40 of 41 | 1 of 1 |

**Checked without CellScope's code.** `allpaths.py` was rerun on all 453 retail
game sites after it was rewritten on Capstone 6. It finds one `r11` value on every
path for 451 of them, the same number CellScope gives each time, whether or not
`sc` is assumed to keep `r11`. It settles none of the other 2, which CellScope
leaves unnumbered.

What that shows is limited. The script decodes with Capstone and reads the ELF
itself, so a wrong decode in CellScope would show up as a difference. But both
tools find the ways into an instruction by the same method: the instruction before
it, and the direct branches to it from inside the function. A path that method
misses is missed by both. The case to fear is a computed jump (`bctr`) inside the
function. None of the 453 retail sites, the 7 in the SDK-built PRX or the 982 in
the 22 corpus programs sits in a function that has one. A jump in from another
function is not looked for.

**Functions named after their syscall: 5 on the retail game.** The first v0.6.2
draft named 24 and the first review fix 8. Each of the 24 was decoded with
Capstone 6, and a name stayed only when the function makes one call on every path
and returns its result ([REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), rows A7 and
R2-4, and "Chunk 4b"). One of the 5 fixes an argument: `sys_spu_thread_write_ls`
is always called with a size of 4. The sites and their numbers did not change.

**Where they disagree, and who is right:**

* **Retail game, 2 sites numbered by neither.** Both are a shared syscall entry,
  `sc` then a sign extend then a branch, right after another function's return.
  Its callers load `r11`, so the entry has no number of its own. Ps3GhidraScripts
  prints and bookmarks them ("Couldn't resolve value of r11"). CellScope lists
  them as `syscall_unknown`. Both right.
* **Retail game, 10 sites (before the last fix).** A first version of the v0.6.2
  fix gave no number to 10 sites Ps3GhidraScripts numbered: CellScope's code walk
  forgets `r11` where two paths meet. `allpaths.py` walked every path into each
  of the 10 and found the same `li r11` value on all of them, the value
  Ps3GhidraScripts gave, whether or not `sc` is assumed to keep `r11`.
  Ps3GhidraScripts was right. CellScope now runs the same all paths check for a
  site its walk cannot number (test:
  `test_paths_that_merge_with_the_same_r11_keep_the_number`), and the 10 agree.
* **PSL1GHT sample, number 146.** Ps3GhidraScripts' `data/syscall.txt` names it
  `sys_time_get_system_time`. psdevwiki and RPCS3's `lv2.cpp` both name 146
  `sys_time_set_current_time`, and the function making the call is PSL1GHT's
  `__librt_settod_r`, which sets the time. CellScope is right.
* **SDK-built PRX, 6 sites only CellScope saw.** They are in three functions that
  Ghidra had not disassembled in the Ps3GhidraScripts run: Ghidra's loader made
  each a one address function, and Ps3GhidraScripts does not apply the PRX's
  relocations (its README says so). `DefinePS3Syscalls` only looks inside function
  bodies, so it never met these `sc`s. CellScope numbers all 6 as 351,
  `sys_memory_get_page_attribute`, and `allpaths.py` finds 351 on every path into
  each. CellScope is right.

Every syscall name either tool gives that the other does not was checked: on the
numbers both name, the names are equal except 146 above.

## 4. Imports and NID names

| | retail game | PSL1GHT sample | SDK-built PRX |
|---|---|---|---|
| import and export entries | 203 | 166 | 11 |
| CellScope v0.6.1 names | 57 | 166 | 10 |
| CellScope v0.6.1 names that are wrong (do not hash to the NID) | 0 | 100 | 2 |
| CellScope v0.6.2 names | 57 | 72 | 11 |
| CellScope v0.6.2 names that are wrong | 0 | 0 | 0 |
| Ps3GhidraScripts names | 203 | 166 | 11 |
| same name in both | 57 | 72 | 11 |
| named by Ps3GhidraScripts only | 146 | 94 | 0 |
| named by CellScope only | 0 | 0 | 0 |
| different names | 0 | 0 | 0 |

Where the counts come from: `compare_imports.py` reads the list of entries from
the ELF's own import and export tables with its own walker, not CellScope's. Entries
are matched one by one, by the address of the NID word, and each one's NID, library,
kind, direction and address slot are compared. The script fails when CellScope leaves
an entry out, lists one twice, adds one or describes one differently. Run this way on
Dec 15, 2026, the retail game has 203 entries and the PSL1GHT sample 166, all imports,
and CellScope lists every one with the same details. The first version of the script
went through CellScope's own list, and the second matched by NID alone, where a missing
entry and a duplicate could cancel out. Neither could have shown this. Ps3GhidraScripts' names are taken from the `FNID_` labels its script puts on
each NID, which hold only what its `nids.txt` gave, so a name from the ELF's symbols
or from Ghidra's analysis cannot be counted as one of its. The retail game cannot
be shipped, so nobody else can repeat that column. The PSL1GHT column can be
repeated from PSL1GHT's `sys/threadtest` source.

"Wrong" means the name does not hash to the NID, or for the module's own fixed
NIDs (`module_start` and the rest), is not the name RPCS3 gives that NID.

* **No name either tool gives is wrong.** Every one hashes to its NID on the retail game (57 and
  203 names) and the PSL1GHT sample (72 and 166), the ones both agree on included.
  `compare_imports.py` first hashed only the names CellScope did not have. It now
  hashes all of them with its own copy of the hash, and these two programs were run
  through it again on Dec 14, 2026, the PSL1GHT sample once more on Dec 15 after its
  `r2` was fixed. The SDK-built PRX was run through it on Dec 15:
  11 entries, 11 names from each tool, the same 11. The 8 imports hash. The 3 exports
  (`module_start`, `module_stop` and `module_info`) are fixed NIDs that no name hashes
  to, so they are held to RPCS3's list instead and counted apart. For a PRX
  the script reads the entries from the NID labels, not from the file's tables, so
  there it compares the NID at each address and nothing else about the entry.
* **Ps3GhidraScripts names every import here.**
  Its 9,100 entry database names every import here, and CellScope's seed table
  (about 155 entries) names 57 of the retail game's 203. Ps3GhidraScripts is
  better at this, by a wide margin. The README now says so. CellScope cannot copy
  that database: the repository has no license file, so it may not be
  redistributed. The gap is open.
* **PSL1GHT sample, the 100 wrong names v0.6.1 gave.** v0.6.1 took the
  symbol at each import stub as the function's name. PSL1GHT calls the stub for
  `cellPadGetData` `ioPadGetData_stub` (and `__ioPadInit` for `cellPadInit`), so
  those were the stubs' names, not the functions'. v0.6.2 only uses a stub's
  symbol when the name hashes to the NID. 6 of the 100 entries now have their right
  name that way (`sys_config_start` and 5 more), because the descriptors those
  symbols point at are read since the `r2` fix. The other 94 have none.
* **SDK-built PRX, exports.** v0.6.1 named `module_start` and `module_stop` after
  two data symbols that are somewhere else, and left `module_info` unnamed. In this
  PRX a symbol's value is an offset into its section, and v0.6.1 took it for an
  address. v0.6.2 adds the section's address, takes only function symbols, drops
  ELFv1's leading dot, and names the module's fixed NIDs the way RPCS3 does. All three now match Ps3GhidraScripts.

## 5. Exports with only variables

| | CellScope v0.6.1 | CellScope v0.6.2 | Ps3GhidraScripts |
|---|---|---|---|
| SDK-built PRX (2 functions, 1 variable) | 3 of 3 | 3 of 3 | 3 of 3 |
| synthetic export file (an entry with 0 functions, 2 variables) | 0 of 2 | 2 of 2 | not run (below) |

Ps3GhidraScripts stops on the synthetic file with "Could not find OPD". It takes the
section that holds the entry pointer as `.opd`, by address and not by name
(`AnalyzePs3Binary.java` lines 51 to 62), and the synthetic image has no section
headers to search. It then goes on with address 0 and stops with an exception at line
71, because nothing is mapped there. That says nothing about exports. Its
source settles the question instead: `createExportEnts` reads
`num_func + num_var + num_tlsvar` NIDs for every entry (`AnalyzePs3Binary.java`
lines 591 and 611) and skips none for having no functions, so it handles them.
CellScope did not before v0.6.2. None of the real binaries at hand has such an
entry, and neither has any of the 33 ELFs in RPCS3's `ps3autotests` (`b5cff06`).

## 6. `ghidra-import` on the retail game

```
cellscope ghidra-import <retail game> --ghidra <Ghidra 12.2> --project ... --overwrite
  functions created/named 18349
  functions from .opd    17501
  library functions named 203      (146 of them by library and NID only)
  library functions typed 122
  r2 ranges set          901
  references injected    81956
  switch tables recovered 211
  syscall sites commented 453
  auto-analysis done in 139s, saved, exit code 0, 319 s in all
```

The times are from the first run. Every later run gave the same counts until the last
round of fixes ([REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), chunk 7e, L5), which changed
three: 913 `r2` ranges, 70,058 references and 204 switch tables before. There are fewer
ranges because 17 functions between others of the second TOC now get its `r2` too. R3-5
then took out 3 references, 81,959 before.

Read back from the saved project: language `PowerPC:BE:64:64-32addr`, 18,350
functions, all 451 numbered `sc` sites disassembled (the 2 shared entries above
are outside every function, so Ghidra leaves them as bytes, with the comment).

**The other programs.** `ghidra-import` now ends with exit code 0 and no errors on the
retail game, the SDK-built PRX and all 22 corpus programs. Before the last fixes it
printed 29 errors on the PRX and applied 1 of its 4 switch tables, and it printed 12 to
935 errors on each of the 11 corpus programs that still have their symbols. It ended
with code 0 all the same. The causes and the runs before and after are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), chunks 7c to 7c3.

## 7. What this does not settle

* **The text of 17 of Ps3GhidraScripts' 24 issues was not read.** All 24 are
  closed. Issues 1, 5, 10, 19, 22, 24 and 41 were read, the others by title only, so
  a detail in one that bears on a claim may not have been seen.
  Every pull request was checked
  ([PS3GHIDRASCRIPTS_CLAIMS.md](PS3GHIDRASCRIPTS_CLAIMS.md), "The tracker, row by
  row").
* **Ps3GhidraScripts was run on Ghidra 11.4.2 and CellScope on 12.2.** Both READMEs
  ask for the same language family (32 bit addresses) and the same cspec change.
* **The runs in Ghidra and on real programs were made on Linux only.** The tests also run
  on Windows, in CI. Nothing here was run on macOS.

## 8. Data references, worked out again

`tools/verification/check_references.py` decodes and propagates independently,
using CellScope's function boundaries and TOCs. A subprocess imports CellScope
and supplies its references, switch targets for control flow and ELF image,
including PRX relocation. The descriptor lookup checks consistency of supplied
TOCs. Agreement cannot validate those inputs or prove path feasibility.

```
python3 -m pip install capstone==6.0.0a11
python3 tools/verification/check_references.py src tests/corpus/bin/psl1ght-sys-threadtest.elf
python3 tools/verification/check_references.py src tests/corpus/bin/rust-hello-world-release.elf
```

The 24 programs, measured again after the seventh review:

| Programs | Same | One path | Not settled | Different | Switches verified |
|---|---:|---:|---:|---:|---:|
| retail game | 107,121 | 118 | 10 | 0 | 162 of 211 |
| SDK-built PRX | 8,511 | 9 | 5 | 0 | 2 of 4 |
| 14 PSL1GHT programs | 29,554 | 126 | 42 | 0 | 170 of 178 |
| 8 Rust programs | 18,376 | 0 | 0 | 0 | none |

Anyone can repeat these two:

| Program | Same | One path | Not settled | Different | Switches verified |
|---|---:|---:|---:|---:|---:|
| `psl1ght-sys-threadtest` | 1,661 | 9 | 3 | 0 | 12 of 12 |
| `rust-hello-world-release` | 161 | 0 | 0 | 0 | none |

The 57 that are not settled and the 59 tables it can't follow were traced by hand, and
CellScope is right in each. The table per program and the reasoning are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), "Each open case, traced by hand" and, for the
59th table, "Fifth review". Loop back edges are cut.

"One path" requires two distinct known addresses. Unknown
alternatives alone leave a match unsettled. More than 16 incoming states
are reduced to their common facts. The switch check recognizes local unsigned
guards and straight-line unguarded tables. Unsupported forms are unverified, and give
exit code 1.

So the exit code is 1 on 6 of the 24 programs, and 0 on the other 18, the two in
`tests/corpus/bin` among them. The 6, with the tables the script can't read:

| Program | Unverified tables |
|---|---:|
| retail game | 49 of 211 |
| SDK-built PRX | 2 of 4 |
| `psl1ght-graphics-blitting` | 2 of 15 |
| `psl1ght-graphics-blitting`, stripped | 2 of 15 |
| `psl1ght-sys-msgdialog` | 2 of 14 |
| `psl1ght-sys-msgdialog`, stripped | 2 of 14 |

That makes 59. Each was traced by hand, and CellScope has the right cases in all 59.

The first run of the script was at `ca80d5a`, and it found 84 wrong references: 19 in the
retail game, 3 in the PRX and 62 in the 14 PSL1GHT programs. Their causes and fixes are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), R3-5.

The script also lists 13,765 addresses in the retail game that CellScope does not give.
They are candidates, and nobody has checked them one by one.

The checker forgets the volatile registers after an LV2 call, and keeps an unknown
pointer apart from the address it was loaded from. For a switch it wants one table
address on every path, and looks for branches that skip the limit. A way in that it
can't read leaves the table unverified.

## 9. What each instruction writes

CellScope has one table of the registers that each PPU instruction writes. The tests check
it on 32,502 instruction words:

| How | Words |
|---|---:|
| Capstone 6 reads the word and has the same registers | 24,390 |
| the same, once the reserved bits are cleared | 7,896 |
| the manuals | 216 |
| nobody | 0 |

The Capstone counts include the adjustments in `tests/capstone_writes.py`.
These cover update bases, multiple loads, condition fields, CTR and XER.
They measure agreement with that corrected register set.

The processor ignores reserved bits (PowerPC Book I, version 2.02, section 1.5.2, page 3).
`tests/data/reserved_fields.tsv` has them for each instruction, with the manual and page.

```
python3 tools/verification/check_sleigh.py /path/to/ghidra_12.2_PUBLIC
```

compares the table with the p-code of Ghidra 12.2 on the same words. Ghidra decodes 32,304
of them. 26,050 are the same. The other 6,254 are 12 kinds of difference, each with its
reason in the script. Most are one slip in Ghidra, which sets a bit of `cr3` where it means
`cr1` behind a float instruction with the record bit.

## 10. Where a return address goes

A `bl` to code nearby is either a call or a way to read the current address. When the code
there puts the return address back into `lr`, it is a call. `analysis/bitflow.py` follows
the address for that, bit by bit, through every kind of register and the stack.

`tools/verification/check_bitflow.py` runs the same instructions on real values in QEMU
8.2.2 and in Ghidra's p-code, and compares each bit that `bitflow.py` says it knows:

| Check | Size | Wrong bits |
|---|---|---:|
| VMX words in QEMU | 73,656 words, 66,368,512 known bits | 0 |
| VMX words, and the vector loads and stores, in Ghidra's p-code | 3,089 words of the 15 instructions Ghidra has a meaning for, 50,470,869 known bits | 0, but for `lvebx` |
| every kind of instruction QEMU has, a dozen words of each | 4,658 words of 392 forms, 43,733,376 known bits | 0 |
| random sequences in QEMU | 7,481 sequences, 126,733,694 known bits | 0 |
| the same with a call in the middle | 6,726 sequences, 114,121,020 known bits | 0 |
| the loads and stores only the Cell has, against RPCS3's formulas | 352 cases | 0 |

```
cd tools/verification/qemu
powerpc64-linux-gnu-gcc -mcpu=970 -maltivec -O1 -fno-stack-protector -static -o state state.c state.S
cd ../../..
python3 tools/verification/check_bitflow.py words
python3 tools/verification/check_bitflow.py sequences
python3 tools/verification/check_bitflow.py cell
```

On `lvebx` Ghidra and CellScope differ. Ghidra fills the bytes around the loaded one with 0,
and a PS3 loads the whole line. This needs Linux with `gcc-powerpc64-linux-gnu` and `qemu-user`. The tests don't:
`tests/data/qemu_results.tsv` has 2,947 of QEMU's results, 471 of them sequences. The details are in
[REVIEW_FINDINGS.md](REVIEW_FINDINGS.md), "Seventh review". None of the 24 programs
reaches this check.
