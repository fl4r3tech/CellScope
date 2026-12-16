# What CellScope says about Ps3GhidraScripts, and the evidence

CellScope was started after working with clienthax's
[Ps3GhidraScripts](https://github.com/clienthax/Ps3GhidraScripts). Issue #3 pointed
out that some of what CellScope said about that project was false. This file lists
every statement CellScope v0.6.1 made about it, checks each one, and records what
was done. **Rule: no statement about another tool ships without a row here backing
it.**

## How each statement was checked

1. **Source.** Ps3GhidraScripts at commit
   [`ea29835ae0d1412d8a7795dc49142ed51acb72cd`](https://github.com/clienthax/Ps3GhidraScripts/tree/ea29835ae0d1412d8a7795dc49142ed51acb72cd)
   (written Nov 7, 2026, committed Nov 15, 2026, the newest commit on Dec 14,
   2026). Line numbers below are at that commit.
2. **Running it.** The scripts were run unmodified, the way its README's "Headless
   mode" section says: import with `-processor PowerPC:BE:64:A2ALT-32addr -cspec
   default -noanalysis -postScript AnalyzePs3Binary.java`, then auto analysis with
   `-preScript Ps3DisableNoReturnDiscovery.java -postScript DefinePS3Syscalls.java`,
   with the `r2` line its README asks for added to `ppc_64_32.cspec`. A separate
   read only script then wrote out what the program held (symbols, functions, every
   `sc` and its references, `r2` per memory block). The test binaries and the
   results are in [VERIFICATION_v0.6.2.md](VERIFICATION_v0.6.2.md).
   * On Ghidra 12.2 `DefinePS3Syscalls.java` does not compile (see row 3), so the
     scripts were run on **Ghidra 11.4.2**, a version in the project's own CI
     matrix, with Java 21. Ghidra 11.4.2's `TaskMonitor` still has
     `checkCanceled()`, and Ghidra 12.2's does not (checked in both `Utility.jar`
     files).
3. **History, pull requests and issues.** All 97 commits on its branches were
   checked for older versions of each claim. All 38 pull requests (numbers 2 to 62)
   were read from the repository itself (`refs/pull`): 33 landed on `master`, some
   by rebase or squash, so they were matched by content, and 5 did not (2, 30, 40, 53, 60).
   The list is published: `tests/data/ps3ghidrascripts_history.tsv` has every
   commit, every pull request with where it landed, every file the history has ever
   held (the files inside the one `.zip` that was committed for a time included), and
   the searches behind "no commit mentions". `tools/verification/history_audit.py`
   writes it from a clone, so anyone can run it again. It covers the repository as it
   was on Dec 14, 2026, and gave the same commits and pull requests on Dec 15. What it
   can show has limits: a search finds a word and not what code does, the `.jar` files
   are not opened, and the files attached to releases were not looked at.
   The issues page, read on Dec 14, 2026 with the Open filter, lists no open
   issues. The other 24 numbers from 1 to 62 (1, 4, 5, 7, 10, 12, 17, 19 to 25, 28,
   29, 41, 42, 46, 47, 52, 54, 55, 59) are all closed issues: the same page with the
   Closed filter lists exactly these 24, with their titles and comment counts. The
   text of seven of them, 1, 5, 10, 19, 22, 24 and 41, was read on Dec 14, 2026 (5, 10,
   22, 24 and 41 from screenshots of every comment, where long lines of logs and code
   are cut off). The text of the other 17 could not be read here, so each of
   those counts as evidence only for what its title says. What the tracker shows for each row is in
   "The tracker, row by row" at the end.
4. **The version before the 2026 changes.** Two pull requests changed how the
   scripts behave in 2026: 56 (on `master` Apr 9) catches a failed `createData`
   and prints a warning where the script used to stop, and 62 (Nov 15) lets the
   scripts find `nids.txt` and `syscall.txt` next to the scripts folder, adds
   `Ps3DisableNoReturnDiscovery.java`, and adds the README's "Headless mode"
   section. Commit `d8893f6` (Apr 8, 2026), from before both, was run unmodified on
   the same three real binaries the way its README said then, installed as an
   extension (before 62 it found its data files only that way).

Verdicts: **confirmed**, **wrong**, **unproven** (no evidence either way, so it was
removed), **true for an older version only**. No statement turned out to be true
only for an older version. The data files changed twice in its history:
`54ab5e9` (Nov 5, 2021) added 28 NIDs to `nids.txt` (9,072 entries to 9,100), and
`d3d76fa` (Apr 19, 2025) corrected the spelling of comments in `syscall.txt`. Both
files are the same at `d8893f6` and `ea29835`. `d8893f6` ran to the end on all three real
binaries and gave the same symbols, NID names and syscall numbers as `ea29835`.
The only difference was one retail game `sc` that fell outside every function
without the newer pre script, so it was not named.

## Statements about Ps3GhidraScripts

| # | Where (v0.6.1) | Statement | Verdict | Evidence | Done |
|---|---|---|---|---|---|
| 1 | README.md:9 | "CellScope is a ground-up replacement for the `Ps3GhidraScripts` family." | wrong | On the retail game it named all 203 imports to CellScope's 57, and before v0.6.2 it found syscalls CellScope did not (VERIFICATION, sections 3 and 4). | Removed. |
| 2 | README.md:9 to 10 | "a Java Ghidra extension, so every Ghidra release needs a matching `.zip`" | confirmed | Its README line 17: "grab the .zip in release corresponding to your Ghidra version". Its CI (`.github/workflows/main.yml`) builds one per Ghidra version, 18 versions from 11.2 to 12.2. | Kept, reworded. |
| 3 | README.md:11 | "every internal API change breaks them" | partly: one case shown, "every" not | On Ghidra 12.2, `DefinePS3Syscalls.java` line 250 calls `tMonitor.checkCanceled()`, which Ghidra 12.2 no longer has: the run fails with `error: cannot find symbol ... method checkCanceled()`. Its CI builds the extension with `./gradlew`, which packs the scripts without compiling them, so the CI passes anyway. | Replaced by this one case. |
| 4 | README.md:11 to 13 | "a stack trace from inside Ghidra that you cannot reproduce outside the GUI" | wrong | Its README lines 45 to 54 document headless mode (added Nov 15, 2026, pull request 62), and every run here was headless, `d8893f6` from before that included. | Removed. |
| 5 | README.md:13 to 15 | When the analyzer fails to infer `r2`, every TOC reference silently disappears. | wrong | `AnalyzePs3Binary.setR2` (lines 308 to 317) sets `r2` on every memory block before analysis. On the retail game every memory block held the same `r2` value afterwards (see the note below the table). `AssignPs3R2FromOpd` (lines 116 to 140) sets it per function from the descriptors. | Removed. |
| 6 | README.md:146 | Signatures are "the successor to `MakePpcSig.py`". | wrong as a statement about Ps3GhidraScripts | No file of that name is in the published list of every file its branches, tags and pull requests have held, and no change or commit message has the name. The list holds one Python script, `FindPs3JumptableTargets.py`, which finds switch targets. In the scripts the word "signature" is only in two comments of `DefinePS3Syscalls.java`, about the argument types of system calls. So no signature script was found. Code kept somewhere else is not covered. Where that script comes from is not known here. | Removed. |
| 7 | README.md:440 | "CellScope was inspired by, and replaces, clienthax's `Ps3GhidraScripts`." | "replaces" wrong (see row 1) | | Reworded: "inspired by" kept, and the next sentence says CellScope does not replace it, with the import counts. |
| 8 | CHANGELOG.md:156 | "It replaces the Java `Ps3GhidraScripts` extension and, unlike it, handles PRX relocations." | "replaces" wrong. Relocations confirmed | Its README line 5: "Relocations are not currently supported." On the SDK-built PRX (3,602 relocations), Ghidra did not disassemble three functions in its run that CellScope analyzed after relocating (VERIFICATION, section 3). | "replaces" removed. |
| 9 | ghidra_scripts/PS3_MakeSig.py:7 to 10 | "The successor to MakePpcSig.py", and "the old script kept those bytes fixed". | wrong as a statement about Ps3GhidraScripts (see row 6) | | Removed. The comment now says what PS3_MakeSig does. |
| 10 | src/cellscope/analysis/sigs.py:1, 17 to 22 | The same, and "the old script kept those bytes fixed and produced a signature that broke on the next build". | wrong as a statement about Ps3GhidraScripts (see row 6) | | Removed. |
| 11 | src/cellscope/ps3/syscalls.py:3 | "The old toolkit resolved syscalls from a library table." | wrong | `DefinePS3Syscalls` finds every `sc` in every defined function (lines 249 to 256) and works out `r11` with Ghidra's `SymbolicPropogator` (lines 286 to 289). `Data/syscall.txt` only names the number. Run: 451 of 453 `sc` sites on the retail game got a number. | Removed. |
| 12 | src/cellscope/ps3/nid.py:19 to 20 | "the old toolkit hardcoded a NID table and had no way to tell you the table was stale" | wrong | `FnidUtils.loadFnids` (lines 34 to 41) reads `data/nids.txt` at run time. `GetNameForFnid` prints `Missing fnid, module: ...` for every NID it cannot name (line 27). | Removed. |
| 13 | src/cellscope/ps3/nid.py:14 to 15, 35 to 36, 67 | The NID hash is "folklore-documented and has drifted between sources". | unproven | No source was given. Hashing every name in its 9,100 entry `nids.txt` with CellScope's own `nid_for_name` reproduces 9,091. The other 9 are fixed NIDs, which are not hashes: 6 that RPCS3 names the same way (`module_start`, `module_info`, ...) and 3 found only in that file (`module_stop_level`, `init`, `fini`). | Removed. |
| 14 | src/cellscope/pipeline.py:16 to 17 | "Silent guessing is what made the old toolkit hard to trust" | wrong | Unknown NIDs are printed (row 12). A syscall whose number cannot be worked out is printed and bookmarked (`DefinePS3Syscalls` lines 291 to 293). The retail game run printed and bookmarked 2. | Removed. |
| 15 | src/cellscope/ps3/libraries.py:11 to 13 | "Sony shipped 0x1C, 0x20 and 0x2C variants. Hardcoding one is why the old scripts desynced and produced garbage on unusual modules." | partly | It does use fixed sizes: the entry count is the table size divided by 0x2C for imports and 0x1C for exports (`AnalyzePs3Binary` lines 322, 338, 356, 367, and the same for exports). But 0x20 has no source, every entry in every test binary is 0x2C or 0x1C, and no case of it going wrong was found. | Removed. The docstring now cites psdevwiki and RPCS3 for the sizes. |
| 16 | src/cellscope/ps3/moduleinfo.py:5 to 8 | It "located these structures by trusting one thing: a segment type, or a fixed arithmetic trick on program header 0", and "the whole run failed" on unusual binaries. | partly | It does find them by program header type (`AnalyzePs3Binary` lines 111 to 133), as RPCS3's loader does. No failure was found: it ran on all three real test binaries. It stopped only on the synthetic test image, which has no section headers. It finds `.opd` by address: the section just before the first one that starts after the entry pointer (lines 51 to 62). With no section list there is nothing to find, and the run stops at line 71 on address 0. | Removed. |
| 17 | src/cellscope/elf/elffile.py:618 | "The old toolkit's most common 'it doesn't work' report is someone feeding it a retail `EBOOT.BIN`." | unproven | No count backs it. Two of its 24 issue titles name an eboot ([4](https://github.com/clienthax/Ps3GhidraScripts/issues/4), [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20)), but a title does not say what caused the report, and several reports have titles that name no cause. So the titles can neither show the statement nor rule it out. No commit and no pull request has `SELF` as a word, and the letters `EBOOT` are only in NID names such as `cellGameBootCheck` (published list). | Removed. |
| 18 | src/cellscope/errors.py:6 to 7 | The parser's error design is "the whole reason the old toolkit was painful to debug". | unproven | No evidence. An opinion stated as fact. | Removed. |
| 19 | README.md:13 | "They also inherit Ghidra's PPC64 weaknesses." | unproven | No evidence was ever given, and it names no weakness that can be checked. The example after it is row 5, which is wrong. | Removed, and not brought back. |
| 20 | README.md:377 to 378, src/cellscope/data/nids/README.md | "A stale table baked into a release is exactly the failure this toolkit exists to avoid." | wrong if it means Ps3GhidraScripts, which it does not name | Its `nids.txt` is a data file read at run time that says which NIDs it cannot name (row 12), it was added to in 2021 (`54ab5e9`), and it named all 203 imports on the retail game. | Removed in both files. |

Note on row 5: the claim is wrong as written. What is true, and what the
verification shows, is narrower: `AnalyzePs3Binary` gives the whole program one
`r2`.

* In an executable it is the one in the first descriptor of `.opd` (`handleExec`,
  lines 69 to 91), so in a program with more than one TOC the functions of the
  second TOC get the first one's value unless `AssignPs3R2FromOpd` is also run. Its
  README does not list `AssignPs3R2FromOpd` among the steps.
* In a PRX it is `gp_value` from the module information (`setR2FromModuleInfo`,
  lines 302 to 306). `AssignPs3R2FromOpd` does not handle PRX files: it prints
  "Wrong type of file" and stops (lines 78 to 82).

CellScope does not say this anywhere public. It is recorded here only because it
explains a difference in the comparison.

## Statements v0.6.2 makes about Ps3GhidraScripts

Every public text of v0.6.2 was searched for statements about Ps3GhidraScripts:
README.md, the CHANGELOG, VERIFICATION, CONTRIBUTING.md, the other docs, the source
comments, and the reply drafted for issue #3. Each one is listed here with what
backs it, checked again at `ea29835`. A test fails when a quoted sentence is no
longer in the file named.

| # | Where | Statement | Verdict | Evidence |
|---|---|---|---|---|
| N1 | README.md | "Its README asks for the release `.zip` that matches your Ghidra version" | confirmed | Its README line 17 (row 2). |
| N2 | README.md | "on Ghidra 12.2, `DefinePS3Syscalls.java` no longer compiles" | confirmed | Line 250 calls `checkCanceled()`, and the run on 12.2 fails on it (row 3). It is the only call of that name in the scripts. |
| N3 | README.md | "its 9,100 entry NID database named 203 of 203 imports" | confirmed | `data/nids.txt` has 9,100 lines. VERIFICATION section 4, 203 of 203, every name hashes. |
| N4 | CHANGELOG.md | "Ps3GhidraScripts gives the same 451 numbers" | confirmed | VERIFICATION section 3: 451 numbered by both, 0 different, the same 2 numbered by neither. |
| N5 | CHANGELOG.md | "Ps3GhidraScripts sets the same value." | confirmed | Its run on the PSL1GHT sample left `r2` at 0x103F4 on 26 of the 27 memory blocks and no value on the other. |
| N6 | CHANGELOG.md | "Unlike the Java `Ps3GhidraScripts` extension, it handles PRX relocations" | confirmed | Its README line 5: "Relocations are not currently supported." (row 8). |
| N7 | CHANGELOG.md | "33 of its 38 landed and 5 did not" | confirmed | `tests/data/ps3ghidrascripts_history.tsv`, held by a test. |
| N8 | docs/VERIFICATION_v0.6.2.md | "the repository has no license file" | confirmed | No file named like a license or a copying notice is in the published list of every file it has held, `ea29835` included. `DefinePS3Syscalls.java` starts with Ghidra's own Apache 2.0 header, and pull request 40, which did not land, put that header on six other scripts. Neither covers `data/nids.txt`, which has no header. |
| N9 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts' `data/syscall.txt` names it `sys_time_get_system_time`" | confirmed | Line 152 of that file, for number 146. RPCS3 has `sys_time_set_current_time` (`tests/data/rpcs3_syscalls.tsv`). |
| N10 | docs/VERIFICATION_v0.6.2.md | "`DefinePS3Syscalls` only looks inside function bodies" | confirmed | Lines 249 to 256: it goes through the instructions of each function's body. |
| N11 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts stops on the synthetic file with "Could not find OPD"" | confirmed | `AnalyzePs3Binary.java` line 64, and the log of that run. The exception that ends it comes from line 71. |
| N12 | docs/VERIFICATION_v0.6.2.md | "reads `num_func + num_var + num_tlsvar` NIDs for every entry" | confirmed, from its source only | `AnalyzePs3Binary.java` lines 591 and 611. No run shows it, because no real binary at hand has such an entry. |
| N13 | docs/VERIFICATION_v0.6.2.md | "as both projects' READMEs ask" | confirmed | Its README lines 21 to 24, the `r2` line in `ppc_64_32.cspec`. |
| N14 | reply | "Your CI builds the extension without compiling the scripts" | confirmed | `.github/workflows/main.yml` line 38 runs `./gradlew`, which packs `ghidra_scripts` (row 3). |
| N15 | reply | "neither can number the other 2" | confirmed | Its run printed and bookmarked both (row 14), and CellScope lists both as unknown. |
| N16 | reply | "Your scripts end up with the same value on the sample I tested (0x103F4)" | confirmed | See N5. |
| N17 | CHANGELOG.md | "Ps3GhidraScripts' database names 203 of 203 imports and CellScope's names 57" | confirmed | See N3. |
| N18 | docs/VERIFICATION_v0.6.2.md | "11.4.2 is in its CI matrix" | confirmed | `.github/workflows/main.yml` line 10. |
| N19 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts prints and bookmarks them" | confirmed | `DefinePS3Syscalls.java` lines 291 to 293, and the log of the run on the retail game (row 14). |
| N20 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts was right." | confirmed | About the 10 sites CellScope first left unnumbered: its numbers are the ones `allpaths.py` finds on every path, VERIFICATION section 3. |
| N21 | docs/VERIFICATION_v0.6.2.md | "Ps3GhidraScripts does not apply the PRX's relocations (its README says so)" | confirmed | See N6. |
| N22 | docs/VERIFICATION_v0.6.2.md | "section that holds the entry pointer as `.opd`, by address and not by name" | confirmed | `AnalyzePs3Binary.java` lines 51 to 62 (row 16). |
| N23 | reply | "both tools number the same 451 with the same numbers" | confirmed | See N4. |
| N24 | reply | "your database names all 203 imports" | confirmed | See N3. |
| N25 | reply | "the repo has no license file" | confirmed | See N8. |
| N26 | reply | "line 250 calls `TaskMonitor.checkCanceled()`, which 12.2 no longer has" | confirmed | See N2. |
| N27 | reply | "data/syscall.txt names 146 `sys_time_get_system_time`" | confirmed | See N9. |

The text written for pull request #4 says three things about Ps3GhidraScripts, and all
three are in rows above: the same 451 numbers (N4), all 203 imports named (N3), and no
license file (N8).

## Statements about CellScope's own results that were wrong

Issue #3 also showed that CellScope's statements about itself had not been checked
against real data. These were.

| # | Where (v0.6.1) | Statement | Verdict | Evidence | Done |
|---|---|---|---|---|---|
| A | README.md:79 to 80, syscalls.py docstring | "Syscall stubs, found by their shape (`li r11,N`, `sc`, `blr`), so the result cannot go stale" | wrong | That shape matched 0 `sc` sites in every real test binary (0 of 453 in the retail game, 0 of 53 in the PSL1GHT sample, 0 of 7 in the PRX). | Fixed in v0.6.2. The README now says how syscalls are found. |
| B | README.md:87 to 89, nidharvest.py docstring | The symbol-table join "gives you ground truth" | wrong for imports | In PSL1GHT builds an import's stub symbol is PSL1GHT's name (`ioPadGetData_stub` for `cellPadGetData`), and v0.6.1 used 100 such names as NID names in one sample. In an SDK-built PRX, v0.6.1 named the two module entry points after data symbols that are somewhere else. | Fixed in v0.6.2. |
| C | syscalls.py comment | The table "is deliberately small rather than pretending to be authoritative" | confirmed for v0.6.1 (57 entries), still small | v0.6.2 has 112 entries, every one the same call in psdevwiki and RPCS3 (99 spelled the same, 13 that differ by one leading underscore or a version number). | Kept, reworded. |

## The tracker, row by row

What Ps3GhidraScripts' pull requests and issues say about each row. "Landed" means
the change is on `master` at `ea29835`. Except for 1, 5, 10, 19, 22, 24 and 41, issues were read by title only
(see "How each statement was checked"), so any other issue is listed when its title bears
on the row, and what its text says is not known.

| # | Tracker evidence |
|---|---|
| 1 | Nothing relevant. |
| 2 | Backs it. Pull requests [44](https://github.com/clienthax/Ps3GhidraScripts/pull/44), [45](https://github.com/clienthax/Ps3GhidraScripts/pull/45), [49](https://github.com/clienthax/Ps3GhidraScripts/pull/49), [50](https://github.com/clienthax/Ps3GhidraScripts/pull/50), [51](https://github.com/clienthax/Ps3GhidraScripts/pull/51), [57](https://github.com/clienthax/Ps3GhidraScripts/pull/57) and [58](https://github.com/clienthax/Ps3GhidraScripts/pull/58) (landed) each add Ghidra versions to the build matrix, one `.zip` per version. Issues [23](https://github.com/clienthax/Ps3GhidraScripts/issues/23), [55](https://github.com/clienthax/Ps3GhidraScripts/issues/55) and [59](https://github.com/clienthax/Ps3GhidraScripts/issues/59) ask for builds for newer Ghidra versions. |
| 3 | Backs the "partly" with more cases. The scripts needed changes for Ghidra 9.2 ([2](https://github.com/clienthax/Ps3GhidraScripts/pull/2) and the commits before it, which change which ELF header fields are read), 10.3 (`cbbdf6c`, a changed `ConstantPropagationContextEvaluator` constructor in `DefinePS3Syscalls`), 11.0 (`5f6fd26`, `ExtensionUtils` moved package) and 12.2 (`checkCanceled`, not fixed). [26](https://github.com/clienthax/Ps3GhidraScripts/pull/26) dropped builds before 10.3 "as the API has changed", and [40](https://github.com/clienthax/Ps3GhidraScripts/pull/40) (not merged) is titled "bump ghidra APIs". Issue titles name Ghidra versions it did not work with, [17](https://github.com/clienthax/Ps3GhidraScripts/issues/17) (10.1.3) and [21](https://github.com/clienthax/Ps3GhidraScripts/issues/21) (10.2.2), and scripts not compiling or not showing, [19](https://github.com/clienthax/Ps3GhidraScripts/issues/19), [52](https://github.com/clienthax/Ps3GhidraScripts/issues/52) and [54](https://github.com/clienthax/Ps3GhidraScripts/issues/54). Issue 19's text was read: the cause was never found, and one user got past it with an older Java, so it is not shown to be a Ghidra API break. The text of the others was not read. No pull request or issue title mentions `checkCanceled`. Four breaks are shown, not every change. |
| 4 | Verdict holds, evidence corrected. The "Headless mode" section came with [62](https://github.com/clienthax/Ps3GhidraScripts/pull/62) (landed Nov 15, 2026). Its commit message says headless runs without the extension installed used to stop at the first import stub (reproduced here at `d8893f6`), and that runs with the extension installed already worked (the baseline it compares against). The README line numbers were given as 45 to 56. The file has 54 lines. |
| 5 | The statement stays wrong as written, but users did report TOC problems. Issue [5](https://github.com/clienthax/Ps3GhidraScripts/issues/5) is titled "TOC incorrectly parsed on prototype elfs" and [41](https://github.com/clienthax/Ps3GhidraScripts/issues/41) "Understanding R2 register". Both were read, and both are about prototype builds. In 5 the user reports that `AnalyzePs3Binary` picks the wrong TOC, and clienthax's answer is to use auto analysis and then the script that sets `r2` from `.opd`. In 41 the user had wrong `r2` values from `AnalyzePs3Binary` too, then ran the `.opd` script: it found 3 TOCs and set many functions correctly, but some functions got no `r2` at all, partly because Ghidra had no function at their address and partly for a reason the thread does not find. The user set those by hand. clienthax closed it with "Mostly fixed by ghidra fixes now". That fits the code at `ea29835` (see the note on row 5): one value for the whole program unless the second script is run. It shows wrong values, and missing ones for some functions of a prototype, not every TOC reference disappearing, which is what the statement said. |
| 6 | Backs it, as far as the name goes: no commit on a branch, a tag or a pull request mentions `MakePpcSig`. |
| 7 | Nothing relevant. |
| 8 | Backs the relocations part. No pull request mentions relocations, and the sentence is in the README of every commit that has one (line 5, or line 6 in older ones). Issue [47](https://github.com/clienthax/Ps3GhidraScripts/issues/47) asks how to decompile static libraries. Its text was not read. |
| 9 | Backs it (see row 6). |
| 10 | Backs it (see row 6). |
| 11 | Backs it. [48](https://github.com/clienthax/Ps3GhidraScripts/pull/48) (landed) changes only comment typos in `data/syscall.txt` and `DefinePS3Syscalls.java`, and 62 only changes where `syscall.txt` is found. `d8893f6` numbered every `sc` it reached the same way. |
| 12 | Backs it. The commit message of 62 reports its own test printing the same 76 unknown NIDs with and without the change. The title of issue [12](https://github.com/clienthax/Ps3GhidraScripts/issues/12) is "New nid". Commit `54ab5e9` added 28 NIDs to the file (see above), so the table was kept up to date. [53](https://github.com/clienthax/Ps3GhidraScripts/pull/53) (Oct 2025, not merged) would rewrite 1,663 names in `nids.txt` as demangled C++ names. It is not part of the published file. |
| 13 | Nothing that changes it. The count of 9,091 is for the published `nids.txt`. If 53 were merged, its 1,663 demangled names would no longer hash to their NIDs as written. |
| 14 | Backs it for `ea29835`. [56](https://github.com/clienthax/Ps3GhidraScripts/pull/56) (landed Apr 9, 2026) prints "Could not create data at" where a failed `createData` used to stop the script, and 62 shows unknown NIDs being printed. Issue [10](https://github.com/clienthax/Ps3GhidraScripts/issues/10) (2021, text read) says the script never asks for `nids.txt` (its title spells it `ndis.txt`), and clienthax answers that the file is bundled in the extension now. That is no sign of silent guessing: since `0eb1987` (Mar 22, 2021) the file comes inside the extension, and in every commit with the scripts the code calls `askFile` when it does not find it, so no version goes on without it. Issue [1](https://github.com/clienthax/Ps3GhidraScripts/issues/1) (2020, text read) also says the script did not ask: there it had already stopped on an error, fixed in `e040832`. |
| 15 | Nothing relevant. The only commits that touch a line with `0x2C` or `0x1C` in a script are the first one and the move to an extension (`221f86d`, `0eb1987`). |
| 16 | Verdict holds, and no issue adds to it. Issues [22](https://github.com/clienthax/Ps3GhidraScripts/issues/22) ("shData" is null) and [24](https://github.com/clienthax/Ps3GhidraScripts/issues/24) (a null from `Data.getComponent(int)`) are not evidence of a failure on a normal PS3 program. Both were read. Both errors come from `Ps3ElfUtils.parseSections`. 22's user closed it after finding they had taken the PS3 for little endian. 24 was about a program from a CTF competition, which clienthax said does not seem to follow some of the script's assumptions. Another contributor later asked there which endianness was picked, no answer is shown, and it was closed after that contributor's README change landed ([39](https://github.com/clienthax/Ps3GhidraScripts/pull/39)), so its cause is not confirmed. That README change is line 11, which gives 22's mistake as a known one: "Make sure to select the BIG endian, otherwise the scripts will throw an error". Issue [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20) is titled "Cannot find elf header of eboot", cause not known here. Before 56 a failed `createData` also stopped the whole run. `d8893f6`, from before 56, ran to the end on all three real binaries. The synthetic image stops both versions at the same call (`applyDataForce` from `handleExec`, line 71), which 56 did not change. |
| 17 | Does not settle it. Issues [4](https://github.com/clienthax/Ps3GhidraScripts/issues/4) and [20](https://github.com/clienthax/Ps3GhidraScripts/issues/20) are the only titles that name an eboot. An earlier version of this file counted titles and called the statement wrong. Counting titles cannot show how often something was the cause, so the verdict is unproven. Another reviewer quotes 4's error, a `NullPointerException` in `applyProcessInfo`, and says `7d72232` closed it. That commit is on `master` (Jan 7, 2021) and makes the script search for the program headers instead of assuming where they are, so that error led to a fix in the script. The first reviewer says the same issue also had trouble unpacking the file at the start. In three of the issues read in full the user had a decrypted file: the user in [1](https://github.com/clienthax/Ps3GhidraScripts/issues/1) had decrypted the program first, and the user in [19](https://github.com/clienthax/Ps3GhidraScripts/issues/19) got the same script loading error with three decrypted eboots, and the user in [22](https://github.com/clienthax/Ps3GhidraScripts/issues/22) had decrypted theirs too. |
| 18 | Nothing relevant. |
| 19 | Nothing relevant. |
| 20 | See row 12. |
| A to C | Nothing relevant. These are about CellScope. |
