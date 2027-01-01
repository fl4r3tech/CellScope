# Changelog

## v0.6.2 (2027-01-01): issue #3

Issue #3 (clienthax, the author of Ps3GhidraScripts) showed that CellScope missed
most syscalls, dropped exports that hold only variables, and said things about
Ps3GhidraScripts that were not true. This release fixes that, and the bugs that
turned up while checking the fixes. I ran the result on 24 programs: a retail game,
22 PSL1GHT and Rust programs, and a PRX built with Sony's SDK. Three of them were also run
through Ps3GhidraScripts, side by side:
[docs/VERIFICATION_v0.6.2.md](docs/VERIFICATION_v0.6.2.md).

Two checks were done outside the test runs: XER read back on a PS3 (it keeps only its
defined bits, so no address can pass through it), and the scripts' yes/no question
clicked in a real Ghidra window, in each of the four combinations of order and answer. Both are at the end of
[docs/REVIEW_FINDINGS.md](docs/REVIEW_FINDINGS.md).

### Fixed

The six points of issue #3:

- **1. Syscall names.** The wrong names were fixed in v0.6.1. The table now has 112
  numbers, 55 more than before, and psdevwiki and RPCS3 both name the 112 as the
  same calls. 99 are spelled the same in both. The other 13 differ by one leading
  underscore or a version number.
- **2. Syscalls are found in real code.** CellScope only recognized `li r11,N` / `sc` /
  `blr` written back to back, and it found none in the 24 programs. It now finds
  1,442 sites in them and numbers 1,440, from the value `r11` holds there. Where paths
  meet before the `sc`, the number is kept only when the paths it finds load the same
  one. A site whose number can't be worked out is listed as `syscall_unknown`. On the
  retail game that is 453 sites, 451 numbered, and Ps3GhidraScripts gives the same 451
  numbers. The v0.6.1 changelog said the numbers CellScope read were right. In these
  programs it read none, so that said nothing.
- **3. Exports with only variables are kept.** An export entry with no functions was
  dropped with its variables. The NID and address tables of an entry are now checked
  word by word. A table that crosses a gap in memory or runs past the file's
  bytes is rejected with a warning. Before, part of it was read and nothing was said.
- **4. Only documented library entry sizes are read:** 0x1C for exports and 0x2C for
  imports, the two layouts psdevwiki gives. Another size is listed in the warnings
  and not skipped silently, and so are entries that run past the end of the table and
  bytes passed over between entries, zero padding aside. The search stops after 8,192
  steps and then reports the part it did not read.
- **5. Wrong statements about Ps3GhidraScripts are gone.** The README and this changelog
  no longer say CellScope replaces it. 20 statements from earlier versions and 27
  from this one were checked against its source, a run of its scripts, and its history. The
  wrong and unproven ones are removed. The individual rows are in
  [docs/PS3GHIDRASCRIPTS_CLAIMS.md](docs/PS3GHIDRASCRIPTS_CLAIMS.md).
- **6. The README states the NID coverage.** On the retail game, Ps3GhidraScripts'
  database names 203 of 203 imports and CellScope's names 57. The gap itself is still
  open.

Names:

- **An import only takes its name from a symbol when the name hashes to the NID.** A
  stub's symbol is the stub's own name, which PSL1GHT makes up (`ioPadGetData_stub`
  for `cellPadGetData`). v0.6.1 gave 100 wrong names that way in one PSL1GHT program.
- **Import names no longer help decide which NID hash is in use.** An import name must
  pass the PS3's hash. Another hash is used only when the module's exports show it.
- **A module's own exports are named** (`module_start`, `module_stop`, `module_info`
  and three more). Their NIDs are fixed values and not hashes. The names are RPCS3's.
- **Thread-local (TLS) entries are named from thread-local symbols**, when the name
  hashes to the NID.
- **The order of the files in a NID corpus no longer changes the result.** An export is
  better evidence than an import with the same name, and is now kept when the import is
  read first. Folders are read in name order.

Programs that were analyzed or imported wrong:

- **`_start` is found in Rust programs built with rust-ps3.** Their linker step writes
  the entry point's descriptor in the 32 bit form and the others in the 64 bit form, and
  CellScope rejected that one. In the Rust release programs tested, the 198 syscall
  sites in `_start` now belong to it, with the same numbers as before.
- **PSL1GHT programs get the right `r2`.** `r2` points 0x8000 past the start of the TOC,
  and in a small program that is past the end of the mapped data. CellScope rejected
  the function descriptors for that and took a code address for `r2`: 0x103F4 on the
  PSL1GHT test program, where 0x4AA00 is right. Ps3GhidraScripts sets the same value.
  The right `r2` is now found with or without a section table. In the 7 PSL1GHT
  programs tested, the functions that have a descriptor are now found, with their TOC
  references, strings and switch tables. Rust debug builds had an `r2` that was 8 too
  high from the same fault.
- **`ghidra-import` of a PRX built with Sony's SDK works without errors.** Such a PRX
  stores its symbols' values as offsets into their sections, and CellScope and Ghidra's
  ELF loader both took them for addresses. CellScope made functions where there are
  none, and Ghidra laid variables over the code. CellScope now reads the offsets, and
  the copy it loads into Ghidra has addresses in their place. So has the copy that
  `analyze --write-relocated` and `relocs --out` write. On the one such PRX tested,
  `ghidra-import` gave 29 errors, 1 of 4 switch tables and 27,008 instructions in
  v0.6.1. It gives no errors, 4 of 4 and 65,260 now.
- **`ghidra-import` of a PSL1GHT program that still has its symbols works without
  errors.** In these programs a function's symbol points at its descriptor, a small
  record that says where the code is. CellScope read the descriptor as code too and made
  a second function there. Ghidra refused most of them: 424 errors in PSL1GHT's
  `threadtest` sample. Now only the real function is made.
- **A function ends at a call that never returns, also in Rust programs.** When the last
  thing a function did was call a panic, CellScope read on into the next function. It
  now stops at the start of a function it knows from a call, a descriptor or a symbol.
  In the 4 Rust programs with symbols that were tested, 11 to 180 functions ran into
  the next one, and now none do. `ghidra-import` gave 12 to 181 errors on them and now
  gives none. References that were counted for both functions are counted once, so there
  are fewer: 749 and not 987 in the smallest program, with none missing.
- **References no longer get lost behind float, vector and cache instructions.** `lfs f9`
  loads a float register, but CellScope took it for a write of `r9`. It lost the address
  in `r9`, or put the bits of the float there. Float math, vector math, some stores and
  cache hints did the same. On the retail game that hid data and string references
  and 7 of 211 switch tables. 37 references were wrong, and 17
  functions had the wrong `r2`. Signatures and the hook site check made the same mistake.
- **A reference in the body of a loop no longer uses what a register held before the
  loop's test.** Compilers put the test behind the body and jump to it first. CellScope
  read from top to bottom and did not see that the test had changed the register. 19
  references of the retail game and 3 of the SDK-built PRX pointed at the wrong address.
  38 more on the retail game and 8 on the PRX are no longer given, because they can't be
  worked out for certain that way. From v0.6.1 to v0.6.2 the retail game goes from 255,600
  references to 270,159 and the PRX goes from 19,192 to 20,026. The PRX had 19,182
  just before the register fixes.
- **`struct` follows the paths of a function.** It read a function from top to bottom as one
  path. A register that got another value on one path kept it after the paths met, what
  came after a return in the middle was lost, and a load that also moves its base
  (`lwzu r0, 4(r3)` adds 4 to `r3`) gave the fields after it the wrong offset. On the
  retail game CellScope recorded 26,826 field accesses in v0.6.1, 26,832 before the base fix, 29,807 after
  it and 53,348 after the path changes.
- **The entry point of a PSL1GHT program is the address of its code.** It was given as the
  address of its descriptor, 0x10000000. It is 0x103F4 in the 14 tested. A descriptor
  outside the table that names the `r2` of the table is read too.
- **An address in code is not taken for `r2`**, whichever part of the file it comes from:
  the descriptors, the entry point, the module information or the `.toc` section.
- **Without a section table, one odd entry no longer ends the descriptor table.** The entry
  point's 32 bit descriptor, a bad one or padding can be at any position, and the
  descriptors around it are still found. No program tested has one in the middle.
- **`bl .+4` followed by `mflr` is not a call.** It is how code reads its own address.
  CellScope made a function at the `mflr` and cut the one around it in two. A function
  right behind its caller, which keeps `lr` in a register while it calls something, is
  still a function. No program tested has either.
- **A `bc` that always branches is a jump.** The word behind it counted as code that runs,
  so an `sc` word in data there became a syscall site. No program tested has one.
- **Text that runs into the end of a segment is not a string.** 62 references in the 14
  PSL1GHT programs were marked as strings and are plain data.
- **The scripts can put an SDK-built PRX right that you load into Ghidra by hand.**
  Ghidra's loader puts its symbols at the wrong addresses. `PS3_Analyze.py` and
  `PS3_ImportSymbols.py` now move them first, also when auto-analysis ran before. They
  move imported labels and functions. Data that matches what the loader made is cleared
  only when you ask for it. With that cleanup, `PS3_Analyze.py` and auto-analysis, in
  either order, leave the PRX tested with the functions and the code `ghidra-import`
  gives it: no errors, 841 functions, 4 of 4 switch tables and 65,260 instructions. The
  script and then auto-analysis gave 29 errors, 1 and 27,008 in v0.6.1. Without the
  cleanup they give 24 errors, 1 and 27,005. With auto-analysis first and
  `PS3_Analyze.py` second, still without the cleanup, it is 24 errors, 1 and 27,008.
  `ghidra-import` needs no cleanup. For
  `PS3_ImportSymbols.py`, write the symbol file again with this version.
- **`PS3_ImportSymbols.py` reads the code under the data it clears.** After auto-analysis it
  left 38,629 instructions on that PRX until auto-analysis ran again. Now it ends at
  65,004 by itself, in either order. The other 256 are code that only 4 switch tables lead
  to, and this script brings no switch tables.
- **Functions that auto-analysis cut into pieces are put together again, when you ask for
  it.** Ghidra makes a function at each global label inside a function written in assembly,
  4 in the SDK-built PRX. Where a function begins with a branch to its next instruction, it
  makes a thunk of the first and a function of the rest, 11 times in each of 4 Rust
  programs. When auto-analysis ran before `PS3_Analyze.py`, each cut function gave an error.
  Both scripts now list the pieces and leave them, because one you made with F there is the
  same. `--clean-conflicting-data`, or "Yes" in the Ghidra window, removes the ones that
  carry no change of yours, and the function gets its whole body. One with a bookmark or a
  reference of yours stays, too.
- **A function at address 0 keeps the name of its symbol.** The code of a PRX starts there,
  and the symbol was taken for an undefined one. That is one more named function in the
  SDK-built PRX, and nothing else in the 24 programs.

Corrected while this release was in review:

- **The first three outside reviews** gave 44 findings: 29 confirmed and fixed, 15
  rejected with the evidence. They found ways a syscall could get a stale number (a
  branch back to an `sc`, instructions that write `r11` through another field, calls
  that depend on a condition), tables that were only partly checked, and statements that
  went further than the evidence. Two counts in earlier drafts were wrong. The issue #3
  fixes came with 23 new tests, not 22, and 18 of them fail on v0.6.1. Of the 12 syscall
  discovery tests 10 fail there, not 11. Ps3GhidraScripts' pull request 38 did land, so
  33 of its 38 landed and 5 did not.
- **A second review** gave 18 more. 18 were confirmed and 17 are fixed. The last one is
  the limit on what others can check, below. What changed:
  - A function reports the same syscall number as the site inside it.
  - 14 load and store forms that also move their base register were not recognized, so a
    stale number could stay in `r11`.
  - An `sc` word in data that a branch jumps over is not a syscall site.
  - `allpaths.py`, the second check of syscall numbers, fails a path it can't read and
    gives no verdict for an address that holds no `sc`. The docs now say what it can't
    show: it looks for paths the same way CellScope does, so both could miss the same
    one.
  - `compare_imports.py` matches entries by address and not only by NID, hashes the
    names, and fails when an entry is missing, extra or doubled. It knows the 9 fixed
    NIDs.
  - The check against RPCS3's names accepts only one leading underscore more or less, or
    a version number at the end. Before, digits at the end were enough to pass.
- **A third review** gave 17 more. Two of its blocking findings were faults that the
  fixes above had made. 15 are fixed, this text among them. One is the text of the pull
  request, and one is the limit on what others can check, below. The bugs that programs
  can run into are listed above. The rest:
  - One table says which registers an instruction writes, and the parts that track
    registers use it. Before, `lmw` and `lswi` could leave a stale number in `r11`, and
    `lfsu` could leave a switch with too few cases. The table was checked on 32,502
    instruction words: 24,390 with Capstone 6 and the register corrections in
    `tests/capstone_writes.py`, 7,896 the same way once the reserved
    bits are cleared, which the PPU ignores, and 216 with the manuals. Ghidra 12.2's
    p-code was compared too, and each difference has its reason in
    `tools/verification/check_sleigh.py`. The 24 programs tested kept their syscall
    numbers and switch tables.
  - Indexed stores (`stfsx`, `stwx`) give a reference when the address is known: 6 more
    on the retail game and 3 in each of the 14 PSL1GHT programs.
  - A word that another function only reads is not taken for code. No `sc` site in the
    24 programs changed.
  - `tools/verification/check_references.py` decodes and propagates
    independently, using CellScope's function boundaries and TOCs. Its subprocess
    also supplies switch targets and the program image, including PRX relocation.
    In the 24 programs it agrees on 163,562 of 163,872 references and finds none that
    is different. 253 have more than one known address, and CellScope gives one of them.
    For 57 another path loads or works out the address while the program runs. I traced
    those by hand, and 59 of the 393 switch tables, which it can't follow by itself.
  - The scripts that repair an SDK-built PRX could delete data of a type whose name
    starts with `undefined`, and error marks far from what they moved. They now record
    the addresses they free and stay within them.
- **A fourth review** gave 15 more, 4 of them blocking. 12 are fixed. One is the text of
  the pull request, one is the limit on what others can check, below, and one names no
  fault.
  - After an `sc`, CellScope still held what the registers had before, so a switch on the
    result of a syscall could get the bound of an older value. It now forgets `r0` and `r3`
    to `r12` there. Sites, numbers and switch tables of the 24 programs are the same. 107
    calls show fewer known arguments, 35 of them in the retail game, because those values
    were set before a syscall.
  - A `bc` that always branches counted as conditional, so an `sc` word in data behind it
    became a site. No program tested has one.
  - A function right behind its caller that keeps `lr` in a register and calls something was
    not found, or code that reads its own address was cut in two. What goes back into `lr`
    after the call now decides. No program tested has either.
  - The PRX repair deleted data that you could have made yourself. See "Changed".
  - `struct` and the call arguments kept `r3` and others over a call that depends on a
    condition (`bnel`). 2 calls in the 24 programs show fewer float arguments.
  - A load or store with base 0 (`lwz r3, 8(r0)`) used the value in `r0` and not the
    number 0. No program tested has one where that matters.
  - `check_references.py` mixed values of different paths, took an unknown value for a
    second address, and passed a switch table that was cut short.
  - The test of the write table excused words it had never compared. Checking those
    showed two faults: `sc`, `stwcx.` and `stdcx.` without their fixed 1 bit counted as
    instructions, and `lwzu r5, 4(r0)` left an old value in `r0`.
- **A fifth review** gave 11 more, and they are fixed. They changed no result in the 24
  programs.
  - A function that reads or writes thread-local data no longer takes a syscall's name.
    The old rule took such a store for `errno`, and nothing in the code proves that.
  - A callee that copies its return address with `addi r0, r30, 0` or another form that
    changes nothing, or through the stack, was taken for code reading its own address.
  - `struct` and the call arguments kept `r3` and others over a `bcl` that always
    branches to another function.
  - `check_references.py` held registers over a syscall, could take the wrong load slot
    for an unknown pointer, and missed a way into a switch that skips its limit.
    `check_sleigh.py` passed when Ghidra could read fewer of the words.
- **A sixth review** gave 10 more, 3 of them blocking, and they are fixed. They changed no
  result in the 24 programs.
  - A callee that copies its return address in a way CellScope did not know was taken for
    code reading its own address, and a store over part of a saved address was missed.
    The address is now followed through the general registers, `ctr`, the condition
    fields, VRSAVE, `lr`, the float registers and the stack, byte by byte. The 44 kinds of
    PPU instruction that write memory are known with their sizes, and a call keeps only
    what the ABI says it keeps. Ghidra's p-code for the 4,567,662 words that write `r0`
    gives the same list of one-word copies. No program tested reaches this part of the
    check.
  - A syscall wrapper that replaces `r1` no longer takes the syscall's name.
  - `check_references.py` reads the index and the table of a switch in either order and
    wants no way into an unguarded dispatch behind its scaling. Two tests of the fifth
    review could pass for the wrong reason, and one could no longer show a site's number.
- **A seventh review** gave 4 more that hold, and they are fixed. They changed no result in
  the 24 programs. 2 were rejected with the evidence.
  - A callee that copies its return address through a vector register was taken for code
    reading its own address. The address is now followed bit by bit, through vector
    registers as well, whole or in pieces. The VMX instructions were held to what QEMU
    gives on real values, and to Ghidra's p-code where that says what one does. On a
    PS3 `lvebx`, `lvehx` and `lvewx` load the whole 16 bytes, so they count as copies too.
  - A call loses a copy in `r2`, whether it leaves the module or not.
  - The cleanup of `PS3_Analyze.py` and `PS3_ImportSymbols.py` deleted a function inside
    another one that had a bookmark of yours, or a reference of yours to or from it. Both
    keep it now. CellScope's own references don't count as yours.
- The rows of the reviews, with the evidence, are in
  [docs/REVIEW_FINDINGS.md](docs/REVIEW_FINDINGS.md).

### Added

- **The 112 syscall names are tested against RPCS3.** `tools/check_syscalls.py
  --write-snapshot` saves RPCS3's name for each number in the table (from `lv2.cpp` at
  `33afa21`) to `tests/data/rpcs3_syscalls.tsv`, and the tests hold the 112 entries to
  it.
- **`tools/verification/`**: the scripts used for the comparison, so anyone can repeat it
  on their own files.
- **Two open source programs in `tests/corpus/`**, one Rust and one PSL1GHT, with their
  sources, checksums and license notices. The tests read them.
- **The tests need Capstone 6** (`pip install capstone==6.0.0a11`), for `allpaths.py`
  and `check_references.py`. The latter launches CellScope. Without Capstone those tests fail, so a run can't pass
  with the check left out. CellScope itself still needs nothing but Python.
  `.github/workflows/tests.yml` runs both test runners on Linux and Windows.

### Changed

- **PRX repair preserves conflicting data by default** and lists each retained
  address and length. For destructive cleanup on the first repair, pass
  `--clean-conflicting-data` to `ghidra-import`, `PS3_Analyze.py`, or
  `PS3_ImportSymbols.py` (after the symbol file). Matching undefined data can
  be user-created. A corrected import normally has nothing to clean. In the Ghidra
  window, where a script can't be given an option, the two scripts ask instead, and
  "No" keeps the data. Their last line says how many pieces were kept.
- **`ghidra-import` takes its options only in full**, so `--clean` or `--over` is an error.
- **`ghidra-import` now exits with code 1 when a part of the import fails.** The last
  lines list each part that failed, and the project is still saved. Before, it exited
  with 0. Use `--allow-errors` to get 0 as before.
- **`ghidra-import` exits with code 2 when the import was not done**, for example without
  Ghidra or with an encrypted file. Those were 1 and 3. `--allow-errors` does not change
  this one.
- **An error of the operating system gives exit code 2**, in `ghidra-import` and the other
  commands: a full disk, for example, or a pipe that closes early. Some left as a
  traceback with exit code 1.
- **A 0x28 export is now reported in the warnings and not read.** v0.6.1 read it.
  psdevwiki only mentions that size, with a question mark and no layout, and RPCS3 has no
  layout for it either. No program tested has one.
- **A function is named after its syscall only when it makes that one call on the paths
  through it and returns its result.** Before the call it may move an argument, widen it
  or set it to a constant. After it, it may widen the result. A thread-local
  access rules out naming because its purpose is unknown. The name
  does not promise that the arguments are passed through: one of the 5 below always
  sends a size of 4. The first draft of this release named 24 functions on the retail
  game, and most of those did more than the call, like a wait loop called
  `sys_timer_usleep`. 5 are named now. No site lost its number or its comment.
- **Syscall sites in Ghidra get a comment** at the `sc` saying which call it makes.
- **For scripts that use the Python API.** `find_syscall_stubs` is replaced by
  `find_syscalls` (with a code analyzer) and `find_syscalls_in_space` (without one). The
  old name still works and warns. `SyscallStub.addr` is now the `sc` instruction, not the
  `li` before it, `SyscallStub.function` is the function that holds it, and `number` is
  None when `r11` is not a known constant there. The JSON export gains a `function` field,
  and its `number` can be null. With `analyze_code=False` syscalls are still reported, by
  the straight-line rule only.

### What the test numbers rest on

Two facts about the testing that no code can change:

- **The retail game and the SDK-built PRX can't be shared**, so others can't check the
  numbers that come from them. The packet in
  [docs/REVIEW_PACKET_issue3.md](docs/REVIEW_PACKET_issue3.md), section 8, lists what
  rests on them and what anyone can rerun.
- **No real program at hand has an unusual library entry**: an export with only
  variables, a TLS entry, or a size other than 0x1C (exports) or 0x2C (imports). That
  goes for the 24 programs tested and the 33 ELFs in RPCS3's `ps3autotests`. Those entries
  are tested on tables built by hand from psdevwiki's layout.

## v0.6.1 (2026-12-12): correct syscall names

### Fixed

- **The built-in syscall names were wrong for 13 numbers.** Since v0.5.0 the
  table named syscall 90 `sys_timer_usleep`, but 90 is `sys_semaphore_create`
  and usleep is 141. 12 more numbers had the wrong call, for example 182, 193,
  484 and 834. The syscall numbers CellScope reads from a program were always
  right: only the names it put on them were wrong. Every entry is now checked
  against two independent references, psdevwiki's syscall list for the names
  and RPCS3's syscall table for the numbers, and the few they disagree on are
  left out (shown by number instead). The table grew from 49 to 57 entries.
  `tools/check_syscalls.py` repeats the RPCS3 check against any copy of
  RPCS3's `lv2.cpp`.

## v0.6.0 (2026-11-22): readable Ghidra output for PS3 code

v0.6 is about what you see in Ghidra after the import. One command now makes the
whole project. Imports decompile with real prototypes, switch statements come out
whole, calls through function pointers reach their targets, and big programs with
more than one TOC get the right `r2` in every function. On a retail game, CellScope
went from finding 0 switch tables to 204, every one with an exact case count.

### New

- **`cellscope ghidra-import`.** One command goes from a decrypted ELF or PRX to a
  saved Ghidra project. It relocates a PRX and imports the relocated copy, loads the
  program as `PowerPC:BE:64:64-32addr`, sets `r2`, applies the analysis, runs Ghidra's
  auto-analysis, applies the switch tables again afterward, and saves. It needs
  PyGhidra. Options: `--ghidra`, `--project`, `--project-name`, `--overwrite`,
  `--no-analysis`, `--no-sweep`, `--nids` and `--ext`. It refuses SPU programs and
  points you to GhidraSPU instead.
- **Real signatures on imports.** 636 prototypes from PSL1GHT's headers, across 23
  libraries, are keyed by NID. PSL1GHT uses its own names, but the NIDs are the
  retail ones, so they match. A typed import decompiles with its real arguments.
  Struct arguments come through as `void *` for now. Add your own prototypes with
  `CELLSCOPE_PROTOTYPE_PATH`. PSL1GHT's MIT license notice ships in the data file.
- **Switch tables.** Absolute and relative tables are recovered, including the
  shape a retail compiler emits: the table address comes from the TOC, each entry
  goes through `extsw`, and the table sits in the code right after the `bctr`. The
  case count comes from the range check in front of the table. `bgt` or `ble` means
  N + 1 entries, `bge` or `blt` means N, and a conditional return such as `bgtlr`
  counts too. The count is followed through masked copies of the index, across
  calls for registers a call preserves, and through checks that jump to the table
  code, including state machines that jump back in with a constant. Only unsigned
  compares count. When nothing proves a count, the table is read up to its first
  entry that is not code. In Ghidra every case gets a computed jump reference, the
  decompiler gets a jump table override, and the cases are pulled into the
  function body.
- **Calls through function pointers.** A `bctrl` through an 8 byte `{code, toc}`
  descriptor now resolves when the pointer is a constant: a TOC slot, a static
  table, an import stub or a vtable. Ghidra gets a primary call override, and a tail
  call through `bctr` gets a computed call reference. The called function gets the
  `r2` loaded from the descriptor.
- **More than one TOC.** A large PS3 program can have two TOCs, or more. Each
  function now gets its `r2` from its own descriptor, else from its callers, else
  the main TOC. Linker stubs that move `r2` between TOCs are followed, and code that
  only becomes reachable with the right `r2` is analyzed too. The report lists
  every TOC group, and callers that pass different values are named in a warning.
  Ghidra gets the right `r2` over each function's body and a `TOC_BASE_xxxxxxxx`
  label for every extra TOC. `PS3_ImportSymbols.py` reads the same ranges from the
  symbol file.
- **JSON output.** Each function now has `toc` and `toc_from` (`descriptor`,
  `caller` or `default`), and `toc.groups` lists every TOC with its descriptor and
  function counts. The stats include switch and pointer call counts.
- **`cellscope --version`.**

### Fixed

- **`ghidra-import` used a language that made Ghidra about 500 times slower.**
  `PowerPC:BE:64:default` has 64-bit addresses. On a retail game Ghidra imported it
  in about 105 seconds and disassembled about 75 instructions a second, so an import
  ran all night. `PowerPC:BE:64:64-32addr` matches the PS3 (64-bit registers,
  32-bit addresses): the import takes 2 seconds, the whole game disassembles in
  about 30, pointers are 4 bytes, and every AltiVec and float instruction checked
  decodes. `PS3_Analyze.py` now warns when a program uses a 64-bit-address language.
  A full `ghidra-import` of a retail game now takes about 2 minutes: import 6
  seconds, disassembly 26, applying the analysis under 10, Ghidra's auto-analysis
  about 60.
- **A conditional return ended the function.** After `bgtlr` or `beqlr` the walk
  stopped, even though the code after it still runs. On a retail game 261
  functions were cut short this way.
- **A function could run into the next one.** When the last thing a function did
  was call something that never returns, such as an assert, the walk carried on
  into its neighbor. A function now ends where the next one with its own
  descriptor starts, and a `b` to such a function is a tail call. On a retail game
  48 functions had run into a neighbor, and now none do. That also stops switches
  and pointer calls from being counted twice.
- **`extsw` was not decoded,** so the retail switch shape was never recognized, and
  its registers were read the wrong way around.
- **Update form loads and stores** (`lwzu`, `stwu` and others) now move their base
  register, so later references through it are no longer 4 bytes off.
- `addc`, `adde`, `addze` and `addme` are no longer decoded as `add`.
- **Annotations could land 0x10000 too low in Ghidra.** Retail games carry empty
  program segments at address 0. Ghidra then reports image base 0 while the code
  still loads at 0x10000, and `PS3_Analyze.py` (since v0.5.0) and `ghidra-import`
  took that image base as the shift, moving every function and label down. The
  shift is now proven from the bytes: CellScope compares what it has at a few
  addresses with what Ghidra has, and stops with an error before applying anything
  if no shift fits.
- The Ghidra smoke test crashed at the very end, after every check had run,
  because one loop reused the name holding the command line options.
  The smoke test now also checks a file with empty segments, and two tests check
  the smoke script itself for names it uses but never defines.

### Changed

- TOC confidence no longer counts a second TOC group as disagreement.
- The report's switch line says how many tables have an exact count.
- The v0.5 test binaries still analyze exactly as before: the same functions,
  references and symbols.

### Tested

- 203 tests, none of which need Ghidra. Every fix above has a test that fails
  without it.
- Ghidra 12.2 smoke test: PASS, including the two TOC, v0.6 and ghidra-import checks.
- A full `cellscope ghidra-import` of a retail game, checked in Ghidra: 18,349
  functions, 204 of 204 switch tables applied, both TOC groups labeled and
  referenced, `r2` assumed in every function, and `cellFsOpen` decompiling with its
  real prototype.

### Known limits

- There is still no SELF decryption. Bring a decrypted PPU ELF from software you
  own.
- Struct arguments in the import prototypes are `void *` for now.
- Exact switch counts rely on things compilers do: a value checked with `cmplwi`
  and used as an index has a zero upper half, and a jump table is never indexed
  with a value nothing has checked.
- Floating point and AltiVec instructions can make the analysis lose track of a
  general register with the same number. This is fixed for v0.7.

## v0.5.1 (2026-11-22): release check fix

A bug fix for `tools/release_check.py`, the check that runs before every
release and that the pull request template asks contributors to run. Nothing
in the analysis changed, and the same 125 tests pass.

### Fixed

- **The release check failed whenever pytest was installed.** It printed
  `RELEASE CHECK: FAIL` with 0 problems listed, even with every test passing.
  `run_tests.py` hands off to pytest when it is installed, and pytest ends with
  a line like `125 passed in 8.4s`. The check looked for the text `0 failed`,
  which only the built-in runner prints. Anyone who installed the dev extras
  (`pip install -e .[dev]`, as `CONTRIBUTING.md` says) ran into it.
- The check now goes by the test run's exit code, which both runners set.

## v0.5.0 (2026-11-16): first public release

CellScope is a PS3 reverse-engineering toolkit for Ghidra. Its analysis is plain,
tested Python that never imports Ghidra, and a thin adapter pushes the results
into it. Unlike the Java `Ps3GhidraScripts` extension, it handles PRX
relocations.

**Tested on Ghidra 12.2** with PyGhidra 3.2.0 and JPype 1.7.1, on Windows 11
(Java 27, Python 3.14) and on Linux (Java 25 with Python 3.10, and Java 27 with
Python 3.14). All three Ghidra scripts, and the example extension, pass an
automatic check inside a real Ghidra against both an executable and a
relocatable PRX (`tools/ghidra_smoke.py`, 28 of 28 checks). The analysis core
has 125 tests that need no Ghidra at all.

### What it does

- **Containers:** ELF32/64, PPU and SPU, and EXEC, PRX, and SPRX. It recognizes
  a still-encrypted SELF and says so plainly, and it finds and extracts embedded
  SPU images.
- **Relocations:** applies SCE `PT_SCE_PPURELA` and standard `RELA`, so a PRX's
  descriptors and import tables resolve. It can also write the relocated image
  for loading into Ghidra.
- **PS3 metadata:** `sceModuleInfo`, the import and export tables, `.opd`, and
  the TOC (`r2`) base with a confidence score. It refuses to set `r2` below 50%.
- **NIDs from the binary itself:** symbol-table join, cross-module join,
  own-strings brute force, and hash-variant discovery.
- **Code analysis:** a PPC64 decoder, function discovery, and a TOC-aware
  cross-reference engine that recovers the references Ghidra loses without `r2`.
- **Tools:** masked signatures, cross-version function matching, struct recovery
  from seeded functions, table scanning, and hook-site safety assessment.
- **Extensions:** engine-specific analyses plug in without forking CellScope,
  from a single file or a package, on the command line, from Python, and inside
  Ghidra through `CELLSCOPE_EXTENSIONS`. A broken extension is reported as a
  warning and never stops the rest of the analysis. `docs/EXTENSIONS.md` is the
  guide, and `examples/string_registrars.py` is a complete, tested example.

### Measured, not assumed

I confirmed three behaviors against real retail binaries and hardware, and the
toolkit now encodes them:

- The NID hash is truncated **little-endian**. 16 of a retail binary's 18 imports
  resolve that way, and none resolve the other way.
- Padding inside an `r-x` segment but outside the `SHF_EXECINSTR` sections is
  **not** executable on the console, whatever the program headers say. The cave
  finder refuses it.
- At the process entry point, `r12` and `ctr` are **not** free. A stub ending in
  `mtctr`/`bctr` failed, while the same stub ending in a relative `b` ran.

### Fixed during release testing

- `PS3_Analyze.py` and `PS3_MakeSig.py` reported "no currentProgram" under
  PyGhidra. PyGhidra builds a script's globals on demand, and the lookup used
  `dict.get()`, which skips that step. This is fixed, with a regression test that
  needs no Ghidra.
- `PS3_Analyze.py` no longer stops on a dialog when it runs headless.
- The PyGhidra scripts now declare `@runtime PyGhidra`, so Ghidra never hands
  them to the legacy Jython runtime.
- On Windows, `PS3_Analyze.py` failed with "not an ELF". Ghidra reports the
  imported file's path as `/C:/...`, which Python cannot open. The script now
  reads the copy of the original file that Ghidra keeps inside the program, so it
  no longer depends on where the file lives.
- A file that does not exist now gets a one-line error instead of a traceback.
- Output redirected to a file on Windows could crash on a symbol name with an
  unusual character. It now prints an escape code instead.
- A normal `pip install` left out the bundled NID table, so imports went
  unnamed. Every data file now ships, and the release check makes sure of it.
- Python 3.14 is supported. Ghidra's own installer only has JPype for Python 3.13
  and older, so the guide installs JPype 1.7.1 from PyPI instead.

### Documentation

- A step-by-step guide to installing and checking CellScope in Ghidra, a guide to
  writing extensions, and a command-line reference built from the tool
  itself.
- A code of conduct, a security policy, and issue and pull request templates.

### Known limits

- There is no SELF decryption. Bring a decrypted PPU ELF from software you own.
- Only a small seed of well-known NID names ships. Harvest the rest from your own
  modules.
- Recovered structs are observation: a field exists because code touched it.
- Float values held only in floating-point registers are under-reported.

### Next

See [ROADMAP.md](ROADMAP.md) for what comes next: a one-command Ghidra import,
real signatures on OS imports, switch-table recovery, and resolving calls through
function pointers.
