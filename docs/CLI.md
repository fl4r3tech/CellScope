# Command-line reference

This page lists every `cellscope` command and every option it accepts. It is
generated from the command-line parser itself by `tools/gen_cli_docs.py`, so it
always matches the tool. For worked examples, see the README.

Run any command with `--help` to see the same text in your terminal.

## Commands

| command | what it does |
|---|---|
| [`analyze`](#analyze) | full analysis of a decrypted ELF |
| [`sig`](#sig) | generate masked signatures |
| [`diff`](#diff) | match functions between two builds |
| [`strings`](#strings) | dump strings with addresses |
| [`xref`](#xref) | find what references a string or address |
| [`nids`](#nids) | harvest / inspect / verify / brute-force NIDs |
| [`relocs`](#relocs) | inspect and apply relocations (PRX/SPRX) |
| [`symbols`](#symbols) | dump any retained ELF symbols |
| [`struct`](#struct) | recover a struct layout from seeds |
| [`ghidra-import`](#ghidra-import) | make a Ghidra project from a decrypted ELF or PRX in one step (needs PyGhidra) |
| [`spu`](#spu) | find/extract embedded SPU images |

## analyze

Full analysis of a decrypted ELF.

```text
usage: cellscope analyze [-h] [--json JSON] [--symbols SYMBOLS] [--markdown MARKDOWN]
                         [--include-strings] [--no-code] [--no-sweep]
                         [--max-functions MAX_FUNCTIONS] [--nids NIDS] [--no-reloc]
                         [--no-harvest] [--nid-corpus NID_CORPUS]
                         [--write-relocated OUT.elf] [--write-nids OUT.json]
                         [--ext SPEC]
                         file

positional arguments:
  file                  the decrypted ELF, PRX, or SPRX to analyze

options:
  -h, --help            show this help message and exit
  --json JSON           write the full map as JSON
  --symbols SYMBOLS     write a symbol list for PS3_ImportSymbols.py
  --markdown MARKDOWN   write a human-readable report
  --include-strings     include every string in the --json output (large)
  --no-code             metadata only, skip code analysis
  --no-sweep            skip the linear function sweep
  --max-functions MAX_FUNCTIONS
                        stop after discovering this many functions (default 0, no
                        limit)
  --nids NIDS           extra NID database directory
  --no-reloc            do not apply relocations
  --no-harvest          do not harvest NIDs from the target
  --nid-corpus NID_CORPUS
                        directory of other modules to cross-join NIDs with
  --write-relocated OUT.elf
                        save the relocated image (load THIS in Ghidra for a PRX)
  --write-nids OUT.json
                        save harvested NID pairs
  --ext SPEC            run an extension, given as FILE.py:OBJECT or MODULE:OBJECT;
                        repeat to run several (see docs/EXTENSIONS.md)
```

## sig

Generate masked signatures.

```text
usage: cellscope sig [-h] [--from-symbols FROM_SYMBOLS] [--header HEADER]
                     [--json JSON] [--max-insns MAX_INSNS]
                     file [address ...]

positional arguments:
  file                  the decrypted ELF, PRX, or SPRX the functions live in
  address               ADDR or NAME=ADDR

options:
  -h, --help            show this help message and exit
  --from-symbols FROM_SYMBOLS
                        read `ADDR NAME` lines from a file
  --header HEADER       write a C header
  --json JSON           write JSON
  --max-insns MAX_INSNS
                        longest signature to try, in instructions (default 40)
```

## diff

Match functions between two builds.

```text
usage: cellscope diff [-h] [--symbols SYMBOLS] [--out OUT]
                      [--port-symbols PORT_SYMBOLS] [--no-sweep]
                      old new

positional arguments:
  old                   the older build, whose names you already have
  new                   the newer build to match against

options:
  -h, --help            show this help message and exit
  --symbols SYMBOLS     names you already have for the OLD build
  --out OUT             write the diff as JSON
  --port-symbols PORT_SYMBOLS
                        write ported names for the NEW build
  --no-sweep            skip the linear function sweep (faster, finds fewer functions)
```

## strings

Dump strings with addresses.

```text
usage: cellscope strings [-h] [--grep GREP] [--min-len MIN_LEN] file

positional arguments:
  file               the ELF, PRX, or SPRX to read strings from

options:
  -h, --help         show this help message and exit
  --grep GREP        only show strings containing this text (not case-sensitive)
  --min-len MIN_LEN  shortest string to report, in characters (default 4)
```

## xref

Find what references a string or address.

```text
usage: cellscope xref [-h] [--string STRING] [--exact] [--address ADDRESS] file

positional arguments:
  file               the decrypted ELF, PRX, or SPRX to search

options:
  -h, --help         show this help message and exit
  --string STRING    find the functions that use a string containing this text
  --exact            with --string, match the whole string instead of part of it
  --address ADDRESS  find what references this address (hex, e.g. 0x10174)
```

## nids

Harvest / inspect / verify / brute-force NIDs.

```text
usage: cellscope nids [-h] [--dir DIR] [--name NAME] [--resolve RESOLVE]
                      [--wordlist WORDLIST] [--harvest FILE] [--harvest-dir DIR]
                      [--no-strings] [--show N] [--out db.json]

options:
  -h, --help           show this help message and exit
  --dir DIR            extra NID database directory
  --name NAME          compute the NID for a name
  --resolve RESOLVE    list unresolved NIDs in this ELF
  --wordlist WORDLIST  candidate names to try
  --harvest FILE       extract NID<->name pairs from one module
  --harvest-dir DIR    harvest a directory of modules and cross-join them
  --no-strings         skip the own-strings brute force (exact sources only)
  --show N             print the first N harvested pairs
  --out db.json        write the harvested database
```

## relocs

Inspect and apply relocations (PRX/SPRX).

```text
usage: cellscope relocs [-h] [--out OUT.elf] [--show N] file

positional arguments:
  file           the PRX or SPRX whose relocations to inspect or apply

options:
  -h, --help     show this help message and exit
  --out OUT.elf  write the relocated image
  --show N       print the first N entries
```

## symbols

Dump any retained ELF symbols.

```text
usage: cellscope symbols [-h] [--functions-only] file

positional arguments:
  file              the ELF, PRX, or SPRX to read symbols from

options:
  -h, --help        show this help message and exit
  --functions-only  list only function symbols, not data
```

## struct

Recover a struct layout from seeds.

```text
usage: cellscope struct [-h] [--depth DEPTH] [--header OUT.h]
                        file NAME=ADDR[:rN] [NAME=ADDR[:rN] ...]

positional arguments:
  file            the decrypted ELF, PRX, or SPRX the seed functions live in
  NAME=ADDR[:rN]  e.g. player_s=0x812340:r3

options:
  -h, --help      show this help message and exit
  --depth DEPTH   how many call levels to follow the pointer into (default 2)
  --header OUT.h  also write the recovered structs as a C header
```

## ghidra-import

Make a Ghidra project from a decrypted ELF or PRX in one step (needs PyGhidra).

```text
usage: cellscope ghidra-import [-h] [--ghidra DIR] [--project DIR]
                               [--project-name NAME] [--overwrite]
                               [--clean-conflicting-data] [--no-analysis]
                               [--allow-errors] [--no-sweep] [--nids NIDS]
                               [--ext SPEC]
                               file

positional arguments:
  file                  the decrypted ELF, PRX, or SPRX to import

options:
  -h, --help            show this help message and exit
  --ghidra DIR          your Ghidra folder (default: the GHIDRA_INSTALL_DIR variable)
  --project DIR         folder for the Ghidra project (default: next to the file)
  --project-name NAME   project name (default: the file name plus _cellscope)
  --overwrite           replace the program if the project already has it
  --clean-conflicting-data
                        delete matching undefined data at misplaced PRX symbols, even
                        if user-created
  --no-analysis         skip Ghidra's own auto-analysis (faster, less complete)
  --allow-errors        exit with code 0 even when parts of the import failed (they
                        are still listed)
  --no-sweep            skip the linear function sweep
  --nids NIDS           extra NID database directory
  --ext SPEC            run an extension, given as FILE.py:OBJECT or MODULE:OBJECT

exit codes:
  0  finished, and every part of the import worked
  1  finished and saved, but some parts failed: the summary at the end lists them
     (0 with --allow-errors)
  2  not done: bad arguments, a missing file, no Ghidra, a file it cannot
     import, or it had to stop before the project was saved
```

## spu

Find/extract embedded SPU images.

```text
usage: cellscope spu [-h] [--extract EXTRACT] file

positional arguments:
  file               the PPU binary to search for embedded SPU images

options:
  -h, --help         show this help message and exit
  --extract EXTRACT  directory to write extracted images to
```
