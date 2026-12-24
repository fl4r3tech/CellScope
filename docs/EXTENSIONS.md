# Writing a CellScope extension

An extension adds your own analysis to CellScope without forking it. You write a
small Python file, point CellScope at it, and your results appear in the report,
in the JSON and Markdown exports, in the symbol export, and inside Ghidra, right
next to everything CellScope found on its own.

I built CellScope to understand the **platform**: containers, PRX metadata, NIDs,
relocations, the TOC, and PPC64 code. Everything that is specific to one game or
one engine belongs in an extension. If you have reversed an engine's script
system, its console variables, its entity layout, or anything else that repeats
across a family of games, an extension is how you share that work with everyone
else.

---

## Why an extension instead of a fork

- **You keep up with CellScope for free.** When CellScope gets a fix or a new
  feature, your extension gets it too. A fork has to merge every change by hand.
- **Your work stays yours.** An extension can live in its own repository, under
  its own license and on its own release schedule.
- **It runs everywhere CellScope runs.** The same file works on the command line,
  from Python, and inside Ghidra.
- **A broken extension cannot break CellScope.** If your extension raises an
  error, CellScope records it as a warning, skips your results, and finishes the
  rest of the analysis.

---

## How it works

CellScope analyzes a binary in stages: it loads the file, applies relocations,
reads the PS3 metadata, finds the TOC, discovers functions, and recovers the
arguments at every call site. **After all of that**, it runs each extension in
order and hands it the finished results.

An extension is any Python object with two things:

- a `name`, which labels its results everywhere they appear
- a `run(pm, options)` method, which receives everything CellScope found and
  returns a result object, or `None` if it has nothing to report

The result object can then offer any of five optional hooks, covered below, and
each hook sends your findings to a different place.

---

## Your first extension in five minutes

These steps use the small test binary from
[TESTING_IN_GHIDRA.md](TESTING_IN_GHIDRA.md), step B1. The example paths match
that guide, so replace them with your own locations.

### Step 1. Create the file

Create a file called `my_first.py` next to your CellScope folder, for example
`C:\src\my_first.py`, and paste this into it:

```python
class BiggestFunctions:
    name = "biggest"

    def run(self, pm, options):
        functions = sorted(pm.analyzer.functions.values(), key=lambda f: f.size, reverse=True)
        return BiggestResult(functions[:5])


class BiggestResult:
    def __init__(self, functions):
        self.functions = functions

    def report_lines(self):
        return [f"0x{f.start:08X}  {f.size:5d} bytes  {f.display_name}" for f in self.functions]
```

That is a complete extension. It lists the five largest functions in the binary.

### Step 2. Run it

```
cellscope analyze C:\src\cs-samples\synthetic.elf --ext C:\src\my_first.py:BiggestFunctions
```

The part after `--ext` is the file, a colon, and the name of the class to use.

- **You should see** a section in the report that looks like this:
  ```
  [biggest]
    0x000103BC    252 bytes  sub_000103BC
    0x000104B8    148 bytes  sub_000104B8
    0x00010DEC    132 bytes  sub_00010DEC
    0x00010E98     80 bytes  sub_00010E98
    0x00010174     68 bytes  sub_00010174
  ```
  The timing table at the end also lists a stage called `ext:biggest`.
- **If you see "could not load extension" or "extension file not found":** check
  the path, and check that there is a colon between the file and the class name.
- **If `cellscope` is not recognized:** run `pip install -e .` inside the CellScope
  folder first, as the README describes.

From here, everything else is a matter of adding hooks to your result.

---

## What your extension receives

`run` gets two arguments. `options` holds the settings CellScope was started
with, and `pm` holds everything it found. These are the parts of `pm` you will
use most:

| attribute | what it holds |
|---|---|
| `pm.elf` | the loaded ELF, after relocation if it was a PRX |
| `pm.elf.address_space` | memory as the program sees it: `read`, `try_read`, `u32`, `cstring`, `is_executable`, `regions` |
| `pm.kind` | the kind of binary, such as an executable or a PRX |
| `pm.toc_base`, `pm.toc_confidence` | the TOC base address and how sure CellScope is about it |
| `pm.opd` | the `.opd` descriptor table, for turning a descriptor into code |
| `pm.libraries` | the import and export tables, with names resolved from NIDs |
| `pm.syscalls` | every `sc` in the analyzed code, with the number in `r11` there |
| `pm.strings` | every string in the image, as `{address: text}` |
| `pm.analyzer.functions` | every function, as `{address: Function}` |
| `pm.call_sites` | the arguments recovered at every call |
| `pm.function_names()` | every name CellScope already assigned, as `{address: name}` |
| `pm.extensions` | the results of extensions that ran before yours |

Each `Function` has `start`, `end`, `size`, `name`, `display_name`, `calls`,
`callers`, `string_refs`, and `insn_count`.

`pm.call_sites` is often the most useful part. `pm.call_sites.sites_for(address)`
lists every call to one function, and each `CallSite` gives you `caller`, `addr`,
`callee`, `arg(index)` for the value of an argument register, and
`arg_string(index)` for an argument that points at a string.
`pm.call_sites.callees_ranked_by_string_first_arg()` ranks the functions that
are called many times with a string literal as their first argument.

Two helpers on the analyzer save a lot of time:

- `pm.analyzer.functions_referencing_string("some text")` finds every function
  that uses a string.
- `pm.analyzer.function_containing(address)` tells you which function an address
  belongs to.

For deeper work, CellScope's own building blocks are available to import: the
PPC64 decoder in `cellscope.analysis.ppc`, the table scanner in
`cellscope.analysis.tables`, and struct recovery in `cellscope.analysis.structs`.

---

## The five hooks

Your result object can offer any of these methods. Each one is optional, so add
only the ones you need.

| hook | where its output appears |
|---|---|
| `report_lines()` | the text report from `cellscope analyze`, under `[your name]` |
| `to_dict()` | the JSON export (`--json`), under `extensions` |
| `markdown_lines()` | its own section in the Markdown report (`--markdown`) |
| `suggested_names()` | the symbol export (`--symbols`) and function names in Ghidra |
| `apply_to_ghidra(facade, A, rep, apply_comments=True)` | annotations written into Ghidra by `PS3_Analyze.py` |

A result can also have a `warnings` list. Anything in it is added to the
analysis warnings.

### `apply_to_ghidra` in detail

This hook is how your findings reach Ghidra. CellScope calls it with three
things:

- `facade` is CellScope's safe wrapper around Ghidra. Use
  `facade.create_function(address, name)`, `facade.create_label(address, name)`,
  `facade.set_comment(address, text, kind)` with a `kind` of `"plate"`, `"pre"`,
  or `"eol"`, and `facade.add_reference(from_address, to_address)`. Each one
  returns `True` or `False` and never raises an error into your code.
- `A` turns an address from the ELF into the address where Ghidra loaded it.
  **Always pass addresses through it**, as in `facade.create_function(A(addr),
  name)`, because Ghidra does not always load a binary at the address the ELF
  asks for.
- `rep` is the report that `PS3_Analyze.py` prints at the end. Call
  `rep.bump("what you did", count)` so that your work shows up in it.

Check `apply_comments` before you write comments, because the user may have
turned comments off.

---

## Running an extension

**Only run extensions you trust.** An extension is ordinary Python code, and
loading one runs it with the same permissions as you. Read an extension before
you run it, just as you would any script you download.

### From the command line

```
cellscope analyze EBOOT.elf --ext path\to\my_extension.py:MyExtension
cellscope analyze EBOOT.elf --ext mypackage.mymodule:MyExtension
```

The first form loads a single file from anywhere on disk. The second form loads
an installed or importable Python package. You can pass `--ext` more than once,
and the extensions run in that order.

### From Python

```python
from cellscope import Options, analyze
from cellscope.extensions import load_extension

ext = load_extension(r"C:\src\my_first.py:BiggestFunctions")
pm = analyze("EBOOT.elf", Options(extensions=[ext]))
print(pm.extensions["biggest"])
```

You can also pass an instance directly, which lets you give it settings:
`Options(extensions=[StringRegistrars(min_calls=10)])`.

### In the Ghidra window

`PS3_Analyze.py` reads the `CELLSCOPE_EXTENSIONS` environment variable when it
starts. To use it on Windows:

1. Open a terminal, set the variable, and start Ghidra from that same terminal:
   ```
   set CELLSCOPE_EXTENSIONS=C:\src\my_first.py:BiggestFunctions
   C:\tools\ghidra_12.2_PUBLIC\support\pyghidraRun.bat
   ```
   Separate several extensions with `;`, because `:` is already used between the
   file and the class name.
2. Run `PS3_Analyze.py` as usual.
   - **You should see** `cellscope: extension loaded: biggest (...)` in the
     Console before the analysis starts.
   - **If you see "could not load extension":** the message after it says why.
     The rest of the analysis still runs.

To set the variable permanently, use `setx CELLSCOPE_EXTENSIONS "..."` once,
then open a new terminal.

### In headless Ghidra

Pass the extension as a script argument:

```
PS3_Analyze.py --ext C:\src\my_first.py:BiggestFunctions
```

---

## Testing your extension

The fastest way to test an extension is against the synthetic test binaries that
ship with CellScope, because you know exactly what is in them. The test for the
reference example, `tests/test_example_extension.py`, shows the pattern:

- build the binary with `tests/synthetic.py`, run `analyze` with your extension,
  and check what it found against the known answer
- test `apply_to_ghidra` with a small stand-in facade, so you can check its calls
  without starting Ghidra
- test the edge cases with a stub `pm`, such as a function your extension should
  ignore

When you are ready to test inside a real Ghidra, `tools/ghidra_smoke.py` shows how
the reference example is checked there.

---

## Good habits

- **Never overwrite a name CellScope already knows.** Your names are merged after
  CellScope's own, so they win. Check `pm.function_names()` and skip addresses
  that already have a name, the way the reference example does.
- **Report your evidence.** CellScope's analyses always say how they reached a
  result and how sure they are. Doing the same lets users judge your findings.
- **Name your guesses honestly.** A name like `registrar_00010000` says what you
  observed, while a name like `Cmd_AddCommand` claims more than you may know.
- **Keep it fast.** Your extension runs on every analysis. If it needs to walk
  every instruction, use `pm.analyzer.functions` to limit the search.
- **Follow the same two rules as CellScope.** Ship no game data, and no material
  from Sony's SDK. See [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## Sharing your extension

Most extensions work best in their own repository, where you choose the license
and release on your own schedule. When it is ready:

1. Include a README that says which games or engine it is for and what it finds.
2. Test it against binaries you own, and say which versions you tested.
3. Open an issue on the CellScope repository with a link, and I will list it in
   the README so others can find it.

---

## The reference example

[`examples/string_registrars.py`](../examples/string_registrars.py) is a
complete extension that uses every hook, and it is the best starting point to
copy. It finds *registrars*: functions that a program calls many times, each
time with a different string literal. Console commands, settings variables,
asset tables, and script functions are registered this way in almost every game
engine, so the registrars are often the fastest way into a stripped binary.

```
cellscope analyze EBOOT.elf --ext examples\string_registrars.py:StringRegistrars
```

On the synthetic test binary it finds the two registrars that were built into
it, names them `registrar_00010000` and `registrar_0001002C`, and comments every
call site with the string it registers. It skips any function CellScope has
already named, and it ignores logging functions that are called with the same
format string over and over.

---

## Troubleshooting

| what you see | what it means |
|---|---|
| `expected MODULE:OBJECT or FILE.py:OBJECT` | the spec is missing the colon and the class name |
| `extension file not found` | the file path is wrong, so check it from the folder you ran the command in |
| `has no object named ...` | the name after the colon does not match a class or object in the file |
| `has no name attribute and run(pm, options) method` | the object is missing `name` or `run` |
| `extension NAME failed: ...` in the warnings | `run` raised an error, so the message tells you which one |
| nothing from your extension in Ghidra | look for `extension loaded` in the Console, and check that your result has `apply_to_ghidra` |

If you get stuck, I'm always happy to help. Open an issue with what you tried,
and let's figure it out together.
