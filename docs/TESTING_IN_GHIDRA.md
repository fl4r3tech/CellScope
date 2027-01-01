# Testing CellScope in Ghidra

This guide has two tests. **Part A** is automatic and takes about ten minutes,
most of which is setup you only do once. **Part B** walks through the same
scripts by hand in the Ghidra window, which is how most people will use them.

Both tests use only the small synthetic test binaries that ship in `tests/`, so
no game files are involved. Every step says what to do, what you should see, and
what it means if you do not see it.

CellScope has been tested on Ghidra 12.2 with PyGhidra 3.2.0 and JPype 1.7.1, on
Windows 11 (Java 27, Python 3.14) and on Linux (Java 25 with Python 3.10, and
Java 27 with Python 3.14).

---

## What you need

| Thing | Version | How to check |
| --- | --- | --- |
| Ghidra | 12.2 | The folder name, for example `ghidra_12.2_PUBLIC` |
| Java (JDK, 64-bit) | **25 or newer**. Ghidra 12.2 will not start on 21 | `java -version` prints `25.` or higher |
| Python (64-bit) | 3.9 to 3.14 | `py --version` |
| CellScope | this folder | It contains `tools\ghidra_smoke.py` |

**You need an internet connection for step A4.** PyGhidra depends on a library
called JPype. Ghidra ships its own copies of it, but only for Python 3.9 to 3.13,
so the install step fetches JPype 1.7.1 from PyPI instead. That version has
ready-made copies for every Python from 3.9 to 3.14, which keeps one set of
instructions working for everyone.

The commands below use example locations, with Ghidra in
`C:\tools\ghidra_12.2_PUBLIC` and CellScope in `C:\src\CellScope`. Replace them
with wherever yours actually are. The test environment (`cs-venv`) and the test
binaries (`cs-samples`) go next to CellScope, never inside it.

---

## Part A: the automatic test

### A1. Check Java

Open a terminal by pressing Start, typing `cmd`, and pressing Enter. Then run:

```
java -version
```

- **You should see** a first line containing `25.` or higher, such as `27.`
- **If you see 21, 17, or "not recognized":** install a 64-bit JDK 25 or newer, such as
  Eclipse Temurin 25, and make sure its `bin` folder is on your PATH. Close and
  reopen the terminal afterwards.

### A2. Check Python

```
py --version
```

- **You should see** a version from `Python 3.9` up to `Python 3.14`.
- **If you see 3.15 or newer:** that hasn't been tested yet. Try it, and if step
  A4 fails, install 64-bit Python 3.14 alongside it and use `py -3.14` instead of
  `py` in step A3.

### A3. Make a private Python environment for the test

This keeps the test's packages separate from everything else on your PC. It goes
*next to* CellScope, not inside it, so it can never end up in the repository.

```
py -m venv C:\src\cs-venv
```

- **You should see** no output, and a new folder called `C:\src\cs-venv`.
- **If you see an error about `venv`:** reinstall Python with the "pip" and "py
  launcher" options ticked.

### A4. Install PyGhidra

This installs the exact PyGhidra that came inside Ghidra, and fetches JPype from
PyPI.

```
C:\src\cs-venv\Scripts\pip install -f "C:\tools\ghidra_12.2_PUBLIC\Ghidra\Features\PyGhidra\pypkg\dist" pyghidra
```

- **You should see** a last line that starts with `Successfully installed` and
  lists `pyghidra-3.2.0` and `jpype1-1.7.1`.
- **If you see "No matching distribution found for jpype1":** check your internet
  connection, and that your Python is 64-bit (step A2).
- **If it starts compiling and fails with a message about Microsoft Visual C++:**
  pip picked an older JPype. Run the same command with `jpype1==1.7.1` added to
  the end.

### A5. Run the test

```
cd C:\src\CellScope
C:\src\cs-venv\Scripts\python tools\ghidra_smoke.py --ghidra "C:\tools\ghidra_12.2_PUBLIC"
```

The test takes one to two minutes. Ghidra prints a lot of `INFO` lines, which you
can ignore.

- **You should see** these as the last two lines:
  ```
  28/28 checks passed
  GHIDRA SMOKE TEST: PASS
  ```
- **If you see `FAIL`:** run it again with `--verbose` added at the end. That
  prints each script's own output, which you can include in a test report.
- **If you see "unsupported java version":** Ghidra found an older Java. Go back
  to step A1.

**What the 28 checks mean:** for both a normal executable and a relocatable PRX,
the test runs each script inside a real Ghidra and checks that everything
CellScope's analysis finds actually lands in Ghidra. That covers every function,
every name, the TOC base in `r2`, the `TOC_BASE` label, a verified signature, and
a symbol file imported the "no Python needed" way. While PS3_Analyze runs, the
test also moves the file away, to prove the analysis uses the copy Ghidra keeps
inside the program and never depends on where the file lives. The last six
checks run the example extension from `examples/` inside Ghidra and confirm that
its names and comments land too.

---

## Part B: the same thing by hand, in the Ghidra window

### B1. Write the test binaries somewhere you can find them

```
cd C:\src\CellScope
py tools\ghidra_smoke.py --samples C:\src\cs-samples
```

- **You should see** two `wrote ...` lines, one for `synthetic.elf` and one for
  `synthetic.prx`, followed by `MakeSig target (FS_ReadFile): 0x00010174`. Note
  that address, because you will need it in step B10.

### B2. Start Ghidra in PyGhidra mode

Start Ghidra from the test environment you made in Part A, using
**`pyghidraRun.bat`**, **not** `ghidraRun.bat`:

```
C:\src\cs-venv\Scripts\activate
C:\tools\ghidra_12.2_PUBLIC\support\pyghidraRun.bat
```

- **You should see** the prompt start with `(cs-venv)` after the first line, then
  `Using active virtual environment` in the terminal, and then the Ghidra project
  window.
- **If the terminal asks "Do you wish to install PyGhidra":** the environment is
  not active, and Ghidra's own installer cannot fetch JPype. Answer `n`, run the
  `activate` line again, and then start Ghidra again.
- **If you started it with `ghidraRun.bat`:** the CellScope scripts will either
  not appear or will print "needs PyGhidra". Close Ghidra and use
  `pyghidraRun.bat` instead.

### B3. Make a throwaway project

Choose **File, New Project, Non-Shared Project**, pick any folder, name it
`cellscope-test`, and click **Finish**.

- **You should see** an empty project in the project window.

### B4. Import the executable

Choose **File, Import File** and pick `C:\src\cs-samples\synthetic.elf`.

- In the import dialog, Format should say **Executable and Linking Format (ELF)**.
- Click the **...** button next to Language and pick **PowerPC, BE, 64,
  default**. Click **OK**, and then **OK** again.
- **You should see** an import summary, which you can close.
- **If Format says "Raw Binary":** the file was damaged. Redo step B1.

### B5. Open it, but do not auto-analyze yet

Double-click `synthetic.elf` in the project window to open the CodeBrowser.

- **You should see** a box asking whether to analyze now. Click **No**. CellScope
  sets the TOC register first, so that Ghidra's own analysis can use it.

### B6. Tell Ghidra where the CellScope scripts are

Choose **Window, Script Manager**. Click the **Manage Script Directories** button,
which is the bulleted-list icon in the Script Manager's toolbar. A window called
**Bundle Manager** opens. Click its green **+**, choose
`C:\src\CellScope\ghidra_scripts`, check that the folder shows ticked and in
green, and then close the Bundle Manager. It has a filter box too, but that one
only filters folders, so use the Script Manager's box below.

Type `PS3` into the Script Manager's filter box.

- **You should see** three scripts: `PS3_Analyze.py`, `PS3_MakeSig.py`, and
  `PS3_ImportSymbols.py`.
- **If they do not appear:** check that you picked the `ghidra_scripts` folder
  itself, not the CellScope folder above it.

### B7. Run the analysis

Double-click **`PS3_Analyze.py`**. When it asks "Run the linear sweep for
unreferenced functions?", click **Yes**.

- **You should see** a report in the Console at the bottom that ends with:
  ```
  cellscope: applied to program
    functions created/named 94
    functions from .opd    40
    library functions named 6
    r2 context set         1
    references injected    39
    syscall sites commented 2
  cellscope: done. Run Ghidra auto-analysis now if you have not already.
  ```
- **If you see "could not import cellscope":** the script cannot find
  CellScope's `src` folder. Make sure step B6 used the `ghidra_scripts` folder
  *inside* CellScope.
- **If you see "needs PyGhidra":** see step B2.

### B8. Look at what it did

In the **Symbol Tree** panel on the left:

- Under **Labels**, **you should see** `TOC_BASE`.
- Under **Functions**, **you should see** names that start with `imp_`, such as
  `imp_cellFsOpen`. Those are imports that CellScope named from their NIDs.

### B9. Now run Ghidra's own analysis

Choose **Analysis, Auto Analyze**, and then **Analyze**. Wait for the progress bar
at the bottom right to finish.

### B10. Make a signature

Press **G**, type `00010174` (the address from step B1), and press Enter. Then
double-click **`PS3_MakeSig.py`** in the Script Manager.

- **You should see** a C-style signature in the Console, followed by a line that
  contains `verification: PASS`.
- **If you see "put the cursor inside a function first":** the cursor moved.
  Press G and go to the address again.

### B11. The no-Python-needed route (optional)

This route is the escape hatch for anyone whose Ghidra Python setup is broken.
The analysis runs on the command line, and a script that works even without
PyGhidra applies the result. This step uses the PRX test file, so it does not
clash with the program you already imported.

First, make a symbol file:

```
cd C:\src\CellScope
set PYTHONPATH=C:\src\CellScope\src
py -m cellscope.cli analyze C:\src\cs-samples\synthetic.prx --symbols C:\src\cs-samples\syms.txt
```

- **You should see** the analysis report, ending with
  `wrote C:\src\cs-samples\syms.txt (10 symbols)`.

Then choose **File, Import File**, pick `C:\src\cs-samples\synthetic.prx`, choose
the same Language as in step B4, open it, and click **No** when asked about
analysis. Run **`PS3_ImportSymbols.py`** and pick `syms.txt` when it asks for a
file.

- **You should see** `set r2 = 0x00030800 across all blocks` and
  `10 created, 0 renamed, 0 failed`.
- **If you see "N failed" with N above 0:** include the Console text in a test
  report.

### B12. Your own binary (optional)

Repeat steps B4 to B10 on a decrypted PPU ELF that you dumped from software you
own. There is no fixed expected output, but it should finish with
`cellscope: done`. If you report a problem publicly, describe it **without**
pasting addresses or names from a commercial game.

---

## Reporting your results

Results that worked are just as useful as results that did not. To share them,
open a test report as described in [CONTRIBUTING.md](../CONTRIBUTING.md), and
include:

- for Part A, the last two lines of step A5, or the whole output if it failed
- for Part B, the Console text from steps B7 and B10, and whether step B8 looked
  right

## Reference

- Ghidra's own install and PyGhidra instructions:
  [Getting Started](https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md)
