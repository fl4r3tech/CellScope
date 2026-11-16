# Submitting to CellScope

This guide explains exactly how to send each kind of contribution: test
reports, NID names, bug reports, proposals, extensions, pull requests, and
security problems. [CONTRIBUTING.md](../CONTRIBUTING.md) explains *what* would
help, and this page explains *how* to send it.

Everything except a security problem goes through the **Issues** tab of the
CellScope repository on GitHub. When you click **New issue**, GitHub offers a
template for each kind of submission, and picking the right one gets it to the
right place.

---

## Before you submit anything

Every submission is public, so take one minute to check it.

1. **No game files.** Never attach executables, modules, dumps, or extracted
   scripts, and never paste code or names from a commercial game.
2. **No personal details.** Look through whatever you are about to paste for your
   user name, full folder paths (especially anything inside your Windows
   **Users** folder or your home folder), e-mail addresses, and your computer's
   name. Replace them with something neutral, such as `<my folder>`.
3. **No Sony SDK material.** Nothing copied from the official SDK's headers,
   libraries, or documentation.

If you are unsure about something, leave it out and ask in the issue.

---

## Test reports

A test report tells us how CellScope ran on your setup. Reports that worked are
just as useful as reports that did not, because they tell us which setups are
safe to recommend.

1. Run the automatic test, as described in Part A of
   [TESTING_IN_GHIDRA.md](TESTING_IN_GHIDRA.md).
   - **You should see** `GHIDRA SMOKE TEST: PASS` or `FAIL` as the last line.
2. On GitHub, open **Issues**, click **New issue**, and choose **Test report**.
3. Fill in your CellScope, Ghidra, Java, and Python versions and your OS.
4. Paste the last two lines of the test output. If it failed, run it again with
   `--verbose` added at the end and paste the whole output instead.
5. Optionally, add how CellScope did on a binary you own: whether `PS3_Analyze`
   finished, and its summary counts. Leave out addresses and names from the game.
6. Click **Submit new issue**.

---

## NID names

A NID is the 4-byte ID that the PS3 uses in place of a function's name, and every
NID-to-name pair CellScope knows makes imports readable for everyone. You can
harvest pairs from modules on your own console and share them.

### Step 1. Harvest the pairs

Put the `.sprx` modules you want to harvest into one folder, then run:

```
cellscope nids --harvest-dir <your modules folder> --out nids.json
```

- **You should see** a summary like this:
  ```
  harvesting mymodules ...
    libfs.sprx                                  6 pairs

  harvested 6 NID pairs (6 exact, 0 inferred)
        6  symbol-table join [libfs.sprx]
  ```
  and a new file called `nids.json`.
- **If you see "0 NID pairs":** none of the modules kept their symbol names. Try
  adding more modules to the folder, because one module that kept its names can
  name the imports of all the others.

### Step 2. Check what you are about to share

Open `nids.json` in a text editor. It holds only library names, NIDs, and
function names, like this:

```json
{
  "cellFsUtility": {
    "0x718BF5F8": "cellFsOpen",
    "0x4D5FF8E2": "cellFsRead"
  }
}
```

It never contains the modules themselves or any file paths, so it is safe to
share as it is.

### Step 3. Submit them

1. On GitHub, open **Issues**, click **New issue**, and choose **NID names**.
2. Set the title to `NIDs: ` followed by the library name, or `NIDs: several
   libraries` if the file covers more than one.
3. Paste the summary from Step 1, starting at the line that begins with
   `harvested`. That line tells us how many names are **exact**, meaning read
   straight from the module, and how many are **inferred**, meaning matched by
   guessing names from strings.
4. Paste the contents of `nids.json` into the box for the pairs.
5. Click **Submit new issue**.

**Never attach the `.sprx` modules themselves.** Only the pairs are shared.

### What happens next

The pairs are checked, and exact pairs that are not already known are added to
the NID names that ship with CellScope, with credit to you in the changelog.
Inferred pairs are only added once someone confirms them.

---

## Bug reports

1. Make sure you are on the latest release, because the bug may already be
   fixed.
2. On GitHub, open **Issues**, click **New issue**, and choose **Bug report**.
3. Fill in what you ran, what you expected, and what happened instead. Paste the
   exact error message or output, and add `--verbose` to `tools/ghidra_smoke.py`
   if that is what failed.
4. Fill in your versions.
5. If you can, reproduce the problem with a small synthetic binary, as "Add a
   test case" in [CONTRIBUTING.md](../CONTRIBUTING.md) describes. That is the
   fastest way to get it fixed. Never attach a file from a commercial game.
6. Click **Submit new issue**.

---

## Proposals

Open a proposal before you start on anything larger than a small fix, whether it
is an item from [ROADMAP.md](../ROADMAP.md) or a new idea. Agreeing on the
approach first saves you from writing code that has to be redone.

1. On GitHub, open **Issues**, click **New issue**, and choose **Proposal**.
2. Say what you want to build, why it matters to someone using CellScope, and how
   you plan to do it. A rough outline is fine.
3. Say whether it could be an extension instead of a change to the core. If it
   is specific to one game or engine, it almost certainly should be, as
   [EXTENSIONS.md](EXTENSIONS.md) explains.
4. Click **Submit new issue**, and wait for a reply before starting the code.

---

## Getting your extension listed

Extensions live in their own repositories, and the README lists them so people
can find them.

1. Make sure your extension's repository has a README that says which games or
   engine it is for, what it finds, and which versions you tested it on.
2. Make sure it follows the same rules as CellScope: no game data and no Sony SDK
   material.
3. On GitHub, open **Issues**, click **New issue**, and choose **Proposal**.
   Title it `Extension: ` followed by your extension's name, and include the
   link to its repository.

---

## Pull requests

A pull request sends a change to CellScope's own code or docs.

1. **Fork** the CellScope repository on GitHub, and clone your fork.
2. Create a branch for your change:
   ```
   git checkout -b my-change
   ```
3. Make your change, with a test that fails before it and passes after it.
4. Run the tests and the release check:
   ```
   python run_tests.py
   python tools/release_check.py
   ```
   - **You should see** `0 failed` from the tests and `RELEASE CHECK: PASS` as
     the last line of the release check.
   - **If the release check fails,** each `FAIL` line names the file and line to
     fix.
5. If you changed a command or an option, run `python tools/gen_cli_docs.py`.
6. If you changed the Ghidra scripts or `src/cellscope/ghidra/`, also run
   `tools/ghidra_smoke.py`, as [TESTING_IN_GHIDRA.md](TESTING_IN_GHIDRA.md)
   describes.
7. Push your branch to your fork, and open a pull request on GitHub. The pull
   request template has a checklist, so tick off each item.

---

## Security problems

**Do not open a public issue for a security problem.** Report it privately
instead:

1. Open the **Security** tab of the CellScope repository.
2. Choose **Report a vulnerability**.
3. Describe the problem, what an attacker could do with it, and how to reproduce
   it, ideally with a small synthetic file built for the purpose.

[SECURITY.md](../SECURITY.md) explains what counts as a security problem and
what happens next.

---

## After you submit

Every submission gets read. If something is unclear, you will get a question in
the issue, so keep an eye on your GitHub notifications. Thank you for helping
make CellScope better for everyone!
