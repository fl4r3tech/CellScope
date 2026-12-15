# Contributing to CellScope

Thank you for wanting to help. There is room for every kind of contribution,
whether or not you write code, and this page explains how to do each one.
Everyone taking part is expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md). If you find a security problem, please
report it privately as [SECURITY.md](SECURITY.md) explains, not in a public
issue.

This page explains what would help. [docs/SUBMITTING.md](docs/SUBMITTING.md)
explains exactly how to send each kind of contribution, step by step, and GitHub
offers an issue template for each one.

## The two rules that are never bent

1. **No game data, ever.** That means no executables, dumps, decrypted modules,
   extracted scripts, or code and names pasted from a commercial game, whether in
   pull requests, issues, or attachments. Describe a problem in your own words,
   or reproduce it with a small synthetic binary, as "Add a test case" below
   explains.
2. **No Sony SDK material.** That means no headers, libraries, or documentation
   from the official SDK. PSL1GHT and other openly licensed sources are fine.

A pull request that breaks either rule is closed without review.

## Ways to help

### Test it on your own binaries

Run CellScope on decrypted binaries from software you own and tell us how it
went. Results that worked are just as useful as results that did not, because so
far it has only been tested on a few setups.

Open an issue titled **"Test report: Ghidra <version> on <OS>"** that includes:

- your Ghidra version, Java version, Python version, and OS
- the last two lines of `tools/ghidra_smoke.py`, as described in
  [docs/TESTING_IN_GHIDRA.md](docs/TESTING_IN_GHIDRA.md)
- for your own binary, whether `PS3_Analyze` finished, and its summary counts

### Grow the NID names

Every NID-to-name pair CellScope knows makes imports readable for everyone. You
can harvest pairs from modules on your own console:

```
cellscope nids --harvest-dir <folder of your modules> --out nids.json
```

The harvest writes a `nids.json` file that holds only library names, NIDs, and
function names, so it is safe to share as it is. Share the **pairs only**, never
the modules themselves. The "NID names" section of
[docs/SUBMITTING.md](docs/SUBMITTING.md) walks through harvesting, checking, and
submitting them.

### Pick up a roadmap item

Everything in [ROADMAP.md](ROADMAP.md) is open. Before you write code, comment on
the item's issue, or open one, and say what you plan to do and how. That way we
agree on the approach before you spend time on it. Larger items get split into
smaller pull requests.

### Write an extension for an engine you know

If you have reversed a particular game engine, an extension lets your analysis
run inside CellScope without forking it. An extension is an object with a `name`
and a `run(pm, options)` method, and its result can feed the report, the JSON
export, the symbol export, and Ghidra.
[docs/EXTENSIONS.md](docs/EXTENSIONS.md) walks you through writing, testing, and
sharing one, and [examples/string_registrars.py](examples/string_registrars.py)
is a complete example to start from.

Engine extensions usually live in their own repository. Link yours in an issue
and we will list it in the README. An extension is held to the same two rules as
everything else.

### Bring it to your disassembler

The analysis core never imports Ghidra, so an importer for IDA or Binary Ninja is
a self-contained project. It reads the JSON from `cellscope analyze --json` and
applies the names, functions, and comments. Open an issue first so we can agree
on where it lives.

### Add a test case

If CellScope gets a pattern wrong, the most useful bug report is a small
synthetic binary that reproduces it. `tests/synthetic.py` builds a PPC64 ELF from
scratch that contains exactly the structures the toolkit should find, and the
tests check that those are found. Add your pattern there, or to
`tests/synthetic_prx.py` for a PRX, along with a test that fails before your fix
and passes after it.

### Improve the docs

Tutorials, walkthroughs, screenshots, and corrections to anything that confused
you all count. Plain language is the house style: short, clear sentences, and
every step saying what to do and what you should see.

Anything the code or the docs say about another tool needs evidence before it
ships: a row in [docs/PS3GHIDRASCRIPTS_CLAIMS.md](docs/PS3GHIDRASCRIPTS_CLAIMS.md),
or a file like it for that tool, saying what was checked and how.

### Report a bug

Open an issue that says what you ran, what you expected, and what you got, along
with your Ghidra, Java, Python, and OS versions. If `tools/ghidra_smoke.py`
failed, run it again with `--verbose` and include the output. Leave out
addresses and names from commercial games.

## Working on the code

```
pip install -e .
pip install capstone==6.0.0a11
python run_tests.py
```

The tests need no Ghidra, network, or pytest. For a change that touches the
Ghidra scripts or `src/cellscope/ghidra/`, also run the Ghidra check:

```
python tools/ghidra_smoke.py --ghidra <your Ghidra folder>
```

This is how the code is organized, and what a pull request needs:

- **Ghidra stays in its box.** Only `src/cellscope/ghidra/` and `ghidra_scripts/`
  may touch Ghidra's API. Everything else is plain Python 3.9 or newer, with no
  third-party dependencies.
- **Every change comes with a test**, and `python run_tests.py` passes.
- **If you change a command or an option**, run `python tools/gen_cli_docs.py` so
  that [docs/CLI.md](docs/CLI.md) stays accurate. The release check fails if you
  forget.
- **Every conclusion carries its evidence.** Analyses report how they reached a
  result and how confident they are, instead of guessing silently.
- **Run the release check** before you open the pull request:
  ```
  python tools/release_check.py
  ```
  It must end with `RELEASE CHECK: PASS`. It catches game binaries, personal
  paths, and e-mail addresses before they leave your machine.

I'm always happy to talk through an idea before you start on it, so do not
hesitate to open an issue and ask. Thank you for helping make CellScope better!

## License

CellScope is MIT-licensed. By contributing, you agree that your contribution is
released under the same license.
