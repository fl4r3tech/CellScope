**What this changes**


**Why**

Link the issue or proposal this comes from, if there is one.

**Checklist**

- [ ] `python run_tests.py` passes
- [ ] `python tools/release_check.py` ends with `RELEASE CHECK: PASS`
- [ ] new behavior has a test that fails without this change
- [ ] if this touches the Ghidra scripts or `src/cellscope/ghidra/`, `tools/ghidra_smoke.py` passes
- [ ] if the command line changed, `python tools/gen_cli_docs.py` was run
- [ ] no game data, no Sony SDK material, and no addresses or names from commercial games
- [ ] docs updated if anything user-facing changed

Thank you for contributing!
