"""The example extension in examples/string_registrars.py, tested end to end.

It is the reference example for docs/EXTENSIONS.md, so these tests also prove
the guide's claims: an extension loads from a plain file, its result reaches
every output, and its Ghidra hook makes the calls the guide describes.
"""

import os

from cellscope import Options, analyze
from cellscope.analysis.callsites import CallSite, CallSiteIndex
from cellscope.extensions import load_extension, specs_from_env
from cellscope.report.exporters import program_to_dict, write_markdown, write_symbols

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "examples", "string_registrars.py") + ":StringRegistrars"


def _run(elf_bytes):
    return analyze(elf_bytes, Options(extensions=[load_extension(SPEC)]))


def test_loads_from_a_plain_file():
    ext = load_extension(SPEC)
    assert ext.name == "string_registrars"


def test_finds_exactly_the_known_registrars(elf_bytes, truth):
    pm = _run(elf_bytes)
    found = {r.address for r in pm.extensions["string_registrars"].registrars}
    assert found == {truth["dvar_registrar"], truth["cmd_registrar"]}


def test_records_every_registered_string(elf_bytes, truth):
    pm = _run(elf_bytes)
    by_addr = {r.address: r for r in pm.extensions["string_registrars"].registrars}
    dvars = by_addr[truth["dvar_registrar"]]
    assert dvars.calls == dvars.distinct == len(dvars.site_strings) == 8
    assert "sv_cheats" in dvars.samples


def test_result_reaches_every_output(elf_bytes, truth, tmp_path):
    pm = _run(elf_bytes)
    assert "[string_registrars]" in pm.report()
    doc = program_to_dict(pm)
    names = {r["name"] for r in doc["extensions"]["string_registrars"]["registrars"]}
    assert "registrar_%08X" % truth["dvar_registrar"] in names
    md = tmp_path / "map.md"
    write_markdown(pm, str(md))
    assert "## string_registrars" in open(str(md), encoding="utf-8").read()
    syms = tmp_path / "syms.txt"
    write_symbols(pm, str(syms))
    assert "registrar_%08X" % truth["cmd_registrar"] in open(str(syms)).read()


class _FakeFacade:
    def __init__(self):
        self.functions, self.comments = {}, {}

    def create_function(self, addr, name=""):
        self.functions[addr] = name
        return True

    def set_comment(self, addr, text, kind="plate"):
        self.comments[(addr, kind)] = text
        return True


class _FakeReport:
    def __init__(self):
        self.counts = {}

    def bump(self, key, n=1):
        self.counts[key] = self.counts.get(key, 0) + n


def test_ghidra_hook_names_rebases_and_comments(elf_bytes, truth):
    pm = _run(elf_bytes)
    facade, rep = _FakeFacade(), _FakeReport()
    delta = 0x1000
    pm.extensions["string_registrars"].apply_to_ghidra(facade, lambda a: a + delta, rep)
    reg = truth["dvar_registrar"]
    assert facade.functions[reg + delta] == "registrar_%08X" % reg
    assert "cellscope registrar" in facade.comments[(reg + delta, "plate")]
    assert rep.counts["registrars named"] == 2
    assert rep.counts["registration sites commented"] == 14
    assert any(t.startswith('registers "') for (a, k), t in facade.comments.items() if k == "eol")


def test_ghidra_hook_respects_apply_comments_false(elf_bytes):
    pm = _run(elf_bytes)
    facade = _FakeFacade()
    pm.extensions["string_registrars"].apply_to_ghidra(facade, lambda a: a, _FakeReport(),
                                                        apply_comments=False)
    assert facade.functions and not facade.comments


class _StubPm:
    def __init__(self, sites, known=None):
        self.call_sites = CallSiteIndex()
        for s in sites:
            self.call_sites.add(s)
        self._known = known or {}

    def function_names(self):
        return dict(self._known)


def _sites(callee, strings):
    return [CallSite(caller=0x100, addr=0x2000 + 4 * i, callee=callee, arg_strings={3: t})
            for i, t in enumerate(strings)]


def test_a_logging_function_is_not_a_registrar():
    ext = load_extension(SPEC)
    log = _sites(0x9000, ["error: %s"] * 9 + ["warn: %s"])
    reg = _sites(0x9100, ["a", "b", "c", "d", "e"])
    found = {r.address for r in ext.run(_StubPm(log + reg), None).registrars}
    assert found == {0x9100}


def test_never_overwrites_a_name_cellscope_already_knows():
    ext = load_extension(SPEC)
    pm = _StubPm(_sites(0x9100, ["a", "b", "c", "d", "e"]), known={0x9100: "cellFsOpen"})
    assert ext.run(pm, None).registrars == []


def test_specs_from_env_splits_on_semicolons():
    assert specs_from_env(r"a.py:X; C:\src\b.py:Y ;") == ["a.py:X", r"C:\src\b.py:Y"]
    assert specs_from_env(None) == []


class _Broken:
    name = "broken"

    def run(self, pm, options):
        raise RuntimeError("boom")


def test_a_broken_extension_does_not_stop_the_analysis(elf_bytes, truth):
    good = load_extension(SPEC)
    pm = analyze(elf_bytes, Options(extensions=[_Broken(), good]))
    assert pm.analyzer is not None and pm.toc_base == truth["toc_base"]
    assert "string_registrars" in pm.extensions and "broken" not in pm.extensions
    assert any("extension broken failed: RuntimeError: boom" in w for w in pm.warnings)
    failed = [s for s in pm.stages if s.name == "ext:broken"]
    assert failed and not failed[0].ok
