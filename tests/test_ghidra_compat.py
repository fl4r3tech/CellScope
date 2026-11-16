"""The Ghidra adapter, tested without Ghidra.

PyGhidra hands a script its globals as a dict subclass that creates
currentProgram and the flat-API methods on demand in __missing__. Looking them
up with dict.get() bypasses __missing__ and silently returns None, which made
PS3_Analyze.py and PS3_MakeSig.py report "no currentProgram" inside a real
Ghidra 12.2. These tests pin the lookup so that cannot come back.
"""

from cellscope.ghidra.compat import facade_from_globals


class _FakeProgram:
    pass


class _PyGhidraStyleGlobals(dict):
    """Mimics pyghidra.script.PyGhidraScript: names exist only via __missing__."""

    def __init__(self, program):
        super().__init__()
        self._names = {
            "currentProgram": program,
            "monitor": "the-monitor",
            "createFunction": lambda *a: "created",
        }

    def __missing__(self, key):
        if key in self._names:
            return self._names[key]
        raise KeyError(key)


def test_pyghidra_style_globals_are_found():
    prog = _FakeProgram()
    g = _PyGhidraStyleGlobals(prog)
    assert g.get("currentProgram") is None  # the trap: .get() bypasses __missing__
    facade = facade_from_globals(g)
    assert facade is not None, "facade_from_globals must index, not .get()"
    assert facade.program is prog
    assert facade.monitor == "the-monitor"
    assert facade.flat.createFunction() == "created"


def test_plain_dict_globals_still_work():
    prog = _FakeProgram()
    facade = facade_from_globals({"currentProgram": prog, "monitor": None})
    assert facade is not None and facade.program is prog


def test_no_program_means_no_facade():
    assert facade_from_globals({}) is None
    assert facade_from_globals(_PyGhidraStyleGlobals(None)) is None


def test_missing_flat_api_name_raises_attribute_error():
    facade = facade_from_globals(_PyGhidraStyleGlobals(_FakeProgram()))
    try:
        facade.flat.noSuchMethod
    except AttributeError:
        return
    raise AssertionError("an unknown flat-API name must raise AttributeError")


# ---------------------------------------------------------------------------
# Ghidra's Windows paths. Found on the first Windows run: Ghidra reports the
# imported file as /C:/src/cs-samples/synthetic.elf, which open() rejects, so
# PS3_Analyze fell back to the loaded image and failed with NotAnElfError.
# ---------------------------------------------------------------------------


def test_native_path_drops_the_slash_before_a_drive_letter():
    from cellscope.ghidra.compat import native_path

    assert native_path("/C:/src/cs-samples/synthetic.elf") == "C:/src/cs-samples/synthetic.elf"
    assert native_path(r"/C:\tools\EBOOT.ELF") == r"C:\tools\EBOOT.ELF"


def test_native_path_leaves_other_paths_alone():
    from cellscope.ghidra.compat import native_path

    for p in ("/opt/synthetic.elf", "C:/already/fine.elf", "relative/x.elf", "/C:"):
        assert native_path(p) == p, p
    assert native_path(None) is None
