"""A PRX from Sony's linker, loaded into Ghidra by hand.

Its symbol values are offsets into their sections. Ghidra's loader takes them
for addresses, so variables lie over code and functions appear where there are
none. ``ghidra-import`` loads a corrected copy. ``PS3_Analyze.py`` and
``PS3_ImportSymbols.py`` work on what is already loaded, and left it like that.
"""

import os
import sys
import types

from cellscope import Options, analyze
from cellscope.ghidra.compat import GhidraFacade
from cellscope.report.exporters import write_symbols

import synthetic_prx_symbols as P

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ghidra_scripts")
IMPORTED, USER = "IMPORTED", "USER_DEFINED"


class _Symbol:
    def __init__(self, home, at, name, source):
        self.home, self.at, self.name, self.source = home, at, name, source

    def getName(self):
        return self.name

    def getSource(self):
        return self.source

    def getAddress(self):
        return self.at

    def getSymbol(self):  # a function stands for its own symbol here
        return self

    def delete(self):
        self.home.labels.remove(self)


class _Function(_Symbol):
    """A function as Ghidra's auto-analysis leaves it, until something is set."""

    def __init__(self, home, at, name, source, body):
        super().__init__(home, at, name, source)
        self.body, self.flow, self.signature = body, body, "DEFAULT"
        self.variables, self.tags, self.comment, self.repeatable = [], [], None, None
        self.inline = self.no_return = self.storage = False
        self.thunks, self.thunked = [], None
        self.fixup, self.entry = None, True

    def getEntryPoint(self):
        return _Entry(self.at)

    def getFunctionThunkAddresses(self, recursive):
        thunks = [f.at for f in self.home.functions.values() if f.thunked == self.at]
        return [_Entry(at) for at in thunks + self.thunks] or None

    def isThunk(self):
        return self.thunked is not None

    def setThunkedFunction(self, other):
        self.thunked = other

    def getBody(self):
        return self.body

    def setBody(self, body):
        self.body = body

    def isExternalEntryPoint(self):
        return self.entry

    def getSignatureSource(self):
        return self.signature

    def getAllVariables(self):
        return self.variables

    def getTags(self):
        return types.SimpleNamespace(isEmpty=lambda: not self.tags)

    def getComment(self):
        return self.comment

    def getRepeatableComment(self):
        return self.repeatable

    def hasCustomVariableStorage(self):
        return self.storage

    def isInline(self):
        return self.inline

    def hasNoReturn(self):
        return self.no_return

    def getCallFixup(self):
        return self.fixup


class _Entry(int):
    def getOffset(self):
        return int(self)

    def equals(self, other):
        return self == other


class _Address(int):
    """A plain number that also answers like a Ghidra address."""

    def getOffset(self):
        return int(self)


class _Type:
    def __init__(self, name, size):
        self.name, self.size = name, size

    def getName(self):
        return self.name

    def isEquivalent(self, other):
        return (self.name, self.size) == (other.name, other.size)


def _undefined(size):
    return _Type("undefined1[%d]" % size if size > 8 else "undefined%d" % size, size)


class _RefType:
    def __init__(self, name, flow):
        self.name, self.flow = name, flow

    def isFlow(self):
        return self.flow

    def __str__(self):
        return self.name


class _Data:
    def __init__(self, at, size, type_name):
        self.at, self.size, self.type_name = at, size, type_name

    def getLength(self):
        return self.size

    def getDataType(self):
        return _Type(self.type_name, self.size)

    def getMaxAddress(self):
        return self.at + self.size - 1


class _Mark:
    def __init__(self, at, text):
        self.at, self.text = _Address(at), text

    def getAddress(self):
        return self.at

    def getCategory(self):
        return "Bad Instruction"

    def getComment(self):
        return self.text


class _Set(frozenset):
    """Ghidra's AddressSet, one address at a time."""

    def __new__(cls, start=None, end=None):
        return cls.of(() if start is None else range(start, (start if end is None else end) + 1))

    @classmethod
    def of(cls, addresses):
        return frozenset.__new__(cls, addresses)

    def intersect(self, other):
        return _Set.of(self & other)

    def subtract(self, other):
        return _Set.of(self - other)

    def intersects(self, other):
        return bool(self & other)

    def getNumAddresses(self):
        return len(self)

    def contains(self, at):
        return at in self

    def equals(self, other):
        return self == other


class _Ranges(_Set):
    """The one kind of set the scripts add to."""

    def __new__(cls, start=None, end=None):
        made = frozenset.__new__(cls, () if start is None else range(start, (start if end is None else end) + 1))
        made.more = set()
        return made

    def add(self, start, end):
        self.more |= set(range(start, end + 1))

    def intersect(self, other):
        return _Set.of((self | self.more) & other)


class _Program:
    """As much of a Ghidra program as moving symbols touches. Addresses are
    plain numbers. tools/ghidra_smoke.py runs the same in the real one."""

    def __init__(self):
        self.labels, self.functions, self.data = [], {}, {}
        self.entries, self.marks, self.code = set(), [], set()
        # (from, to, whether code flows that way), and maybe who made it and its type
        self.refs = []
        self.bookmarks = {}  # type -> addresses, besides the "Error" ones in marks
        self.analyzed, self.valid = False, set()  # valid: starts Ghidra's label test accepts

    def load(self, pm):
        """What Ghidra's loader does with the file: every value is an address."""
        elf = pm.original_elf or pm.elf
        for name, (address, section, size, info) in P.SYMBOLS.items():
            at = address - elf.sections[section].sh_addr
            self.labels.append(_Symbol(self, at, name, IMPORTED))
            self.entries.add(at)
            if info & 0xF == 1:
                self.data[at] = _Data(at, size, "undefined1[%d]" % size)
            if info & 0xF == 2:
                self.functions.setdefault(at, _Function(self, at, name, IMPORTED, _Set(at)))
        return self

    # The program is its own address factory, symbol table, listing and managers.
    def _me(self):
        return self

    getAddressFactory = getDefaultAddressSpace = getSymbolTable = getListing = _me
    getFunctionManager = getMemory = getBookmarkManager = getRelocationTable = _me
    getReferenceManager = _me

    def _references(self, wanted):
        out = []
        for ref in self.refs:
            frm, to, flow = ref[:3]
            source, kind = (ref[3:] + ("ANALYSIS", "UNCONDITIONAL_JUMP" if flow else "DATA")[len(ref) - 3:])
            if wanted(frm, to):
                out.append(types.SimpleNamespace(
                    getFromAddress=lambda frm=frm: _Entry(frm),
                    getToAddress=lambda to=to: _Entry(to),
                    getSource=lambda source=source: source,
                    isMemoryReference=lambda kind=kind: not kind.startswith("STACK"),
                    getReferenceType=lambda flow=flow, kind=kind: _RefType(kind, flow)))
        return out

    def getReferencesTo(self, at):
        return self._references(lambda frm, to: to == at)

    def getReferencesFrom(self, at):
        return self._references(lambda frm, to: frm == at)

    def getReferenceSourceIterator(self, body, forward):
        return iter(sorted({ref[0] for ref in self.refs} & body))

    def getReferenceDestinationIterator(self, body, forward):
        return iter(sorted({ref[1] for ref in self.refs} & body))

    def getBookmarkTypes(self):
        return [types.SimpleNamespace(getTypeString=lambda kind=kind: kind)
                for kind in ("Note", "Info", "Error", "Warning", "Analysis", *self.bookmarks)]

    def getBookmarkAddresses(self, kind):
        return _Set.of(self.bookmarks.get(kind, ()))

    def getExecuteSet(self):
        return _Set(0, 0xFFF)

    def hasRelocation(self, at):
        return False

    def isUndefined(self, start, end):
        return start not in self.code and not any(
            d.at <= start <= d.getMaxAddress() for d in self.data.values())

    def getFunctionsOverlapping(self, body):
        return [f for f in self.functions.values() if body & f.getBody()]

    def createFunction(self, name, at, body, source):
        self.functions[at] = _Function(self, at, name or [s.name for s in self.labels if s.at == at][0],
                                       source, body)

    def getAddress(self, value):
        return value

    def contains(self, at):
        return at < 0x1500

    def getFunctions(self, forward):
        return [self.functions[at] for at in sorted(self.functions)]

    def getFunctionAt(self, at):
        return self.functions.get(at)

    def removeFunction(self, at):
        for other in [a for a, f in self.functions.items() if f.thunked == at]:
            del self.functions[other]  # as Ghidra does
        del self.functions[at]

    def getSymbols(self, at, kind=None, forward=True):
        if kind is not None:  # the labels in a range
            return sorted((s for s in self.labels if s.at in at and s.at not in self.functions),
                          key=lambda s: s.at)
        return [s for s in self.labels if s.at == at]

    def createLabel(self, at, name, source):
        self.labels.append(_Symbol(self, at, name, source))

    def addExternalEntryPoint(self, at):
        self.entries.add(at)

    def removeExternalEntryPoint(self, at):
        self.entries.discard(at)

    def getDefinedDataAt(self, at):
        return self.data.get(at)

    def clearCodeUnits(self, start, end, context):
        self.data = {a: d for a, d in self.data.items() if not start <= a <= end}

    def createData(self, at, kind):
        self.data[at] = _Data(at, kind.size, kind.name)

    def getInstructionAt(self, at):
        return at if at in self.code else None

    def disassemble(self, at):
        if not any(d.at <= at <= d.getMaxAddress() for d in self.data.values()):
            self.code.add(at)

    def getBookmarksIterator(self, kind):
        return iter(list(self.marks))

    def removeBookmark(self, mark):
        self.marks.remove(mark)

    def names(self):
        return {(s.at, s.name) for s in self.labels}


def _with_ghidra(work):
    """Run *work* with just enough of Ghidra's packages to import from."""
    kinds = types.ModuleType("ghidra.program.model.data")
    kinds.ArrayDataType = lambda of, count, size: _undefined(count * size)
    kinds.Undefined = types.SimpleNamespace(getUndefinedDataType=_undefined)
    kinds.Undefined1DataType = types.SimpleNamespace(dataType="undefined1")
    symbol = types.ModuleType("ghidra.program.model.symbol")
    symbol.SourceType = types.SimpleNamespace(IMPORTED=IMPORTED, USER_DEFINED=USER)
    symbol.SourceType.DEFAULT, symbol.SymbolType = "DEFAULT", types.SimpleNamespace(LABEL="Label")
    address = types.ModuleType("ghidra.program.model.address")
    address.AddressSet = _Ranges
    utilities = types.ModuleType("ghidra.program.util")
    utilities.GhidraProgramUtilities = types.SimpleNamespace(isAnalyzed=lambda p: p.analyzed)
    commands = types.ModuleType("ghidra.app.cmd.function")
    commands.CreateFunctionCmd = types.SimpleNamespace(
        getFunctionBody=lambda program, at, others, monitor: program.functions[at].flow)
    helpers = types.ModuleType("ghidra.app.util")
    helpers.PseudoDisassembler = lambda program: types.SimpleNamespace(
        isValidSubroutine=lambda at, existing, terminate: at in program.valid)
    tasks = types.ModuleType("ghidra.util.task")
    tasks.TaskMonitor = types.SimpleNamespace(DUMMY=None)
    fakes = {n: types.ModuleType(n) for n in (
        "ghidra", "ghidra.program", "ghidra.program.model", "ghidra.app", "ghidra.app.cmd", "ghidra.util")}
    fakes.update({m.__name__: m for m in (kinds, symbol, address, utilities, commands, helpers, tasks)})
    before = {n: sys.modules.get(n) for n in fakes}
    sys.modules.update(fakes)
    try:
        return work()
    finally:
        for name, module in before.items():
            if module is None:
                del sys.modules[name]
            else:
                sys.modules[name] = module


def _by_the_facade(pm, program, **options):
    facade = GhidraFacade(program, program)
    moved = _with_ghidra(lambda: facade.move_symbols(pm.misplaced_in_ghidra(), **options))
    assert facade.errors == []
    return moved


def _by_the_script(pm, program, folder, clean=False, said=None, ask=None):
    """PS3_ImportSymbols.py itself, with the file ``analyze --symbols`` writes."""
    path = os.path.join(str(folder), "syms.txt")
    write_symbols(pm, path)
    if said is None:
        said = []
    args = [path] + (["--clean-conflicting-data"] if clean else [])
    scope = {
        "currentProgram": program,
        "getScriptArgs": lambda: args,
        "isRunningHeadless": lambda: ask is None,
        "askYesNo": ask,
        "askFile": lambda *_: types.SimpleNamespace(getAbsolutePath=lambda: path),
        "getFunctionAt": lambda at: types.SimpleNamespace(setName=lambda *_: None),
        "disassemble": program.disassemble,
        "monitor": None,
        "print": lambda text: said.append(text),
    }
    with open(os.path.join(SCRIPTS, "PS3_ImportSymbols.py"), encoding="utf-8") as fh:
        code = compile(fh.read(), "PS3_ImportSymbols.py", "exec")
    _with_ghidra(lambda: exec(code, scope))
    (line,) = [t for t in said if "moved" in t]
    return int(line.split("moved ")[1].split()[0])


RIGHT = {(address, name) for name, (address, _, _, _) in P.SYMBOLS.items()}


def _check_in_place(program, pm):
    assert program.names() == RIGHT
    assert {a: d.size for a, d in program.data.items()} == {P.COUNTERS: 0x80}
    assert program.entries == {a for a, _ in RIGHT}
    # .cellFsRead's offset is 0, where .first has its function. Whichever name the
    # loader gave that function, none is left with the name of an import stub.
    assert not {f.name for f in program.functions.values()} & {".cellFsRead", ".cellFsOpen"}


def test_every_misplaced_symbol_is_listed_with_its_address():
    pm = analyze(P.build()[0], Options())
    got = {s.name: (s.was, s.address) for s in pm.misplaced_in_ghidra()}
    assert got == {".cellFsRead": (0, 0x400), ".cellFsOpen": (0x20, 0x420),
                   "g_counters": (0x40, P.COUNTERS), "pick": (0, P.OPD), "helper": (8, P.OPD + 8)}


def test_the_analyze_script_puts_them_in_place():
    pm = analyze(P.build()[0], Options())
    program = _Program().load(pm)
    assert (0x40, "g_counters") in program.names() and 0x40 in program.data
    assert _by_the_facade(pm, program, clean_conflicting_data=True) == 5
    _check_in_place(program, pm)


def test_the_import_symbols_script_puts_them_in_place(tmp_path):
    pm = analyze(P.build()[0], Options())
    program = _Program().load(pm)
    assert _by_the_script(pm, program, tmp_path, clean=True) == 5
    _check_in_place(program, pm)


def test_doing_it_twice_or_on_the_corrected_copy_changes_nothing():
    pm = analyze(P.build()[0], Options())
    program = _Program().load(pm)
    _by_the_facade(pm, program, clean_conflicting_data=True)
    assert _by_the_facade(pm, program) == 0
    _check_in_place(program, pm)
    corrected = analyze(pm.image_to_load(), Options())
    assert corrected.misplaced_in_ghidra() == []


def test_what_the_user_set_stays(tmp_path):
    pm = analyze(P.build()[0], Options())
    for move in (lambda pm, p: _by_the_facade(pm, p, clean_conflicting_data=True),
                 lambda pm, p: _by_the_script(pm, p, tmp_path, clean=True)):
        program = _Program().load(pm)
        program.createLabel(0x40, "my_label", USER)
        program.createLabel(0x40, "g_counters", USER)  # the same name, set by hand
        program.data[0x40] = _Data(0x40, 4, "my_struct")
        move(pm, program)
        assert {(0x40, "my_label"), (0x40, "g_counters")} <= program.names()
        assert program.data[0x40].type_name == "my_struct"


def test_code_that_auto_analysis_gave_up_on_is_disassembled(tmp_path):
    # Auto-analysis ran first: it stopped where g_counters lay over the switch.
    pm = analyze(P.build()[0], Options())
    for move in (lambda pm, p: _by_the_facade(pm, p, clean_conflicting_data=True),
                 lambda pm, p: _by_the_script(pm, p, tmp_path, clean=True)):
        program = _Program().load(pm)
        program.marks = [_Mark(0x44, "Failed to disassemble at 00000044 due to conflicting data"),
                         _Mark(0x300, "Unable to disassemble: something else")]
        move(pm, program)
        assert 0x44 in program.code
        assert [m.at for m in program.marks] == [0x300], "the other mark is not ours"


def test_a_file_whose_symbols_are_addresses_has_nothing_to_move(elf_bytes, tmp_path):
    for data in (elf_bytes, P.build(section_relative=False)[0]):
        pm = analyze(data, Options())
        assert pm.misplaced_in_ghidra() == []
        path = os.path.join(str(tmp_path), "syms.txt")
        write_symbols(pm, path)
        with open(path, encoding="utf-8") as fh:
            assert "MISPLACED" not in fh.read()


def test_matching_user_data_needs_explicit_cleanup(tmp_path):
    from contextlib import redirect_stdout
    from io import StringIO
    from unittest.mock import patch

    from cellscope.cli import build_parser

    with patch.dict(P.SYMBOLS, {"g_count": (P.DATA + 0xC0, 3, 4, 0x11)}):
        pm = analyze(P.build()[0], Options())
        for clean in (False, True):
            for script in ("facade", "import"):
                program = _Program().load(pm)
                yours = {0x40: _Data(0x40, 128, "undefined1[128]"),
                         0xC0: _Data(0xC0, 4, "undefined4")}
                program.data.update(yours)
                program.marks = [_Mark(a, "conflicting data") for a in yours]
                if script == "facade":
                    output = StringIO()
                    with redirect_stdout(output):
                        options = {"clean_conflicting_data": True} if clean else {}
                        assert _by_the_facade(pm, program, **options) == 6
                    summary = output.getvalue()
                else:
                    lines = []
                    assert _by_the_script(pm, program, tmp_path, clean, lines) == 6
                    summary = "\n".join(lines)
                assert (P.COUNTERS, "g_counters") in program.names()
                for at, unit in yours.items():
                    if clean:
                        assert at not in program.data and at in program.code
                    else:
                        assert program.data.get(at) is unit and at not in program.code
                        assert "kept data at 0x%08X" % at in summary
                assert [m.at for m in program.marks] == ([] if clean else list(yours))
            args = ["ghidra-import", "a.prx"] + (["--clean-conflicting-data"] if clean else [])
            assert build_parser().parse_args(args).clean_conflicting_data is clean


def test_gui_cleanup_requires_yes_and_reports_the_count_last(tmp_path):
    from unittest.mock import patch

    data = P.build()[0]
    pm = analyze(data, Options())
    for name in ("PS3_Analyze.py", "PS3_ImportSymbols.py"):
        for answer in (False, True):
            program = _Program().load(pm)
            original = program.data[0x40]
            lines, asked = [], []

            def ask(title, question):
                if "sweep" in question:
                    return False
                assert program.data.get(0x40) is original
                assert (0x40, "g_counters") in program.names()
                asked.append(question)
                return answer

            if name == "PS3_ImportSymbols.py":
                _by_the_script(pm, program, tmp_path, clean=not answer, said=lines, ask=ask)
            else:
                path = os.path.join(SCRIPTS, name)
                scope = {"__file__": path, "currentProgram": program, "print": lines.append,
                         "isRunningHeadless": lambda: False, "askYesNo": ask,
                         "getScriptArgs": lambda: [] if answer else ["--clean-conflicting-data"]}
                facade = GhidraFacade(program, program)
                with open(path, encoding="utf-8") as fh:
                    code = compile(fh.read(), path, "exec")
                with patch("cellscope.ghidra.compat.facade_from_globals", return_value=facade), \
                        patch.object(facade, "original_file_bytes", return_value=data), \
                        patch("cellscope.ghidra.apply.find_load_delta", return_value=0), \
                        patch("cellscope.ghidra.apply.apply_program_map", return_value="done"):
                    _with_ghidra(lambda: exec(code, scope))
            assert len(asked) == 1
            if answer:
                assert 0x40 not in program.data
            else:
                assert program.data[0x40] is original
            assert "kept %d data unit" % (0 if answer else 1) in lines[-1]
            assert "--clean-conflicting-data" in lines[-1] and "ghidra-import" in lines[-1]
