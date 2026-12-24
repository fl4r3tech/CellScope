# PS3_ImportSymbols.py: apply a `cellscope` symbol export to the open program.
# @author cellscope
# @category PS3
# @menupath Tools.PS3.Import cellscope symbols
#
# Deliberately written to run under BOTH PyGhidra and legacy Jython, and to
# import nothing from `cellscope`. That makes it the escape hatch: if the Python
# situation in your Ghidra install is broken, you can still do the analysis
# headlessly on the command line
#
#     cellscope analyze EBOOT.elf --symbols syms.txt
#
# and get every name into Ghidra with this one file. No extension, no build, no
# version-matched .zip release.
#
# Input format (one per line, `#` comments ignored):
#     0x00123456 MyFunction
#     # TOC_BASE 0x00F00000
#     # TOC_RANGE 0x00123000 0x001230FC 0x00F0FFB0   (start, last insn, r2)
#
# TOC_RANGE lines come from programs with more than one TOC: each function in
# another TOC group gets its own r2 over its own body, after TOC_BASE is set
# everywhere.
#
#     # MISPLACED 0x00000040 0x00041040 128 og g_counters   (from, to, size, flags)
#
# MISPLACED lines come from a PRX whose symbol table holds offsets. Ghidra's
# loader takes them for addresses, so its labels and data land on code. They are
# moved before any name is applied. In a program made by ghidra-import, or from
# the file `relocs --out` writes, there is nothing to move and nothing changes.
#
#     # BODY 0x0003E3EC 0x0003E52C   (start and end of a function)
#
# BODY lines come for each function with a name, and for one with a global label
# inside. Auto-analysis makes a function at such a label, and one behind a first
# instruction that branches to the next. With its whole body from the start, a
# function is left alone. When auto-analysis ran first, --clean-conflicting-data
# puts it together again.
#
#     # REFERENCE 0x0003E3F0 0x00041040 READ   (from, to, Ghidra's name for the type)
#
# REFERENCE lines are the references PS3_Analyze.py adds in the functions that
# auto-analysis may cut. This script does not add them. It needs to know them,
# because Ghidra keeps them like the ones you make by hand, and a piece with one
# of yours stays.
#
# This script brings names, bodies, r2 and the repairs above. It does less than
# PS3_Analyze.py: no switch tables, references, import signatures or calls through
# pointers, and none of the other functions that have no name. Code that is reached only through a
# switch table stays undefined bytes unless Ghidra reads the table by itself.

import bisect
import re

LINE = re.compile(r"^\s*(0[xX][0-9a-fA-F]+|[0-9a-fA-F]{6,16})\s+(\S.*?)\s*$")
TOC = re.compile(r"^#\s*TOC_BASE\s+(0[xX][0-9a-fA-F]+)")
TOC_RANGE = re.compile(
    r"^#\s*TOC_RANGE\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)"
)

MISPLACED = re.compile(
    r"^#\s*MISPLACED\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+(\S.*?)\s*$"
)

BODY = re.compile(r"^#\s*BODY\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)\s*$")

REFERENCE = re.compile(r"^#\s*REFERENCE\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)\s+(\w+)\s*$")

# The bookmark types that Ghidra's loaders and analyzers set.
ANALYZER_BOOKMARKS = ("Analysis", "Error", "Info", "Warning")


def move_symbols(space, symbols, clean_conflicting_data=False, kept=None, freed=None):
    """GhidraFacade.move_symbols in src/cellscope/ghidra/compat.py, without cellscope
    and in Python 2 syntax. Change both. Returns how many were at the wrong address.
    *freed* gets the first and last address of each piece of data removed."""
    from ghidra.program.model.data import Undefined
    from ghidra.program.model.symbol import SourceType

    table = currentProgram.getSymbolTable()  # noqa: F821
    listing = currentProgram.getListing()  # noqa: F821
    functions = currentProgram.getFunctionManager()  # noqa: F821
    moved = 0
    if kept is None:
        kept = {}
    if freed is None:
        freed = []
    for old, new, size, flags, name in symbols:
        if "n" in flags:
            continue
        was = space.getAddress(old)
        fn = functions.getFunctionAt(was)
        if (fn is not None and str(fn.getName()) == name
                and fn.getSymbol().getSource() == SourceType.IMPORTED):
            functions.removeFunction(was)
        found = [x for x in table.getSymbols(was)
                 if str(x.getName()) == name and x.getSource() == SourceType.IMPORTED]
        if not found:
            continue
        moved += 1
        for x in found:
            x.delete()
        if "g" in flags and "e" not in flags:
            table.removeExternalEntryPoint(was)
        data = listing.getDefinedDataAt(was)
        if data is None:
            continue
        if (clean_conflicting_data and "o" in flags and size > 0
                and data.getLength() == size
                and data.getDataType().isEquivalent(Undefined.getUndefinedDataType(size))):
            listing.clearCodeUnits(was, data.getMaxAddress(), False)
            freed.append((old, old + size - 1))
            kept.pop(old, None)
        else:
            kept[old] = data.getLength()
    for address, length in sorted(kept.items()):
        print("cellscope: kept data at 0x%08X (%d bytes), may block disassembly"
              % (address, length))
    if not moved:
        return 0
    for old, new, size, flags, name in symbols:
        at = space.getAddress(new)
        if not currentProgram.getMemory().contains(at):  # noqa: F821
            continue
        if not [x for x in table.getSymbols(at) if str(x.getName()) == name]:
            table.createLabel(at, name, SourceType.IMPORTED)
        if "g" in flags:
            table.addExternalEntryPoint(at)
        if "o" in flags and size > 0 and listing.getDefinedDataAt(at) is None:
            try:
                listing.createData(at, Undefined.getUndefinedDataType(size))
            except Exception:
                pass
    marks = currentProgram.getBookmarkManager()  # noqa: F821
    for mark in list(marks.getBookmarksIterator("Error")):
        if (str(mark.getCategory()) != "Bad Instruction"
                or "conflicting data" not in str(mark.getComment())):
            continue
        at = mark.getAddress()
        first = int(at.getOffset())
        if not [1 for lo, hi in freed if first <= hi and lo <= first + 3]:
            continue
        if listing.getInstructionAt(at) is None:
            disassemble(at)  # noqa: F821
        if listing.getInstructionAt(at) is not None:
            marks.removeBookmark(mark)
    return moved


def functions_inside(space, bodies, own=()):
    """GhidraFacade.functions_inside in src/cellscope/ghidra/compat.py, without
    cellscope and in Python 2 syntax. Change both."""
    starts = sorted(bodies)
    out = []
    for fn in currentProgram.getFunctionManager().getFunctions(True):  # noqa: F821
        at = int(fn.getEntryPoint().getOffset())
        i = bisect.bisect_left(starts, at) - 1
        if i >= 0 and at not in bodies and at < bodies[starts[i]]:
            out.append((at, str(fn.getName()), starts[i],
                        _not_from_auto_analysis(fn, starts[i], bodies[starts[i]], own)))
    return out


def _not_from_auto_analysis(fn, start, end, own=()):
    """Why the function *fn* inside start..end has to stay, or "" when nothing in it is
    anyone's work and nothing outside needs it."""
    from ghidra.program.model.symbol import SourceType

    symbol, user = fn.getSymbol(), SourceType.USER_DEFINED
    if not _is_analyzed():
        return "auto-analysis has not run"
    if symbol.getSource() == user:
        return "you named it"
    if symbol.getSource() == SourceType.IMPORTED and not symbol.isExternalEntryPoint():
        return "its label is no entry point"
    if (fn.getSignatureSource() in (user, SourceType.IMPORTED) or fn.hasCustomVariableStorage()
            or fn.isInline() or fn.hasNoReturn() or fn.getCallFixup() is not None
            or [v for v in fn.getAllVariables() if v.getSource() == user]):
        return "its flags, signature or variables are set"
    if fn.getComment() or fn.getRepeatableComment() or not fn.getTags().isEmpty():
        return "it has a comment or a tag"
    if [a for a in fn.getFunctionThunkAddresses(False) or [] if int(a.getOffset()) != start]:
        return "another function is a thunk to it"
    if [r for r in currentProgram.getReferenceManager().getReferencesTo(fn.getEntryPoint())  # noqa: F821
            if r.getReferenceType().isFlow()
            and not start <= int(r.getFromAddress().getOffset()) < end]:
        return "code outside calls it or jumps to it"
    work = _your_work_in(fn.getBody(), own)
    if work:
        return work
    return "" if _has_the_body_ghidra_finds(fn) else "its body is not the one Ghidra finds"


def _your_work_in(body, own):
    """GhidraFacade._your_work_in, the same way. Change both. *own* is a set of
    (from, to, type): the references that PS3_Analyze.py adds, which are not yours."""
    from ghidra.program.model.symbol import SourceType

    marks = currentProgram.getBookmarkManager()  # noqa: F821
    for kind in [str(k.getTypeString()) for k in marks.getBookmarkTypes()]:
        if kind not in ANALYZER_BOOKMARKS and body.intersects(marks.getBookmarkAddresses(kind)):
            return "it has a bookmark"
    refs = currentProgram.getReferenceManager()  # noqa: F821
    found = [r for at in refs.getReferenceSourceIterator(body, True)
             for r in refs.getReferencesFrom(at)]
    found += [r for at in refs.getReferenceDestinationIterator(body, True)
              for r in refs.getReferencesTo(at)]
    for r in found:
        if r.getSource() == SourceType.USER_DEFINED and not (r.isMemoryReference() and (
                int(r.getFromAddress().getOffset()), int(r.getToAddress().getOffset()),
                str(r.getReferenceType())) in own):
            return "a reference to or from it is yours"
    return ""


def _has_the_body_ghidra_finds(fn):
    """Ghidra follows the code from the entry and leaves out what is in other functions."""
    from ghidra.app.cmd.function import CreateFunctionCmd

    entry = fn.getEntryPoint()
    body = CreateFunctionCmd.getFunctionBody(currentProgram, entry, False, monitor)  # noqa: F821
    for other in currentProgram.getFunctionManager().getFunctionsOverlapping(body):  # noqa: F821
        if not other.getEntryPoint().equals(entry):
            body = body.subtract(other.getBody())
    return fn.getBody().equals(body)


def settle_functions_inside(space, found, clean=False):
    """GhidraFacade.settle_functions_inside, the same way. Change both. Returns how
    many stayed, and the starts of the functions around those."""
    functions = currentProgram.getFunctionManager()  # noqa: F821
    kept, split = 0, set()
    # move_symbols can have taken one away since, with a symbol of another place.
    found = [f for f in found if functions.getFunctionAt(space.getAddress(f[0])) is not None]
    # A function can only be put together when none of its pieces is yours.
    yours = set([start for _, _, start, why in found if why])
    for address, name, start, why in found:
        if clean and start not in yours:
            around = functions.getFunctionAt(space.getAddress(start))
            if around is not None and around.isThunk():
                # Ghidra deletes a thunk with its function. This one is a function.
                around.setThunkedFunction(None)
            functions.removeFunction(space.getAddress(address))  # leaves its name as a label
            continue
        kept += 1
        split.add(start)
        if clean and not why:
            why = "another function in there stays"
        print("cellscope: kept function %s at 0x%08X, inside the function at 0x%08X%s"
              % (name, address, start, " (%s)" % why if why else ""))
    return kept, split


def bodies_from_ghidra(space, bodies):
    """The starts of functions whose body is the loader's one byte or the one Ghidra
    finds. The others have a body that you gave them."""
    functions = currentProgram.getFunctionManager()  # noqa: F821
    out = set()
    for start in bodies:
        fn = functions.getFunctionAt(space.getAddress(start))
        if fn is not None and (fn.getBody().getNumAddresses() == 1 or _has_the_body_ghidra_finds(fn)):
            out.add(start)
    return out


def make_function(space, start, end, name=None):
    """A function with exactly the body CellScope found, or None if Ghidra refuses it.
    Left to itself Ghidra makes a thunk of one whose first instruction is a branch."""
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SourceType

    at = space.getAddress(start)
    if currentProgram.getListing().getInstructionAt(at) is None:  # noqa: F821
        return None
    try:
        return currentProgram.getFunctionManager().createFunction(  # noqa: F821
            name, at, AddressSet(at, space.getAddress(end - 1)),
            SourceType.USER_DEFINED if name else SourceType.DEFAULT)
    except Exception:
        return None


def give_bodies(space, bodies, named, from_ghidra, split):
    """Each function gets the whole body CellScope found, before Ghidra cuts it into
    pieces or after. Not one that has a body of yours, and not one with a function
    inside that was kept. One without a name is made here, the *named* ones are there."""
    from ghidra.program.model.address import AddressSet

    functions = currentProgram.getFunctionManager()  # noqa: F821
    for start in sorted(bodies):
        if start in split:
            continue
        at = space.getAddress(start)
        fn = functions.getFunctionAt(at)
        if fn is None:
            if start in named:
                continue  # Ghidra refused it above, and it is a label now
            if currentProgram.getListing().getInstructionAt(at) is None:  # noqa: F821
                disassemble(at)  # noqa: F821
            make_function(space, start, bodies[start])
        elif start in from_ghidra:
            body = AddressSet(at, space.getAddress(bodies[start] - 1))
            if fn.getBody().getNumAddresses() < body.getNumAddresses():
                try:
                    fn.setBody(body)
                except Exception:
                    pass  # it would overlap another function


def read_cleared_code(space, names, freed):
    """Disassemble what the cleared data lay over. Auto-analysis that ran before does
    not come back for it by itself.

    First the named functions that start there, then the labels there that still have
    no code. For those Ghidra's own analyzer has a test, and this uses the same one.
    Nothing is started anywhere else.
    """
    from ghidra.app.util import PseudoDisassembler
    from ghidra.program.model.address import AddressSet
    from ghidra.program.model.symbol import SymbolType

    listing = currentProgram.getListing()  # noqa: F821
    ranges = AddressSet()
    for first, last in freed:
        ranges.add(space.getAddress(first), space.getAddress(last))
    ranges = ranges.intersect(currentProgram.getMemory().getExecuteSet())  # noqa: F821
    for at in [space.getAddress(value) for value, _ in names]:
        if ranges.contains(at) and listing.getInstructionAt(at) is None:
            disassemble(at)  # noqa: F821
    check = PseudoDisassembler(currentProgram)  # noqa: F821
    relocations = currentProgram.getRelocationTable()  # noqa: F821
    symbols = currentProgram.getSymbolTable().getSymbols(ranges, SymbolType.LABEL, True)  # noqa: F821
    for at in [x.getAddress() for x in symbols]:
        if (listing.isUndefined(at, at) and not relocations.hasRelocation(at)
                and check.isValidSubroutine(at, True, False)):
            disassemble(at)  # noqa: F821


def _is_analyzed():
    from ghidra.program.util import GhidraProgramUtilities

    return GhidraProgramUtilities.isAnalyzed(currentProgram)  # noqa: F821


def _want_cleanup(misplaced, guesses):
    """Whether to delete what Ghidra may have made and you may have made too:
    data at misplaced symbols, and functions inside other functions."""
    text = []
    if misplaced:
        text.append("Delete matching undefined data at misplaced PRX symbols?\n"
                    "This can delete data you created. No keeps the data in place.")
    if guesses:
        text.append("Delete %d function%s inside other functions?\n"
                    "Auto-analysis makes these. This can delete one you created there "
                    "and did not change. No keeps them."
                    % (guesses, "" if guesses == 1 else "s"))
    if not text:
        return False
    try:
        if isRunningHeadless():  # noqa: F821
            return "--clean-conflicting-data" in list(getScriptArgs())  # noqa: F821
        return askYesNo("cellscope: repair", "\n\n".join(text))  # noqa: F821
    except NameError:
        return False


def main():
    from ghidra.program.model.symbol import SourceType

    f = askFile("cellscope symbol export", "Import")  # noqa: F821
    path = f.getAbsolutePath()

    space = currentProgram.getAddressFactory().getDefaultAddressSpace()  # noqa: F821
    created = renamed = failed = 0
    toc_base = None
    toc_ranges = []
    misplaced, names, bodies, own = [], [], {}, set()

    fh = open(path, "r")
    try:
        for raw in fh:
            line = raw.rstrip("\n")
            m_toc = TOC.match(line)
            if m_toc:
                toc_base = int(m_toc.group(1), 16)
                continue
            m_range = TOC_RANGE.match(line)
            if m_range:
                toc_ranges.append(tuple(int(g, 16) for g in m_range.groups()))
                continue
            m_mis = MISPLACED.match(line)
            if m_mis:
                old, new, size, flags, name = m_mis.groups()
                misplaced.append((int(old, 16), int(new, 16), int(size), flags, name))
                continue
            m_body = BODY.match(line)
            if m_body:
                bodies[int(m_body.group(1), 16)] = int(m_body.group(2), 16)
                continue
            m_ref = REFERENCE.match(line)
            if m_ref:
                own.add((int(m_ref.group(1), 16), int(m_ref.group(2), 16), m_ref.group(3)))
                continue
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            m = LINE.match(line)
            if not m:
                continue
            names.append((int(m.group(1), 16), m.group(2)))
    finally:
        fh.close()

    kept, freed = {}, []
    inside, functions_kept, split, from_ghidra = [], 0, set(), set()
    try:
        inside = functions_inside(space, bodies, own)
        from_ghidra = bodies_from_ghidra(space, bodies)
    except Exception as exc:
        print("cellscope: could not check the functions that are there: %s" % exc)
    going = set([(s[0], s[4]) for s in misplaced])  # these go with their symbol
    clean = _want_cleanup(len(misplaced), len([1 for f in inside if not f[3] and f[:2] not in going]))
    if misplaced:
        try:
            print("cellscope: moved %d of %d symbols that Ghidra's loader had put at the "
                  "wrong address" % (move_symbols(space, misplaced, clean, kept, freed),
                                     len(misplaced)))
        except Exception as exc:
            print("cellscope: could not move the misplaced symbols: %s" % exc)
    try:
        functions_kept, split = settle_functions_inside(space, inside, clean)
    except Exception as exc:
        print("cellscope: could not settle the functions inside others: %s" % exc)

    for addr_value, name in names:
        try:
            addr = space.getAddress(addr_value)
            fn = getFunctionAt(addr)  # noqa: F821
            if fn is None:
                disassemble(addr)  # noqa: F821
                if addr_value in bodies and addr_value not in split:
                    fn = make_function(space, addr_value, bodies[addr_value], name)
                if fn is None:
                    fn = createFunction(addr, name)  # noqa: F821
                if fn is not None:
                    created += 1
                else:
                    createLabel(addr, name, True, SourceType.USER_DEFINED)  # noqa: F821
                    created += 1
            else:
                fn.setName(name, SourceType.USER_DEFINED)
                renamed += 1
        except Exception:
            failed += 1

    try:
        if freed:
            read_cleared_code(space, names, freed)
        give_bodies(space, bodies, set([value for value, _ in names]), from_ghidra, split)
    except Exception as exc:
        print("cellscope: could not read the code that was cleared: %s" % exc)

    if toc_base is not None:
        try:
            from java.math import BigInteger

            ctx = currentProgram.getProgramContext()  # noqa: F821
            r2 = ctx.getRegister("r2")
            if r2 is not None:
                big = BigInteger(str(toc_base))
                for block in currentProgram.getMemory().getBlocks():  # noqa: F821
                    try:
                        ctx.setValue(r2, block.getStart(), block.getEnd(), big)
                    except Exception:
                        pass
                createLabel(space.getAddress(toc_base), "TOC_BASE", True,  # noqa: F821
                            SourceType.USER_DEFINED)
                print("cellscope: set r2 = 0x%08X across all blocks" % toc_base)
                others = {}
                for start, last, toc in toc_ranges:
                    try:
                        ctx.setValue(r2, space.getAddress(start), space.getAddress(last),
                                     BigInteger(str(toc)))
                        others[toc] = others.get(toc, 0) + 1
                    except Exception:
                        pass
                for toc in sorted(others):
                    createLabel(space.getAddress(toc), "TOC_BASE_%08X" % toc, True,  # noqa: F821
                                SourceType.USER_DEFINED)
                    print("cellscope: set r2 = 0x%08X on %d functions" % (toc, others[toc]))
        except Exception as exc:
            print("cellscope: could not set r2: %s" % exc)

    print("cellscope: %d created, %d renamed, %d failed" % (created, renamed, failed))
    if freed and _is_analyzed():
        print("cellscope: the code under the deleted data is in place. Run auto-analysis once "
              "more only for Ghidra's own finds there (stack variables, address tables, and "
              "the switch tables it can read, which this script does not bring).")
    if functions_kept:
        print("cellscope: kept %d function%s inside other functions. Pass "
              "--clean-conflicting-data to delete those that auto-analysis makes."
              % (functions_kept, "" if functions_kept == 1 else "s"))
    if misplaced:
        print("cellscope: kept %d data unit%s. Use ghidra-import for a fresh import "
              "or pass --clean-conflicting-data on first repair."
              % (len(kept), "" if len(kept) == 1 else "s"))


main()
