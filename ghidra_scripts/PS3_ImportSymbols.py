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

import re

LINE = re.compile(r"^\s*(0[xX][0-9a-fA-F]+|[0-9a-fA-F]{6,16})\s+(\S.*?)\s*$")
TOC = re.compile(r"^#\s*TOC_BASE\s+(0[xX][0-9a-fA-F]+)")
TOC_RANGE = re.compile(
    r"^#\s*TOC_RANGE\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)"
)

MISPLACED = re.compile(
    r"^#\s*MISPLACED\s+(0[xX][0-9a-fA-F]+)\s+(0[xX][0-9a-fA-F]+)\s+(\d+)\s+(\S+)\s+(\S.*?)\s*$"
)


def move_symbols(space, symbols, clean_conflicting_data=False, kept=None):
    """GhidraFacade.move_symbols in src/cellscope/ghidra/compat.py, without cellscope
    and in Python 2 syntax. Change both. Returns how many were at the wrong address."""
    from ghidra.program.model.data import Undefined
    from ghidra.program.model.symbol import SourceType

    table = currentProgram.getSymbolTable()  # noqa: F821
    listing = currentProgram.getListing()  # noqa: F821
    functions = currentProgram.getFunctionManager()  # noqa: F821
    moved = 0
    if kept is None:
        kept = {}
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


def _want_cleanup():
    try:
        if isRunningHeadless():  # noqa: F821
            return "--clean-conflicting-data" in list(getScriptArgs())  # noqa: F821
        return askYesNo(  # noqa: F821
            "cellscope: PRX repair",
            "Delete matching undefined data at misplaced PRX symbols?\n"
            "This can delete data you created. No keeps the data in place.",
        )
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
    misplaced, names = [], []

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
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            m = LINE.match(line)
            if not m:
                continue
            names.append((int(m.group(1), 16), m.group(2)))
    finally:
        fh.close()

    kept = {}
    if misplaced:
        clean = _want_cleanup()
        try:
            print("cellscope: moved %d of %d symbols that Ghidra's loader had put at the "
                  "wrong address" % (move_symbols(space, misplaced, clean, kept), len(misplaced)))
        except Exception as exc:
            print("cellscope: could not move the misplaced symbols: %s" % exc)

    for addr_value, name in names:
        try:
            addr = space.getAddress(addr_value)
            fn = getFunctionAt(addr)  # noqa: F821
            if fn is None:
                disassemble(addr)  # noqa: F821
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
    if misplaced:
        print("cellscope: kept %d data unit%s. Use ghidra-import for a fresh import "
              "or pass --clean-conflicting-data on first repair."
              % (len(kept), "" if len(kept) == 1 else "s"))


main()
