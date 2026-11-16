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

import re

LINE = re.compile(r"^\s*(0[xX][0-9a-fA-F]+|[0-9a-fA-F]{6,16})\s+(\S.*?)\s*$")
TOC = re.compile(r"^#\s*TOC_BASE\s+(0[xX][0-9a-fA-F]+)")


def main():
    from ghidra.program.model.symbol import SourceType

    f = askFile("cellscope symbol export", "Import")  # noqa: F821
    path = f.getAbsolutePath()

    space = currentProgram.getAddressFactory().getDefaultAddressSpace()  # noqa: F821
    created = renamed = failed = 0
    toc_base = None

    fh = open(path, "r")
    try:
        for raw in fh:
            line = raw.rstrip("\n")
            m_toc = TOC.match(line)
            if m_toc:
                toc_base = int(m_toc.group(1), 16)
                continue
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            m = LINE.match(line)
            if not m:
                continue
            addr_value = int(m.group(1), 16)
            name = m.group(2)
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
    finally:
        fh.close()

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
        except Exception as exc:
            print("cellscope: could not set r2: %s" % exc)

    print("cellscope: %d created, %d renamed, %d failed" % (created, renamed, failed))


main()
