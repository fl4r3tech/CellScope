# PS3_MakeSig.py: masked PPC signature for the function under the cursor.
# @author cellscope
# @category PS3
# @runtime PyGhidra
# @menupath Tools.PS3.Make PPC Signature
#
# The successor to MakePpcSig.py. Differences that matter:
#   * wildcarding is decided by a real decoder, so a TOC reference Ghidra missed
#     is still wildcarded (the old script kept those bytes fixed, producing
#     signatures that broke on the next build);
#   * if the prologue is not unique it anchors inside the function and reports
#     the offset, instead of giving up;
#   * it verifies the signature by re-scanning before printing it.
#
# Requires PyGhidra (Python 3).

import sys


def _bootstrap():
    import os

    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (os.path.join(here, "..", "src"), os.environ.get("CELLSCOPE_SRC", "")):
        if candidate and os.path.isdir(candidate) and candidate not in sys.path:
            sys.path.insert(0, os.path.abspath(candidate))


def main():
    if sys.platform.startswith("java") or sys.version_info[0] < 3:
        print("cellscope: PS3_MakeSig needs PyGhidra (Python 3). See PS3_Analyze.py header.")
        return
    _bootstrap()

    from cellscope.analysis.sigs import ExecutableSearchSpace, make_signature, verify_signature
    from cellscope.elf.elffile import AddressSpace, Region
    from cellscope.errors import SignatureError
    from cellscope.ghidra.compat import facade_from_globals

    facade = facade_from_globals(globals())
    if facade is None:
        print("cellscope: no currentProgram.")
        return

    fn = getFunctionContaining(currentAddress)  # noqa: F821
    if fn is None:
        print("cellscope: put the cursor inside a function first.")
        return
    entry = int(fn.getEntryPoint().getOffset())
    name = fn.getName()

    # Build an AddressSpace over Ghidra's initialized blocks so the analysis core
    # searches exactly what is loaded, including any manual fixups you made.
    blocks = [b for b in currentProgram.getMemory().getBlocks() if b.isInitialized()]  # noqa: F821
    if not blocks:
        print("cellscope: no initialized memory blocks.")
        return
    lo = min(int(b.getStart().getOffset()) for b in blocks)
    hi = max(int(b.getEnd().getOffset()) + 1 for b in blocks)
    buf = bytearray(hi - lo)
    regions = []
    for b in blocks:
        start = int(b.getStart().getOffset())
        size = int(b.getSize())
        raw = getBytes(b.getStart(), size)  # noqa: F821
        buf[start - lo : start - lo + size] = bytes((x & 0xFF) for x in raw)
        flags = 4 | (2 if b.isWrite() else 0) | (1 if b.isExecute() else 0)
        regions.append(Region(start, size, start - lo, size, flags, b.getName()))

    space = AddressSpace(bytes(buf), regions, big_endian=True)
    search = ExecutableSearchSpace(space)

    try:
        sig = make_signature(space, entry, name, search=search)
    except SignatureError as exc:
        print("cellscope: %s" % exc)
        return

    ok, detail = verify_signature(sig, space, search)
    print("=" * 72)
    print(sig.to_c())
    print("")
    print("// IDA/x64dbg style: %s" % sig.to_ida_string())
    print("// verification: %s -> %s" % ("PASS" if ok else "FAIL", detail))
    for note in sig.notes:
        print("// note: %s" % note)
    print("=" * 72)


main()
