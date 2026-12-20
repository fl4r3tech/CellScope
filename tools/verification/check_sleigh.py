"""Third opinion on the write table: what Ghidra's own p-code writes, word by word.

CellScope keeps one table of the registers each PPU instruction writes
(`src/cellscope/analysis/ppc.py`). The tests compare it with Capstone and the manuals.
This script asks Ghidra: every instruction word of `tests/capstone_writes.py` that the
table has is decoded by Ghidra's PowerPC SLEIGH description, and the general, float,
vector and condition registers, lr, ctr and xer in the output of its p-code are compared.

Ghidra refuses a word with a reserved bit set. The processor ignores those bits, so such
a word is asked again with them cleared (`tests/data/reserved_fields.tsv` has the fields
and the manual pages).

Where the two differ, REASONS says which one is right and why. A difference that has no
reason there fails the run.

Usage: python3 check_sleigh.py GHIDRA_FOLDER [--list]
Needs pyghidra and the Java that Ghidra needs (JAVA_HOME). The exit code is 1 when a
difference has no reason or coverage falls below the Ghidra 12.2 run.
"""
import collections
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
LANGUAGE = "PowerPC:BE:64:A2ALT-32addr"  # the one ghidra-import uses for the PPU

CRS = {f"cr{n}" for n in range(8)}

# (what it is, a test of (word, Ghidra's name, only in Ghidra, only in CellScope)).
# Each one was traced in Ghidra 12.2's PowerPC sources. tests/data/reserved_fields.tsv
# names the manuals.
REASONS = (
    ("Ghidra writes cr3 for a float record form. Its macro cr1flags (ppc_common.sinc, line "
     "1665) sets the last bit of cr1 in cr3 by mistake. Book I, page 111: CR1",
     lambda w, name, more, less: w >> 26 in (59, 63) and w & 1 and more == {"cr3"} and not less),
    ("Ghidra leaves cr1 out of mtfsb1. and of one form of mtfsf. Book I, pages 121, 122: CR1",
     lambda w, name, more, less: name in ("mtfsb1.", "mtfsf.") and not more and less == {"cr1"}),
    ("Ghidra leaves cr6 out of a vector compare with a record bit (altivec.sinc says "
     "\"TODO change CR6\"). VMX manual, table 4-12, page 74: CR6. Capstone has it too",
     lambda w, name, more, less: w >> 26 == 4 and w & 0x400 and not more and less == {"cr6"}),
    ("Ghidra leaves cr0 out of sradi. (ppc_instructions.sinc, line 3268, has no cr0flags). "
     "Record form, Book I, page 79: CR0. Capstone has it too",
     lambda w, name, more, less: name == "sradi." and not more and less == {"cr0"}),
    ("Ghidra writes xer in divw. with the overflow bit clear. Book I, page 58: only "
     "with the overflow bit. Capstone has no xer there either",
     lambda w, name, more, less: name == "divw." and not w & 0x400 and more == {"xer"} and not less),
    ("Ghidra writes one register for lswx. Book I, page 48: as many as XER counts, so the "
     "table has all 32",
     lambda w, name, more, less: name == "lswx" and not more and all(r[0] == "r" for r in less)),
    ("Ghidra has the embedded stvepx and stvepxl here. On the Cell these are lvrxl and lvlxl, "
     "which load a vector. VMX manual, pages 124 and 126",
     lambda w, name, more, less: name in ("stvepx", "stvepxl") and not more
     and less == {f"v{w >> 21 & 31}"}),
    ("Ghidra has msgclru, of a later ISA, where the PPU has addc r0,r0,rB. Book I, page 53",
     lambda w, name, more, less: name == "msgclru" and not more and less == {"r0", "xer"}),
    ("Ghidra leaves rt out of slbmfee and slbmfev. Book III, page 52: it "
     "moves an SLB entry to rt. Capstone has it too",
     lambda w, name, more, less: name in ("slbmfee", "slbmfev") and not more
     and less == {f"r{w >> 21 & 31}"}),
    ("Ghidra's mtcrf assigns all 8 fields, and the ones not in the mask get their own value "
     "back. Book I, page 83: only the fields in the mask change",
     lambda w, name, more, less: name in ("mtcrf", "mtocrf") and more <= CRS and not less),
    ("A nop: r0 gets its own value back",
     lambda w, name, more, less: w in (0x60000000, 0x68000000) and more == {"r0"} and not less),
    ("bcctr that counts down is an invalid form (Book I, page 25). The table counts ctr, "
     "and lr with the link bit, as written, so nothing stale is kept",
     lambda w, name, more, less: name in ("bcctr", "bcctrl") and not w >> 21 & 4 and not more
     and less <= {"ctr", "lr"}),
)


def _registers(language):
    """{offset in the register space: the name the comparison uses}"""
    out = {}
    for reg in language.getRegisters():
        name = str(reg.getName())
        got = re.fullmatch(r"(r|f|cr)\d+", name) and name
        vector = re.fullmatch(r"vr?(\d+)(_.*)?", name)
        if vector:
            got = "v" + vector.group(1)
        elif name in ("LR", "CTR", "XER"):
            got = name.lower()
        elif name.startswith("xer_"):
            got = "xer"
        if got:
            first = int(reg.getOffset())
            for k in range(first, first + int(reg.getMinimumByteSize())):
                assert out.setdefault(k, got) == got, name
    return out


def sleigh(ghidra):
    """A function: word -> (Ghidra's mnemonic, registers its p-code writes), or None."""
    os.environ["GHIDRA_INSTALL_DIR"] = ghidra
    import pyghidra

    if not pyghidra.started():
        pyghidra.start()
    import jpype
    from ghidra.app.util import PseudoInstruction
    from ghidra.program.database import ProgramDB
    from ghidra.program.disassemble import DisassemblerContextImpl
    from ghidra.program.model.lang import LanguageID, UnknownInstructionException
    from ghidra.program.model.mem import ByteMemBufferImpl
    from ghidra.program.util import DefaultLanguageService
    from java.lang import Object

    language = DefaultLanguageService.getLanguageService().getLanguage(LanguageID(LANGUAGE))
    program = ProgramDB("check_sleigh", language, language.getDefaultCompilerSpec(), Object())
    at = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x100000)
    names = _registers(language)

    def ask(word):
        raw = [b - 256 if b > 127 else b for b in word.to_bytes(4, "big")]
        memory = ByteMemBufferImpl(at, jpype.JArray(jpype.JByte)(raw), True)
        context = DisassemblerContextImpl(program.getProgramContext())
        try:
            ins = PseudoInstruction(at, language.parse(memory, context, False), memory, context)
        except UnknownInstructionException:
            return None
        out = set()
        for op in ins.getPcode():
            to = op.getOutput()
            if to is not None and to.isRegister():
                first = int(to.getOffset())
                out.update(names[k] for k in range(first, first + int(to.getSize())) if k in names)
        return str(ins.getMnemonicString()), out

    return ask


def check(ghidra, show=False, out=print):
    """Compare every word. True when each difference has a reason."""
    sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "tests")]
    import capstone_writes
    import test_review3_register_writes as table
    from cellscope.analysis import ppc

    ask, reserved = sleigh(ghidra), table._reserved()
    groups = {"read by Capstone": collections.Counter(), "not read by Capstone": collections.Counter()}
    reasons, unexplained, nothing = collections.Counter(), [], collections.Counter()
    for word in sorted(set(capstone_writes.every_word())):
        if ppc._what_it_writes(word) is None:
            continue
        seen = capstone_writes.writes(word) is not None
        count = groups["read by Capstone" if seen else "not read by Capstone"]
        count["words"] += 1
        plain, got = word, ask(word)
        if got is None:
            plain = word & ~reserved.get(table._key(word), 0)
            got = ask(plain) if plain != word else None
            count["as they are" if got is None else "without reserved bits"] += got is not None
        else:
            count["as they are"] += 1
        if got is None:
            count["not decoded"] += 1
            nothing[ppc.decode(word).mnemonic if word >> 26 != 4 else f"op4 {word & 0x7FF}"] += 1
            continue
        name, theirs = got
        ours = table._names(ppc.writes(ppc.decode(word)))
        if theirs == ours:
            count["same"] += 1
            continue
        count["different"] += 1
        why = next((text for text, fits in REASONS
                    if fits(plain, name, theirs - ours, ours - theirs)), None)
        if why is None:
            unexplained.append((word, name, sorted(theirs - ours), sorted(ours - theirs)))
        else:
            reasons[why] += 1

    for label, count in groups.items():
        out(f"{label}: " + ", ".join(f"{count[k]} {k}" for k in (
            "words", "as they are", "without reserved bits", "not decoded", "same", "different")))
    out(f"differences with a reason: {sum(reasons.values())}")
    for why, n in reasons.most_common():
        out(f"  {n:5}  {why}")
    out(f"differences without a reason: {len(unexplained)}")
    for word, name, more, less in unexplained if show else unexplained[:40]:
        out(f"  {word:#010x} {name}: only Ghidra {more}, only CellScope {less}")
    if show:
        out("not decoded by Ghidra either way: "
            + ", ".join(f"{k} ({n})" for k, n in sorted(nothing.items())))
    return _coverage(groups, out) and not unexplained


def _coverage(groups, out):
    # REVIEW_FINDINGS.md, R4-11. An undecoded word is not an agreement.
    enough = True
    for label, words, minimum in (("read by Capstone", 24390, 24296),
                                  ("not read by Capstone", 8112, 8008)):
        counts = groups[label]
        decoded = counts["same"] + counts["different"]
        if counts["words"] != words or decoded < minimum:
            out(f"{label}: expected {words} words and at least {minimum} decodes, "
                f"got {counts['words']} and {decoded}")
            enough = False
    return enough


def main(argv):
    show = "--list" in argv
    argv = [a for a in argv if a != "--list"]
    if len(argv) != 2 or not os.path.isdir(argv[1]):
        print(__doc__.strip())
        return 2
    return 0 if check(argv[1], show) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
