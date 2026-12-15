"""Independent check: does every path into an sc load the same r11 constant?

Shares no code with CellScope. Instructions are decoded by Capstone 6 (its
operand access flags say which registers an instruction writes), and the ELF
is read by the small loader below. Needs `pip install "capstone>=6"`.

Backward search over the raw code of the containing function (bounds = Ghidra's
function entries from the Ps3GhidraScripts run). Predecessors of an address are
the instruction before it (unless that one never falls through) and every
branch inside the bounds that targets it, backward branches included. A path
ends at an `li r11, K`, or fails at any other write of r11, at a call (anything
that writes the link register, conditional calls included) or at the function
entry. `sc` (only the word 0x44000002) is treated two ways: as leaving r11
alone, and as clobbering it.

Usage: python3 allpaths.py BINARY STATE ADDRESS...
"""
import bisect
import struct
import sys

import capstone
from capstone import ppc as cppc

SC = 0x44000002
LI_R11 = 0x39600000  # addi r11, r0, K

_MD = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)
_MD.detail = True
_ACCESS_WRITE = 2


class Image:
    """PT_LOAD segments of a big-endian ELF32 or ELF64 file."""

    def __init__(self, data):
        if data[:4] != b"\x7fELF" or data[5] != 2:
            raise ValueError("not a big-endian ELF")
        is64 = data[4] == 2
        if is64:
            phoff, = struct.unpack_from(">Q", data, 0x20)
            phentsize, phnum = struct.unpack_from(">HH", data, 0x36)
        else:
            phoff, = struct.unpack_from(">I", data, 0x1C)
            phentsize, phnum = struct.unpack_from(">HH", data, 0x2A)
        self.segs = []
        for k in range(phnum):
            at = phoff + k * phentsize
            if is64:
                ptype, _, off, vaddr, _, filesz, _, _ = struct.unpack_from(">IIQQQQQQ", data, at)
            else:
                ptype, off, vaddr, _, filesz, _, _, _ = struct.unpack_from(">IIIIIIII", data, at)
            if ptype == 1:
                self.segs.append((vaddr, data[off:off + filesz]))

    def u32(self, addr):
        for vaddr, blob in self.segs:
            if vaddr <= addr and addr + 4 <= vaddr + len(blob):
                return struct.unpack_from(">I", blob, addr - vaddr)[0]
        return None


def insn(word, addr):
    """``(mnemonic, writes, target, link, falls)`` for one word."""
    got = list(_MD.disasm(struct.pack(">I", word), addr))
    if not got:
        return None
    i = got[0]
    writes = set()
    for op in i.operands:
        if op.type == cppc.PPC_OP_REG and op.access & _ACCESS_WRITE:
            writes.add(i.reg_name(op.reg))
    m = i.mnemonic
    # Update forms (lwzu, stdux ...) also write their base register.
    if (m.endswith("u") or m.endswith("ux")) and m[0] in "ls" and m not in ("sync",):
        for op in i.operands:
            if op.type == cppc.PPC_OP_MEM:
                writes.add(i.reg_name(op.mem.base))
    implicit = {i.reg_name(r) for r in i.regs_write}
    link = "lr" in implicit and m not in ("mtlr",)
    target = None
    if i.group(capstone.CS_GRP_BRANCH_RELATIVE):
        for op in i.operands:
            if op.type == cppc.PPC_OP_IMM:
                target = op.imm & 0xFFFFFFFF
    opcd = word >> 26
    always_b = opcd == 18  # b / ba / bl / bla
    bo = (word >> 21) & 0x1F
    always_reg = opcd == 19 and (bo & 0x14) == 0x14 and ((word >> 1) & 0x3FF) in (16, 528)
    falls = link or not (always_b or always_reg)
    return m, writes, target, link, falls


def check(u32, lo, hi, site, sc_kills):
    """``(set of K found, reasons a path failed)`` for the sc at *site*."""
    decoded = {}

    def at(x):
        if x not in decoded:
            w = u32(x)
            decoded[x] = (w, insn(w, x) if w is not None else None)
        return decoded[x]

    preds = {}
    for x in range(lo, hi, 4):
        w, d = at(x)
        if d is None:
            continue
        _, _, target, link, _ = d
        if target is not None and not link and lo <= target < hi:
            preds.setdefault(target, set()).add(x)
    found, seen, stack, bad = set(), set(), [], []

    def push_preds(x):
        if x == lo:
            bad.append("reaches function entry")
            return
        w, d = at(x - 4)
        if d is not None and d[4]:
            stack.append(x - 4)
        stack.extend(preds.get(x, ()))

    push_preds(site)
    while stack:
        x = stack.pop()
        if x in seen:
            continue
        seen.add(x)
        w, d = at(x)
        if d is None:
            bad.append(f"undecodable word at {x:#x}")
            continue
        if (w & 0xFFFF0000) == LI_R11:
            found.add(w & 0xFFFF)
            continue
        m, writes, _, link, _ = d
        if "r11" in writes:
            bad.append(f"other r11 write at {x:#x} ({m})")
            continue
        if link:
            bad.append(f"call at {x:#x} ({m})")
            continue
        if w == SC and sc_kills:
            bad.append(f"sc at {x:#x}")
            continue
        push_preds(x)
    return found, bad


def verdict(found, bad):
    if len(found) == 1 and not bad:
        return f"r11 = {sorted(found)[0]} on every path"
    return f"not settled: values {sorted(found)}, {bad[:3]}"


def main(argv):
    if len(argv) < 4:
        print(__doc__.strip())
        return 2
    with open(argv[1], "rb") as fh:
        image = Image(fh.read())
    entries = sorted(int(line.split("\t")[1], 16) for line in open(argv[2])
                     if line.startswith("fn\t"))
    for s in (int(x, 16) for x in argv[3:]):
        i = bisect.bisect_right(entries, s) - 1
        lo = entries[i]
        hi = entries[i + 1] if i + 1 < len(entries) else s + 0x4000
        for kills in (False, True):
            print(hex(s), "sc clobbers r11" if kills else "sc keeps r11   ",
                  verdict(*check(image.u32, lo, hi, s, kills)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
