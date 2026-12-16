"""Second check: does every path into an sc load the same r11 constant?

Runs without CellScope. Instructions are decoded by Capstone 6 (its operand
access flags say which registers an instruction writes), and the ELF is read by
the small loader below. Needs `pip install "capstone>=6"`.

What agreement with CellScope shows: neither one misread an instruction there
that the other reads right. What it does not show: that no path was missed.
Both find the ways into an instruction by the same method, the instruction
before it and the direct branches to it, so a computed jump (bctr) that lands
before an sc is missed by both. The verdict names every computed jump in the
function. A jump from another function is not looked for.

Backward search over the raw code of the containing function (bounds = Ghidra's
function entries from the Ps3GhidraScripts run). Predecessors of an address are
the instruction before it (unless that one never falls through) and every
branch inside the bounds that targets it, backward branches included. A path
ends at an `li r11, K`, or fails at any other write of r11, at a call (anything
that writes the link register, conditional calls included) or at the function
entry. `sc` (only the word 0x44000002) is treated two ways: as leaving r11
alone, and as clobbering it. A way in that cannot be read (no such word in the
file, or one Capstone does not decode) fails the path. An address that does not
hold the word 0x44000002 gets no verdict and the exit code is 1.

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
    # Capstone names only the first register of lmw and lswi.
    if m in ("lmw", "lswi"):
        first, *rest = (t.strip() for t in i.op_str.split(","))
        first = int(first[1:])
        count = 32 - first if m == "lmw" else ((int(rest[-1], 0) or 32) + 3) // 4
        writes.update(f"r{(first + k) % 32}" for k in range(count))
    implicit = {i.reg_name(r) for r in i.regs_write}
    link = "lr" in implicit and m not in ("mtlr",)
    opcd = word >> 26
    # Capstone decodes every b and bc form, but marks only the relative ones
    # as branches, so the target comes from the word: LI or BD, plus the
    # address unless AA is set.
    target = None
    if opcd in (16, 18):
        top = 0x8000 if opcd == 16 else 0x2000000
        disp = word & (2 * top - 1) & ~3
        if disp & top:
            disp -= 2 * top
        target = (disp if word & 2 else addr + disp) & 0xFFFFFFFF
    always_b = opcd == 18  # b / ba / bl / bla
    bo = (word >> 21) & 0x1F
    always_reg = opcd == 19 and (bo & 0x14) == 0x14 and ((word >> 1) & 0x3FF) in (16, 528)
    falls = link or not (always_b or always_reg)
    return m, writes, target, link, falls


def computed_jumps(u32, lo, hi):
    """Addresses in ``[lo, hi)`` of jumps through CTR, whose targets are not known."""
    return [x for x in range(lo, hi, 4)
            if (u32(x) or 0) >> 26 == 19 and (u32(x) >> 1) & 0x3FF == 528 and not u32(x) & 1]


def check(u32, lo, hi, site, sc_kills):
    """``(set of K found, reasons a path failed)`` for the sc at *site*."""
    if site % 4 or not lo <= site < hi or u32(site) != SC:
        word = None if site % 4 else u32(site)
        what = "no word there" if word is None else f"the word is {word:#010x}"
        return set(), [f"not an sc at {site:#x}: {what}"]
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
        if d is None or d[4]:  # one that cannot be read is reported when popped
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
            bad.append(f"no word in the file at {x:#x}" if w is None
                       else f"undecodable word {w:#010x} at {x:#x}")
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


def verdict(found, bad, jumps=()):
    if len(found) == 1 and not bad:
        text = f"r11 = {sorted(found)[0]} on every path"
        if jumps:
            text += (f" of direct branches. Not followed: {len(jumps)} computed jump"
                     f"{'s' if len(jumps) > 1 else ''} at {', '.join(map(hex, jumps))}")
        return text
    return f"not settled: values {sorted(found)}, {bad[:3]}"


def main(argv):
    if len(argv) < 4:
        print(__doc__.strip())
        return 2
    with open(argv[1], "rb") as fh:
        image = Image(fh.read())
    entries = sorted(int(line.split("\t")[1], 16) for line in open(argv[2])
                     if line.startswith("fn\t"))
    status = 0
    for s in (int(x, 16) for x in argv[3:]):
        i = bisect.bisect_right(entries, s) - 1
        if s % 4 or image.u32(s) != SC:
            print(hex(s), "not an sc instruction, no verdict")
            status = 1
            continue
        if i < 0:
            print(hex(s), "before the first function, no verdict")
            status = 1
            continue
        lo = entries[i]
        hi = entries[i + 1] if i + 1 < len(entries) else s + 0x4000
        jumps = computed_jumps(image.u32, lo, hi)
        for kills in (False, True):
            print(hex(s), "sc clobbers r11" if kills else "sc keeps r11   ",
                  verdict(*check(image.u32, lo, hi, s, kills), jumps))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv))
