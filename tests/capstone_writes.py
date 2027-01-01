"""Every register one instruction writes, as Capstone 6 tells it.

Shares no code with CellScope. Where Capstone's own lists stop short, the rest is
worked out here from the operands it prints and the PowerPC manual:

* the base register of an update form (it marks the memory, not the register)
* every register after the first one of ``lmw`` and ``lswi``
* the condition fields in the mask of ``mtcrf``, and the field a condition bit is in
* ``cr0`` of a compare, which it leaves out of the operands
* ``xer``, for ``mtxer`` and ``mcrxr``
* ``ctr``: it names it for every conditional branch, but only the forms that count
  down (the third bit of BO is 0) write it
"""

import capstone
from capstone import ppc as cppc

_MD = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)
_MD.detail = True

SPLIT = (4, 19, 30, 31, 59, 63)  # primary opcodes with an extended opcode
# rt, ra, rb. Some instructions need a field to be 0 or a multiple of 4, and
# mtspr needs the number of a special register in ra: 1 xer, 8 lr, 9 ctr.
FIELDS = ((9, 10, 12), (8, 12, 0), (0, 10, 12), (20, 0, 0), (29, 3, 9), (0, 0, 0), (1, 0, 0),
          (0, 0, 12))
PLAIN_FIELDS = FIELDS + ((9, 1, 0), (9, 8, 0), (9, 9, 0), (9, 0, 12), (12, 10, 12), (9, 17, 0))


def every_word():
    """Every primary and extended opcode, each with several register fields."""
    for op in range(64):
        for rt, ra, rb in (FIELDS if op in SPLIT else PLAIN_FIELDS):
            base = (op << 26) | (rt << 21) | (ra << 16) | (rb << 11)
            for low in (range(2048) if op in SPLIT else range(4)):
                yield base | low
    for rt, ra, rb in PLAIN_FIELDS[len(FIELDS):]:  # mtspr, mfspr, mtcrf, lswi, mftb
        for xo in (339, 467, 144, 19, 597, 371):
            yield (31 << 26) | (rt << 21) | (ra << 16) | (rb << 11) | (xo << 1)


def writes(word, addr=0x00100000):
    """``(mnemonic, names of the registers it writes)``, or None."""
    i = next(_MD.disasm(word.to_bytes(4, "big"), addr), None)
    if i is None:
        return None
    m = i.mnemonic
    out = set()
    for op in i.operands:
        if op.type == cppc.PPC_OP_REG and op.access & 2:
            name = i.reg_name(op.reg)
            out.add(f"cr{int(name) // 4}" if name.isdigit() else name)
        elif op.type == cppc.PPC_OP_MEM and m[0] in "ls" and m.endswith(("u", "ux")):
            # It prints 0 for r0. Such a form is invalid, but as the manual writes it
            # (Book I, page 37: RA <- EA) the register changes.
            base = i.reg_name(op.mem.base)
            out.add("r0" if base == "0" else base)
    out |= {n for n in (i.reg_name(r) for r in i.regs_write)
            if n in ("lr", "ctr", "xer") or n.startswith("cr")}
    if word >> 26 in (16, 19) and word >> 21 & 4:
        out.discard("ctr")
    if m.startswith("cmp") and not any(n.startswith("cr") for n in out):
        out.add("cr0")
    if m in ("mtxer", "mcrxr"):
        out.add("xer")
    texts = [t.strip() for t in i.op_str.split(",")]
    if m == "lmw":
        out |= {f"r{r}" for r in range(int(texts[0][1:]), 32)}
    elif m == "lswi":
        count = int(texts[2], 0) or 32
        out |= {f"r{(int(texts[0][1:]) + k) % 32}" for k in range((count + 3) // 4)}
    elif m in ("mtcrf", "mtocrf"):
        out |= {f"cr{k}" for k in range(8) if int(texts[0], 0) >> (7 - k) & 1}
    return m, out
