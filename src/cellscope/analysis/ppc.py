"""A small, deliberate PowerPC64 decoder.

This is not a full disassembler and does not try to be. It decodes exactly the
instruction classes the toolkit reasons about:

* **address materialization**: ``lis``/``addis`` + ``ori``/``addi``, and
  TOC-relative loads ``ld/lwz rX, offset(r2)``. This is where cross-references
  come from on PPC64, and it is the class of reference Ghidra drops when it
  can't infer ``r2``.
* **control flow**: ``b``/``bl``/``bc``/``blr``/``bctr``/``bctrl``, so we can
  build a call graph and find function boundaries.
* **prologue shapes**: ``mflr``/``std``/``stdu``/``stwu``, so we can find
  function starts in stripped code and cut stable signatures.

Everything else decodes to a generic instruction with its raw word intact. That
is enough for signature masking (which only needs "does this instruction embed
an address?") and keeps the decoder small enough to actually be correct.

PowerPC instructions are 4 bytes, 4-byte aligned, big-endian. That fixed width is
what makes all of this tractable compared with x86.
"""

from __future__ import annotations

import dataclasses
import functools
from typing import Callable, Dict, FrozenSet, List, NamedTuple, Optional, Tuple

# ---------------------------------------------------------------------------
# Field helpers
# ---------------------------------------------------------------------------


def sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def opcd(w: int) -> int:
    return (w >> 26) & 0x3F


def rt(w: int) -> int:  # also rS / rD, bits 6-10
    return (w >> 21) & 0x1F


def ra(w: int) -> int:  # bits 11-15
    return (w >> 16) & 0x1F


def rb(w: int) -> int:  # bits 16-20
    return (w >> 11) & 0x1F


def d16(w: int) -> int:
    return sign_extend(w & 0xFFFF, 16)


def uimm16(w: int) -> int:
    return w & 0xFFFF


def ds_field(w: int) -> int:
    """DS-form displacement: 14-bit field, implicitly *4."""
    return sign_extend(w & 0xFFFC, 16)


def xo10(w: int) -> int:
    return (w >> 1) & 0x3FF


def spr_field(w: int) -> int:
    raw = (w >> 11) & 0x3FF
    return ((raw & 0x1F) << 5) | ((raw >> 5) & 0x1F)


# ---------------------------------------------------------------------------
# Categories
# ---------------------------------------------------------------------------

CAT_OTHER = "other"
CAT_BRANCH = "branch"
CAT_BRANCH_COND = "branch_cond"
CAT_BRANCH_REG = "branch_reg"
CAT_LOAD = "load"
CAT_STORE = "store"
CAT_IMM = "imm"
CAT_SPR = "spr"
CAT_SYSCALL = "syscall"
CAT_TRAP = "trap"
CAT_NOP = "nop"
CAT_ROTATE = "rotate"
CAT_COMPARE = "compare"
CAT_LOAD_INDEXED = "load_indexed"  # lwzx rD, rA, rB: address is rA + rB
CAT_STORE_INDEXED = "store_indexed"  # stwx rS, rA, rB: writes memory, no GPR

# Fully-encoded instructions worth recognizing by exact value.
BLR = 0x4E800020
BCTR = 0x4E800420
BCTRL = 0x4E800421
BLRL = 0x4E800021
SC = 0x44000002
NOP = 0x60000000
XNOP = 0x68000000  # xori r0, r0, 0
MFLR_R0 = 0x7C0802A6
MTLR_R0 = 0x7C0803A6

SPR_XER, SPR_LR, SPR_CTR = 1, 8, 9

# Load opcodes -> (mnemonic, width, is_ds_form)
_LOADS: Dict[int, Tuple[str, int, bool]] = {
    32: ("lwz", 4, False),
    33: ("lwzu", 4, False),
    34: ("lbz", 1, False),
    35: ("lbzu", 1, False),
    40: ("lhz", 2, False),
    41: ("lhzu", 2, False),
    42: ("lha", 2, False),
    43: ("lhau", 2, False),
    48: ("lfs", 4, False),
    49: ("lfsu", 4, False),
    50: ("lfd", 8, False),
    51: ("lfdu", 8, False),
}
_STORES: Dict[int, Tuple[str, int, bool]] = {
    36: ("stw", 4, False),
    37: ("stwu", 4, False),
    38: ("stb", 1, False),
    39: ("stbu", 1, False),
    44: ("sth", 2, False),
    45: ("sthu", 2, False),
    52: ("stfs", 4, False),
    53: ("stfsu", 4, False),
    54: ("stfd", 8, False),
    55: ("stfdu", 8, False),
}

# X-form indexed loads and stores (primary opcode 31) -> (mnemonic, width).
# A switch statement reads its jump table with one of these, so without them
# the table read is invisible and the switch can't be recovered.
_LOADS_X: Dict[int, Tuple[str, int]] = {
    23: ("lwzx", 4),
    55: ("lwzux", 4),
    21: ("ldx", 8),
    53: ("ldux", 8),
    341: ("lwax", 4),
    373: ("lwaux", 4),
    87: ("lbzx", 1),
    119: ("lbzux", 1),
    279: ("lhzx", 2),
    311: ("lhzux", 2),
    343: ("lhax", 2),
    375: ("lhaux", 2),
    535: ("lfsx", 4),
    567: ("lfsux", 4),
    599: ("lfdx", 8),
    631: ("lfdux", 8),
}
_STORES_X: Dict[int, Tuple[str, int]] = {
    151: ("stwx", 4),
    183: ("stwux", 4),
    149: ("stdx", 8),
    181: ("stdux", 8),
    215: ("stbx", 1),
    247: ("stbux", 1),
    407: ("sthx", 2),
    439: ("sthux", 2),
    663: ("stfsx", 4),
    695: ("stfsux", 4),
    727: ("stfdx", 8),
    759: ("stfdux", 8),
    983: ("stfiwx", 4),
}

# Loads and stores whose data register is a float register, not a general one.
FLOAT_FORMS = frozenset(
    ("lfs", "lfsu", "lfsx", "lfsux", "lfd", "lfdu", "lfdx", "lfdux",
     "stfs", "stfsu", "stfsx", "stfsux", "stfd", "stfdu", "stfdx", "stfdux", "stfiwx")
)

# Load and store forms that also write the effective address back into rA.
UPDATE_FORMS = frozenset(
    ("lwzu", "lbzu", "lhzu", "lhau", "ldu",
     "lwzux", "lbzux", "lhzux", "lhaux", "lwaux", "ldux",
     "stwu", "stbu", "sthu", "stdu", "stwux", "stbux", "sthux", "stdux",
     "lfsu", "lfdu", "lfsux", "lfdux", "stfsu", "stfdu", "stfsux", "stfdux")
)


@dataclasses.dataclass
class Insn:
    addr: int
    raw: int
    mnemonic: str = "unk"
    category: str = CAT_OTHER
    rt: int = 0
    ra: int = 0
    rb: int = 0
    imm: int = 0
    target: Optional[int] = None  # branch target
    link: bool = False  # bl / bctrl / bclrl
    absolute: bool = False
    width: int = 0  # memory access width for loads/stores
    embeds_address: bool = False  # signature masking uses this
    sh: int = 0  # rotate amount (rotate forms)
    mb: int = 0  # mask begin (rotate forms)
    me: int = 0  # mask end (32-bit rotate forms)
    # A bl that only puts its own address in lr, see loads_own_address. It is
    # a jump inside the function, so ``link`` is false: nothing is called.
    own_address: bool = False

    @property
    def preserved_mask(self) -> int:
        """For a rotate-and-mask with no rotation, the bits it keeps.

        ``clrldi rA, rS, 32`` (``rldicl rA, rS, 0, 32``) is how PPC64 code
        zero-extends a 32-bit value, and it is *everywhere* in PS3 binaries
        because every pointer is 32-bit in a 64-bit register. Treating it as an
        opaque operation kills value tracking at exactly the points where an
        argument is being set up.
        """
        if self.mnemonic == "rldicl" and self.sh == 0:
            return (1 << (64 - self.mb)) - 1 if self.mb < 64 else 0
        if self.mnemonic == "rlwinm" and self.sh == 0 and self.me == 31:
            return (1 << (32 - self.mb)) - 1 if self.mb < 32 else 0
        return 0

    @property
    def size(self) -> int:
        return 4

    @property
    def end(self) -> int:
        return self.addr + 4

    @property
    def is_call(self) -> bool:
        return self.link

    @property
    def clobbers_arguments(self) -> bool:
        """Preserve the unconditional bcl used for PC acquisition."""
        reads_pc = (self.category == CAT_BRANCH_COND and self.branches_always
                    and not self.absolute and self.target == (self.end & 0xFFFFFFFF))
        return self.link and not reads_pc

    @property
    def is_return(self) -> bool:
        return self.raw == BLR

    @property
    def branches_always(self) -> bool:
        """For ``bc``/``bclr``/``bcctr``: BO says "branch always" (``blr``, ``bctr``).

        A conditional form such as ``bgtlr cr6`` returns only sometimes, and
        the code after it still runs.
        """
        return ((self.raw >> 21) & 0x14) == 0x14

    @property
    def is_unconditional_branch(self) -> bool:
        return self.category == CAT_BRANCH and not self.link

    def __str__(self) -> str:  # pragma: no cover - human output
        if self.target is not None:
            return f"{self.addr:08X}  {self.raw:08X}  {self.mnemonic} 0x{self.target:X}"
        if self.category in (CAT_LOAD, CAT_STORE):
            return f"{self.addr:08X}  {self.raw:08X}  {self.mnemonic} r{self.rt},{self.imm}(r{self.ra})"
        if self.category == CAT_IMM:
            return f"{self.addr:08X}  {self.raw:08X}  {self.mnemonic} r{self.rt},r{self.ra},{self.imm}"
        return f"{self.addr:08X}  {self.raw:08X}  {self.mnemonic}"


# X-form ops under primary opcode 31 whose destination is the RA field and
# whose first source is the RS field (the logical, shift and count ops). The
# generic decode reads RT, which for these is a source register, so a write of
# the real destination would be missed.
_RA_DEST_X = {
    28: "and", 60: "andc", 124: "nor", 284: "eqv", 316: "xor", 412: "orc",
    476: "nand", 24: "slw", 536: "srw", 792: "sraw", 824: "srawi", 27: "sld",
    539: "srd", 794: "srad", 26: "cntlzw", 58: "cntlzd", 122: "popcntb",
}


def decode(word: int, addr: int = 0) -> Insn:
    """Decode one 32-bit big-endian instruction word."""
    w = word & 0xFFFFFFFF
    ins = Insn(addr=addr, raw=w, rt=rt(w), ra=ra(w), rb=rb(w))
    op = opcd(w)

    if w in (NOP, XNOP):
        ins.mnemonic, ins.category = "nop", CAT_NOP
        return ins

    if op == 18:  # I-form: b, ba, bl, bla
        li = sign_extend((w >> 2) & 0x00FFFFFF, 24) << 2
        aa = bool((w >> 1) & 1)
        lk = bool(w & 1)
        ins.mnemonic = "b" + ("l" if lk else "") + ("a" if aa else "")
        ins.category = CAT_BRANCH
        ins.link = lk
        ins.absolute = aa
        ins.target = (li & 0xFFFFFFFF) if aa else (addr + li) & 0xFFFFFFFF
        ins.embeds_address = True
        return ins

    if op == 16:  # B-form: bc
        bd = sign_extend(w & 0xFFFC, 16)
        aa = bool((w >> 1) & 1)
        lk = bool(w & 1)
        ins.mnemonic = "bc" + ("l" if lk else "") + ("a" if aa else "")
        ins.category = CAT_BRANCH if not lk and ins.branches_always else CAT_BRANCH_COND
        ins.link = lk
        ins.absolute = aa
        ins.target = (bd & 0xFFFFFFFF) if aa else (addr + bd) & 0xFFFFFFFF
        ins.embeds_address = True
        return ins

    if op == 19:  # XL-form: bclr / bcctr / crops / isync
        x = xo10(w)
        if x == 16:
            ins.mnemonic = "bclrl" if w & 1 else "bclr"
            if w in (BLR, BLRL):
                ins.mnemonic = "blrl" if w & 1 else "blr"
        elif x == 528:
            ins.mnemonic = "bcctrl" if w & 1 else "bcctr"
            if w in (BCTR, BCTRL):
                ins.mnemonic = "bctrl" if w & 1 else "bctr"
        elif x == 150:
            ins.mnemonic = "isync"
            ins.category = CAT_OTHER
            return ins
        else:
            ins.mnemonic = "crop"
            ins.category = CAT_OTHER
            return ins
        ins.category = CAT_BRANCH_REG
        ins.link = bool(w & 1)
        # No embedded address: the target is in a register. Safe to keep in a
        # signature, which matters because these are extremely common.
        return ins

    if op == 17:  # sc
        ins.mnemonic, ins.category = "sc", CAT_SYSCALL
        return ins

    if op == 14:  # addi / li
        ins.imm = d16(w)
        ins.mnemonic = "li" if ins.ra == 0 else "addi"
        ins.category = CAT_IMM
        return ins

    if op == 15:  # addis / lis
        ins.imm = d16(w)
        ins.mnemonic = "lis" if ins.ra == 0 else "addis"
        ins.category = CAT_IMM
        return ins

    if op in (24, 25, 26, 27, 28, 29):  # ori/oris/xori/xoris/andi./andis.
        ins.imm = uimm16(w)
        ins.mnemonic = {24: "ori", 25: "oris", 26: "xori", 27: "xoris",
                        28: "andi.", 29: "andis."}[op]
        # For logical immediates the field order is rS in bits 6-10, rA in 11-15.
        ins.rt, ins.ra = ra(w), rt(w)  # dest = rA, src = rS
        ins.category = CAT_IMM
        return ins

    if op == 30:  # MD-form: rldicl / rldicr / rldic / rldimi
        # sh is split: low 5 bits at 16-20, bit 5 at position 30.
        ins.sh = ((w >> 11) & 0x1F) | ((w & 0x2) << 4)
        ins.mb = ((w >> 6) & 0x1F) | (w & 0x20)
        ins.rt, ins.ra = ra(w), rt(w)  # dest = RA, source = RS
        ins.mnemonic = {0: "rldicl", 1: "rldicr", 2: "rldic", 3: "rldimi"}.get(
            (w >> 2) & 0x7, "rld?"
        )
        ins.category = CAT_ROTATE
        return ins

    if op == 21:  # M-form: rlwinm
        ins.sh = (w >> 11) & 0x1F
        ins.mb = (w >> 6) & 0x1F
        ins.me = (w >> 1) & 0x1F
        ins.rt, ins.ra = ra(w), rt(w)
        ins.mnemonic = "rlwinm"
        ins.category = CAT_ROTATE
        return ins

    if op in (10, 11):  # cmpli / cmpi: the destination is a CR field, not a GPR
        ins.mnemonic = "cmpli" if op == 10 else "cmpi"
        ins.category = CAT_COMPARE
        ins.imm = d16(w) if op == 11 else uimm16(w)
        return ins

    if op in (7, 8, 12, 13):  # mulli/subfic/addic/addic.
        ins.imm = d16(w)
        ins.mnemonic = {7: "mulli", 8: "subfic", 12: "addic", 13: "addic."}[op]
        ins.category = CAT_IMM
        return ins

    if op in _LOADS:
        name, width, _ = _LOADS[op]
        ins.mnemonic, ins.category, ins.width = name, CAT_LOAD, width
        ins.imm = d16(w)
        return ins

    if op in _STORES:
        name, width, _ = _STORES[op]
        ins.mnemonic, ins.category, ins.width = name, CAT_STORE, width
        ins.imm = d16(w)
        return ins

    if op == 58:  # DS-form loads: ld / ldu / lwa
        sub = w & 3
        ins.mnemonic = {0: "ld", 1: "ldu", 2: "lwa"}.get(sub, "ld?")
        ins.category = CAT_LOAD
        ins.width = 8 if sub != 2 else 4
        ins.imm = ds_field(w)
        return ins

    if op == 62:  # DS-form stores: std / stdu
        sub = w & 3
        ins.mnemonic = {0: "std", 1: "stdu"}.get(sub, "std?")
        ins.category = CAT_STORE
        ins.width = 8
        ins.imm = ds_field(w)
        return ins

    if op == 31:  # X/XO/XFX form
        x = xo10(w)
        if x == 339:  # mfspr
            spr = spr_field(w)
            ins.mnemonic = {SPR_LR: "mflr", SPR_CTR: "mfctr", SPR_XER: "mfxer"}.get(
                spr, f"mfspr{spr}"
            )
            ins.category = CAT_SPR
            ins.imm = spr
            return ins
        if x == 467:  # mtspr
            spr = spr_field(w)
            ins.mnemonic = {SPR_LR: "mtlr", SPR_CTR: "mtctr", SPR_XER: "mtxer"}.get(
                spr, f"mtspr{spr}"
            )
            ins.category = CAT_SPR
            ins.imm = spr
            return ins
        if x == 444:  # or / mr
            ins.mnemonic = "mr" if rt(w) == rb(w) else "or"
            ins.rt, ins.ra, ins.rb = ra(w), rt(w), rb(w)
            ins.category = CAT_OTHER
            return ins
        if x in (986, 922, 954):  # extsw / extsh / extsb rA, rS
            # Sign-extend. Like the logical ops, the destination is the RA
            # field and the source the RS field. A relative jump table's entry
            # goes through extsw before it is added to the table address.
            ins.mnemonic = {986: "extsw", 922: "extsh", 954: "extsb"}[x]
            ins.rt, ins.ra = ra(w), rt(w)
            ins.category = CAT_OTHER
            return ins
        if x in _LOADS_X:
            ins.mnemonic, ins.width = _LOADS_X[x]
            ins.category = CAT_LOAD_INDEXED
            return ins
        if x in _STORES_X:
            ins.mnemonic, ins.width = _STORES_X[x]
            ins.category = CAT_STORE_INDEXED
            return ins
        if x in (266, 10, 138, 202, 234):
            ins.mnemonic = {266: "add", 10: "addc", 138: "adde", 202: "addze",
                            234: "addme"}[x]
            ins.category = CAT_OTHER
            return ins
        if x == 19:  # mfcr
            ins.mnemonic, ins.category = "mfcr", CAT_SPR
            return ins
        if x == 144:  # mtcrf
            ins.mnemonic, ins.category = "mtcrf", CAT_SPR
            return ins
        if x in (0, 32):  # cmp / cmpl: writes a CR field, never a GPR
            ins.mnemonic = "cmp" if x == 0 else "cmpl"
            ins.category = CAT_COMPARE
            return ins
        if x == 4:
            ins.mnemonic, ins.category = "tw", CAT_TRAP
            return ins
        if x == 68:
            ins.mnemonic, ins.category = "td", CAT_TRAP
            return ins
        if x in _RA_DEST_X:  # and, xor, slw, srawi, cntlzw ...: rA = rS op rB
            ins.mnemonic = _RA_DEST_X[x]
            ins.rt, ins.ra = ra(w), rt(w)
            ins.category = CAT_OTHER
            return ins
        if x in (826, 827):  # sradi (XS form: bit 30 is part of the shift)
            ins.mnemonic = "sradi"
            ins.rt, ins.ra = ra(w), rt(w)
            ins.category = CAT_OTHER
            return ins
        ins.mnemonic = f"x31.{x}"
        return ins

    if op in (20, 23):  # rlwimi / rlwnm: like rlwinm, the destination is RA
        ins.mnemonic = "rlwimi" if op == 20 else "rlwnm"
        ins.rt, ins.ra = ra(w), rt(w)
        ins.category = CAT_OTHER  # the result is not worked out
        return ins

    ins.mnemonic = f"op{op}"
    return ins


# ---------------------------------------------------------------------------
# What each instruction writes
# ---------------------------------------------------------------------------


class Writes(NamedTuple):
    """Every register an instruction writes: general, float and vector registers
    by number, condition fields by number, and ``lr``, ``ctr``, ``xer`` by name.

    FPSCR, VSCR, MSR and the other special registers are not listed. Nothing
    here tracks them.
    """

    gpr: FrozenSet[int] = frozenset()
    fpr: FrozenSet[int] = frozenset()
    vr: FrozenSet[int] = frozenset()
    cr: FrozenSet[int] = frozenset()
    special: FrozenSet[str] = frozenset()


# The table below gives every instruction of the PS3's PPU a word that says what
# it writes, one letter per destination. An empty word means no register at all.
#
#   D  the general register in bits 6 to 10    A  the one in bits 11 to 15
#   U  the base register, in bits 11 to 15, of an update form (r0 too: that form is
#      invalid, but the manual's formula for it writes RA like any other)
#   M  every general register from bits 6 to 10 up to r31 (lmw)
#   I  as many registers as the byte count in the instruction fills (lswi)
#   X  a byte count from XER, known only when it runs: any of them (lswx)
#   F  the float register in bits 6 to 10      V  the vector register there
#   C  the condition field in bits 6 to 8      B  the field of the bit in 6 to 10
#   K  the condition fields in the mask of mtcrf
#   0  cr0                                     x  xer
#   .  cr0, when the record bit is set         :  cr1, when the record bit is set
#   6  cr6, when the record bit of a vector compare is set
#   o  xer, when the overflow bit is set       P  the special register it names
#   L  lr, when the link bit is set            T  ctr, when it is counted down


def _table(text: str) -> Dict[int, str]:
    """Lines of ``what is written = the opcodes that do``, as a dict."""
    out: Dict[int, str] = {}
    for line in text.strip().splitlines():
        what, _, codes = line.strip().rpartition(" = ")
        for code in codes.split():
            assert int(code) not in out, code
            out[int(code)] = "" if what == "-" else what
    return out


# By primary opcode, where that alone names the instruction.
_WRITES_OP = _table("""
    - = 2 3 17 36 38 44 47 52 54
    D = 7 14 15 32 34 40 42
    Dx = 8 12
    Dx0 = 13
    C = 10 11
    LT = 16
    L = 18
    A. = 20 21 23
    A = 24 25 26 27
    A0 = 28 29
    DU = 33 35 41 43
    U = 37 39 45 53 55
    M = 46
    F = 48 50
    FU = 49 51
""")

# Primary opcodes 58 and 62, by their last two bits.
_WRITES_DS = {58: _table("D = 0 2\nDU = 1"), 62: _table("- = 0\nU = 1")}

# Primary opcode 31, by extended opcode.
_WRITES_X31 = _table("""
    - = 4 68 54 86 246 278 342 374 822 982 1014 598 854
    - = 146 178 210 242 274 306 370 402 434 498 566
    D.o = 40 104 233 235 266 457 459 489 491
    Dx. = 8 10 136 138 200 202 232 234
    D. = 9 11 73 75
    A. = 24 26 27 28 58 60 124 284 316 412 444 476 536 539 922 954 986
    Ax. = 792 794 824 826 827
    A = 122
    D = 19 20 21 23 83 84 87 279 310 339 341 343 371 532 534 595 659 790 851 915
    DU = 53 55 119 311 373 375
    I = 597
    X = 533
    F = 535 599
    FU = 567 631
    V = 6 7 38 39 71 103 359 519 551 775 807
    - = 135 149 151 167 199 215 231 407 438 487 647 660 661 662 663 679 725 727 903 918 935 983
    U = 181 183 247 439 695 759
    0 = 150 214
    C = 0 32
    Cx = 512
    K = 144
    P = 467
""")
# The overflow bit is the top bit of the extended opcode: addo is 266 + 512.
_WRITES_X31.update({x + 512: w for x, w in list(_WRITES_X31.items())
                    if x in (40, 104, 233, 235, 266, 457, 459, 489, 491,
                             8, 10, 136, 138, 200, 202, 232, 234)})

# Primary opcode 19, by extended opcode.
_WRITES_X19 = _table("""
    - = 18 150 274
    C = 0
    B = 33 129 193 225 257 289 417 449
    LT = 16 528
""")

# Primary opcode 30, by bits 27 to 30.
_WRITES_X30 = _table("A. = 0 1 2 3 4 5 6 7 8 9")

# Float math: primary opcodes 59 and 63, by bits 26 to 30, then by extended opcode.
_WRITES_A59 = _table("F: = 18 20 21 22 24 25 26 28 29 30 31")
_WRITES_A63 = _table("F: = 18 20 21 22 23 24 25 26 28 29 30 31")
_WRITES_X63 = _table("""
    F: = 12 14 15 40 72 136 264 583 814 815 846
    : = 38 70 134 711
    C = 0 32 64
""")

# Vector math, primary opcode 4: by bits 26 to 31, then bits 22 to 31 for the
# compares, then bits 21 to 31.
_WRITES_VA = _table("V = 32 33 34 36 37 38 39 40 41 42 43 44 46 47")
_WRITES_VC = _table("V6 = 6 70 134 198 454 518 582 646 710 774 838 902 966")
_WRITES_VX = _table("""
    V = 0 64 128 384 512 576 640 768 832 896 1024 1088 1152 1408 1536 1600 1664 1792 1856 1920
    V = 2 66 130 258 322 386 514 578 642 770 834 898 1026 1090 1154 1282 1346 1410
    V = 4 68 132 260 324 388 452 516 580 644 708 772 836 900 1028 1092 1156 1220 1284 1540
    V = 8 72 264 328 520 584 776 840 1544 1608 1672 1800 1928
    V = 10 74 266 330 394 458 522 586 650 714 778 842 906 970 1034 1098
    V = 12 76 140 268 332 396 524 588 652 780 844 908 1036 1100
    V = 14 78 142 206 270 334 398 462 526 590 654 718 782 846 974
    - = 1604
""")


def _what_it_writes(w: int) -> Optional[str]:
    """The table's word for *w*, or None for an instruction the PPU does not have."""
    op = opcd(w)
    if op == 17 and not w & 2 or op == 31 and xo10(w) in (150, 214) and not w & 1:
        return None  # sc has a fixed 1 in bit 30, stwcx. and stdcx. have one in bit 31
    if op == 31:
        return _WRITES_X31.get(xo10(w))
    if op in (58, 62):
        return _WRITES_DS[op].get(w & 3)
    if op == 19:
        return _WRITES_X19.get(xo10(w))
    if op == 30:
        return _WRITES_X30.get((w >> 1) & 0xF)
    if op == 59:
        return _WRITES_A59.get((w >> 1) & 0x1F)
    if op == 63:
        return _WRITES_A63.get((w >> 1) & 0x1F, _WRITES_X63.get(xo10(w)))
    if op == 4:
        if w & 0x20:
            return _WRITES_VA.get(w & 0x3F)
        return _WRITES_VC.get(w & 0x3FF, _WRITES_VX.get(w & 0x7FF))
    return _WRITES_OP.get(op)


@functools.lru_cache(maxsize=1 << 18)
def _writes(w: int) -> Writes:
    what = _what_it_writes(w)
    if what is None:
        # A value kept by mistake is worse than one that was lost, so anything
        # its fields could name counts as written.
        return Writes(gpr=frozenset((rt(w), ra(w))), cr=frozenset(range(8)),
                      special=frozenset(("ctr", "lr", "xer")))
    if w in (NOP, XNOP) or not what:
        return Writes()
    gpr, fpr, vr, cr, special = set(), set(), set(), set(), set()
    for letter in what:
        if letter == "D":
            gpr.add(rt(w))
        elif letter == "A":
            gpr.add(ra(w))
        elif letter == "U":
            gpr.add(ra(w))
        elif letter == "M":
            gpr.update(range(rt(w), 32))
        elif letter == "I":  # 0 stands for 32 bytes, and r0 comes after r31
            gpr.update((rt(w) + i) % 32 for i in range(((rb(w) or 32) + 3) // 4))
        elif letter == "X":
            gpr.update(range(32))
        elif letter == "F":
            fpr.add(rt(w))
        elif letter == "V":
            vr.add(rt(w))
        elif letter in "CB":
            cr.add(rt(w) >> 2)
        elif letter == "K":
            cr.update(i for i in range(8) if w >> (19 - i) & 1)
        elif letter == "0" or letter == "." and w & 1:
            cr.add(0)
        elif letter == ":" and w & 1:
            cr.add(1)
        elif letter == "6" and w & 0x400:
            cr.add(6)
        elif letter == "x" or letter == "o" and w & 0x400:
            special.add("xer")
        elif letter == "P":
            special.update({SPR_LR: ("lr",), SPR_CTR: ("ctr",), SPR_XER: ("xer",)}.get(
                spr_field(w), ()))
        elif letter == "L" and w & 1:
            special.add("lr")
        elif letter == "T" and not rt(w) & 4:
            special.add("ctr")
    return Writes(*map(frozenset, (gpr, fpr, vr, cr, special)))


def writes(ins: Insn) -> Writes:
    """Every register *ins* writes. The one place that says so: each part that
    tracks registers drops what it knew about all of them.

    It speaks for the instruction alone. What a call leaves behind is up to the
    function it calls, so each part handles that where it handles calls.
    """
    return _writes(ins.raw)


def flow_writes(ins: Insn) -> Writes:
    """Treat LV2 sc as clobbering all volatile GPRs on return.

    Read the syscall number from r11 on entry. Conservatively forget r11
    afterwards, even on implementations that preserve it.
    """
    if ins.raw == SC:
        return Writes(gpr=frozenset((0, *range(3, 13))))
    return writes(ins)


def on_the_ppu(ins: Insn) -> bool:
    """Whether the PPU has this instruction. Data read as code often is none."""
    return _what_it_writes(ins.raw) is not None


#: How far ahead of a ``bl`` its ``mflr`` may be, and how much code behind that
#: is read to tell the two from a call.
_OWN_ADDRESS_REACH = 0x80
_OWN_ADDRESS_LOOK = 64

Reader = Callable[[int], Optional[int]]  # address -> instruction word


def loads_own_address(ins: Insn, read: Reader) -> bool:
    """Whether *ins* is a ``bl`` that calls nothing and only reads where it is.

    ``bl`` is the one way to get the address of the running code on PowerPC::

        bl   .+4                    bl   1f
        mflr r9                     .long table - .
                                1:  mflr r9

    The target is the next instruction, or sits behind a little data, and it is
    an ``mflr``. Most functions start with ``mflr`` as well, so the code behind
    it decides: a function keeps the return address, in the caller's frame or by
    going back through ``lr``, and here it is used as an address.
    """
    if not (ins.category == CAT_BRANCH and (ins.raw & 3) == 1 and ins.target is not None):
        return False
    gap = ins.target - ins.end
    if not 0 <= gap <= _OWN_ADDRESS_REACH:
        return False
    word = read(ins.target)
    if word is None or (word & 0xFC1FFFFF) != 0x7C0802A6:  # mflr
        return False
    reg, frame = rt(word), 0
    code = []
    for k in range(1, _OWN_ADDRESS_LOOK):
        word = read(ins.target + 4 * k)
        if word is None:
            break
        code.append(decode(word, ins.target + 4 * k))

    # Saved where a function saves its return address?
    used = reg != 0  # r0 can't be a base: it has to be copied or added first
    for nxt in code:
        if nxt.category == CAT_STORE and nxt.ra == 1:
            if nxt.rt == reg and (reg == 0 or nxt.imm == frame + 16):
                return False
            if nxt.rt == 1 and nxt.mnemonic in ("stdu", "stwu"):
                frame = -nxt.imm
        if opcd(nxt.raw) == 31 and 0 in (nxt.ra, nxt.rb) and nxt.mnemonic in ("mr", "add"):
            used = True
        if reg in writes(nxt).gpr or nxt.category in (CAT_BRANCH, CAT_BRANCH_COND, CAT_BRANCH_REG):
            break
    if not used:
        return False
    if gap == 0:
        return True  # a return to the next instruction would go round for ever
    return _ReturnAddress(reg).taken(code)


def _copy_source(ins: Insn) -> Optional[int]:
    """The register whose address *ins* puts in ``rt`` unchanged, or ``None``.

    An address has 32 bits, so a form that only widens or cuts off the upper half
    copies it too. With RA 0, ``addi`` and ``addis`` decode as ``li`` and ``lis``.
    These are all the PPU's one-word forms that leave the low word of a register
    in another for any value: Ghidra's p-code for every such word gives the same
    list (REVIEW_FINDINGS.md, sixth review).
    """
    if ins.mnemonic == "mr" or ins.mnemonic == "and" and ins.rb == ins.ra:
        return ins.ra
    if ins.imm == 0 and ins.mnemonic in ("addi", "addis", "addic", "addic.",
                                         "ori", "oris", "xori", "xoris"):
        return ins.ra
    if ins.mnemonic == "mulli" and ins.imm == 1:
        return ins.ra
    if ins.mnemonic in ("rldic", "rldimi") and ins.sh == 0 and ins.mb <= 32:
        return ins.ra
    # rlwinm and rlwimi with no rotation and a mask of all 32 bits: MB is ME + 1, or
    # MB 0 and ME 31. rlwimi leaves the decoded fields unset, so read the word.
    if ins.mnemonic in ("rlwinm", "rlwimi") and (ins.raw >> 11) & 31 == 0 and \
            (ins.raw >> 6) & 31 == ((ins.raw >> 1) + 1) & 31:
        return ins.ra
    # srawi and sradi by 0 sign-extend the low word, like extsw.
    if ins.mnemonic in ("srawi", "sradi") and (ins.raw >> 11) & 31 == 0 and not \
            (ins.mnemonic == "sradi" and ins.raw & 2):
        return ins.ra
    if ins.mnemonic == "extsw" or ins.preserved_mask & 0xFFFFFFFF == 0xFFFFFFFF:
        return ins.ra
    if ins.mnemonic == "rldicr" and ins.sh == 0 and ins.mb == 63:
        return ins.ra
    return None


# How loads_own_address follows the return address once it is read. A value is
# the address itself (_RA) or the stack pointer at the mflr plus some bytes
# (("sp", n)). Registers, ctr, the condition fields, VRSAVE and float registers
# can hold one. Memory is kept by the byte, relative to that stack pointer: the
# pair (value, k) is byte k, big-endian, of the value's low word. A PPU address
# has 32 bits, so the low word is the address.
_RA = "ra"

# 64-bit PowerPC ELF ABI Supplement 1.7.1, 3.2.2: a frame starts with 48 bytes of
# linkage area (back chain, CR, LR, two reserved doublewords, TOC) and then a
# parameter save area of at least 8 doublewords. A function it calls may write
# both, and the 288 bytes below the stack pointer are not kept across a call.
# Data of the caller lies 112 bytes and more above the stack pointer the
# function was entered with, so a pointer it was given may reach there.
# 3.2.1: r0, r3 to r12, f0 to f13, CR0, CR1, CR5 to CR7, lr and ctr are volatile.
_FRAME_HEADER = 112
_VOLATILE_GPR = (0, *range(3, 13))
_VOLATILE_FPR = tuple(range(14))
_VOLATILE_CR = (0, 1, 5, 6, 7)
_SPR_VRSAVE = 256

# Every PPU instruction that writes memory: (bytes, alignment, what is stored).
# The bytes written start at EA rounded down to the alignment. What is stored:
# "g" the low bytes of RS (a doubleword is RS whole), "c" the same, or nothing
# (stwcx., stdcx.), "m" RS to r31 (stmw),
# "s" the string from RS (stswi), "f" the doubleword of FRS, "i" the low word of
# FRS (stfiwx), "" bytes that are not followed. None for the size: worked out
# from the word (stmw, stswi) or not known before it runs (stswx).
_MEMORY_WRITES_D = {36: (4, 1, "g"), 37: (4, 1, "g"), 38: (1, 1, "g"), 39: (1, 1, "g"),
                    44: (2, 1, "g"), 45: (2, 1, "g"), 47: (None, 1, "m"),
                    52: (4, 1, ""), 53: (4, 1, ""), 54: (8, 1, "f"), 55: (8, 1, "f")}
_MEMORY_WRITES_DS = {0: (8, 1, "g"), 1: (8, 1, "g")}  # std, stdu
_MEMORY_WRITES_X = {
    151: (4, 1, "g"), 183: (4, 1, "g"), 149: (8, 1, "g"), 181: (8, 1, "g"),
    215: (1, 1, "g"), 247: (1, 1, "g"), 407: (2, 1, "g"), 439: (2, 1, "g"),
    663: (4, 1, ""), 695: (4, 1, ""), 727: (8, 1, "f"), 759: (8, 1, "f"), 983: (4, 1, "i"),
    918: (2, 1, ""), 662: (4, 1, ""), 660: (8, 1, ""),  # byte-reversed
    150: (4, 1, "c"), 214: (8, 1, "c"),  # stwcx., stdcx.: stored or not
    725: (None, 1, "s"), 661: (None, 1, ""),  # stswi, stswx
    135: (1, 1, ""), 167: (2, 2, ""), 199: (4, 4, ""), 231: (16, 16, ""), 487: (16, 16, ""),
    647: (16, 16, ""), 903: (16, 16, ""), 679: (16, 16, ""), 935: (16, 16, ""),  # stvlx, stvrx
    438: (4, 1, ""),  # ecowx
    1014: (128, 128, ""),  # dcbz: one cache line, 128 bytes on the PPU
}
# The loads that can bring an address back unchanged: (bytes, what is loaded).
# "w" the word at the end into RT, "m" RT to r31, "s" a string from RT, "f" FRT.
_ADDRESS_LOADS_D = {32: (4, "w"), 33: (4, "w"), 46: (None, "m"), 50: (8, "f"), 51: (8, "f")}
_ADDRESS_LOADS_DS = {0: (8, "w"), 1: (8, "w"), 2: (4, "w")}  # ld, ldu, lwa
_ADDRESS_LOADS_X = {23: (4, "w"), 55: (4, "w"), 21: (8, "w"), 53: (8, "w"), 341: (4, "w"),
                    373: (4, "w"), 20: (4, "w"), 84: (8, "w"),  # lwarx, ldarx
                    599: (8, "f"), 631: (8, "f"), 597: (None, "s")}


def memory_access(w: int, table: str):
    """``(indexed, displacement, spec)`` of a word in the store or load table above,
    or None. *table* is "write" or "load"."""
    op = opcd(w)
    d, ds, x = ((_MEMORY_WRITES_D, _MEMORY_WRITES_DS, _MEMORY_WRITES_X) if table == "write"
                else (_ADDRESS_LOADS_D, _ADDRESS_LOADS_DS, _ADDRESS_LOADS_X))
    if op in d:
        return False, d16(w), d[op]
    if op == (62 if table == "write" else 58) and (w & 3) in ds:
        return False, ds_field(w), ds[w & 3]
    if op == 31 and xo10(w) in x and _what_it_writes(w) is not None:
        # stswi and lswi have the byte count where the others have RB: EA is (RA|0).
        return xo10(w) not in (597, 725), 0, x[xo10(w)]
    return None


def _plus(a, b):
    """The sum of two values when it is known: ("sp", n), ("const", n) or None."""
    if "sp" in (a[0] if isinstance(a, tuple) else None, b[0] if isinstance(b, tuple) else None):
        if a is None or b is None or a == _RA or b == _RA or a == "stack" or b == "stack":
            return "stack"  # somewhere on the stack, but not known where
    if a is None or b is None or a == _RA or b == _RA:
        return None
    if a[0] == "const" and b[0] == "const":
        return ("const", (a[1] + b[1]) & 0xFFFFFFFFFFFFFFFF)
    if a[0] == "const" or b[0] == "const":
        sp, c = (a, b) if b[0] == "const" else (b, a)
        n = c[1] - (1 << 64) if c[1] >> 63 else c[1]
        return ("sp", sp[1] + n)
    return "stack"  # two stack values: somewhere on the stack, but not known where


def _registers(n: int, nbytes: int):
    """Registers from *n* filled by *nbytes* of a string or multiple form, with
    how many bytes each gets. After r31 comes r0."""
    return [((n + i) % 32, min(4, nbytes - 4 * i)) for i in range((nbytes + 3) // 4)]


class _ReturnAddress:
    """The address read by ``mflr`` into *reg*, followed until ``lr`` is written.

    :meth:`taken` is True when ``lr`` is set to something that can't be shown to
    be that address, so the ``bl`` only read where it is. It is False when the
    address goes back into ``lr``, or the code branches on first.
    """

    def __init__(self, reg: int) -> None:
        self.regs: Dict[int, object] = {1: ("sp", 0)}
        self.regs[reg] = _RA
        self.consts: Dict[int, int] = {}
        self.spr: Dict[str, object] = {"lr": _RA}
        self.cr: Dict[int, object] = {}
        self.fprs: Dict[int, object] = {}
        self.memory: Dict[int, Tuple[object, int]] = {}
        self.escaped = False  # a pointer into the stack went where it is not followed

    # values
    def value(self, r: int):
        if r in self.consts:
            return ("const", self.consts[r])
        return self.regs.get(r)

    def address(self, w: int, indexed: bool, disp: int):
        base = self.value(ra(w)) if ra(w) else ("const", 0)
        index = self.value(rb(w)) if indexed else ("const", disp & 0xFFFFFFFFFFFFFFFF)
        if (base is None and ra(w) == 1) or (index is None and indexed and rb(w) == 1):
            return "stack"  # r1 no longer known, but still somewhere on the stack
        return _plus(base, index)

    def word(self, at: int):
        got = [self.memory.get(at + k) for k in range(4)]
        v = got[0][0] if got[0] else None
        return v if v is not None and got == [(v, k) for k in range(4)] else None

    def _stack_values(self):
        return [r for r, v in self.regs.items() if v not in (None, _RA)]

    # memory
    def forget(self, keep) -> None:
        self.memory = {b: v for b, v in self.memory.items() if keep(b)}

    def unknown_write(self) -> None:
        """A write through a pointer that is not followed."""
        if self.escaped:
            self.memory.clear()
        else:
            self.forget(lambda b: b < _FRAME_HEADER)

    def store(self, w: int, indexed: bool, disp: int, spec) -> None:
        size, align, kind = spec
        s = rt(w)
        if kind == "m":
            size = 4 * (32 - s)
        elif kind == "s" or size is None:
            size = (rb(w) or 32) if kind == "s" else 128
        ea = self.address(w, indexed, disp)
        data: Dict[int, object] = {}
        if kind in ("g", "c", "m", "s"):
            if kind in ("g", "c"):
                regs = [(s, min(size, 4))]
            else:
                regs = _registers(s, size)
            for i, (r, n) in enumerate(regs):
                v = self.regs.get(r)
                if v is not None and v != _RA and not (isinstance(ea, tuple) and ea[0] == "sp"):
                    self.escaped = True  # a stack address stored where it is not followed
                if v is None:
                    continue
                if kind in ("g", "c"):  # the low n bytes, at the end of what is stored
                    for k in range(n):
                        data[size - n + k] = (v, 4 - n + k)
                else:  # each register from its first byte, the last one maybe in part
                    for k in range(n):
                        data[4 * i + k] = (v, k)
        elif kind in ("f", "i") and self.fprs.get(s) is not None:
            for k in range(4):
                data[(4 if kind == "f" else 0) + k] = (self.fprs[s], k)
        if ea == "stack":
            self.memory.clear()
        elif ea is None or ea[0] != "sp":
            self.unknown_write()
        else:
            lo = ea[1] & -align
            if kind == "c":  # stored or not: a byte keeps its value only if both agree
                data = {k: v for k, v in data.items() if self.memory.get(lo + k) == v}
            self.forget(lambda b: not lo <= b < lo + size)
            for k, v in data.items():
                self.memory[lo + k] = v

    def call(self, ins: Insn) -> None:
        if not ins.clobbers_arguments:  # bcl 20,31,$+4 only sets lr
            self.spr.pop("lr", None)
            return
        if any(r != 1 for r in self._stack_values()):
            self.escaped = True  # the callee gets a pointer into the stack
        sp = self.regs.get(1)
        if self.escaped or sp in (None, _RA):
            self.memory.clear()
        else:
            self.forget(lambda b: sp[1] + _FRAME_HEADER <= b < _FRAME_HEADER)
        for r in _VOLATILE_GPR:
            self.regs.pop(r, None)
            self.consts.pop(r, None)
        for f in _VOLATILE_FPR:
            self.fprs.pop(f, None)
        for c in _VOLATILE_CR:
            self.cr.pop(c, None)
        for name in ("lr", "ctr"):  # VRSAVE is kept across calls (3.2.1)
            self.spr.pop(name, None)

    def taken(self, code: List[Insn]) -> bool:
        for nxt in code:
            if nxt.mnemonic == "mtlr":
                return self.regs.get(nxt.rt) != _RA
            if nxt.link:
                self.call(nxt)
                continue
            if self.step(nxt):
                return True  # lr is taken for something else, so it was no way back
            if nxt.category in (CAT_BRANCH, CAT_BRANCH_REG):
                return False  # goes back through lr, or on to somewhere else
        return False

    def step(self, ins: Insn) -> bool:
        """Follow one instruction. True when it writes ``lr`` (other than mtlr)."""
        w, op = ins.raw, opcd(ins.raw)
        written = flow_writes(ins)
        new: Dict[int, object] = {}
        consts: Dict[int, int] = {}
        fprs: Dict[int, object] = {}
        followed = False
        if w == SC:
            if any(r != 1 for r in self._stack_values()):
                self.escaped = True
            self.unknown_write()  # the kernel writes through the pointers it is given
        access = memory_access(w, "write")
        if access is not None:
            followed = True
            self.store(w, *access)
        load = memory_access(w, "load")
        if load is not None:
            followed = True
            indexed, disp, (size, kind) = load
            ea = self.address(w, indexed, disp)
            at = ea[1] if isinstance(ea, tuple) and ea[0] == "sp" else None
            if at is not None:
                if kind == "w":
                    new[rt(w)] = self.word(at + size - 4)
                elif kind == "f":
                    fprs[rt(w)] = self.word(at + 4)
                else:
                    for i, (r, n) in enumerate(_registers(
                            rt(w), 4 * (32 - rt(w)) if kind == "m" else rb(w) or 32)):
                        if n == 4:
                            new[r] = self.word(at + 4 * i)
        if ins.mnemonic in UPDATE_FORMS or (op in (58, 62) and w & 3 == 1):
            followed = True
            indexed = ins.category in (CAT_LOAD_INDEXED, CAT_STORE_INDEXED)
            disp = ds_field(w) if op in (58, 62) else d16(w)
            ea = self.address(w, indexed, disp)
            new[ra(w)] = ea if isinstance(ea, tuple) and ea[0] == "sp" else None
        source = _copy_source(ins)
        if source is not None:
            followed = True
            new[ins.rt] = self.regs.get(source)
            if source in self.consts:
                consts[ins.rt] = self.consts[source]
        elif op in (12, 13, 14, 15) and ra(w):  # addic, addic., addi, addis on a value
            followed = True
            imm = d16(w) << (16 if op == 15 else 0)
            got = _plus(self.value(ra(w)), ("const", imm & 0xFFFFFFFFFFFFFFFF))
            if got is not None and got != "stack":
                (consts.__setitem__(rt(w), got[1]) if got[0] == "const"
                 else new.__setitem__(rt(w), got))
        elif op in (14, 15):  # li, lis
            followed = True
            consts[rt(w)] = (d16(w) << (16 if op == 15 else 0)) & 0xFFFFFFFFFFFFFFFF
        elif op in (24, 25) and rt(w) in self.consts:  # ori, oris on a constant
            followed = True
            consts[ra(w)] = self.consts[rt(w)] | ((w & 0xFFFF) << (16 if op == 25 else 0))
        elif op == 31 and xo10(w) == 339:  # mfspr
            followed = True
            spr = spr_field(w)
            new[rt(w)] = {SPR_LR: self.spr.get("lr"), SPR_CTR: self.spr.get("ctr"),
                          _SPR_VRSAVE: self.spr.get("vrsave")}.get(spr)
        elif op == 31 and xo10(w) == 19 and not w & 0x00100000:  # mfcr, not mfocrf
            followed = True
            new[rt(w)] = _RA if all(self.cr.get(k) == _RA for k in range(8)) else None
        elif op == 63 and xo10(w) == 72:  # fmr
            fprs[rt(w)] = self.fprs.get(rb(w))
        if op == 31 and xo10(w) == 467:  # mtspr
            followed = True
            name = {SPR_LR: "lr", SPR_CTR: "ctr", _SPR_VRSAVE: "vrsave"}.get(spr_field(w))
            if name:
                self.spr[name] = self.regs.get(rt(w))
        mask = None
        if op == 31 and xo10(w) == 144:  # mtcrf, mtocrf
            followed = True
            mask = {k for k in range(8) if w >> (19 - k) & 1}
            for k in mask:
                self.cr[k] = _RA if self.regs.get(rt(w)) == _RA else None
        # A pointer into the stack used by anything not followed here may end up
        # anywhere: from then on any write and any call can reach the stack.
        if not followed and written.gpr:
            fields = (rt(w), ra(w), rb(w)) if op in (19, 20, 21, 23, 30, 31) else (rt(w), ra(w))
            if any(f in self._stack_values() for f in fields):
                self.escaped = True
        for r in written.gpr:
            self.regs.pop(r, None)
            self.consts.pop(r, None)
        for r, v in new.items():
            if v is not None:
                self.regs[r] = v
        self.consts.update(consts)
        if self.regs.get(1) == _RA:
            self.regs.pop(1)
        for f in written.fpr:
            self.fprs.pop(f, None)
        for f, v in fprs.items():
            if v is not None:
                self.fprs[f] = v
        for k in written.cr:
            if mask is None or k not in mask:
                self.cr.pop(k, None)
        if "ctr" in written.special and not (op == 31 and xo10(w) == 467):
            self.spr.pop("ctr", None)
        return "lr" in written.special


def decode_at(read: Reader, addr: int, lo: int, hi: int) -> Optional[Insn]:
    """The instruction at *addr* of a function that is ``[lo, hi)``, or ``None``.

    Use this, or :func:`decode_stream`, to follow code: they know a ``bl`` that
    is no call. :func:`decode` sees one word and can't.
    """
    word = read(addr)
    if word is None:
        return None
    ins = decode(word, addr)
    if ins.link and ins.target is not None and lo <= ins.target < hi:
        _settle_link(ins, read)
    return ins


def _settle_link(ins: Insn, read: Reader) -> None:
    if loads_own_address(ins, read):
        ins.own_address, ins.link = True, False


def decode_stream(data: bytes, base_addr: int = 0, read: Optional[Reader] = None) -> List[Insn]:
    """Decode a whole byte range. ``len(data)`` should be a multiple of 4.

    *read* gives the words behind the end, for a range that is cut somewhere in
    the middle of a function.
    """
    out = []
    for off in range(0, len(data) - 3, 4):
        word = int.from_bytes(data[off : off + 4], "big")
        out.append(decode(word, base_addr + off))

    def word_at(addr: int) -> Optional[int]:
        i = (addr - base_addr) >> 2
        if 0 <= i < len(out):
            return out[i].raw
        return read(addr) if read is not None else None

    for ins in out:
        if ins.link and ins.category == CAT_BRANCH:
            _settle_link(ins, word_at)
    return out


# ---------------------------------------------------------------------------
# Prologue recognition
# ---------------------------------------------------------------------------


def looks_like_prologue(insns: List[Insn]) -> bool:
    """Heuristic: does this instruction run start a function?

    A PPC64 function that calls anything saves the link register, and almost
    every non-leaf function opens a stack frame. Those two together are a strong
    signal; individually they are common enough to need corroboration.
    """
    if not insns:
        return False
    window = insns[:6]
    saw_mflr = any(i.mnemonic == "mflr" for i in window)
    saw_frame = any(i.mnemonic in ("stdu", "stwu") and i.ra == 1 for i in window)
    saw_save = any(
        i.mnemonic in ("std", "stw") and i.ra == 1 and i.rt in (0, 30, 31) for i in window
    )
    if saw_mflr and (saw_frame or saw_save):
        return True
    # Leaf functions: frame push alone, at a 4-aligned address, is acceptable.
    return bool(saw_frame and insns[0].mnemonic in ("stdu", "stwu", "mflr", "mr", "li"))


def instruction_embeds_address(ins: Insn, ra_is_toc_or_zero: bool = False) -> bool:
    """Whether this instruction's bytes contain a value that moves across builds.

    Used by the signature generator. Direct branches always embed a target.
    Immediate/displacement instructions embed one only when they are building or
    dereferencing an address: ``addi r1,r1,-0x80`` (stack) is stable and must
    stay fixed, while ``addi r9,r9,lo`` (address low half) must be wildcarded.
    """
    if ins.category in (CAT_BRANCH, CAT_BRANCH_COND) and ins.target is not None:
        return True
    if ra_is_toc_or_zero and ins.category in (CAT_IMM, CAT_LOAD, CAT_STORE):
        return True
    return False
