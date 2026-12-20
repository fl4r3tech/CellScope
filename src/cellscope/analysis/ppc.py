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
    saved, slots, sp = {reg}, set(), 0
    for nxt in code:
        if nxt.mnemonic == "mtlr" and nxt.rt in saved:
            return False  # the saved return address, possibly copied or reloaded
        if nxt.link:
            if nxt.clobbers_arguments:
                saved.difference_update((0, *range(3, 13)))
            continue
        copied = _copy_source(nxt) in saved
        written = flow_writes(nxt)
        # Track the four big-endian address bytes relative to the entry SP.
        if nxt.ra == 1 and nxt.category in (CAT_STORE, CAT_LOAD):
            start = sp + nxt.imm
            slot = start + nxt.width - 4
            if nxt.category == CAT_STORE:
                slots = {k for k in slots if k + 4 <= start or k >= start + nxt.width}
                if nxt.rt in saved and nxt.mnemonic in ("std", "stdu", "stw", "stwu"):
                    slots.add(slot)
            elif nxt.mnemonic in ("ld", "ldu", "lwz", "lwzu", "lwa"):
                copied = slot in slots
        elif nxt.category == CAT_STORE_INDEXED and 1 in (nxt.ra, nxt.rb):
            slots.clear()
        if 1 in written.gpr:
            if nxt.ra == 1 and (nxt.mnemonic == "addi" or
                                (nxt.category in (CAT_STORE, CAT_LOAD)
                                 and nxt.mnemonic in UPDATE_FORMS)):
                sp += nxt.imm
            else:
                slots.clear()
                sp = 0
        saved.difference_update(written.gpr)
        if copied:
            saved.add(nxt.rt)
        if "lr" in written.special:
            return True  # lr is taken for something else, so it was no way back
        if nxt.category in (CAT_BRANCH, CAT_BRANCH_REG):
            return False  # goes back through lr, or on to somewhere else
    return False


def _copy_source(ins: Insn) -> Optional[int]:
    """The register whose address *ins* puts in ``rt`` unchanged, or ``None``.

    An address has 32 bits, so a form that only widens or cuts off the upper half
    copies it too. With RA 0, ``addi`` and ``addis`` decode as ``li`` and ``lis``.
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
    # rlwimi leaves the decoded mask fields unset. Require SH=MB=0, ME=31.
    if ins.mnemonic == "rlwimi" and (ins.raw & 0xfffe) == (31 << 1):
        return ins.ra
    if ins.mnemonic == "extsw" or ins.preserved_mask & 0xFFFFFFFF == 0xFFFFFFFF:
        return ins.ra
    if ins.mnemonic == "rldicr" and ins.sh == 0 and ins.mb == 63:
        return ins.ra
    return None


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
