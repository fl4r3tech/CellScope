"""What a straight run of PPU code does with the values it starts with, bit by bit.

One question needs this: does the address a ``bl`` left in ``lr`` get back into ``lr``
(``ppc.loads_own_address``)? There are too many ways to move a value to list them one by
one. It can go through a general, float or vector register, ``ctr``, VRSAVE, the condition
register or the stack, whole or in pieces. So every register is a row of bits here, and
every bit is 0, 1 or a bit of a value that the code started with or that this part does not
know. A move, a shift, a mask or a permute puts bits somewhere else. Nothing has to say
which instructions are copies.

**Numbers.** A bit that is not known is bit *i* of a sum: symbols times factors plus a
constant. That way ``addi r9, r1, 48`` and ``ori`` on an aligned address keep their meaning,
an address on the stack is ``sp`` plus a number, and adding 4 and taking it away again gives
the same bits as before.

**Memory** is kept by the byte, for each address as ``(symbols, offset)``. A store ends what
is known about every byte it may reach through another address.

**Where it stops.** Arithmetic on two unknown values, float math, FPSCR, VSCR and the parts
of VMX that compute give bits nobody knows, which is never a copy. tools/verification/
check_bitflow.py runs the same instructions in QEMU and in Ghidra's p-code and compares.
"""

from __future__ import annotations

from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import ppc
from .ppc import d16, ds_field, opcd, ra, rb, rt, spr_field, xo10

# A sum: ((symbol, factor), ...) in order, and the constant. Values are modulo 2^64.
Terms = Tuple[Tuple[int, int], ...]
Sum = Tuple[Terms, int]
# 0, 1, or (terms, constant, i, flipped): bit i of the sum, counted from the lowest one.
Bit = object
Bits = List[Bit]  # the highest bit first, as the manuals count them

_ALL = (1 << 64) - 1
_LOW = 1 << 32

SP, RA = 0, 1  # the first two symbols: r1 and lr at the start

# 64-bit PowerPC ELF ABI Supplement 1.7.1, 3.2.2: a frame starts with 48 bytes of
# linkage area (back chain, CR, LR, two reserved doublewords, TOC) and then a
# parameter save area of at least 8 doublewords. A function it calls may write
# both, except the back chain, and the 288 bytes below the stack pointer are not
# kept across a call. Data of the caller lies 112 bytes and more above the stack
# pointer the function was entered with, so a pointer it was given may reach there.
# The stack pointer is a multiple of 16.
FRAME_HEADER = 112
BACK_CHAIN = 8
# 3.2.1: r0, r3 to r12, f0 to f13, CR0, CR1, CR5 to CR7, lr, ctr and xer are volatile.
# r2 is the caller's own only in a call that stays in its module, and code does not say
# which calls those are, so it counts as lost in every call. The ABI's vector registers
# v0 to v19 are volatile, v20 to v31 and VRSAVE are not.
VOLATILE_GPR = (0, 2, *range(3, 13))
VOLATILE_FPR = tuple(range(14))
VOLATILE_VR = tuple(range(20))
VOLATILE_CR = (0, 1, 5, 6, 7)

SPR_VRSAVE = 256


def _twos(n: int) -> int:
    """How often 2 divides *n*. 64 for 0."""
    return (n & -n).bit_length() - 1 if n else 64


def constant(value: int, width: int) -> Bits:
    return [value >> i & 1 for i in range(width - 1, -1, -1)]


def known(bits: Iterable[Bit]) -> bool:
    return all(b.__class__ is int for b in bits)


def as_int(bits: Iterable[Bit]) -> int:
    n = 0
    for b in bits:
        n = n << 1 | b  # type: ignore[operator]
    return n


def flip(b: Bit) -> Bit:
    if b.__class__ is int:
        return 1 - b  # type: ignore[operator]
    return b[:3] + (not b[3],)  # type: ignore[index]


class Values:
    """The symbols and the arithmetic on sums of them."""

    def __init__(self) -> None:
        # Of each symbol: its lowest bits that are 0, its own bits if it stands for a
        # row of them, and whether any of it comes from the stack pointer.
        self._zeros: List[int] = [4, 2]
        self._own: List[Optional[Tuple[Bit, ...]]] = [None, None]
        self._stack: List[bool] = [True, False]
        self._rows: Dict[Tuple[Bit, ...], int] = {}

    def symbol(self) -> int:
        self._zeros.append(0)
        self._own.append(None)
        self._stack.append(False)
        return len(self._zeros) - 1

    def unknown(self, width: int) -> Bits:
        out: Bits = []
        while len(out) < width:
            terms = ((self.symbol(), 1),)  # what self.bits would give, but faster
            out += [(terms, 0, i, False) for i in range(min(64, width - len(out)) - 1, -1, -1)]
        return out

    def on_the_stack(self, bits: Iterable[Bit]) -> bool:
        """Whether any of the bits comes from the stack pointer."""
        return any(b.__class__ is tuple and any(self._stack[s] for s, _ in b[0])  # type: ignore[index]
                   for b in bits)

    def bit(self, number: Sum, i: int) -> Bit:
        """Bit *i* of a sum, always written the same way, so that equal bits compare equal
        wherever this can tell."""
        mod = (2 << i) - 1
        terms = [(s, c & mod) for s, c in number[0]
                 if self._zeros[s] + _twos(c & mod) <= i]
        n = number[1] & mod
        if not terms:
            return n >> i & 1
        # Below the first bit that a symbol reaches there is only the constant, and nothing
        # is carried out of it.
        low = min(self._zeros[s] + _twos(c) for s, c in terms)
        n &= -1 << low
        shift = min(_twos(c) for _, c in terms)
        terms = [(s, c >> shift) for s, c in terms]
        n, low, i, mod = n >> shift, low - shift, i - shift, mod >> shift
        if n == 0 and len(terms) == 1 and terms[0][1] == 1:
            own = self._own[terms[0][0]]
            if own is not None:
                return own[len(own) - 1 - i] if i < len(own) else 0
        # Bit i of x is the opposite of bit i of -x - 1. Take the smaller of the two.
        same = (tuple(terms), n)
        other = (tuple((s, -c & mod) for s, c in terms), (-n - 1) & mod & (-1 << low))
        return same + (i, False) if same <= other else other + (i, True)

    def bits(self, number: Sum, width: int) -> Bits:
        return [self.bit(number, i) for i in range(width - 1, -1, -1)]

    def number(self, bits: Sequence[Bit]) -> Sum:
        """The bits as a sum, modulo 2 to their count. A row of bits that is no sum of
        what is known gets a symbol of its own, the same one for the same row."""
        if known(bits):
            return (), as_int(bits)
        width, top = len(bits), bits[0]
        if top.__class__ is tuple:
            terms, n, i, flipped = top  # type: ignore[misc]
            shift = width - 1 - i
            if shift >= 0:
                terms, n = tuple((s, c << shift & _ALL) for s, c in terms), n << shift
                if flipped:
                    terms, n = tuple((s, -c & _ALL) for s, c in terms), -n - 1
                low = min(min(self._zeros[s] + _twos(c) for s, c in terms), width)
                if low and known(bits[width - low:]):
                    n = n & (-1 << low) | as_int(bits[width - low:])
                got = (terms, n & _ALL)
                if self.bits(got, width) == list(bits):
                    return got
        row = tuple(bits)
        s = self._rows.get(row)
        if s is None:
            s = self._rows[row] = self.symbol()
            self._own[s] = row
            self._stack[s] = self.on_the_stack(row)
            zeros = 0
            while row[-1 - zeros] == 0 and row[-1 - zeros].__class__ is int:
                zeros += 1
            self._zeros[s] = zeros
        return ((s, 1),), 0

    @staticmethod
    def total(parts: Iterable[Tuple[Sum, int]], plus: int = 0) -> Sum:
        """The sum of each number times its factor, and a constant."""
        terms: Dict[int, int] = {}
        for (t, n), factor in parts:
            plus += n * factor
            for s, c in t:
                terms[s] = (terms.get(s, 0) + c * factor) & _ALL
        return tuple(sorted((s, c) for s, c in terms.items() if c)), plus & _ALL

    def add(self, *parts: Tuple[Sequence[Bit], int], plus: int = 0) -> Bits:
        """The rows of bits, all of one width, each times its factor, and a constant."""
        width = len(parts[0][0])
        out = self.bits(self.total(((self.number(b), f) for b, f in parts), plus), width)
        if width == 64:  # the low word by itself: often that is all that is known of one
            low = self.total(((self.number(b[32:]), f) for b, f in parts), plus)
            out[32:] = self.bits(low, 32)
        return out

    def product(self, a: Sequence[Bit], b: Sequence[Bit], signed_a: bool, signed_b: bool,
                width: int) -> Optional[Bits]:
        """a times b, *width* bits of it, when one of the two is a known number."""
        for x, sx, y, sy in ((a, signed_a, b, signed_b), (b, signed_b, a, signed_a)):
            if known(y):
                factor = as_int(y)
                if sy and y[0]:
                    factor -= 1 << len(y)
                return self.add((extend(x, width, sx), factor))
        return None


def extend(bits: Sequence[Bit], width: int, signed: bool) -> Bits:
    return [bits[0] if signed else 0] * (width - len(bits)) + list(bits)


def _and(a: Bit, b: Bit) -> Optional[Bit]:
    """The two bits together, or None when it is not known."""
    if a.__class__ is int:
        return b if a else 0
    if b.__class__ is int:
        return a if b else 0
    return a if a == b else 0 if a == flip(b) else None


def _xor(a: Bit, b: Bit) -> Optional[Bit]:
    if a.__class__ is int:
        return flip(b) if a else b
    if b.__class__ is int:
        return flip(a) if b else a
    return 0 if a == b else 1 if a == flip(b) else None


def _or(a: Bit, b: Bit) -> Optional[Bit]:
    got = _and(flip(a), flip(b))
    return None if got is None else flip(got)


def _not(f):
    def g(a: Bit, b: Bit) -> Optional[Bit]:
        got = f(a, b)
        return None if got is None else flip(got)
    return g


def _andc(a: Bit, b: Bit) -> Optional[Bit]:
    return _and(a, flip(b))


def _orc(a: Bit, b: Bit) -> Optional[Bit]:
    return _or(a, flip(b))


_LOGIC_X31 = {28: _and, 60: _andc, 444: _or, 412: _orc, 316: _xor, 476: _not(_and),
              124: _not(_or), 284: _not(_xor)}
_LOGIC_X19 = {257: _and, 129: _andc, 449: _or, 417: _orc, 193: _xor, 225: _not(_and),
              33: _not(_or), 289: _not(_xor)}
_LOGIC_VX = {1028: _and, 1092: _andc, 1156: _or, 1220: _xor, 1284: _not(_or)}

# Loads and stores by extended opcode under 31: (bytes, what it does).
#   loads   z  zero-extended, s sign-extended, r byte-reversed, d float double, e float single
#   stores  g  the low bytes of RS, r the same reversed, d and e as above, i the low word of FRS
#           c  like g, or nothing (stwcx., stdcx.)
_LOADS_X = {87: (1, "z"), 119: (1, "z"), 279: (2, "z"), 311: (2, "z"), 343: (2, "s"), 375: (2, "s"),
            23: (4, "z"), 55: (4, "z"), 341: (4, "s"), 373: (4, "s"), 21: (8, "z"), 53: (8, "z"),
            20: (4, "z"), 84: (8, "z"), 790: (2, "r"), 534: (4, "r"), 532: (8, "r"),
            535: (4, "e"), 567: (4, "e"), 599: (8, "d"), 631: (8, "d")}
_LOADS_D = {34: (1, "z"), 35: (1, "z"), 40: (2, "z"), 41: (2, "z"), 42: (2, "s"), 43: (2, "s"),
            32: (4, "z"), 33: (4, "z"), 48: (4, "e"), 49: (4, "e"), 50: (8, "d"), 51: (8, "d")}
_LOADS_DS = {0: (8, "z"), 1: (8, "z"), 2: (4, "s")}
_STORES_X = {215: (1, "g"), 247: (1, "g"), 407: (2, "g"), 439: (2, "g"), 151: (4, "g"), 183: (4, "g"),
             149: (8, "g"), 181: (8, "g"), 918: (2, "r"), 662: (4, "r"), 660: (8, "r"),
             150: (4, "c"), 214: (8, "c"),
             663: (4, "e"), 695: (4, "e"), 727: (8, "d"), 759: (8, "d"), 983: (4, "i")}
_STORES_D = {38: (1, "g"), 39: (1, "g"), 44: (2, "g"), 45: (2, "g"), 36: (4, "g"), 37: (4, "g"),
             52: (4, "e"), 53: (4, "e"), 54: (8, "d"), 55: (8, "d")}
_STORES_DS = {0: (8, "g"), 1: (8, "g")}
_UPDATE_X = frozenset((119, 311, 375, 55, 373, 53, 567, 631, 247, 439, 183, 181, 695, 759))
_UPDATE_D = frozenset((33, 35, 37, 39, 41, 43, 45, 49, 51, 53, 55))

# The 32 bits of XER: SO, OV and CA on top, the byte count of lswx and stswx in the low 7.
# Those between are reserved (REVIEW_FINDINGS.md, "Seventh review").
_XER_RESERVED = range(3, 25)


class BitFlow:
    """Every register and the memory, from the first instruction given to :meth:`step` on."""

    def __init__(self) -> None:
        self.values = v = Values()
        self.gpr: List[Bits] = [v.unknown(64) for _ in range(32)]
        self.gpr[1] = v.bits((((SP, 1),), 0), 64)
        self.fpr: List[Bits] = [v.unknown(64) for _ in range(32)]
        self.vr: List[Bits] = [v.unknown(128) for _ in range(32)]
        self.cr: Bits = v.unknown(32)
        self.xer: Bits = v.unknown(32)
        self.lr: Bits = v.bits((((RA, 1),), 0), 64)
        self.ctr: Bits = v.unknown(64)
        self.vrsave: Bits = v.unknown(32)
        # The word a float register was loaded from with lfs, or None. stfs gives it back.
        self.single: List[Optional[Bits]] = [None] * 32
        self.memory: Dict[Terms, Dict[int, Tuple[Bit, ...]]] = {}
        # A pointer into the stack went where it is not followed. From then on a store
        # through any pointer and any call can reach the stack.
        self.escaped = False

    # memory

    def address(self, *parts: Sequence[Bit], plus: int = 0) -> Tuple[Terms, int]:
        """The sum of the low words, as (symbols, offset). A PPU address has 32 bits."""
        terms, n = Values.total(((self.values.number(p[32:]), 1) for p in parts), plus)
        n &= _LOW - 1
        return tuple((s, c % _LOW) for s, c in terms if c % _LOW), n - _LOW if n >> 31 else n

    def aligned(self, at: Tuple[Terms, int], size: int) -> Tuple[Terms, int]:
        """The address with its lowest bits off, for a vector or its elements."""
        width = _twos(size)
        low = self.values.number([0] * (32 - width) + self.values.bits(at, 32)[32 - width:])
        terms, n = Values.total(((at, 1), (low, -1)))
        n &= _LOW - 1
        return tuple((s, c % _LOW) for s, c in terms if c % _LOW), n - _LOW if n >> 31 else n

    def _own_frame(self, terms: Terms) -> bool:
        return terms == ((SP, 1),)

    def _in_the_stack(self, terms: Terms) -> bool:
        return any(self.values._stack[s] for s, _ in terms)

    def read(self, at: Tuple[Terms, int], size: int) -> Bits:
        terms, n = at
        there = self.memory.setdefault(terms, {})
        out: Bits = []
        for k in range(n, n + size):
            if k not in there:
                there[k] = tuple(self.values.unknown(8))
            out += there[k]
        return out

    def _keep(self, terms: Terms, keep: Callable[[int], bool]) -> None:
        there = self.memory.get(terms, {})
        gone = [k for k in there if not keep(k)]
        for k in gone:
            if self.values.on_the_stack(there.pop(k)):
                self.escaped = True  # it may still be there, and read again as unknown

    def reach(self, at: Tuple[Terms, int], size: int, anywhere: bool = False) -> None:
        """Forget what a write of *size* bytes may change. *anywhere* is for an address
        made from r1 when r1 is not known: it may be any place in the stack."""
        terms, n = at
        own, stack = self._own_frame(terms), self._in_the_stack(terms)
        for there in list(self.memory):
            if there == terms:
                self._keep(there, lambda k: not n <= k < n + size)
            elif self._own_frame(there) and not (stack or anywhere or self.escaped):
                self._keep(there, lambda k: k < FRAME_HEADER)
            elif own and n + size <= FRAME_HEADER and not (
                    self._in_the_stack(there) or self.escaped):
                pass  # no pointer but r1 leads to this frame
            else:
                self._keep(there, lambda k: False)

    def write(self, at: Tuple[Terms, int], bits: Sequence[Bit], anywhere: bool = False) -> None:
        self.reach(at, len(bits) // 8, anywhere)
        if not self._own_frame(at[0]) and self.values.on_the_stack(bits):
            self.escaped = True
        there = self.memory.setdefault(at[0], {})
        for k in range(len(bits) // 8):
            there[at[1] + k] = tuple(bits[8 * k:8 * k + 8])

    # calls

    def call(self) -> None:
        """What a function that is called leaves of the registers and of the stack."""
        v = self.values
        frame = self.address(self.gpr[1])
        if any(v.on_the_stack(self.gpr[r]) for r in VOLATILE_GPR):
            self.escaped = True  # the callee gets a pointer into the stack
        if self._own_frame(frame[0]):
            low = frame[1]
            if any(k >= low + 48 and v.on_the_stack(b)
                   for k, b in self.memory.get(frame[0], {}).items()):
                self.escaped = True  # maybe as an argument on the stack
        for there in list(self.memory):
            if self._own_frame(there) and there == frame[0] and not self.escaped:
                self._keep(there, lambda k: low <= k < low + BACK_CHAIN
                           or low + FRAME_HEADER <= k < FRAME_HEADER)
            else:
                self._keep(there, lambda k: False)
        for r in VOLATILE_GPR:
            self.gpr[r] = v.unknown(64)
        for r in VOLATILE_FPR:
            self.fpr[r], self.single[r] = v.unknown(64), None
        for r in VOLATILE_VR:
            self.vr[r] = v.unknown(128)
        for k in VOLATILE_CR:
            self.cr[4 * k:4 * k + 4] = v.unknown(4)
        self.lr, self.ctr, self.xer = v.unknown(64), v.unknown(64), v.unknown(32)

    # one instruction

    def step(self, ins: ppc.Insn) -> None:
        """Follow one instruction that calls nothing."""
        w, v = ins.raw, self.values
        if w == ppc.SC:
            # The kernel writes through the pointers it is given.
            if any(v.on_the_stack(self.gpr[r]) for r in VOLATILE_GPR):
                self.escaped = True
            self.reach((((v.symbol(), 1),), 0), 0)
            for r in ppc.flow_writes(ins).gpr:
                self.gpr[r] = v.unknown(64)
            return
        written = ppc.writes(ins)
        first = len(v._zeros)  # symbols from here on are new
        read = self._sources(w)
        done = self._run(w)
        # What the instruction writes and _run did not work out is unknown.
        for r in written.gpr - done.get("gpr", frozenset()):
            self.gpr[r] = v.unknown(64)
        for r in written.fpr - done.get("fpr", frozenset()):
            self.fpr[r], self.single[r] = v.unknown(64), None
        for r in written.vr - done.get("vr", frozenset()):
            self.vr[r] = v.unknown(128)
        for k in written.cr - done.get("cr", frozenset()):
            self.cr[4 * k:4 * k + 4] = v.unknown(4)
        special = written.special - done.get("special", frozenset())
        for name in special & {"lr", "ctr"}:
            setattr(self, name, v.unknown(64))
        if "xer" in written.special and not (opcd(w) == 31 and xo10(w) == 467):
            # Arithmetic changes CA, and SO and OV when it has the overflow bit. The byte
            # count stays.
            if opcd(w) == 31 and w & 0x400:
                self.xer[:2] = v.unknown(2)
            if "xer" in special:
                self.xer[2] = v.unknown(1)[0]
        # A pointer into the stack that went into something unknown may be anywhere.
        if read and not self.escaped:
            out = [self.gpr[r] for r in written.gpr] + [self.vr[r] for r in written.vr] \
                + [self.fpr[r] for r in written.fpr]
            if any(self._made_since(first, bits) for bits in out):
                self.escaped = True

    def _made_since(self, first: int, bits: Sequence[Bit]) -> bool:
        return any(b.__class__ is tuple and any(s >= first and self.values._own[s] is None
                                                for s, _ in b[0])  # type: ignore[index]
                   for b in bits)

    def _sources(self, w: int) -> bool:
        """Whether an instruction that is no load or store reads a pointer into the stack."""
        op, x = opcd(w), xo10(w)
        if self._access(w) is not None or op == 46 or op == 31 and x in (
                533, 597, 7, 39, 71, 103, 359, 519, 551, 775, 807):
            return False
        stack = self.values.on_the_stack
        if op == 4:
            return any(stack(self.vr[r]) for r in (ra(w), rb(w), w >> 6 & 31))
        if op in (59, 63):
            return any(stack(self.fpr[r]) for r in (ra(w), rb(w), w >> 6 & 31))
        return any(stack(self.gpr[r]) for r in (rt(w), ra(w), rb(w)))

    @staticmethod
    def _access(w: int) -> Optional[Tuple[bool, int, str, bool, int, bool]]:
        """(load, bytes, kind, indexed, displacement, update) of a load or store of one
        general or float register, or None."""
        op, x = opcd(w), xo10(w)
        if op in _LOADS_D:
            return (True, *_LOADS_D[op], False, d16(w), op in _UPDATE_D)
        if op in _STORES_D:
            return (False, *_STORES_D[op], False, d16(w), op in _UPDATE_D)
        if op == 58 and w & 3 in _LOADS_DS:
            return (True, *_LOADS_DS[w & 3], False, ds_field(w), w & 3 == 1)
        if op == 62 and w & 3 in _STORES_DS:
            return (False, *_STORES_DS[w & 3], False, ds_field(w), w & 3 == 1)
        if op == 31 and x in _LOADS_X:
            return (True, *_LOADS_X[x], True, 0, x in _UPDATE_X)
        if op == 31 and x in _STORES_X and ppc._what_it_writes(w) is not None:
            return (False, *_STORES_X[x], True, 0, x in _UPDATE_X)
        return None

    def _run(self, w: int) -> Dict[str, set]:
        """Do what the word does. Returns which registers it gave a value, by kind."""
        op = opcd(w)
        access = self._access(w)
        if access is not None:
            return self._load_or_store(w, *access)
        if op == 4:
            got = _vector(self, w)
            if got is None:
                return {}
            self.vr[rt(w)] = got
            return {"vr": {rt(w)}}
        if op == 19:
            return self._condition(w)
        if op in (16, 18):
            if op == 16 and not rt(w) & 4 or op == 16 and w & 1 or op == 18 and w & 1:
                if op == 16 and not rt(w) & 4:
                    self.ctr = self.values.add((self.ctr, 1), plus=-1)
                    return {"special": {"ctr"}}
            return {}
        if op in (46, 47):
            return self._multiple(w, op == 46, rt(w), 4 * (32 - rt(w)), d16(w))
        if op == 31 and xo10(w) in _X31_SPECIAL:
            return _X31_SPECIAL[xo10(w)](self, w)
        if op == 63 or op == 59:
            return self._float(w)
        got = self._integer(w)
        if got is None:
            return {}
        r, bits = got
        self.gpr[r] = bits
        return {"gpr": {r}, "special": self._carries}

    # loads and stores

    def _base(self, w: int, update: bool = False) -> Bits:
        """RA, or the number 0 for RA 0. An update form with RA 0 is invalid, and its
        formula in Book I reads r0 like any other register."""
        return self.gpr[ra(w)] if ra(w) or update else constant(0, 64)

    def _effective(self, w: int, indexed: bool, disp: int, update: bool = False
                   ) -> Tuple[Tuple[Terms, int], bool]:
        """The address, and whether it is somewhere in the stack, but not known where."""
        parts = [self._base(w, update)] + ([self.gpr[rb(w)]] if indexed else [])
        at = self.address(*parts, plus=disp)
        lost = (ra(w) == 1 or indexed and rb(w) == 1) and not self._in_the_stack(at[0])
        return at, lost

    def _load_or_store(self, w: int, load: bool, size: int, kind: str, indexed: bool, disp: int,
                       update: bool) -> Dict[str, set]:
        at, lost = self._effective(w, indexed, disp, update)
        r, done = rt(w), {"gpr": set(), "fpr": set()}  # type: Tuple[int, Dict[str, set]]
        new = None
        if update:
            new = self.values.add((self._base(w, True), 1), (self.gpr[rb(w)] if indexed else
                                                       constant(disp & _ALL, 64), 1))
        if load:
            bits = self.read(at, size)
            if kind == "r":
                bits = _reversed(bits)
            if kind == "d":
                self.fpr[r], self.single[r] = bits, None
                done["fpr"].add(r)
            elif kind == "e":
                self.fpr[r], self.single[r] = self.values.unknown(64), bits
                done["fpr"].add(r)
            else:
                self.gpr[r] = extend(bits, 64, kind == "s")
                done["gpr"].add(r)
        else:
            if kind == "d":
                bits = self.fpr[r]
            elif kind == "i":
                bits = self.fpr[r][32:]
            elif kind == "e":
                bits = self.single[r] or self.values.unknown(32)
            else:
                bits = self.gpr[r][64 - 8 * size:]
                if kind == "r":
                    bits = _reversed(bits)
            if kind == "c":  # stored or not: a bit is known only if that makes no difference
                bits = [a if a == b else self.values.unknown(1)[0]
                        for a, b in zip(bits, self.read(at, size))]
            self.write(at, bits, lost)
        if new is not None:
            self.gpr[ra(w)] = new
            done["gpr"].add(ra(w))
        return done

    def _multiple(self, w: int, load: bool, r: int, size: int, disp: int = 0) -> Dict[str, set]:
        """lmw, stmw and the string forms: a word for each register, from *r* on."""
        at, lost = self._effective(w, False, disp)
        if not load:
            bits: Bits = []
            for k in range((size + 3) // 4):
                bits += self.gpr[(r + k) % 32][32:]
            self.write(at, bits[:8 * size], lost)
            return {}
        bits = self.read(at, size) + [0] * (-size % 4 * 8)
        done = set()
        for k in range(len(bits) // 32):
            self.gpr[(r + k) % 32] = [0] * 32 + bits[32 * k:32 * k + 32]
            done.add((r + k) % 32)
        return {"gpr": done}

    def _string(self, w: int) -> Dict[str, set]:
        x = xo10(w)
        if x in (597, 725):  # lswi, stswi: the count is where the others have RB, 0 for 32
            return self._multiple(w, x == 597, rt(w), rb(w) or 32)
        at, lost = self._effective(w, True, 0)
        count = self.xer[25:]
        if not known(count):
            if x == 661:
                self.reach(at, 127, lost)
            return {}
        size, done = as_int(count), {"gpr": set()}  # type: Tuple[int, Dict[str, set]]
        for k in range(0, size, 4):
            r, n = (rt(w) + k // 4) % 32, min(4, size - k)
            here = (at[0], at[1] + k)
            if x == 661:
                self.write(here, self.gpr[r][32:32 + 8 * n], lost)
            else:
                self.gpr[r] = [0] * 32 + self.read(here, n) + [0] * (32 - 8 * n)
                done["gpr"].add(r)
        if x == 533:  # it leaves the registers behind the last one alone
            done["gpr"] = set(range(32))
        return done

    def _vector_load(self, w: int) -> Dict[str, set]:
        x, (at, _) = xo10(w), self._effective(w, True, 0)
        line = self.aligned(at, 16)
        low = self.values.bits(at, 32)[28:]
        r = rt(w)
        if x in (103, 359, 7, 39, 71):
            # lvx, lvxl, and lvebx, lvehx, lvewx too. The manual leaves the bytes around the
            # element undefined. A PS3 loads the whole line (ps3autotests, ppu_vpu.expected).
            self.vr[r] = self.read(line, 16)
        elif x in (6, 38, 519, 775, 551, 807):
            if not known(low):
                return {}
            if x == 6:  # lvsl
                bits = [b for k in range(16) for b in constant(as_int(low) + k, 8)]
            elif x == 38:  # lvsr
                bits = [b for k in range(16) for b in constant(16 - as_int(low) + k, 8)]
            elif x in (519, 775):  # lvlx, lvlxl: from the address to the end of the line
                n = 16 - as_int(low)
                bits = self.read(at, n) + [0] * (128 - 8 * n)
            else:  # lvrx, lvrxl: from the start of the line up to the address
                n = as_int(low)
                bits = [0] * (128 - 8 * n) + (self.read(line, n) if n else [])
            self.vr[r] = bits
        return {"vr": {r}}

    def _vector_store(self, w: int) -> Dict[str, set]:
        x, (at, lost) = xo10(w), self._effective(w, True, 0)
        line, bits = self.aligned(at, 16), self.vr[rt(w)]
        low = self.values.bits(at, 32)[28:]
        if x in (231, 487):  # stvx, stvxl
            self.write(line, bits, lost)
        elif x in (135, 167, 199):  # stvebx, stvehx, stvewx: the element at that place
            size = {135: 1, 167: 2, 199: 4}[x]
            place = low[:4 - _twos(size)]
            elements = [bits[k:k + 8 * size] for k in range(0, 128, 8 * size)]
            self.write(self.aligned(at, size), self._choose(elements, place), lost)
        elif not known(low):
            self.reach(line, 16, lost)
        else:
            n = as_int(low)
            if x in (647, 903):  # stvlx, stvlxl: the left part, from the address on
                self.write(at, bits[:8 * (16 - n)], lost)
            elif n:  # stvrx, stvrxl: the right part, up to the address
                self.write(line, bits[128 - 8 * n:], lost)
        return {}

    def _choose(self, rows: Sequence[Sequence[Bit]], which: Sequence[Bit]) -> Bits:
        """The row with the number *which*, as far as it is known: a bit that is the same
        in every row it may be is known too."""
        n = len(which)
        may = [row for k, row in enumerate(rows)
               if all(b.__class__ is not int or b == k >> (n - 1 - i) & 1
                      for i, b in enumerate(which))]
        return [column[0] if all(b == column[0] for b in column) else self.values.unknown(1)[0]
                for column in zip(*may)]

    # condition register and special registers

    def _condition(self, w: int) -> Dict[str, set]:
        x = xo10(w)
        if x in _LOGIC_X19:
            got = _LOGIC_X19[x](self.cr[ra(w)], self.cr[rb(w)])
            self.cr[rt(w)] = self.values.unknown(1)[0] if got is None else got
            return {"cr": {rt(w) >> 2}}
        if x == 0:  # mcrf
            to, frm = rt(w) >> 2, ra(w) >> 2
            self.cr[4 * to:4 * to + 4] = self.cr[4 * frm:4 * frm + 4]
            return {"cr": {to}}
        if x == 16 and not rt(w) & 4:  # bclr that counts down
            self.ctr = self.values.add((self.ctr, 1), plus=-1)
            return {"special": {"ctr"}}
        return {}

    def _from_cr(self, w: int) -> Dict[str, set]:
        bits = list(self.cr)
        if w & 0x00100000:  # mfocrf: one field, and the others are undefined
            mask = w >> 12 & 0xFF
            for k in range(8):
                if mask != 0x80 >> k:
                    bits[4 * k:4 * k + 4] = self.values.unknown(4)
        self.gpr[rt(w)] = [0] * 32 + bits
        return {"gpr": {rt(w)}}

    def _to_cr(self, w: int) -> Dict[str, set]:
        fields = {k for k in range(8) if w >> (19 - k) & 1}
        for k in fields:
            self.cr[4 * k:4 * k + 4] = self.gpr[rt(w)][32 + 4 * k:36 + 4 * k]
        return {"cr": fields}

    def _from_spr(self, w: int) -> Dict[str, set]:
        n = spr_field(w)
        if n in (ppc.SPR_LR, ppc.SPR_CTR):
            self.gpr[rt(w)] = list(self.lr if n == ppc.SPR_LR else self.ctr)
        elif n in (ppc.SPR_XER, SPR_VRSAVE):
            self.gpr[rt(w)] = [0] * 32 + (self.xer if n == ppc.SPR_XER else self.vrsave)
        else:
            return {}
        return {"gpr": {rt(w)}}

    def _to_spr(self, w: int) -> Dict[str, set]:
        n, bits = spr_field(w), list(self.gpr[rt(w)])
        if n == ppc.SPR_LR:
            self.lr = bits
            return {"special": {"lr"}}
        if n == ppc.SPR_CTR:
            self.ctr = bits
            return {"special": {"ctr"}}
        if n == ppc.SPR_XER:
            self.xer = bits[32:]
            for k in _XER_RESERVED:
                self.xer[k] = self.values.unknown(1)[0]
            return {"special": {"xer"}}
        if n == SPR_VRSAVE:
            self.vrsave = bits[32:]
        return {}

    # float registers: only what moves bits

    def _float(self, w: int) -> Dict[str, set]:
        x, r, b = xo10(w), rt(w), rb(w)
        if opcd(w) == 63 and not w & 0x20 and x in (72, 40, 264, 136):  # fmr, fneg, fabs, fnabs
            def sign(bits: Bits) -> Bits:
                top = {72: bits[0], 40: flip(bits[0]), 264: 0, 136: 1}[x]
                return [top] + bits[1:]
            single = self.single[b]
            self.fpr[r], self.single[r] = sign(self.fpr[b]), single and sign(single)
            return {"fpr": {r}}
        if opcd(w) == 63 and w >> 1 & 31 == 23:  # fsel, between two equal ones
            c = w >> 6 & 31
            if self.fpr[b] == self.fpr[c] and self.single[b] == self.single[c]:
                self.fpr[r], self.single[r] = self.fpr[b], self.single[b]
                return {"fpr": {r}}
        return {}

    # general registers

    def _integer(self, w: int) -> Optional[Tuple[int, Bits]]:
        """(register, bits) that an integer instruction gives, or None."""
        op, v, g = opcd(w), self.values, self.gpr
        self._carries: set = set()
        a, s, imm = g[ra(w)], g[rt(w)], d16(w) & _ALL
        if op == 7:  # mulli
            return rt(w), v.add((a, d16(w)))
        if op in (8, 12, 13):  # subfic, addic, addic.
            return rt(w), self._sum(constant(imm, 64), a if op != 8 else _flipped(a), int(op == 8))
        if op in (14, 15):
            plus = imm if op == 14 else imm << 16
            return rt(w), v.add((self._base(w), 1), plus=plus)
        if 24 <= op <= 29:
            mask = constant((w & 0xFFFF) << (16 if op & 1 else 0), 64)
            f = {24: _or, 25: _or, 26: _xor, 27: _xor, 28: _and, 29: _and}[op]
            return ra(w), self._each(f, s, mask)
        if op in (20, 21, 23):  # rlwimi, rlwinm, rlwnm
            count = g[rb(w)][59:] if op == 23 else constant(rb(w), 5)
            if not known(count):
                return None
            n, mb, me = as_int(count), w >> 6 & 31, w >> 1 & 31
            word = s[32:]
            turned = (word[n:] + word[:n]) * 2
            wraps = mb > me
            keep = [(mb <= k <= me) if not wraps else (k >= mb or k <= me) for k in range(32)]
            keep = ([True] * 32 if wraps else [False] * 32) + keep  # the mask of a 64-bit register
            return ra(w), [t if m else (old if op == 20 else 0)
                           for t, m, old in zip(turned, keep, a)]
        if op == 30:
            return self._rotate64(w, s, a)
        if op == 31:
            return self._x31(w, xo10(w), a, g[rb(w)], s)
        return None

    def _each(self, f, a: Sequence[Bit], b: Sequence[Bit]) -> Bits:
        out = []
        for x, y in zip(a, b):
            got = f(x, y)
            out.append(self.values.unknown(1)[0] if got is None else got)
        return out

    def _sum(self, a: Bits, b: Bits, carry: Bit, sets_carry: bool = True) -> Bits:
        """a + b + carry, and the carry out in XER, where that is known."""
        v = self.values
        if carry.__class__ is int:
            out = v.add((a, 1), (b, 1), plus=carry)  # type: ignore[arg-type]
        else:
            out = v.add((a, 1), (b, 1), ([0] * 63 + [carry], 1))
        if sets_carry:
            ca: Bit
            if carry.__class__ is int and known(a) and known(b):
                ca = (as_int(a) + as_int(b) + carry) >> 64  # type: ignore[operator]
            elif carry == 0 and carry.__class__ is int and (
                    known(a) and not as_int(a) or known(b) and not as_int(b)):
                ca = 0
            else:
                ca = v.unknown(1)[0]
            self.xer = self.xer[:2] + [ca] + self.xer[3:]
            self._carries = {"xer"}
        return out

    def _rotate64(self, w: int, s: Bits, old: Bits) -> Optional[Tuple[int, Bits]]:
        kind, edge = w >> 1 & 15, (w >> 6 & 31) | (w & 32)
        if kind in (8, 9):  # rldcl, rldcr
            count = self.gpr[rb(w)][58:]
            if not known(count):
                return None
            n = as_int(count)
            first, last = (edge, 63) if kind == 8 else (0, edge)
        elif kind < 8:
            n = rb(w) | (w & 2) << 4
            first, last = [(edge, 63), (0, edge), (edge, 63 - n), (edge, 63 - n)][kind >> 1]
        else:
            return None
        turned = s[n:] + s[:n]
        keep = [first <= k <= last if first <= last else k >= first or k <= last for k in range(64)]
        return ra(w), [t if m else (o if kind >> 1 == 3 else 0) for t, m, o in zip(turned, keep, old)]

    def _shift(self, bits: Bits, count: Sequence[Bit], left: bool, signed: bool = False
               ) -> Optional[Bits]:
        """A shift by a known count, which may be the width of the bits and more."""
        if not known(count):
            return bits if known(bits) and not as_int(bits) else None
        n, width = min(as_int(count), len(bits)), len(bits)
        return bits[n:] + [0] * n if left else [bits[0] if signed else 0] * n + bits[:width - n]

    def _x31(self, w: int, x: int, a: Bits, b: Bits, s: Bits) -> Optional[Tuple[int, Bits]]:
        v, t = self.values, rt(w)
        if x in _LOGIC_X31:
            return ra(w), self._each(_LOGIC_X31[x], s, b)
        if x == 954:  # extsb
            return ra(w), extend(s[56:], 64, True)
        if x == 922:  # extsh
            return ra(w), extend(s[48:], 64, True)
        if x == 986:  # extsw
            return ra(w), extend(s[32:], 64, True)
        if x in (24, 536, 792, 824):  # slw, srw, sraw, srawi
            count = b[58:] if x != 824 else constant(rb(w), 6)
            got = self._shift(s[32:], count, x == 24, x >= 792)
            if x >= 792:
                self._shifted_out(s[32:], count)
            return None if got is None else (ra(w), extend(got, 64, x >= 792))
        if x in (27, 539, 794) or x >> 1 == 413:  # sld, srd, srad, sradi
            count = b[57:] if x >> 1 != 413 else constant(rb(w) | (w & 2) << 4, 7)
            got = self._shift(s, count, x == 27, x in (794, 826, 827))
            if x not in (27, 539):
                self._shifted_out(s, count)
            return None if got is None else (ra(w), list(got))
        if x in (26, 58) and known(s[32:] if x == 26 else s):  # cntlzw, cntlzd
            bits = s[32:] if x == 26 else s
            return ra(w), constant(len(bits) - as_int(bits).bit_length(), 64)
        plain = x & 511  # the overflow bit is the top one
        if plain == 266 and x in (266, 778):  # add
            return t, self._sum(a, b, 0, False)
        if plain == 40:  # subf
            return t, self._sum(_flipped(a), b, 1, False)
        if plain == 104:  # neg
            return t, self._sum(_flipped(a), constant(0, 64), 1, False)
        if plain == 10:  # addc
            return t, self._sum(a, b, 0)
        if plain == 8:  # subfc
            return t, self._sum(_flipped(a), b, 1)
        if plain in (138, 202, 234, 136, 200, 232):  # adde addze addme subfe subfze subfme
            first = a if plain in (138, 202, 234) else _flipped(a)
            second = {138: b, 136: b, 202: constant(0, 64), 200: constant(0, 64)}.get(
                plain, constant(_ALL, 64))
            return t, self._sum(first, second, self.xer[2])
        if plain in (235, 233):  # mullw, mulld
            low = (a[32:], b[32:]) if plain == 235 else (a, b)
            got = v.product(low[0], low[1], True, True, 64)
            return None if got is None else (t, got)
        if x in (75, 11, 73, 9):  # mulhw, mulhwu, mulhd, mulhdu
            if x in (73, 9):  # the product has 128 bits: only by a power of 2, a shift
                for p, q in ((a, b), (b, a)):
                    n = as_int(q) if known(q) else 0
                    if n and not n & (n - 1) and not (x == 73 and n >> 63):
                        return t, [p[0] if x == 73 else 0] * (64 - _twos(n)) + p[:_twos(n)]
                return None
            got = v.product(a[32:], b[32:], x == 75, x == 75, 64)
            return None if got is None else (t, v.unknown(32) + got[:32])  # the high word is undefined
        if plain in (491, 459, 489, 457):  # divw, divwu, divd, divdu
            wide = plain in (489, 457)
            by, what = (b, a) if wide else (b[32:], a[32:])
            if not known(by) or as_int(by) == 0:
                return None
            n = as_int(by)
            if n & (n - 1) or n != 1 and plain in (491, 489):
                return None
            got = [0] * _twos(n) + what[:len(what) - _twos(n)]
            return t, got if wide else v.unknown(32) + got
        return None

    def _shifted_out(self, bits: Bits, count: Sequence[Bit]) -> None:
        """CA of an algebraic shift: a negative number lost a 1."""
        ca: Bit = self.values.unknown(1)[0]
        if known(count):
            n = min(as_int(count), len(bits))
            gone = bits[len(bits) - n:]
            if known(gone) and not as_int(gone) or bits[0].__class__ is int and bits[0] == 0:
                ca = 0
            elif known(gone):
                ca = bits[0]
        self.xer = self.xer[:2] + [ca] + self.xer[3:]
        self._carries = {"xer"}


def _flipped(bits: Sequence[Bit]) -> Bits:
    return [flip(b) for b in bits]


def _reversed(bits: Sequence[Bit]) -> Bits:
    return [b for k in range(len(bits) - 8, -1, -8) for b in bits[k:k + 8]]


def _dcbz(flow: BitFlow, w: int) -> Dict[str, set]:
    """One cache line of 128 bytes. The stack pointer is only a multiple of 16, so the line
    around an address on the stack may begin up to 112 bytes below it."""
    at, lost = flow._effective(w, True, 0)
    terms, n = flow.aligned(at, 16)
    if terms:
        flow.reach((terms, n - 112), 240, lost)
    else:
        flow.write((terms, n & -128), [0] * 1024, lost)
    return {}


def _other_store(flow: BitFlow, w: int) -> Dict[str, set]:
    at, lost = flow._effective(w, True, 0)
    flow.reach(at, 4, lost)  # ecowx
    return {}


_X31_SPECIAL: Dict[int, Callable[[BitFlow, int], Dict[str, set]]] = {
    19: BitFlow._from_cr, 144: BitFlow._to_cr, 339: BitFlow._from_spr, 467: BitFlow._to_spr,
    1014: _dcbz, 438: _other_store,
}
_X31_SPECIAL.update({x: BitFlow._string for x in (533, 597, 661, 725)})
_X31_SPECIAL.update({x: BitFlow._vector_load for x in (6, 38, 7, 39, 71, 103, 359, 519, 551, 775, 807)})
_X31_SPECIAL.update({x: BitFlow._vector_store for x in (135, 167, 199, 231, 487, 647, 679, 903, 935)})


# ---------------------------------------------------------------------------
# VMX
# ---------------------------------------------------------------------------

# Extended opcode -> width of the elements.
_MERGE = {12: 8, 76: 16, 140: 32, 268: 8, 332: 16, 396: 32}  # high, then low
_SPLAT = {524: 8, 588: 16, 652: 32}
_SPLAT_IMMEDIATE = {780: 8, 844: 16, 908: 32}
_ADD = {0: 8, 64: 16, 128: 32}
_SUBTRACT = {1024: 8, 1088: 16, 1152: 32}
_SATURATED = {512: 8, 576: 16, 640: 32, 768: 8, 832: 16, 896: 32,  # vaddubs ... vaddsws
              1536: 8, 1600: 16, 1664: 32, 1792: 8, 1856: 16, 1920: 32}  # vsububs ... vsubsws
_SHIFT = {260: (8, "l"), 324: (16, "l"), 388: (32, "l"), 516: (8, "r"), 580: (16, "r"), 644: (32, "r"),
          772: (8, "a"), 836: (16, "a"), 900: (32, "a"), 4: (8, "t"), 68: (16, "t"), 132: (32, "t")}
_AVERAGE = {1026: 8, 1090: 16, 1154: 32, 1282: 8, 1346: 16, 1410: 32}
# (width, signed, whether the larger one wins)
_EXTREME = {2: (8, False, True), 66: (16, False, True), 130: (32, False, True),
            258: (8, True, True), 322: (16, True, True), 386: (32, True, True),
            514: (8, False, False), 578: (16, False, False), 642: (32, False, False),
            770: (8, True, False), 834: (16, True, False), 898: (32, True, False)}
_EQUAL = {6: 8, 70: 16, 134: 32}
_GREATER = {518: (8, False), 582: (16, False), 646: (32, False), 774: (8, True), 838: (16, True),
            902: (32, True)}
# (width of what goes in, how it is made narrower): "m" the low half, "u" and "s" held to
# the unsigned or signed range, from an unsigned "u" or a signed "s" number.
_PACK = {14: (16, "m"), 78: (32, "m"), 142: (16, "uu"), 206: (32, "uu"), 270: (16, "su"),
         334: (32, "su"), 398: (16, "ss"), 462: (32, "ss")}
_UNPACK = {526: (8, 0), 590: (16, 0), 654: (8, 64), 718: (16, 64)}
_MULTIPLY = {8: (8, False, 1), 72: (16, False, 1), 264: (8, True, 1), 328: (16, True, 1),
             520: (8, False, 0), 584: (16, False, 0), 776: (8, True, 0), 840: (16, True, 0)}
# vmsumubm, vmsummbm, vmsumuhm, vmsumuhs, vmsumshm, vmsumshs: width, signs, held to a range
_SUM_OF_PRODUCTS = {36: (8, False, False, False), 37: (8, True, False, False),
                    38: (16, False, False, False), 39: (16, False, False, True),
                    40: (16, True, True, False), 41: (16, True, True, True)}


def _vector(flow: BitFlow, w: int) -> Optional[Bits]:
    """The 128 bits a VMX instruction of primary opcode 4 gives, or None when it computes
    something from bits that are not known."""
    v = flow.values
    a, b, c = flow.vr[ra(w)], flow.vr[rb(w)], flow.vr[w >> 6 & 31]

    def parts(bits: Bits, width: int) -> List[Bits]:
        return [bits[k:k + width] for k in range(0, 128, width)]

    def each(f: Callable[[Bits, Bits], Optional[Bits]], width: int) -> Bits:
        out: Bits = []
        for x, y in zip(parts(a, width), parts(b, width)):
            got = f(x, y)
            out += v.unknown(width) if got is None else got
        return out

    if w & 0x20:
        return _vector_four(flow, w & 0x3F, w >> 6 & 15, a, b, c)
    if w & 0x3FF in _EQUAL:
        def equal(x: Bits, y: Bits) -> Optional[Bits]:
            if x == y:
                return [1] * len(x)
            differ = any(p.__class__ is int and q.__class__ is int and p != q or p == flip(q)
                         for p, q in zip(x, y))
            return [0] * len(x) if differ else None
        return each(equal, _EQUAL[w & 0x3FF])
    if w & 0x3FF in _GREATER:
        width, signed = _GREATER[w & 0x3FF]

        def greater(x: Bits, y: Bits) -> Optional[Bits]:
            if x == y:
                return [0] * len(x)
            if not known(x) or not known(y):
                return None
            half = 1 << width - 1 if signed else 0
            return [int(as_int(x) ^ half > as_int(y) ^ half)] * width
        return each(greater, width)
    x = w & 0x7FF
    if x in _LOGIC_VX:
        return flow._each(_LOGIC_VX[x], a, b)
    if x in _MERGE:
        half = 64 if x >= 268 else 0
        width = _MERGE[x]
        return [bit for k in range(half, half + 64, width)
                for bit in a[k:k + width] + b[k:k + width]]
    if x in _SPLAT:
        width = _SPLAT[x]
        k = (ra(w) & 128 // width - 1) * width
        return b[k:k + width] * (128 // width)
    if x in _SPLAT_IMMEDIATE:
        width = _SPLAT_IMMEDIATE[x]
        return extend(constant(ra(w), 5), width, True) * (128 // width)
    if x in _ADD:
        return each(lambda p, q: v.add((p, 1), (q, 1)), _ADD[x])
    if x in _SUBTRACT:
        return each(lambda p, q: v.add((p, 1), (q, -1)), _SUBTRACT[x])
    if x in _SATURATED:  # adding or taking away 0
        add = x < 1536
        return each(lambda p, q: p if _zero(q) else q if add and _zero(p) else None, _SATURATED[x])
    if x in _SHIFT:
        width, kind = _SHIFT[x]

        def shift(p: Bits, q: Bits) -> Optional[Bits]:
            count = q[width - _twos(width):]
            if kind == "t":
                return p[as_int(count):] + p[:as_int(count)] if known(count) else None
            return flow._shift(p, count, kind == "l", kind == "a")
        return each(shift, width)
    if x in (452, 708):  # vsl, vsr: by bits, when every byte of vB has the same count
        counts = [q[5:] for q in parts(b, 8)]
        if not known(counts[0]) or any(q != counts[0] for q in counts):
            return None
        return flow._shift(a, counts[0], x == 452)
    if x in (1036, 1100):  # vslo, vsro: by bytes
        if not known(b[121:125]):
            return None
        return flow._shift(a, b[121:125] + [0, 0, 0], x == 1036)
    if x in _AVERAGE:
        def average(p: Bits, q: Bits) -> Optional[Bits]:
            n, signed = len(p) + 1, x >= 1282  # one bit more, so nothing is lost
            return v.add((extend(p, n, signed), 1), (extend(q, n, signed), 1), plus=1)[:-1]
        return each(average, _AVERAGE[x])
    if x in _EXTREME:
        width, signed, larger = _EXTREME[x]
        half = 1 << width - 1 if signed else 0
        least = half ^ (0 if larger else (1 << width) - 1)  # the number that never wins

        def extreme(p: Bits, q: Bits) -> Optional[Bits]:
            for one, other in ((p, q), (q, p)):
                if one == other or known(other) and as_int(other) == least:
                    return one
                if known(other) and as_int(other) == least ^ (1 << width) - 1:
                    return other
            if not known(p) or not known(q):
                return None
            return p if (as_int(p) ^ half > as_int(q) ^ half) == larger else q
        return each(extreme, width)
    if x in _PACK:
        width, how = _PACK[x]
        return [bit for e in parts(a, width) + parts(b, width) for bit in _narrow(v, e, how)]
    if x == 782:  # vpkpx: 1, 5, 5 and 5 bits of each word
        return [bit for e in parts(a, 32) + parts(b, 32)
                for bit in e[7:13] + e[16:21] + e[24:29]]
    if x in _UNPACK:
        width, half = _UNPACK[x]
        return [bit for k in range(half, half + 64, width)
                for bit in extend(b[k:k + width], 2 * width, True)]
    if x in (846, 974):  # vupkhpx, vupklpx
        out: Bits = []
        for k in range(0 if x == 846 else 64, 64 if x == 846 else 128, 16):
            e = b[k:k + 16]
            out += [e[0]] * 8 + [0, 0, 0] + e[1:6] + [0, 0, 0] + e[6:11] + [0, 0, 0] + e[11:16]
        return out
    if x in _MULTIPLY:
        width, signed, odd = _MULTIPLY[x]
        out = []
        for k in range(odd * width, 128, 2 * width):
            got = v.product(a[k:k + width], b[k:k + width], signed, signed, 2 * width)
            out += v.unknown(2 * width) if got is None else got
        return out
    if x in (1544, 1800, 1608) and _zero(a):  # vsum4ubs, vsum4sbs, vsum4shs
        return b
    if x == 1672 and _zero(a):  # vsum2sws
        return [0] * 32 + b[32:64] + [0] * 32 + b[96:]
    if x == 1928 and _zero(a):  # vsumsws
        return [0] * 96 + b[96:]
    return None


def _zero(bits: Sequence[Bit]) -> bool:
    return known(bits) and not as_int(bits)


def _narrow(v: Values, bits: Bits, how: str) -> Bits:
    """The low half of an element, when that is what the pack gives."""
    half = len(bits) // 2
    high, low = bits[:half], bits[half:]
    if how == "m" or how != "ss" and _zero(high) or how == "ss" and all(b == low[0] for b in high):
        return low
    if known(bits):
        n = as_int(bits)
        if how != "uu" and bits[0]:
            n -= 1 << len(bits)
        least, most = (0, (1 << half) - 1) if how != "ss" else (-1 << half - 1, (1 << half - 1) - 1)
        return constant(max(least, min(most, n)) & (1 << half) - 1, half)
    return v.unknown(half)


def _vector_four(flow: BitFlow, x: int, bytes_: int, a: Bits, b: Bits, c: Bits) -> Optional[Bits]:
    """The VMX instructions with four registers."""
    v = flow.values
    if x == 44:  # vsldoi
        return (a + b)[8 * bytes_:8 * bytes_ + 128]
    if x == 43:  # vperm
        rows = [r[k:k + 8] for r in (a, b) for k in range(0, 128, 8)]
        return [bit for k in range(0, 128, 8) for bit in flow._choose(rows, c[k + 3:k + 8])]
    if x == 42:  # vsel
        out = []
        for p, q, m in zip(a, b, c):
            one, zero = _and(m, q), _and(flip(m), p)
            got = p if p == q else None if one is None or zero is None else _or(one, zero)
            out.append(v.unknown(1)[0] if got is None else got)
        return out
    if x in (32, 33):  # vmhaddshs, vmhraddshs: c, when nothing is added to it
        out: Bits = []
        for k in range(0, 128, 16):
            out += c[k:k + 16] if _zero(a[k:k + 16]) or _zero(b[k:k + 16]) else v.unknown(16)
        return out
    if x == 34:  # vmladduhm
        out = []
        for k in range(0, 128, 16):
            got = v.product(a[k:k + 16], b[k:k + 16], False, False, 16)
            out += v.unknown(16) if got is None else v.add((got, 1), (c[k:k + 16], 1))
        return out
    if x in _SUM_OF_PRODUCTS:
        width, signed_a, signed_b, held = _SUM_OF_PRODUCTS[x]
        out = []
        for k in range(0, 128, 32):
            products = [v.product(a[j:j + width], b[j:j + width], signed_a, signed_b, 32)
                        for j in range(k, k + 32, width)]
            if any(p is None for p in products) or held and not all(_zero(p) for p in products):
                out += v.unknown(32)
            else:
                out += v.add(*((p, 1) for p in products), (c[k:k + 32], 1))
        return out
    return None


def returns_through(code: Sequence[ppc.Insn], reg: int) -> bool:
    """Whether *code*, which starts behind an ``mflr`` into *reg*, takes the address it read
    back to ``lr`` or branches on first. False when ``lr`` is set to anything that can't be
    shown to be that address."""
    flow = BitFlow()
    flow.gpr[reg] = list(flow.lr)
    home = flow.lr[32:]
    for ins in code:
        if ins.mnemonic == "mtlr":
            return flow.gpr[ins.rt][32:] == home
        if ins.link:
            if ins.clobbers_arguments:
                flow.call()
            else:  # bcl 20,31,$+4 only sets lr
                flow.lr = flow.values.unknown(64)
            continue
        flow.step(ins)
        if "lr" in ppc.writes(ins).special:
            return False  # lr is taken for something else, so it was no way back
        if ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_REG):
            return True  # goes back through lr, or on to somewhere else
    return True
