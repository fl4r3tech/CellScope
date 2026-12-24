"""Second and third opinion on analysis/bitflow.py: the same instructions in QEMU and in
Ghidra's p-code.

`bitflow.py` says which bit of what goes where. This script gives every register and 2 KB of
memory real values, lets QEMU run the instructions, works out each bit that bitflow.py says
it knows from the same values, and compares. A wrong bit fails the run. It also looks the
other way: a byte that bitflow.py calls unknown, but that is a byte of an unknown source
register each time, is printed as missed.

  check_bitflow.py words [N] [SEED]      N words of every instruction form of the PPU
  check_bitflow.py vmx                   every VMX word: each value of the low 11 bits and of
                                         vA, with 4 registers as vB (unknown, unknown, 0, 1)
  check_bitflow.py sequences [N] [SEED]  N random sequences of 2 to 14 instructions
  check_bitflow.py calls [N] [SEED]      the same with a call in the middle, to a function that
                                         writes everything the ABI lets it write
  check_bitflow.py ghidra GHIDRA_FOLDER  the VMX words, and the vector loads and stores, in
                                         Ghidra's p-code, as far as it says what they do
  check_bitflow.py cell                  lvlx, lvrx and their stores, which QEMU does not have,
                                         and lvebx, lvehx, lvewx, for every alignment
  check_bitflow.py record FILE           writes tests/data/qemu_results.tsv

QEMU comes from `qemu/state.c`, which says how to build it. Set STATE to the program (the
default is qemu/state). POWER7 is the oldest CPU that Ubuntu's C library starts on. It has
everything of the PPU but what the Cell adds, and some instructions the PPU lacks. Those are
left out here (`ppc.on_the_ppu`).
"""
import collections
import os
import random
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "src"))

from cellscope.analysis import bitflow as B  # noqa: E402
from cellscope.analysis import ppc  # noqa: E402

BASE, STATE_SIZE, MEMORY = 0x20000000, 1088, 2048
OUT_SIZE = 4 + STATE_SIZE + MEMORY
ONES = (1 << 128) - 1


def splat(*elements, size=1):
    row = b"".join(e.to_bytes(size, "big") for e in elements)
    return int.from_bytes(row * (16 // len(row)), "big")


# Registers with a known number, the same for both sides. The others are unknown to bitflow.py.
NUMBERS = {9: 0, 10: -1, 11: 1, 12: 24, 14: 8, 15: 16, 16: 48, 17: 4, 18: 5, 19: 52, 20: 15, 21: -16, 22: -3}
VECTORS = {1: 0, 2: ONES, 3: splat(8), 4: int.from_bytes(bytes(range(16)), "big"), 5: splat(8, size=2),
           6: splat(8, size=4), 8: splat(1), 9: splat(1, size=4),
           7: int.from_bytes(bytes([0, 1, 2, 3, 16, 17, 18, 19, 4, 5, 6, 7, 28, 29, 30, 31]), "big")}
# The manual leaves the bytes around the element undefined, and QEMU leaves them alone. A PS3
# loads the whole line: ps3autotests, tests/cpu/ppu_vpu/ppu_vpu.expected at b5cff06, lines 142995
# to 142997, and RPCS3 does the same. They are checked in cell().
ELEMENT_LOADS = (7, 39, 71)
MEMORY_X = {*B._LOADS_X, *B._STORES_X, 1014, 597, 533, 661, 725, 6, 38, 103, 359, 135, 167, 199,
            231, 487}

# Shifts, extensions and counts of leading zeros: from RS to RA.
SHIFTS_X = (24, 26, 27, 58, 536, 539, 792, 794, 824, 826, 827, 922, 954, 986)


class Start:
    """Concrete values for everything. *pattern* gives every unknown register the same
    awkward one."""

    def __init__(self, rng, numbers=(), vectors=(), pattern=None):
        self.offset = 16 * rng.randrange(64)  # r1 is only a multiple of 16
        self.sp = BASE + self.offset + 1024
        word = pattern if pattern is not None else None
        self.gpr = [rng.getrandbits(64) if word is None else word for _ in range(32)]
        self.fpr = [rng.getrandbits(64) if word is None else word for _ in range(32)]
        self.vr = [rng.getrandbits(128) if word is None else word << 64 | word for _ in range(32)]
        self.gpr[1] = self.sp
        self.gpr[4] = self.sp + 112 + 16 * rng.randrange(8, 16) + rng.randrange(16)  # the caller's data
        for r, n in dict(numbers).items():
            self.gpr[r] = n & B._ALL
        for r, n in dict(vectors).items():
            self.vr[r] = n
        self.cr, self.ctr, self.vrsave = rng.getrandbits(32), rng.getrandbits(64), rng.getrandbits(32)
        self.xer = rng.getrandbits(3) << 29 | rng.choice((0, 1, 4, 5, 8, 16, 31, 64))
        self.lr = rng.getrandbits(30) << 2
        self.memory = rng.randbytes(MEMORY)

    def case(self, code):
        raw = struct.pack(">II", len(code), self.offset) + struct.pack(">%dI" % len(code), *code)
        raw += bytes(4 * (64 - len(code))) + struct.pack(">64Q", *self.gpr, *self.fpr)
        raw += b"".join(v.to_bytes(16, "big") for v in self.vr)
        raw += struct.pack(">4I2Q2I", self.cr, 0, self.xer, 0, self.lr, self.ctr, self.vrsave, 0)
        return raw + bytes(24) + self.memory


PATTERNS = (0, B._ALL, 0x8000000080000000, 0x7FFFFFFF7FFFFFFF)


class End:
    """What QEMU left, or None in *gpr* when the code stopped."""

    def __init__(self, raw):
        self.stopped = struct.unpack_from(">I", raw)[0] != 0
        both = struct.unpack_from(">64Q", raw, 4)
        self.gpr, self.fpr = list(both[:32]), list(both[32:])
        self.vr = [int.from_bytes(raw[516 + 16 * i:532 + 16 * i], "big") for i in range(32)]
        self.cr, _, self.xer, _, self.lr, self.ctr, self.vrsave = struct.unpack_from(">4I2QI", raw, 1028)
        self.memory = raw[4 + STATE_SIZE:]


def qemu(cases):
    program = os.environ.get("STATE", os.path.join(HERE, "qemu", "state"))
    out = []
    for k in range(0, len(cases), 4000):
        part = cases[k:k + 4000]
        run = subprocess.run(["qemu-ppc64", "-cpu", "power7", program], input=b"".join(part),
                             capture_output=True)
        if len(run.stdout) != len(part) * OUT_SIZE:
            raise SystemExit("QEMU ended early: %s" % run.stderr[-300:])
        out += [End(run.stdout[i:i + OUT_SIZE]) for i in range(0, len(run.stdout), OUT_SIZE)]
    return out


class Flow:
    """A BitFlow at the start, and which value each of its first symbols stands for."""

    def __init__(self, numbers=(), vectors=(), count=None):
        self.flow = f = B.BitFlow()
        for r, n in dict(numbers).items():
            f.gpr[r] = B.constant(n & B._ALL, 64)
        for r, n in dict(vectors).items():
            f.vr[r] = B.constant(n, 128)
        self.home = {B.SP: lambda s: s.sp, B.RA: lambda s: s.lr}
        for i in range(32):
            self._name(f.gpr[i], lambda s, i=i: s.gpr[i])
            self._name(f.fpr[i], lambda s, i=i: s.fpr[i])
            self._name(f.vr[i][:64], lambda s, i=i: s.vr[i] >> 64)
            self._name(f.vr[i][64:], lambda s, i=i: s.vr[i] & B._ALL)
        for bits, get in ((f.cr, lambda s: s.cr), (f.xer, lambda s: s.xer), (f.ctr, lambda s: s.ctr),
                          (f.vrsave, lambda s: s.vrsave)):
            self._name(bits, get)
        if count is not None:
            f.xer[25:] = B.constant(count, 7)
        self.new = len(f.values._zeros)
        self.first = [list(row) for row in f.gpr + f.fpr + f.vr]
        self.widths = [len(row) for row in self.rows()]

    def _name(self, bits, get):
        if bits[-1].__class__ is tuple:
            self.home.setdefault(bits[-1][0][0][0], get)

    def step(self, code):
        for k, word in enumerate(code):
            self.flow.step(ppc.decode(word, 0x100 + 4 * k))

    def unknown(self, bits):
        """Whether any of the bits was made up by the code that ran."""
        return any(b.__class__ is tuple and any(s >= self.new and self.flow.values._own[s] is None
                                                for s, _ in b[0]) for b in bits)

    def rows(self):
        f = self.flow
        return f.gpr + f.fpr + f.vr + [f.cr, f.xer, f.lr, f.ctr, f.vrsave]

    def unknowns(self):
        """How many bits of all registers the code made unknown."""
        f = self.flow
        rows = [f.gpr[r] for r in range(32) if r != 13] + f.fpr + f.vr + [f.cr, f.xer, f.lr, f.ctr, f.vrsave]
        fresh = [k >= self.new and own is None for k, own in enumerate(f.values._own)]
        return sum(b.__class__ is tuple and any(fresh[s] for s, _ in b[0]) for row in rows for b in row)


class Values:
    """The number behind each bit, for one start and the end that goes with it. What the
    code read from memory or made up is taken from the first place where it shows."""

    def __init__(self, flow, start):
        self.values = flow.flow.values
        self.known = {s: get(start) for s, get in flow.home.items()}
        self.learned = {}

    def learn(self, bit, got):
        if bit.__class__ is tuple:
            terms, n, i, flipped = bit
            if len(terms) == 1 and terms[0][1] == 1 and n == 0 and terms[0][0] not in self.known:
                if self.values._own[terms[0][0]] is None:
                    self.learned.setdefault(terms[0][0], {}).setdefault(i, got ^ flipped)

    def symbol(self, s, i):
        """The lowest i + 1 bits of a symbol, or None."""
        if s in self.known:
            return self.known[s] & (2 << i) - 1
        own = self.values._own[s]
        n = 0
        for k in range(i + 1 if own is None else min(i + 1, len(own))):
            b = self.learned.get(s, {}).get(k) if own is None else self.bit(own[-1 - k])
            if b is None:
                return None
            n |= b << k
        return n

    def bit(self, bit):
        if bit.__class__ is int:
            return bit
        terms, n, i, flipped = bit
        if len(terms) == 1 and terms[0][1] == 1 and n == 0 and terms[0][0] not in self.known \
                and self.values._own[terms[0][0]] is None:
            got = self.learned.get(terms[0][0], {}).get(i)
            return None if got is None else got ^ flipped
        for s, c in terms:
            v = self.symbol(s, i)
            if v is None:
                return None
            n += c * v
        return n >> i & 1 ^ flipped

    def address(self, terms, n):
        for s, c in terms:
            v = self.symbol(s, 31)
            if v is None:
                return None
            n += c * v
        return n & 0xFFFFFFFF


def bits(n, width):
    return [n >> k & 1 for k in range(width - 1, -1, -1)]


def compare(flow, start, end, only=None):
    """(wrong places, bits compared). *only* names the registers to look at."""
    f, values, rows, compared = flow.flow, Values(flow, start), [], 0
    before = start.gpr[:1] + [start.sp] + start.gpr[2:] + start.fpr + start.vr
    names = ["%s%d" % (kind, i) for kind in "rfv" for i in range(32)]
    for name, mine, theirs, first, n in zip(names, f.gpr + f.fpr + f.vr, end.gpr + end.fpr + end.vr,
                                            flow.first, before):
        if name == "r13" or only is not None and name not in only:
            continue
        if theirs == n and mine == first:  # the code left it alone, so all of it is right at once
            compared += len(mine)
        else:
            rows.append((name, mine, theirs))
    # The reserved bits of XER are not looked at.
    rows += [("cr", f.cr, end.cr), ("xer", f.xer[:3] + f.xer[25:], end.xer >> 29 << 7 | end.xer & 127),
             ("lr", f.lr, end.lr), ("ctr", f.ctr, end.ctr), ("vrsave", f.vrsave, end.vrsave)]
    rows = [(name, b, bits(n, len(b))) for name, b, n in rows if only is None or name in only]
    for _, mine, theirs in rows:
        for b, x in zip(mine, theirs):
            values.learn(b, x)
    for terms, there in f.memory.items():
        for n, byte in there.items():
            at = values.address(terms, n)
            if at is not None and 0 <= at - BASE - start.offset < MEMORY:
                got = bits(end.memory[at - BASE - start.offset], 8)
                for b, x in zip(byte, got):
                    values.learn(b, x)
                rows.append(("memory %s + %d" % (terms, n), byte, got))
    # No instruction makes a register or a byte wider or narrower.
    same = [len(row) for row in flow.rows()] == flow.widths and all(
        len(byte) == 8 for there in f.memory.values() for byte in there.values())
    wrong = [] if same else [("width", 0)]
    for name, mine, theirs in rows:
        for k, (b, x) in enumerate(zip(mine, theirs)):
            got = values.bit(b)
            compared += got is not None
            if got is not None and got != x:
                wrong.append((name, k))
                break
    return wrong, compared


def written(word):
    w = ppc.writes(ppc.decode(word))
    return ({"r%d" % r for r in w.gpr} | {"f%d" % r for r in w.fpr} | {"v%d" % r for r in w.vr}
            | ({"cr"} if w.cr else set()) | set(w.special))


def missed(flow, word, starts, ends):
    """A byte that is unknown to bitflow.py, and that is one byte of an unknown source register
    in every run, or None."""
    op, fields = word >> 26, {ppc.rt(word), ppc.ra(word), ppc.rb(word), word >> 6 & 31}
    if op == 4:
        sources = [[s.vr[i] for s in starts] for i in fields - set(VECTORS)]
        width = 128
    elif op in (59, 63):
        sources, width = [[s.fpr[i] for s in starts] for i in fields], 64
    else:
        sources, width = [[s.gpr[i] for s in starts] for i in fields - set(NUMBERS) - {1, 4}], 64
    f = flow.flow
    for name in sorted(written(word)):
        kind, number = name[0], name[1:]
        if kind not in "rfv" or not number.isdigit() or name == "r13":
            continue
        row = {"r": f.gpr, "f": f.fpr, "v": f.vr}[kind][int(number)]
        got = [{"r": e.gpr, "f": e.fpr, "v": e.vr}[kind][int(number)] for e in ends]
        for k in range(0, len(row), 8):
            if flow.unknown(row[k:k + 8]):
                column = [g >> len(row) - 8 - k & 255 for g in got]
                for source in sources:
                    if any(all(s >> j & 255 == c for s, c in zip(source, column))
                           for j in range(width - 7)):
                        return "%s byte %d" % (name, k // 8)
    return None


def run_words(jobs, runs=7, again=False):
    """Each (form, word) alone, from random starts and the patterns. A byte that is missed
    by chance goes away in a second round with more starts."""
    rng = random.Random(1 + again)
    total, ran, stopped, wrong, lost = 0, collections.Counter(), collections.Counter(), [], []
    for lo in range(0, len(jobs), 2000):
        part, starts = jobs[lo:lo + 2000], []
        for form, _ in part:
            s = [Start(rng, NUMBERS, VECTORS, p) for p in (None,) * runs + PATTERNS]
            count = rng.choice((None, 4, 5, 8)) if form in ((31, 533), (31, 661)) else None
            for one in s if form in ((31, 533), (31, 661)) else ():
                one.xer = one.xer & ~127 | (rng.randrange(20) if count is None else count)
            starts.append((s, count))
        ends = iter(qemu([s.case([word]) for (_, word), (many, _) in zip(part, starts) for s in many]))
        for (form, word), (many, count) in zip(part, starts):
            got = [next(ends) for _ in many]
            if any(e.stopped for e in got):
                stopped[form] += 1
                continue
            ran[form] += 1
            flow = Flow(NUMBERS, VECTORS, count)
            flow.step([word])
            only = written(word)
            for k, (s, e) in enumerate(zip(many, got)):
                bad, n = compare(flow, s, e, None if k == 0 and len(jobs) < 50000 else only)
                total += n
                if bad:
                    wrong.append((form, hex(word), bad[:3]))
                    break
            else:
                byte = missed(flow, word, many, got)
                if byte:
                    lost.append((form, hex(word), byte))
    if again:
        return lost
    lost = lost and run_words([(form, int(word, 16)) for form, word, _ in lost], 24, True)
    print("%d words of %d forms ran, %d words stopped, %d known bits compared, %d words wrong, "
          "%d with a byte missed" % (sum(ran.values()), len(ran), sum(stopped.values()), total,
                                     len(wrong), len(lost)))
    print("forms QEMU does not run:", sorted(k for k in stopped if k not in ran))
    for row in wrong[:20]:
        print("  WRONG", *row)
    by_form = collections.defaultdict(list)
    for form, word, byte in lost:
        by_form[form].append((word, byte))
    for form, rows in sorted(by_form.items()):
        print("  missed", form, len(rows), *rows[:3])
    return not wrong


def forms():
    """(primary opcode, extended opcode) of every form the write table has."""
    space = {4: range(2048), 19: (0, 33, 129, 193, 225, 257, 289, 417, 449), 30: range(16), 31: range(1024),
             58: range(3), 59: range(1024), 62: range(2), 63: range(1024)}
    out = []
    for op in range(64):
        if op in (2, 3, 16, 17, 18):
            continue
        for x in space.get(op, (0,)):
            probe = op << 26 | (x << 1 if op in (19, 30, 31, 59, 63) else x)
            if ppc._what_it_writes(probe) is None and ppc._what_it_writes(probe | 1) is None:
                continue
            key = (op, x & 63) if op == 4 and x & 32 else (op, x & 31) if op in (59, 63) and x & 16 else (op, x)
            if key not in out and not (op == 31 and x in ELEMENT_LOADS):
                out.append(key)
    return out


def word_of(rng, op, x):
    """A word of that form, with registers whose value makes a move likely."""
    pick, rc = rng.choice, rng.randrange(2)
    if op == 4:
        a, b, c = (pick((30, 31, 28, *VECTORS)) for _ in range(3))
        b = a if rng.random() < .15 else b
        a = {780: rng.randrange(32), 844: rng.randrange(32), 908: rng.randrange(32), 524: rng.randrange(16),
             588: rng.randrange(8), 652: rng.randrange(4)}.get(x, a)
        a = 0 if x in (266, 330, 394, 458, 522, 526, 586, 590, 650, 654, 714, 718, 846, 974) else a
        b = 0 if x in (780, 844, 908) else b
        c = 0 if not x & 32 else rng.randrange(16) if x == 44 else c
        if x in (1540, 1604):  # mfvscr, mtvscr
            return op << 26 | (20 << 21 if x == 1540 else 30 << 11) | x
        return op << 26 | pick((20, 21, 30)) << 21 | a << 16 | b << 11 | c << 6 | x
    if op == 31 and x in MEMORY_X:
        a = 1 if x in B._UPDATE_X else pick((1, 1, 1, 4, 0))
        b = pick((9, 16, 17, 18, 19, 20, 21, 22)) if a else pick((1, 4))
        if x in (597, 725):
            a, b = pick((1, 4)), rng.randrange(1, 32)
        t = 0 if x == 1014 else pick((30, 31, 5))
        return op << 26 | t << 21 | a << 16 | b << 11 | x << 1 | (x in (150, 214))
    if op == 31 and x in (54, 86, 246, 278, 982, 342, 374, 598, 822, 854):  # caches, streams, sync
        t = rng.randrange(4) if x in (342, 374, 822) else 0
        return op << 26 | t << 21 | (1 << 16 | 16 << 11 if x not in (598, 822, 854) else 0) | x << 1
    if op == 31 and x in (339, 467):
        return op << 26 | pick((5, 30)) << 21 | pick((1 << 5, 8 << 5, 9 << 5, 8)) << 11 | x << 1
    if op == 31 and x in (19, 144):
        one = 1 << 20 | (128 >> rng.randrange(8)) << 12
        return op << 26 | pick((5, 30)) << 21 | (one if x == 19 and rc else 0) | (
            rng.randrange(256) << 12 if x == 144 else 0) | x << 1
    t, a, b = pick((5, 6, 30)), pick((30, 31, 9, 10, 11, 14, 29)), pick((30, 31, *NUMBERS))
    if op == 31:
        t = 0 if x in (4, 68) else t  # tw and td that never trap
        if x in B._LOGIC_X31 or x in SHIFTS_X:  # RS is a source
            t = pick((5, 6, 30, 30, *NUMBERS))
        b = t if x in B._LOGIC_X31 and rng.random() < .2 else b
        b = 0 if x & 511 in (104, 200, 202, 232, 234) or x in (26, 58, 122, 922, 954, 986) else b
        return op << 26 | t << 21 | a << 16 | b << 11 | x << 1 | rc
    turn = pick((0, 8, 16, 24, rng.randrange(32)))
    if op == 30:
        return op << 26 | pick((30, 30, 30, 10, 12, 22)) << 21 | pick((5, 31)) << 16 | (turn if x < 8 else pick((9, 12, 14, 15))) << 11 \
            | pick((0, 24, 31, rng.randrange(32))) << 6 | rng.randrange(2) << 5 | x << 1 | rc
    if op in (20, 21, 23):
        return op << 26 | pick((30, 30, 30, 10, 12, 22)) << 21 | pick((5, 31)) << 16 | (turn if op != 23 else pick((9, 12, 14, 15))) << 11 \
            | rng.randrange(32) << 6 | rng.randrange(32) << 1 | rc
    if op == 63 and x in (0, 32, 38, 64, 70, 134, 711):  # compares, and what writes FPSCR
        middle = {0: 30 << 16 | 31 << 11, 32: 30 << 16 | 31 << 11, 64: rng.randrange(8) << 18,
                  134: rng.randrange(16) << 12, 711: 30 << 11}.get(x, 0)
        t = 0 if x == 711 else rng.randrange(32) if x in (38, 70) else 4 * rng.randrange(8)
        return op << 26 | t << 21 | middle | (rng.randrange(256) << 17 if x == 711 else 0) | x << 1
    if op in (59, 63):
        full, a, b, c = x & 16, pick((30, 31)), pick((30, 31)), pick((30, 31))
        a = 0 if x in (12, 14, 15, 22, 24, 26, 40, 72, 136, 264, 814, 815, 846) or op == 59 and x == 48 else a
        c = 0 if not full or x in (18, 20, 21, 22, 24, 26) else c
        b = 0 if x == 25 else b
        return op << 26 | 5 << 21 | a << 16 | b << 11 | c << 6 | x << 1 | rc
    if op == 19:
        if x == 0:
            return op << 26 | rng.randrange(8) << 23 | rng.randrange(8) << 18
        return op << 26 | rng.getrandbits(15) << 11 | x << 1
    imm = pick((0, 1, -1, 2, 8, 16, 48, 255, 256, -256, 4096, 0x7FFF, -0x8000, rng.randrange(-0x8000, 0x8000)))
    if op in (7, 8, 10, 11, 12, 13, 14, 15, 24, 25, 26, 27, 28, 29):
        return op << 26 | pick((30, 31, 5, 12, 22)) << 21 | pick((30, 31, 0, 9, 1, 22)) << 16 | imm & 0xFFFF
    if op in (58, 62):
        return op << 26 | pick((5, 30)) << 21 | pick((1, 1, 4)) << 16 | 4 * rng.randrange(-25, 28) & 0xFFFC | x
    if op in (46, 47):
        return op << 26 | pick((26, 30, 31)) << 21 | 1 << 16 | rng.randrange(-100, 60) & 0xFFFF
    return op << 26 | pick((5, 30)) << 21 | pick((1, 1, 4)) << 16 | rng.randrange(-100, 100) & 0xFFFF


def words(n, seed):
    rng, jobs = random.Random(seed), []
    for form in forms():
        for _ in range(n):
            word = word_of(rng, *form)
            if ppc._what_it_writes(word) is not None:
                jobs.append((form, word))
    return run_words(jobs)


def vmx_words():
    for low in range(2048):
        for a in range(32):
            for b in (30, 31, 1, 8):
                word = 4 << 26 | 20 << 21 | a << 16 | b << 11 | low
                if ppc._what_it_writes(word) is not None:
                    yield (4, low & 63 if low & 32 else low), word


def sequence(rng):
    """A few instructions that push the return address in r30 around."""
    pick = rng.choice

    def d(op, t, a, n):
        return op << 26 | t << 21 | a << 16 | n & 0xFFFF

    def x(t, a, b, xo, op=31):
        return op << 26 | t << 21 | a << 16 | b << 11 | xo << 1

    def g():
        return pick((0, 5, 6, 7, 30))

    def v():
        return rng.randrange(4)

    def base():
        return pick((1, 1, 1, 31, 31, 4))

    def at(step=4):
        return pick((32, 40, 44, 48, 52, 56, 60, 64, 72, 80, 96)) & -step

    def vx(a, b, xo):
        return 4 << 26 | v() << 21 | a << 16 | b << 11 | xo

    choices = (
        lambda: d(pick((36, 32)), g(), base(), at()), lambda: d(pick((62, 58)), g(), base(), at(8)),
        lambda: d(pick((38, 34)), g(), base(), at() + rng.randrange(4)),
        lambda: d(pick((44, 40, 42)), g(), base(), at() + pick((0, 2))), lambda: d(58, g(), base(), at() | 2),
        lambda: d(14, 9, 0, pick((0, 16, 32, 40, 48, 52, 64, 72))),
        lambda: x(v(), base(), pick((9, 10, 11, 12)), pick((103, 359))),
        lambda: x(v(), base(), pick((9, 10, 11, 12)), pick((103, 359))),
        lambda: x(v(), base(), pick((9, 10, 11, 12)), pick((231, 487, 231, 135, 167, 199))),
        lambda: x(v(), base(), pick((9, 10, 11, 12)), pick((231, 487))),
        lambda: x(v(), pick((1, 31, 4, 0)), pick((9, 10, 1, 31)), pick((6, 38))),
        lambda: vx(v(), v(), pick((1156, 1156, 1028, 1220, 1092, 1284))),
        lambda: vx(v(), v(), v() << 6 | pick((43, 43, 42))), lambda: vx(v(), v(), rng.randrange(16) << 6 | 44),
        lambda: vx(v(), v(), pick((12, 76, 140, 268, 332, 396, 14, 78, 142, 206, 398, 462, 782))),
        lambda: vx(rng.randrange(16), v(), 524), lambda: vx(rng.randrange(8), v(), 588),
        lambda: vx(rng.randrange(4), v(), 652), lambda: vx(rng.randrange(32), 0, pick((780, 844, 908))),
        lambda: vx(0, v(), pick((526, 590, 654, 718, 846, 974))),
        lambda: vx(v(), v(), pick((4, 68, 132, 260, 324, 388, 516, 580, 644, 772, 836, 900, 1036, 1100))),
        lambda: d(pick((50, 54)), v(), base(), at(8)), lambda: d(pick((48, 52)), v(), base(), at()),
        lambda: x(v(), 0, v(), pick((72, 40, 264)), 63), lambda: x(v(), pick((1, 31)), 9, 983),
        lambda: 21 << 26 | g() << 21 | g() << 16 | pick((0, 8, 16, 24, 4, 28)) << 11
        | pick((0, 8, 16, 24, rng.randrange(32))) << 6 | pick((31, 7, 15, 23, rng.randrange(32))) << 1,
        lambda: 20 << 26 | g() << 21 | g() << 16 | pick((0, 8, 16, 24)) << 11 | pick((0, 8, 16, 24)) << 6
        | pick((31, 7, 15, 23)) << 1,
        lambda: 30 << 26 | g() << 21 | g() << 16 | pick((0, 8, 16, 31)) << 11 | pick((0, 0, 31, 24)) << 6
        | rng.randrange(2) << 5 | rng.randrange(4) << 2 | rng.randrange(2) << 1,
        lambda: x(g(), g(), g(), pick((444, 444, 28, 316, 124, 60, 412, 266, 40, 10, 8))),
        lambda: d(pick((14, 14, 15, 12, 7, 24, 25, 26, 27, 28)), g(), pick((0, 5, 6, 7, 30, 1)),
                  pick((0, 1, -1, 4, -4, 8, 16, -16, 256, 255))),
        lambda: x(31, 1, 1, 444), lambda: d(14, 31, 1, pick((0, 16, 32, -32))),
        lambda: d(14, 1, 1, pick((16, -16))), lambda: d(62, 1, 1, -112 & 0xFFFC | 1),
        lambda: x(g(), 0, pick((8, 9, 8)) << 5 & 31, 339) | pick((8, 9)) << 16,
        lambda: x(g(), 0, 0, 467) | pick((8, 9)) << 16, lambda: x(g(), 0, 8, pick((339, 467))),
        lambda: x(g(), 0, 0, 144) | pick((255, 255, 15, 240, 1, 2)) << 12, lambda: x(g(), 0, 0, 19),
        lambda: 19 << 26 | rng.getrandbits(15) << 11 | pick((449, 257, 193, 33)) << 1,
        lambda: 19 << 26 | rng.randrange(8) << 23 | rng.randrange(8) << 18,
        lambda: x(g(), pick((1, 31)), 9, pick((149, 151, 215, 407, 662, 918, 21, 23, 87, 279, 534, 790, 20, 84))),
        lambda: d(pick((47, 46)), pick((29, 30, 28)), 1, at()),
        lambda: x(pick((5, 30)), pick((1, 31)), rng.randrange(1, 17), pick((725, 597))),
        lambda: d(pick((37, 33)), g(), 31, pick((4, 8, 16))),
        lambda: x(0, pick((1, 31)), pick((9, 10)), 1014) if rng.random() < .3
        else x(g(), g(), pick((0, 8, 16, 1)), 824),
    )
    out = []
    for _ in range(rng.randrange(2, 15)):
        word = pick(choices)()
        if ppc._what_it_writes(word) is not None:
            out.append(word)
    return out


def sequences(n, seed, runs=6):
    rng, numbers = random.Random(seed), SEQUENCE_NUMBERS
    ran = stopped = compared = copies = 0
    wrong, lost = [], []
    for lo in range(0, n, 500):
        codes = [sequence(rng) for _ in range(min(500, n - lo))]
        starts = [[Start(rng, numbers) for _ in range(runs)] for _ in codes]
        for many in starts:
            for s in many:
                s.gpr[30], s.gpr[31] = s.lr, s.sp + 16
        ends = iter(qemu([s.case(code) for code, many in zip(codes, starts) for s in many]))
        for code, many in zip(codes, starts):
            got = [next(ends) for _ in many]
            if any(e.stopped for e in got):
                stopped += 1
                continue
            ran += 1
            flow = Flow(numbers)
            f = flow.flow
            f.gpr[30] = list(f.lr)
            f.gpr[31] = f.values.bits((((B.SP, 1),), 16), 64)
            home = f.lr[32:]
            flow.step(code)
            for r in [r for r in range(32) if r != 13]:
                says = f.gpr[r][32:] == home
                copies += says
                if says != all(e.gpr[r] & 0xFFFFFFFF == s.lr for e, s in zip(got, many)):
                    (wrong if says else lost).append((len(code), "r%d" % r, [hex(w) for w in code]))
            for s, e in list(zip(many, got))[:2]:
                bad, k = compare(flow, s, e)
                compared += k
                if bad:
                    wrong.append((len(code), bad[:2], [hex(w) for w in code]))
                    break
    print("%d sequences ran, %d stopped, %d known bits compared, %d copies of the address found, "
          "%d wrong, %d missed" % (ran, stopped, compared, copies, len(wrong), len(lost)))
    for row in sorted(wrong)[:10]:
        print("  WRONG", *row[1:])
    for row in sorted(lost)[:20]:
        print("  missed", *row[1:])
    return not wrong


def after_a_call(rng, start, end):
    """The start of the second half: what the first one left, after the worst function that the
    ABI (64-bit PowerPC ELF ABI Supplement 1.7.1, 3.2.1 and 3.2.2) allows. It changes every
    volatile register, the stack below r1, the first 112 bytes of the frame but not the back
    chain, and all memory that is not in this function's frame. With a pointer into the stack
    in a volatile register it changes everything."""
    s = Start(rng)
    s.offset, s.sp, s.lr = start.offset, start.sp, rng.getrandbits(30) << 2
    # r4 comes back as a pointer to the caller's data. Nobody told it where this frame is.
    s.gpr[4] = start.sp + 112 + 16 * rng.randrange(8, 16) + rng.randrange(16)
    for r in (1, *range(13, 32)):
        s.gpr[r] = end.gpr[r]
    s.fpr[14:], s.vr[20:], s.vrsave = end.fpr[14:], end.vr[20:], end.vrsave
    s.cr = s.cr & 0xFF000FFF | end.cr & 0x00FFF000
    first = BASE + s.offset
    r1 = end.gpr[1] & 0xFFFFFFFF
    given = any(first <= end.gpr[r] & 0xFFFFFFFF < start.sp + 112 for r in (0, *range(2, 13)))
    memory = bytearray(rng.randbytes(MEMORY))
    for k in range(MEMORY):
        at = first + k
        if not given and (r1 <= at < r1 + 8 or r1 + 112 <= at < start.sp + 112):
            memory[k] = end.memory[k]
    s.memory = bytes(memory)
    return s


def calls(n, seed, runs=6):
    rng, numbers = random.Random(seed), SEQUENCE_NUMBERS
    ran = stopped = compared = copies = 0
    wrong = []
    for lo in range(0, n, 500):
        # A frame of its own first, most of the time, as a function that calls has one.
        codes = [([62 << 26 | 1 << 21 | 1 << 16 | (-size & 0xFFFC) | 1] if size else []) + sequence(rng)
                 for size in (rng.choice((0, 112, 128, 160)) for _ in range(min(500, n - lo)))]
        back = [sequence(rng) for _ in codes]
        starts = [[Start(rng, numbers) for _ in range(runs)] for _ in codes]
        for many in starts:
            for s in many:
                s.gpr[30], s.gpr[31] = s.lr, s.sp + 16
        middle = iter(qemu([s.case(code) for code, many in zip(codes, starts) for s in many]))
        halves = [[next(middle) for _ in many] for many in starts]
        good = [all(not e.stopped for e in half) for half in halves]
        second = [[after_a_call(rng, s, e) for s, e in zip(many, half)] if ok else None
                  for many, half, ok in zip(starts, halves, good)]
        for many in second:
            for s in many or ():
                # Pointers for the second half, as li and mr would make them.
                for r, v in numbers.items():
                    s.gpr[r] = v
        ends = iter(qemu([s.case(code) for code, many in zip(back, second) if many for s in many]))
        for code, code2, many, others in zip(codes, back, starts, second):
            got = [next(ends) for _ in others] if others else None
            if got is None or any(e.stopped for e in got):
                stopped += 1
                continue
            ran += 1
            flow = Flow(numbers)
            f = flow.flow
            f.gpr[30] = list(f.lr)
            f.gpr[31] = f.values.bits((((B.SP, 1),), 16), 64)
            home = f.lr[32:]
            flow.step(code)
            f.call()
            for r, v in numbers.items():
                f.gpr[r] = B.constant(v, 64)
            flow.step(code2)
            for r in [r for r in range(32) if r != 13]:
                if f.gpr[r][32:] == home:
                    copies += 1
                    if not all(e.gpr[r] & 0xFFFFFFFF == s.lr for e, s in zip(got, many)):
                        wrong.append((len(code + code2), "r%d" % r, [hex(w) for w in code], [hex(w) for w in code2]))
            for s, e in list(zip(many, got))[:2]:
                bad, k = compare(flow, s, e)
                compared += k
                if bad:
                    wrong.append((len(code + code2), bad[:2], [hex(w) for w in code], [hex(w) for w in code2]))
                    break
    print("%d sequences with a call ran, %d stopped, %d known bits compared, %d copies of the address "
          "found behind the call, %d wrong" % (ran, stopped, compared, copies, len(wrong)))
    for row in sorted(wrong, key=lambda r: r[0])[:10]:
        print("  WRONG", *row[1:])
    return not wrong


def cell():
    """RPCS3, PPUInterpreter.cpp at 33afa21, with data the 16 bytes of the line and n the low
    4 bits of the address: LVLX is data << 8n, LVRX is data >> 8(16 - n), STVLX writes the
    first 16 - n bytes from the address on, STVRX the last n bytes up to the address."""
    rng, wrong, done = random.Random(3), [], 0
    for xo, kind in ((519, "load left"), (775, "load left"), (551, "load right"), (807, "load right"),
                     (647, "store left"), (903, "store left"), (679, "store right"), (935, "store right"),
                     (7, "load"), (39, "load"), (71, "load")):
        for n in range(16):
            for ra in (1, 0):
                s, flow = Start(rng, {9: 32 + n}), Flow({9: 32 + n})
                if not ra:  # then RB has the whole address
                    flow.flow.gpr[9] = flow.flow.values.bits((((B.SP, 1),), 32 + n), 64)
                    s.gpr[9] = s.sp + 32 + n
                # The end is the start, but for what the formula changes.
                end, memory, line = unchanged(s), bytearray(s.memory), 1024 + 32
                data, register = int.from_bytes(memory[line:line + 16], "big"), s.vr[20].to_bytes(16, "big")
                if kind == "store left":
                    memory[line + n:line + 16] = register[:16 - n]
                elif kind == "store right":
                    memory[line:line + n] = register[16 - n:]
                else:
                    end.vr[20] = {"load": data, "load left": data << 8 * n & ONES,
                                  "load right": data >> 8 * (16 - n)}[kind]
                end.memory = bytes(memory)
                flow.step([31 << 26 | 20 << 21 | ra << 16 | 9 << 11 | xo << 1])
                bad, _ = compare(flow, s, end)
                done += 1
                if bad:
                    wrong.append((xo, n, ra, bad))
    print("%d cases of lvlx, lvrx, stvlx, stvrx, lvebx, lvehx and lvewx, %d wrong" % (done, len(wrong)))
    for row in wrong[:10]:
        print("  WRONG", *row)
    return not wrong


def unchanged(start):
    """The end of code that does nothing."""
    return End(start.case([])[256 + 4:])


SEQUENCE_NUMBERS = {9: 48, 10: 64, 11: 52, 12: 0}


def recorded(seed, words):
    """The start and the Flow behind one line of qemu_results.tsv. A single word gets the
    registers of run_words, more than one those of sequences."""
    rng, flow = random.Random(seed), None
    if len(words) == 1:
        start, flow = Start(rng, NUMBERS, VECTORS), Flow(NUMBERS, VECTORS)
    else:
        start, flow = Start(rng, SEQUENCE_NUMBERS), Flow(SEQUENCE_NUMBERS)
        start.gpr[30], start.gpr[31] = start.lr, start.sp + 16
        flow.flow.gpr[30] = list(flow.flow.lr)
        flow.flow.gpr[31] = flow.flow.values.bits((((B.SP, 1),), 16), 64)
    flow.step(words)
    return start, flow


def changes(start, end):
    """What is different at the end, as name=value. m is memory, by its place in the 2 KB."""
    before, out = unchanged(start), []
    for kind, digits in (("gpr", 16), ("fpr", 16), ("vr", 32)):
        for r, (x, y) in enumerate(zip(getattr(before, kind), getattr(end, kind))):
            if x != y and (kind, r) != ("gpr", 13):
                out.append("%s%d=%0*x" % (kind[0], r, digits, y))
    out += ["%s=%x" % (name, getattr(end, name)) for name in ("cr", "xer", "lr", "ctr", "vrsave")
            if getattr(before, name) != getattr(end, name)]
    k = 0
    while k < MEMORY:
        n = 0
        while k + n < MEMORY and before.memory[k + n] != end.memory[k + n]:
            n += 1
        if n:
            out.append("m%d=%s" % (k, end.memory[k:k + n].hex()))
        k += n or 1
    return out


def with_changes(start, fields):
    end = unchanged(start)
    end.gpr, end.fpr, memory = list(end.gpr), list(end.fpr), bytearray(end.memory)
    for field in fields:
        name, value = field.split("=")
        if name in ("cr", "xer", "lr", "ctr", "vrsave"):
            setattr(end, name, int(value, 16))
        elif name[0] == "m":
            data = bytes.fromhex(value)
            memory[int(name[1:]):int(name[1:]) + len(data)] = data
        else:
            {"g": end.gpr, "f": end.fpr, "v": end.vr}[name[0]][int(name[1:])] = int(value, 16)
    end.memory = bytes(memory)
    return end


def outcome(word):
    """What sort of bits the registers it writes hold behind a word: known numbers (0), parts of
    a value from before (1), new ones (2), and how they follow each other."""
    flow = Flow(NUMBERS, VECTORS)
    flow.step([word])
    f, out = flow.flow, []
    for name in sorted(written(word)):
        kind, number = name[0], name[1:]
        row = {"r": f.gpr, "f": f.fpr, "v": f.vr}[kind][int(number)] if number.isdigit() else getattr(f, name)
        sort = [0 if b.__class__ is int else 2 if flow.unknown([b]) else 1 for b in row]
        out.append(tuple(x for k, x in enumerate(sort) if k == 0 or x != sort[k - 1])[:3])
    return tuple(out)


def record(path):
    """What QEMU gave for a few words of every form and for some sequences, with how many bits
    bitflow.py calls unknown behind them, for tests that run without QEMU."""
    rng, jobs = random.Random(20), []
    for form in forms():
        some = {word_of(rng, *form) for _ in range(4)}
        if form[0] == 4 and form[1] not in (44, 524, 588, 652, 780, 844, 908):
            # All zeros and all ones beside an unknown one is where most of them are a move.
            some |= {4 << 26 | 20 << 21 | a << 16 | b << 11 | (28 << 6 if form[1] & 32 else 0) | form[1]
                     for a, b in ((1, 30), (30, 1), (2, 30), (30, 2))}
        some = {word for word in some if ppc._what_it_writes(word) is not None}
        # And one for each other kind of outcome among 100 more.
        seen = {outcome(word) for word in some}
        for word in (word_of(rng, *form) for _ in range(100)):
            if ppc._what_it_writes(word) is not None and outcome(word) not in seen:
                seen.add(outcome(word))
                some.add(word)
        jobs += [[word] for word in sorted(some)]
    jobs += [code for code in (sequence(rng) for _ in range(500)) if len(code) > 1]
    rows = [(seed, code, *recorded(seed, code)) for seed, code in enumerate(jobs)]
    ends, lines = qemu([start.case(code) for _, code, start, _ in rows]), []
    for (seed, code, start, flow), end in zip(rows, ends):
        if end.stopped:
            continue
        wrong, _ = compare(flow, start, end)
        assert not wrong, ([hex(w) for w in code], wrong)
        lines.append("%d\t%d\t%s\t%s" % (seed, flow.unknowns(), " ".join("%08x" % w for w in code),
                                        " ".join(changes(start, end)) or "-"))
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("# What PPU instructions gave in QEMU 8.2.2 (qemu-ppc64 -cpu power7), written by\n"
                 "# tools/verification/check_bitflow.py record, which has the start for each seed.\n"
                 "# seed\tbits of the registers that bitflow.py calls unknown at the end\twords\twhat changed\n")
        fh.write("\n".join(lines) + "\n")
    print("%d results, %d of them sequences" % (len(lines), sum(" " in x.split("\t")[2] for x in lines)))
    return True


def ghidra(folder):
    """The same words in Ghidra's p-code. For many VMX instructions it only names an
    operation and does not say what it does. Those are counted, and QEMU decides."""
    import sleigh_pcode as P

    registers, rng = P.start(folder), random.Random(5)
    vr = [registers["vr%d_64_0" % i][0] for i in range(32)]  # the first half, where the register begins
    count, silent, meaning, wrong = (*(collections.Counter() for _ in range(3)), [])
    loads = [31 << 26 | 20 << 21 | a << 16 | b << 11 | xo << 1 for xo in (
        6, 7, 38, 39, 71, 103, 359, 135, 167, 199, 231, 487) for a in (0, 1) for b in range(9, 23) if b != 13]
    seen = set()
    for word in [w for _, w in vmx_words()] + loads:
        if word in seen:
            continue
        seen.add(word)
        got = P.pcode(word)
        if got is None:
            count["not decoded"] += 1
            continue
        name, ops = got
        if any(op[0] == "CALLOTHER" and op[1] is not None for op in ops):
            count["named only"] += 1
            silent[name] += 1
            continue
        flow = Flow(NUMBERS, VECTORS)
        if word >> 26 == 31 and not ppc.ra(word):
            count["address 0 to 64"] += 1
            continue
        flow.step([word])
        for _ in range(4):
            s = Start(rng, NUMBERS, VECTORS)
            state = P.State(rng)
            state.memory = lambda a, s=s: s.memory[(a & 0xFFFFFFFF) - BASE - s.offset]
            for i in range(32):
                o = registers["r%d" % i][0]
                state.reg[o:o + 8] = s.gpr[i].to_bytes(8, "big")
                state.reg[vr[i]:vr[i] + 16] = s.vr[i].to_bytes(16, "big")
            P.run(ops, state)
            end, memory = unchanged(s), bytearray(s.memory)
            end.vr = [int.from_bytes(state.reg[vr[i]:vr[i] + 16], "big") for i in range(32)]
            for a, size, value in state.stores:
                k = (a & 0xFFFFFFFF) - BASE - s.offset
                memory[k:k + size] = value.to_bytes(size, "big")
            end.memory = bytes(memory)
            bad, bits_ = compare(flow, s, end, {"v%d" % i for i in range(32)})
            count["known bits"] += bits_
            if bad:
                wrong.append((name, hex(word), bad[:2]))
                break
        count["ran"] += 1
        meaning[name] += 1
    print(dict(count))
    print("only a name in Ghidra (%d):" % len({n.rstrip(".") for n in silent}),
          ", ".join("%s (%d)" % kv for kv in sorted(silent.items())))
    print("with a meaning (%d):" % len(meaning), ", ".join("%s (%d)" % kv for kv in sorted(meaning.items())))
    names = collections.Counter(row[0] for row in wrong)
    print("different:", dict(names), [row for row in wrong[:6]])
    # Ghidra fills the bytes around the one that lvebx loads with 0. The manual leaves them
    # undefined, and a PS3 loads the whole line (bitflow.py, _vector_load).
    return set(names) <= {"lvebx"}


def main(argv):
    how = argv[0] if argv else ""
    if how == "words":
        return words(int(argv[1]) if len(argv) > 1 else 12, int(argv[2]) if len(argv) > 2 else 1)
    if how == "vmx":
        return run_words(list(vmx_words()), runs=3)
    if how == "sequences":
        return sequences(int(argv[1]) if len(argv) > 1 else 4000, int(argv[2]) if len(argv) > 2 else 1)
    if how == "calls":
        return calls(int(argv[1]) if len(argv) > 1 else 4000, int(argv[2]) if len(argv) > 2 else 1)
    if how == "ghidra":
        return ghidra(argv[1])
    if how == "cell":
        return cell()
    if how == "record":
        return record(argv[1])
    raise SystemExit(__doc__)


if __name__ == "__main__":
    sys.exit(0 if main(sys.argv[1:]) else 1)
