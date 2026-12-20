"""Second check: work out every data reference of a program again.

The embedded exporter imports CellScope in a subprocess. The checker decodes
and propagates independently, using CellScope's function boundaries and TOCs.
It uses the supplied switch targets for control flow and reads CellScope's
image (relocated for a PRX) with the loader below and Capstone 6.0.0a11.

Propagate whole register states along branches and cut loop back edges.
When too many states meet, retain only the facts common to them. Combine
addresses for reporting only after evaluating each state separately.

For each reference of CellScope the answer is one of:

  same          the address is the only one the instruction can have there
  one path      it is one of several, because paths with different values meet
  not settled   unknown values prevent a conclusion
  DIFFERENT     every value is known and the address is none of them

The checker also counts additional candidates. The r2 check looks for
descriptor evidence in the image. It cannot prove the supplied boundaries,
TOCs, switch edges or relocation are correct.

Usage: python3 check_references.py SRC BINARY [--list]
SRC is CellScope's src folder. --list prints each reference that is not the same, and every unverified table.
The exit code is 1 when one is DIFFERENT, or an r2 or a switch table does not fit.
"""
import collections
import json
import os
import re
import struct
import subprocess
import sys
import tempfile

import capstone
from capstone import ppc as cppc

# Runs in the other process. The only place where CellScope is used.
_ASK_CELLSCOPE = """
import json, sys
sys.path.insert(0, sys.argv[1])
from cellscope import Options, analyze
pm = analyze(sys.argv[2], Options(verbose=False))
an = pm.analyzer
with open(sys.argv[4], "wb") as fh:
    fh.write(bytes(pm.elf.data))
with open(sys.argv[3], "w") as fh:
    json.dump({
        "functions": [[f.start, f.end, f.toc, f.toc_from] for f in an.functions.values()],
        "refs": [[r.frm, r.to, r.kind, r.func] for r in an.refs],
        "switches": [[f.start, s.addr, s.table, s.targets, s.relative, s.bounded]
                     for f in an.functions.values() for s in f.switches],
    }, fh)
"""

DATA_KINDS = ("data", "toc", "indirect", "string")
UNKNOWN = None
MOST = 16  # a set with more values than this is unknown
ALL64 = (1 << 64) - 1
LOW32 = 0xFFFFFFFF

_MD = capstone.Cs(capstone.CS_ARCH_PPC, capstone.CS_MODE_64 | capstone.CS_MODE_BIG_ENDIAN)
_MD.detail = True
_MD.option(capstone.CS_OPT_DETAIL, capstone.CS_OPT_ON | capstone.CS_OPT_DETAIL_REAL)

# bytes read, and whether the value is sign-extended
LOADS = {"lbz": (1, 0), "lhz": (2, 0), "lha": (2, 1), "lwz": (4, 0), "lwa": (4, 1), "ld": (8, 0)}
VOLATILE = ["r0"] + [f"r{i}" for i in range(3, 13)] + ["ctr"]


class Image:
    """What PT_LOAD puts in memory, from a 64-bit big-endian ELF."""

    def __init__(self, data):
        if data[:6] != b"\x7fELF\x02\x02":
            raise ValueError("not a 64-bit big-endian ELF")
        phoff, = struct.unpack_from(">Q", data, 0x20)
        size, count = struct.unpack_from(">HH", data, 0x36)
        self.data = data
        self.segs = []
        self.executable = []
        for k in range(count):
            kind, flags, off, vaddr, _, filesz, memsz, _ = struct.unpack_from(
                ">IIQQQQQQ", data, phoff + k * size)
            if kind == 1 and memsz:
                self.segs.append((vaddr, off, filesz, memsz))
                if flags & 1:
                    self.executable.append(range(vaddr, vaddr + memsz))

    def mapped(self, addr):
        return any(va <= addr < va + memsz for va, _, _, memsz in self.segs)

    def read(self, addr, size):
        for va, off, filesz, _ in self.segs:
            if va <= addr and addr + size <= va + filesz:
                return self.data[off + addr - va:off + addr - va + size]
        return None

    def text(self, addr):
        """4 to 511 printable characters and a 0 behind them, all in one segment."""
        for va, off, filesz, _ in self.segs:
            if va <= addr < va + filesz:
                at = off + addr - va
                return bool(re.match(rb"[\t\x20-\x7e]{4,511}\0", self.data[at:min(at + 512, off + filesz)]))
        return False


class Insn:
    """What one word does, as far as this script follows it."""

    def __init__(self, word):
        self.word = word
        self.op = word >> 26
        self.xo = (word >> 1) & 0x3FF
        i = next(_MD.disasm(struct.pack(">I", word), 0), None)
        self.name = i.insn_name() if i is not None else None
        self.ops, self.mem, self.writes = [], None, set()
        if i is not None:
            for o in i.operands:
                if o.type == cppc.PPC_OP_REG:
                    self.ops.append(i.reg_name(o.reg))
                    if o.access & 2:
                        self.writes.add(i.reg_name(o.reg))
                elif o.type == cppc.PPC_OP_IMM:
                    self.ops.append(o.imm)
                elif o.type == cppc.PPC_OP_MEM:
                    index = i.reg_name(o.mem.offset) if o.mem.offset else None
                    self.mem = (i.reg_name(o.mem.base), o.mem.disp, index)
            self.writes |= {i.reg_name(r) for r in i.regs_write}
        rt = word >> 21 & 31
        # What Capstone leaves out: the base of an update form, every register
        # but the first of lmw and lswi, and lswx, which it can't decode.
        self.update = bool(self.mem and self.name and re.fullmatch(r"(l|st)\w*ux?", self.name))
        if self.update and self.mem[0] == "0":
            self.update = False  # an invalid form, which leaves r0 unknown
            self.writes.add("r0")
        if self.update:
            self.writes.add(self.mem[0])
        if self.op == 46:
            self.writes |= {f"r{k}" for k in range(rt, 32)}
        elif self.op == 31 and self.xo == 597:
            count = ((word >> 11 & 31 or 32) + 3) // 4
            self.writes |= {f"r{(rt + k) % 32}" for k in range(count)}
        elif self.op == 31 and self.xo == 533:
            self.writes |= {f"r{k}" for k in range(32)}

    def flow(self, addr):
        """(address it branches to, does it go on behind itself, is it a call)"""
        link, always = self.word & 1, (self.word >> 21 & 0x14) == 0x14
        if self.op in (16, 18):
            bits = 0xFFFC if self.op == 16 else 0x3FFFFFC
            disp = self.word & bits
            if disp > bits >> 1:
                disp -= bits + 4
            target = ((0 if self.word & 2 else addr) + disp) & LOW32
            goes_on = link or (self.op == 16 and not always)
            return (None if link else target), bool(goes_on), bool(link)
        if self.op == 19 and self.xo in (16, 528):
            return None, bool(link or not always), bool(link)
        return None, self.word != 0x7FE00008, False


_INSNS = {}


def insn(word):
    if word not in _INSNS:
        _INSNS[word] = Insn(word)
    return _INSNS[word]


def _pairs(a, b, how):
    # Each operand belongs to the same incoming state.
    x, = a
    y, = b
    return {UNKNOWN} if x is None or y is None else {how(x, y) & ALL64}


def _signed(value, bits):
    value &= (1 << bits) - 1
    return (value - (1 << bits) if value >> (bits - 1) else value) & ALL64


def _rotated(i, value):
    """rlwinm, rldicl and rldicr of a known value."""
    nums = [o for o in i.ops if isinstance(o, int)]
    if i.name == "rlwinm":
        sh, mb, me = nums
        both = (value & LOW32) << 32 | value & LOW32
        first, last = 32 + mb, 32 + me
    else:
        sh, other = nums
        both = value
        first, last = (other, 63) if i.name == "rldicl" else (0, other)
    both = (both << sh | both >> (64 - sh)) & ALL64 if sh else both
    bits = range(first, last + 1) if first <= last else [
        b for b in range(64) if b >= first or b <= last]
    mask = sum(1 << (63 - b) for b in bits)
    return both & mask


class Function:
    """One function of the program, worked out again."""

    def __init__(self, image, start, end, r2, switches):
        self.image, self.start, self.r2 = image, start, r2
        code = image.read(start, end - start) or b""
        self.words = struct.unpack(f">{len(code) // 4}I", code[:len(code) & ~3])
        self.cases = {jump: targets for _, jump, _, targets, _, _ in switches}
        self.found = {}  # address -> [(values, what they are)]
        self.tables = {}  # (load address, base register) -> values on incoming paths
        self.incoming = collections.defaultdict(set)
        self.roots = set()
        for roots, next_ in self._edges():
            self.roots.update(self.start + 4 * k for k in roots)
            for k, successors in next_.items():
                for t in successors:
                    self.incoming[self.start + 4 * t].add(self.start + 4 * k)
            self._run(roots, next_)

    def word(self, addr):
        return self.words[(addr - self.start) // 4]

    def _edges(self):
        """``(entries, {index: [indexes it leads to]})`` for the code that runs,
        and then for the rest."""
        n, start = len(self.words), self.start
        next_, unknown = {}, False
        for k, word in enumerate(self.words):
            target, goes_on, _ = insn(word).flow(start + 4 * k)
            to = {target} if target is not None else set()
            if goes_on:
                to.add(start + 4 * k + 4)
            if word >> 26 == 19 and word >> 1 & 0x3FF == 528 and not word & 1:
                to.update(self.cases.get(start + 4 * k, ()))
                unknown |= start + 4 * k not in self.cases
            next_[k] = sorted((t - start) // 4 for t in to if start <= t < start + 4 * n)

        def reach(root, seen):
            todo = [root]
            while todo:
                k = todo.pop()
                if k not in seen:
                    seen.add(k)
                    todo += next_[k]

        # Where nothing leads: with a computed jump that nobody read, its cases.
        # Without one, words that never run, and they have no say in what does.
        runs, entries = set(), [0] if n else []
        if n:
            reach(0, runs)
        rest = [k for k in range(n) if k not in runs]
        if unknown:
            for k in rest:
                if k not in runs and self.words[k] not in (0, 0x60000000):
                    entries.append(k)
                    reach(k, runs)
        yield entries, {k: next_[k] for k in runs}
        seen, entries = set(runs), []
        for k in rest:
            if k not in seen:
                entries.append(k)
                reach(k, seen)
        yield entries, {k: [t for t in next_[k] if t not in runs] for k in rest if k not in runs}

    def _run(self, entries, next_):
        # Depth first, to have every instruction behind the ones that lead to it.
        # An edge to one that is still open closes a loop, and is cut.
        order, loop, seen = [], set(), set()
        for root in reversed(entries):
            if root in seen:
                continue
            seen.add(root)
            open_, stack = {root}, [(root, iter(next_[root]))]
            while stack:
                k, to = stack[-1]
                for t in to:
                    if t in open_:
                        loop.add((k, t))
                    elif t not in seen:
                        seen.add(t)
                        open_.add(t)
                        stack.append((t, iter(next_[t])))
                        break
                else:
                    stack.pop()
                    open_.discard(k)
                    order.append(k)
        initial = frozenset({("r2", self.r2)}) if self.r2 is not None else frozenset()
        came = {k: {initial} for k in entries}
        for k in reversed(order):
            incoming = came.pop(k)
            if len(incoming) > MOST:
                incoming = {frozenset.intersection(*incoming)}
            outgoing = set()
            for facts in incoming:
                state = {reg: {value} for reg, value in facts}
                self._step(self.start + 4 * k, insn(self.words[k]), state)
                outgoing.add(frozenset((r, v) for r, values in state.items() for v in values
                                       if v is not UNKNOWN))
            for t in next_[k]:
                if (k, t) not in loop:
                    came.setdefault(t, set()).update(outgoing)

    def _load(self, addresses, size, signed):
        out = set()
        for a in addresses:
            raw = self.image.read(a & LOW32, size) if a is not None else None
            if raw is None:
                out.add(UNKNOWN)
            else:
                value = int.from_bytes(raw, "big")
                out.add(_signed(value, 8 * size) if signed else value)
        return out

    def _step(self, addr, i, state):
        def get(reg):
            return {0} if reg == "0" else state.get(reg, {UNKNOWN})

        new, refs = {}, []
        name, ops = i.name, i.ops
        if i.mem is not None:
            base, disp, index = i.mem
            where = get(base)
            where = _pairs(where, get(index) if index else {disp}, lambda x, y: x + y)
            if base != "r1":
                refs.append((where, "toc" if base == "r2" and not index else "data"))
            plain = re.sub(r"(u?x?)$", "", name) if name else ""
            size = LOADS.get(plain) or LOADS.get(name)
            if size and ops:
                value = self._load(where, *size)
                if ops[0] == "r2" and base == "r1":
                    value = {self.r2}  # put back after a call
                elif base != "r1" and size[0] >= 4:
                    refs.append((value, "pointer"))
                new[ops[0]] = value
            if i.update:
                new[base] = where
            if index and name in ("lwzx", "lwax", "ldx"):
                for reg in (base, index):
                    self.tables.setdefault((addr, reg), set()).update(get(reg))
        elif name in ("addi", "addis"):
            k = ops[2] << (16 if name == "addis" else 0)
            new[ops[0]] = _pairs(get(ops[1]), {k}, lambda x, y: x + y)
            if name == "addi" and ops[1] not in ("0", "r1") and ops[0] != "r2":
                refs.append((new[ops[0]], "data"))
        elif name in ("ori", "oris"):
            k = (ops[2] & 0xFFFF) << (16 if name == "oris" else 0)
            new[ops[0]] = _pairs(get(ops[1]), {k}, lambda x, y: x | y)
            refs.append((new[ops[0]], "data"))
        elif name == "or" and ops[1] == ops[2]:
            new[ops[0]] = get(ops[1])
        elif name == "add":
            new[ops[0]] = _pairs(get(ops[1]), get(ops[2]), lambda x, y: x + y)
        elif name in ("extsw", "extsh", "extsb"):
            bits = {"w": 32, "h": 16, "b": 8}[name[-1]]
            new[ops[0]] = {None if v is None else _signed(v, bits) for v in get(ops[1])}
        elif name in ("rlwinm", "rldicl", "rldicr"):
            new[ops[0]] = {None if v is None else _rotated(i, v) for v in get(ops[1])}
        elif name == "mtctr" or (name == "mtspr" and 9 in ops):
            new["ctr"] = get(ops[-1])
        elif name == "mfctr" or (name == "mfspr" and 9 in ops):
            new[ops[0]] = get("ctr")
        if refs:
            if addr not in self.found:
                self.found[addr] = [(set(), kind) for _, kind in refs]
            for (seen, _), (values, _) in zip(self.found[addr], refs):
                seen.update(values)
        for reg in i.writes:
            if reg in state and reg not in new:
                del state[reg]
        if i.word == 0x44000002:  # LV2 syscall return
            for reg in VOLATILE:
                if reg != "ctr":
                    state.pop(reg, None)
        elif i.flow(addr)[2]:
            for reg in VOLATILE:
                state.pop(reg, None)
        for reg, values in new.items():
            if reg == "0":
                continue
            if values == {UNKNOWN} or len(values) > MOST:
                state.pop(reg, None)
            else:
                state[reg] = values


def judge(image, function, frm, to, kind):
    """The answer for one reference of CellScope."""
    unknown = several = False
    for values, what in function.found.get(frm, ()):
        low = {None if v is None else v & LOW32 for v in values}
        if not fits(image, function.word(frm), to, kind, what):
            continue
        unknown |= UNKNOWN in low
        if to in low:
            if low == {to}:
                return "same"
            several |= bool(low - {to, UNKNOWN})
    return "one path" if several else "not settled" if unknown else "DIFFERENT"


def fits(image, word, to, kind, what):
    """Whether CellScope's word for the reference is the right one."""
    if kind in ("data", "toc") and insn(word).mem is not None:
        return what == kind  # the address the instruction reads or writes
    # An address in a register: the text there, when there is one, has a word of its own.
    if kind == "string":
        expected = "pointer" if insn(word).mem is not None else "data"
        return what == expected and image.text(to)
    return not image.text(to) and what == {"data": "data", "indirect": "pointer"}.get(kind)


def r2_in_file(image, functions):
    """(function has a descriptor with this r2, some descriptor has it) counts."""
    by_code = collections.defaultdict(set)
    starts = {f[0] for f in functions}
    for va, off, filesz, _ in image.segs:
        words = struct.unpack_from(f">{filesz // 4}I", image.data, off)
        for k in range(len(words) - 1):
            if words[k] in starts:
                by_code[words[k]].add(words[k + 1])  # {u32 code, u32 r2}
                if k and words[k - 1] == 0 and words[k + 1] == 0 and k + 2 < len(words):
                    by_code[words[k]].add(words[k + 2])  # {u64 code, u64 r2}
    known = {f[2] for f in functions if f[3] == "descriptor"}
    own = elsewhere = 0
    wrong = []
    for start, _, r2, source in functions:
        if r2 is None:
            continue
        if r2 in by_code.get(start, ()):
            own += 1
        elif source != "descriptor" and r2 in known:
            elsewhere += 1
        else:
            wrong.append((start, r2))
    return own, elsewhere, wrong


def _same_low_bits(fn, at, checked, src, bits):
    """On each incoming path the compare reads the low bits of the index."""
    todo, seen = [at], set()
    while todo:
        here = todo.pop()
        if here in seen:
            continue
        seen.add(here)
        if here in fn.roots or not fn.incoming[here]:
            return False
        for prev in fn.incoming[here]:
            i = insn(fn.word(prev))
            if i.name == "rlwinm" and i.ops == [checked, src, 0, 32 - bits, 31]:
                continue
            if (not i.name or checked in i.writes or src in i.writes
                    or i.flow(prev)[2] or i.op == 17):
                return False
            todo.append(prev)
    return True


def _guarded(fn, cmp, branch, scale, jump, direct):
    """Reject entries below the guard unless they prove the same bound."""
    original = fn.word(branch)
    for at in range(cmp + 4, jump + 1, 4):
        if at in fn.roots:
            return False
        for prev in fn.incoming[at] - {at - 4}:
            # A second cmplwi / ble can enter the same dispatch. Require
            # the identical compare and the complementary branch condition.
            if not direct or at != branch + 4 or at > scale or prev <= fn.start:
                return False
            other = fn.word(prev)
            # Compare opcode, BO (ignoring hints), BI and LK. BO must invert its test.
            if (prev in fn.roots or fn.incoming[prev] != {prev - 4}
                    or fn.word(prev - 4) != fn.word(cmp)
                    or (other ^ original) & 0xFF9F0001 != 0x01000000
                    or insn(other).flow(prev)[0] != at):
                return False
    return True


def _dispatch(function, jump, table, relative):
    """Trace a local bctr dispatch back to its scaled index and unsigned guard.

    Return (entry width, count), with None for an unguarded straight-line
    dispatch. Reject unsupported chains instead of trusting a supplied count.
    """
    start = max(function.start, jump - 256)
    if function.word(jump) != 0x4E800420:
        return None
    code = {a: insn(function.word(a)) for a in range(start, jump, 4)}

    def writer(reg, before):
        for a in range(before - 4, start - 1, -4):
            if reg in code[a].writes:
                return a
        return None

    mt = writer("ctr", jump)
    if mt is None or code[mt].name not in ("mtctr", "mtspr"):
        return None
    dest = code[mt].ops[-1]
    end = writer(dest, mt)
    if end is None:
        return None
    if relative:
        if code[end].name != "add":
            return None
        sources = code[end].ops[1:]
    else:
        sources = [dest]
    for reg in sources:
        load = writer(reg, end if relative else mt)
        if relative and load is not None and code[load].name == "extsw":
            # Sony's compilers sign-extend the offset first. The low 32 bits of the
            # target, which are all a PPU address has, stay the same.
            load = writer(code[load].ops[1], load)
        if load is None or code[load].name not in ("lwzx", "lwax", "ldx"):
            continue
        base, _, index = code[load].mem
        if not relative:
            # Either addend may hold the scaled index. Require an actual
            # scale definition for one operand and a proven table for the other.
            scaled = ("rldic", "rldicr", "rlwinm")
            left, right = writer(base, load), writer(index, load)
            if left is not None and code[left].name in scaled and (
                    right is None or code[right].name not in scaled):
                base, index = index, base
        if relative and base not in sources:
            base, index = index, base  # rA + rB is the same sum either way round
        if relative and (base not in sources or writer(base, end) != writer(base, load)):
            continue
        bases = function.tables.get((load, base), set())
        if not bases or any(v is None or (v & LOW32) != table for v in bases):
            continue
        width = 8 if code[load].name == "ldx" else 4
        if relative and width != 4:
            return None
        scale = writer(index, load)
        if scale is None or code[scale].name not in ("rldic", "rldicr", "rlwinm"):
            return None
        _, src, shift, mask, *tail = code[scale].ops
        if 1 << shift != width:
            return None
        if code[scale].name == "rldic":
            bits = 64 - mask - shift
        elif code[scale].name == "rlwinm":
            if tail != [31 - shift]:
                return None
            bits = 32 - mask - shift
        else:
            if mask != 63 - shift:
                return None
            bits = 64 - shift

        # The nearest branch must exclude the default on the fall-through arm.
        for a in range(jump - 4, start - 1, -4):
            branch = code[a]
            if branch.op not in (16, 17, 18) and not (branch.op == 19 and branch.xo in (16, 528)):
                continue
            target, _, call = branch.flow(a)
            if branch.op != 16 or call or a >= scale or a < target <= jump:
                return None
            bi = branch.word >> 16 & 31
            if (branch.word >> 23 & 7, bi & 3) not in ((3, 1), (1, 0)):
                return None
            cmp = writer("cr%d" % (bi >> 2), a)
            if cmp is None or code[cmp].op != 10:
                return None
            checked = "r%d" % (code[cmp].word >> 16 & 31)
            count = (code[cmp].word & 0xFFFF) + (bi & 1)
            if count < 2 or bits < (count - 1).bit_length():
                return None
            if checked != src and not _same_low_bits(function, cmp, checked, src, bits):
                return None
            if writer(src, scale) != writer(src, cmp):
                return None
            if any(i.flow(at)[2] or i.op == 17 for at, i in code.items() if cmp < at < a):
                return None
            # A jump into the compare is fine. A jump past it can skip
            # the check, or change which instruction supplied the scaled index.
            if not _guarded(function, cmp, a, scale, jump, checked == src):
                return None
            return width, count
        if start == function.start:
            # A case can jump back into the dispatch after changing the index.
            if any(at in function.roots or function.incoming[at] != {at - 4}
                   for at in range(scale + 4, jump + 1, 4)):
                return None
            return width, None
    return None


def switch_fits(image, function, switch):
    """Validate the bound and extent before comparing the supplied targets."""
    start, jump, table, targets, relative, bounded = switch
    end = function.start + 4 * len(function.words)
    if start != function.start or jump % 4 or not start <= jump < end or len(targets) < 2:
        return False
    dispatch = _dispatch(function, jump, table, relative)
    if dispatch is None:
        return False
    width, count = dispatch
    if bounded is not (count is not None):
        return False
    if bounded and (count != len(targets) or count > 4096):
        return False
    rows = []
    # Scan an unbounded table until its first invalid entry. Probe beyond
    # the recovery cap to avoid certifying a capped prefix as complete.
    for k in range(count if bounded else 257):
        raw = image.read(table + k * width, width)
        if not raw or len(raw) != width:
            break
        target = (int.from_bytes(raw, "big") + (table if relative else 0)) & LOW32
        if (target % 4 or not start <= target < start + 0x20000
                or not any(target in segment for segment in image.executable)):
            break
        rows.append(target)
    return rows == targets and (bounded or len(rows) <= 256)


def ask_cellscope(src, path):
    with tempfile.TemporaryDirectory() as tmp:
        told, image = os.path.join(tmp, "told.json"), os.path.join(tmp, "image")
        subprocess.run([sys.executable, "-c", _ASK_CELLSCOPE, src, path, told, image], check=True)
        with open(told) as fh, open(image, "rb") as raw:
            return json.load(fh), Image(raw.read())


def check(src, path, show=False, out=print):
    """Run everything on one program. True when nothing is different."""
    told, image = ask_cellscope(src, path)
    switches = collections.defaultdict(list)
    for s in told["switches"]:
        switches[s[0]].append(s)
    refs = collections.defaultdict(list)
    for frm, to, kind, func in told["refs"]:
        if kind in DATA_KINDS:
            refs[func].append((frm, to, kind))

    answers = {kind: collections.Counter() for kind in DATA_KINDS}
    more, good_tables, bad_tables = 0, 0, []
    for start, end, r2, _ in sorted(told["functions"]):
        function = Function(image, start, end, r2, switches[start])
        have = set()
        for frm, to, kind in refs[start]:
            answer = judge(image, function, frm, to, kind)
            answers[kind][answer] += 1
            have.add((frm, to))
            if answer == "DIFFERENT" or show and answer != "same":
                out(f"  {answer}: {frm:#010x} {kind} {to:#010x}")
        for frm, found in function.found.items():
            for values, _ in found:
                if len(values) == 1 and UNKNOWN not in values:
                    to = next(iter(values)) & LOW32
                    more += image.mapped(to) and (frm, to) not in have
        for s in switches[start]:
            if switch_fits(image, function, s):
                good_tables += 1
            else:
                bad_tables.append(s[1])

    total = sum(answers.values(), collections.Counter())
    names = ("same", "one path", "not settled", "DIFFERENT")
    out(f"{os.path.basename(path)}: {sum(total.values())} data references")
    for label, counts in [*answers.items(), ("all", total)]:
        out(f"  {label:9}" + "".join(f"{counts[n]:9} {n}" for n in names))
    own, elsewhere, wrong = r2_in_file(image, told["functions"])
    out(f"  r2: {own} functions have it in their descriptor, {elsewhere} have none and use one "
        f"that is in another's, {len(wrong)} fit neither" + "".join(
            f"\n    {a:#010x} r2 {r2:#x}" for a, r2 in wrong[:20]))
    out(f"  switch tables: {good_tables} as in the file, {len(bad_tables)} unverified"
        + "".join(f" {a:#010x}" for a in (bad_tables if show else bad_tables[:20])))
    out(f"  found here and not by CellScope: {more}")
    return not (total["DIFFERENT"] or wrong or bad_tables)


def main(argv):
    show = "--list" in argv
    argv = [a for a in argv if a != "--list"]
    if len(argv) != 3:
        print(__doc__.strip())
        return 2
    return 0 if check(argv[1], argv[2], show) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
