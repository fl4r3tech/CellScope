"""Independent check: does every path into an sc load the same r11 constant?

Backward search over the raw code of the containing function (bounds = Ghidra's
function entries from the Ps3GhidraScripts run). Predecessors of an address are
the instruction before it (unless that one never falls through) and every
branch inside the bounds that targets it. A path ends at an `li r11, K`, or
fails at any other write of r11 or at the function entry. `sc` is treated
two ways: as leaving r11 alone, and as clobbering it.
"""
import sys, json, bisect
sys.path.insert(0, __import__('os').path.join(__import__('os').path.dirname(__file__), '..', '..', 'src'))
from cellscope.elf.elffile import ElfFile
from cellscope.analysis import ppc
from cellscope.ps3.syscalls import _writes_r11
binary, state, sites = sys.argv[1], sys.argv[2], [int(x, 16) for x in sys.argv[3:]]
sp = ElfFile.from_path(binary).address_space
entries = sorted(int(l.split('\t')[1], 16) for l in open(state) if l.startswith('fn\t'))
def bounds(a):
    i = bisect.bisect_right(entries, a) - 1
    return entries[i], (entries[i + 1] if i + 1 < len(entries) else a + 0x4000)
def run(site, sc_kills):
    lo, hi = bounds(site)
    preds = {}
    for x in range(lo, hi, 4):
        ins = ppc.decode(sp.u32(x), x)
        if ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND) and ins.target is not None and lo <= ins.target < hi and not ins.link:
            preds.setdefault(ins.target, set()).add(x)
    def falls(x):
        ins = ppc.decode(sp.u32(x), x)
        if ins.is_return and ins.category != ppc.CAT_BRANCH_COND: return False
        if ins.category == ppc.CAT_BRANCH and not ins.link: return False
        if ins.category == ppc.CAT_BRANCH_REG and not ins.link and ins.branches_always: return False
        return True
    found, seen, stack, bad = set(), set(), [], []
    def push_preds(x):
        if x - 4 >= lo and falls(x - 4): stack.append(x - 4)
        for p in preds.get(x, ()): stack.append(p)
        if x == lo: bad.append("reaches function entry")
    push_preds(site)
    while stack:
        x = stack.pop()
        if x in seen: continue
        seen.add(x)
        w = sp.u32(x); ins = ppc.decode(w, x)
        if (w & 0xFFFF0000) == 0x39600000: found.add(w & 0xFFFF); continue
        if _writes_r11(ins): bad.append(f"other r11 write at {x:#x}"); continue
        if ins.category == ppc.CAT_SYSCALL and sc_kills: bad.append(f"sc at {x:#x}"); continue
        if ins.link and ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_REG): bad.append(f"call at {x:#x}"); continue
        push_preds(x)
    return found, bad
for s in sites:
    for kills in (False, True):
        f, b = run(s, kills)
        verdict = f"r11 = {sorted(f)[0]} on every path" if len(f) == 1 and not b else f"not settled: values {sorted(f)}, {b[:3]}"
        print(hex(s), "sc clobbers r11" if kills else "sc keeps r11   ", verdict)
