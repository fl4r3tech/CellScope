import sys, json, collections
sys.path.insert(0, sys.argv[1])
from cellscope.pipeline import analyze, Options
from cellscope.ps3.nid import nid_for_name
binary, state = sys.argv[2], sys.argv[3]
pm = analyze(binary, Options())
names_at = collections.defaultdict(set)
for line in open(state):
    p = line.rstrip("\n").split("\t")
    # only names Ps3GhidraScripts gave (USER_DEFINED); IMPORTED ones are the
    # ELF's own symbols, which Ghidra's loader adds for both tools
    if p[0] == "sym" and ":" not in p[1] and p[3] in ("USER_DEFINED", "ANALYSIS"):
        names_at[int(p[1], 16)].add(p[5])
def strip(n):
    return n
rows = collections.Counter(); diffs = []
for s in pm.libraries.symbols:
    where = s.code_addr if s.kind == "func" and s.code_addr else (s.target or s.table_addr)
    theirs = {n for n in names_at.get(where, set()) if not n.startswith(("FUN_", "DAT_", "LAB_"))}
    # their names for an unknown NID look like <module>_0xNID
    theirs_real = {n for n in theirs if f"0x{s.nid:08X}" not in n}
    mine = s.name or ""
    if mine and mine in theirs_real: rows["same name"] += 1
    elif mine and theirs_real: rows["DIFFERENT"] += 1; diffs.append((s.library, f"0x{s.nid:08X}", mine, sorted(theirs_real)))
    elif mine: rows["only cellscope named"] += 1; diffs.append((s.library, f"0x{s.nid:08X}", mine, sorted(theirs)))
    elif theirs_real:
        ok = [n for n in theirs_real if nid_for_name(n.split("::")[-1]) == s.nid]
        rows["only ps3ghidrascripts named" + (" (hash checks)" if ok else " (hash does NOT check)")] += 1
        diffs.append((s.library, f"0x{s.nid:08X}", "", sorted(theirs_real)))
    else: rows["neither named"] += 1; diffs.append((s.library, f"0x{s.nid:08X}", "", sorted(theirs)))
print(json.dumps({"kind": "imports+exports", "total": len(pm.libraries.symbols), "rows": rows}, indent=1))
json.dump(diffs, open(sys.argv[4], "w"), indent=1)
