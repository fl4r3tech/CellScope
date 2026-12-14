"""Side-by-side: Ps3GhidraScripts (Ghidra state dump) vs CellScope (pipeline)."""
import sys, collections, json
sys.path.insert(0, sys.argv[1])           # cellscope src
binary, state, out = sys.argv[2], sys.argv[3], sys.argv[4]
from cellscope.pipeline import analyze, Options
pm = analyze(binary, Options())
SYS_BASE = 0x08000000
# --- Ps3GhidraScripts side
pgs_sc = {}; syms = collections.defaultdict(list); fns = {}
for line in open(state):
    p = line.rstrip("\n").split("\t")
    if p[0] == "sc":
        addr = int(p[1], 16); num = None; name = ""
        for ref in filter(None, p[3].split(";")):
            kind, to, nm = ref.split(":", 2)
            if kind == "CALLOTHER_OVERRIDE_CALL":
                num = int(to, 16) - SYS_BASE; name = nm
        pgs_sc[addr] = (num, name)
    elif p[0] == "sym":
        syms[int(p[1].split(":")[-1], 16) if ":" not in p[1] else p[1]].append((p[2], p[3], p[4], p[5]))
    elif p[0] == "fn":
        fns[int(p[1], 16)] = p[3]
cs_sc = {s.addr: (s.number, s.name) for s in pm.syscalls}
rows = collections.Counter(); diffs = []
for a in sorted(set(pgs_sc) | set(cs_sc)):
    p = pgs_sc.get(a); c = cs_sc.get(a)
    if p is None: rows["cellscope only"] += 1; diffs.append(("cs-only", a, None, c)); continue
    if c is None: rows["ps3ghidrascripts only"] += 1; diffs.append(("pgs-only", a, p, None)); continue
    pn, cn = p[0], c[0]
    if pn is None and cn is None: rows["both unresolved"] += 1
    elif pn is None: rows["only cellscope numbered"] += 1; diffs.append(("cs-numbered", a, p, c))
    elif cn is None: rows["only ps3ghidrascripts numbered"] += 1; diffs.append(("pgs-numbered", a, p, c))
    elif pn == cn: rows["same number"] += 1
    else: rows["DIFFERENT number"] += 1; diffs.append(("DIFF", a, p, c))
# names given to each number
pgs_names = {n: nm for n, nm in pgs_sc.values() if n is not None}
cs_names = {n: nm for n, nm in cs_sc.values() if n is not None}
name_rows = collections.Counter(); name_diffs = []
for n in sorted(set(pgs_names) | set(cs_names)):
    pn = pgs_names.get(n, ""); cn = cs_names.get(n, "")
    pstrip = pn[len("syscall_"):] if pn.startswith("syscall_") else pn
    if not cn and pstrip.startswith("syscall_"): name_rows["neither named"] += 1
    elif not cn: name_rows["only ps3ghidrascripts named"] += 1; name_diffs.append((n, pstrip, cn))
    elif pstrip.startswith("syscall_") or not pstrip: name_rows["only cellscope named"] += 1; name_diffs.append((n, pstrip, cn))
    elif pstrip == cn: name_rows["same name"] += 1
    else: name_rows["DIFFERENT name"] += 1; name_diffs.append((n, pstrip, cn))
# imports/exports
cs_imp = [s for s in pm.libraries.symbols if s.is_import]
cs_exp = [s for s in pm.libraries.symbols if not s.is_import]
res = {
  "syscall sites": rows, "syscall names by number": name_rows,
  "cellscope imports": len(cs_imp), "cellscope imports named": sum(1 for s in cs_imp if s.name),
  "cellscope exports": len(cs_exp), "cellscope exports named": sum(1 for s in cs_exp if s.name),
  "cellscope export kinds": collections.Counter(s.kind for s in cs_exp),
  "cellscope warnings": pm.libraries.warnings,
}
with open(out, "w") as fh:
    json.dump({"summary": {k: (dict(v) if isinstance(v, collections.Counter) else v) for k, v in res.items()},
               "site_diffs": [(k, hex(a), p, c) for k, a, p, c in diffs],
               "name_diffs": name_diffs,
               "cs_imports": [(s.library, f"0x{s.nid:08X}", s.name or "", s.kind, hex(s.table_addr)) for s in cs_imp],
               "cs_exports": [(s.library, f"0x{s.nid:08X}", s.name or "", s.kind, hex(s.target)) for s in cs_exp],
               "pgs_symbols": {(hex(a) if isinstance(a, int) else a): v for a, v in syms.items()},
               "pgs_functions": len(fns), "cs_functions": len(pm.analyzer.functions)}, fh, indent=1)
for k, v in res.items(): print(k, ":", dict(v) if isinstance(v, collections.Counter) else v)
print("functions: pgs", len(fns), "cellscope", len(pm.analyzer.functions))
