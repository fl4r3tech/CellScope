"""Compare import and export names, and hash every one of them.

Usage: python3 compare_imports.py SRC BINARY STATE OUT.json

The list of entries comes from the ELF itself, read by the small walker below,
not from CellScope: an entry CellScope leaves out is reported, not skipped.
SRC is the CellScope src folder and STATE is what DumpPs3State.java wrote.

Ps3GhidraScripts' names are read from the `FNID_` labels AnalyzePs3Binary puts on
every NID word. Those hold only what its nids.txt gave (or `<module>_0xNID` when
it has no name), never a name from the ELF's symbols or from Ghidra's analysis.

Every name either tool gives is hashed here, the ones both agree on included,
with a hash written out below so that a mistake in CellScope's cannot hide.

A PRX keeps its table pointers in relocations, which the walker does not apply.
For a PRX the entries are the NID words that carry a label, and the report says
"labels only".
"""
import collections
import hashlib
import json
import struct
import sys

SUFFIX = bytes.fromhex("6759659904250490566427499489741A")
# fixed NIDs, not hashes: RPCS3 rpcs3/Emu/Cell/PPUFunction.cpp
MODULE_NIDS = {
    0x0D10FD3F: "module_prologue", 0x330F7005: "module_epilogue",
    0x3AB9A95E: "module_exit", 0xBC9A0086: "module_start",
    0xAB779874: "module_stop", 0xD7F43016: "module_info",
}
PT_PROC_PRX = 0x60000002
ET_SCE_PPURELEXEC = 0xFFA4


def name_fits(name, nid):
    if nid in MODULE_NIDS:
        return name == MODULE_NIDS[nid]
    digest = hashlib.sha1(name.encode("utf-8") + SUFFIX).digest()
    return struct.unpack("<I", digest[:4])[0] == nid


class Image:
    def __init__(self, data):
        if data[:6] != b"\x7fELF\x02\x02":
            raise ValueError("not a big-endian ELF64")
        self.type, = struct.unpack_from(">H", data, 0x10)
        phoff, = struct.unpack_from(">Q", data, 0x20)
        size, count = struct.unpack_from(">HH", data, 0x36)
        self.loads, self.prx_info = [], None
        for i in range(count):
            kind, _, off, vaddr, _, filesz = struct.unpack_from(">IIQQQQ", data, phoff + i * size)
            if kind == 1:
                self.loads.append((vaddr, data[off:off + filesz]))
            elif kind == PT_PROC_PRX and filesz:
                self.prx_info = vaddr

    def read(self, addr, fmt):
        n = struct.calcsize(fmt)
        for vaddr, blob in self.loads:
            if vaddr <= addr and addr + n <= vaddr + len(blob):
                return struct.unpack_from(fmt, blob, addr - vaddr)
        raise ValueError(f"0x{addr:X} is not in the file")

    def entries(self):
        """{address of the NID word: NID} for every import and export."""
        ent, ent_end, stub, stub_end = self.read(self.prx_info + 0x10, ">4I")
        found = {}
        for at, end, is_import in ((ent, ent_end, False), (stub, stub_end, True)):
            while at < end:
                size = self.read(at, ">B")[0]
                if not size:                       # padding between entries
                    at += 4
                    continue
                counts = self.read(at + 6, ">3H")  # functions, variables, TLS
                if is_import:
                    tables = self.read(at + 0x14, ">6I")[::2]
                    spans = list(zip(tables, counts))
                else:
                    spans = [(self.read(at + 0x14, ">I")[0], sum(counts))]
                for table, n in spans:
                    for i in range(n):
                        found[table + 4 * i] = self.read(table + 4 * i, ">I")[0]
                at += size
        return found


def labels(state):
    """{address: name or None} from the FNID_ labels."""
    out = {}
    with open(state, encoding="utf-8") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if p[0] == "sym" and len(p) > 5 and p[5].startswith("FNID_") and ":" not in p[1]:
                out[int(p[1], 16)] = p[5][len("FNID_"):]
    return out


def compare(image, label_at, mine):
    """*mine* is [(nid, name or "")], CellScope's own list."""
    labels_only = image.type == ET_SCE_PPURELEXEC or image.prx_info is None
    entries = ({a: image.read(a, ">I")[0] for a in label_at} if labels_only
               else image.entries())
    rows = collections.Counter()
    bad, diffs = [], []
    left = collections.defaultdict(list)
    for nid, name in mine:
        left[nid].append(name)
    for addr, nid in sorted(entries.items()):
        listed = bool(left[nid])
        ours = left[nid].pop() if listed else ""
        theirs = label_at.get(addr, "")
        if theirs.endswith(f"_0x{nid:08X}"):
            theirs = ""
        if not listed:
            rows["entries CellScope leaves out"] += 1
        if addr not in label_at:
            rows["entries with no Ps3GhidraScripts label"] += 1
        for tool, name in (("CellScope", ours), ("Ps3GhidraScripts", theirs)):
            if name:
                fits = name_fits(name, nid)
                rows[f"{tool} names that " + ("hash" if fits else "DO NOT hash")] += 1
                if not fits:
                    bad.append((tool, f"0x{nid:08X}", name))
        kind = ("same name" if ours and ours == theirs else
                "DIFFERENT" if ours and theirs else
                "only CellScope named" if ours else
                "only Ps3GhidraScripts named" if theirs else "neither named")
        rows[kind] += 1
        if kind != "same name":
            diffs.append((f"0x{nid:08X}", ours, theirs))
    extra = [(f"0x{nid:08X}", name) for nid, names in left.items() for name in names]
    if extra:
        rows["CellScope entries not in the file's tables"] = len(extra)
    return {"entry list": "labels only" if labels_only else "read from the file",
            "entries": len(entries), "rows": dict(sorted(rows.items())),
            "names that do not hash": bad, "not in the file's tables": extra,
            "differences": diffs}


def main(argv):
    src, binary, state, out = argv
    sys.path.insert(0, src)
    from cellscope.pipeline import Options, analyze
    with open(binary, "rb") as f:
        image = Image(f.read())
    mine = [(s.nid, s.name or "") for s in analyze(binary, Options()).libraries.symbols]
    result = compare(image, labels(state), mine)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1)
    print(json.dumps({k: v for k, v in result.items() if k != "differences"}, indent=1))
    return 1 if result["names that do not hash"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
