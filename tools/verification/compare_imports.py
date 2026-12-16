"""Compare import and export names, and hash every one of them.

Usage: python3 compare_imports.py SRC BINARY STATE OUT.json

The list of entries comes from the ELF itself, read by the small walker below,
not from CellScope. An entry is the NID word at one address, so two entries with
the same NID stay apart, and each one's NID, library, kind (function, variable,
TLS), direction and address slot are compared with what CellScope says. An entry
CellScope leaves out, lists twice, adds or describes differently is reported.
The exit code is 1 for any of those, and for a name that does not hash.
SRC is the CellScope src folder and STATE is what DumpPs3State.java wrote.

Ps3GhidraScripts' names are read from the `FNID_` labels AnalyzePs3Binary puts on
every NID word. Those hold only what its nids.txt gave (or `<module>_0xNID` when
it has no name), never a name from the ELF's symbols or from Ghidra's analysis.

Every name either tool gives is checked here, the ones both agree on included,
with a hash written out below so that a mistake in CellScope's cannot hide. A few
NIDs are fixed values that no name hashes to. Those names are held to the lists
below and counted apart ("fixed NID"), because a hash says nothing about them.

A PRX keeps its table pointers in relocations, which the walker does not apply.
For a PRX the entries are the NID words that carry a label, and the report says
"labels only". Only the NID at each address is compared then.
"""
import collections
import hashlib
import json
import struct
import sys

SUFFIX = bytes.fromhex("6759659904250490566427499489741A")
# Fixed NIDs, not hashes. The first six are in RPCS3's rpcs3/Emu/Cell/PPUFunction.cpp.
# The last three are only in Ps3GhidraScripts' nids.txt (lines 1009, 2596 and 5992 at
# ea29835), so they show what that file says and not that the names are right.
MODULE_NIDS = {
    0x0D10FD3F: "module_prologue", 0x330F7005: "module_epilogue",
    0x3AB9A95E: "module_exit", 0xBC9A0086: "module_start",
    0xAB779874: "module_stop", 0xD7F43016: "module_info",
    0x6D0F6CAE: "module_stop_level", 0xF976EBDB: "fini", 0xAFABAB6D: "init",
}
NO_NAME = "<NONAME>"  # what CellScope calls the module's own, unnamed, export entry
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
        """{address of the NID word: entry} for every import and export."""
        ent, ent_end, stub, stub_end = self.read(self.prx_info + 0x10, ">4I")
        found = {}
        for at, end, is_import in ((ent, ent_end, False), (stub, stub_end, True)):
            while at < end:
                size = self.read(at, ">B")[0]
                if not size:                       # padding between entries
                    at += 4
                    continue
                counts = self.read(at + 6, ">3H")  # functions, variables, TLS
                name, *tables = self.read(at + 0x10, ">7I" if is_import else ">3I")
                library, first = self.text(name), 0
                for k, (kind, n) in enumerate(zip(("func", "var", "tls"), counts)):
                    if is_import:              # a pair of tables for each kind
                        (nids, slots), first = tables[2 * k:2 * k + 2], 0
                    else:                      # one pair, the kinds in a row
                        nids, slots = tables
                    for i in range(first, first + n):
                        if nids + 4 * i in found:
                            raise ValueError(f"two entries use the NID word at 0x{nids + 4 * i:X}")
                        found[nids + 4 * i] = {
                            "nid": self.read(nids + 4 * i, ">I")[0], "library": library,
                            "kind": kind, "import": is_import, "slot": slots + 4 * i}
                    first += n
                at += size
        return found

    def text(self, addr):
        out = b""
        while addr and len(out) < 128:
            c = self.read(addr + len(out), ">c")[0]
            if c == b"\0":
                break
            out += c
        return out.decode("latin-1")


def labels(state):
    """{address: name or None} from the FNID_ labels."""
    out = {}
    with open(state, encoding="utf-8") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if p[0] == "sym" and len(p) > 5 and p[5].startswith("FNID_") and ":" not in p[1]:
                out[int(p[1], 16)] = p[5][len("FNID_"):]
    return out


def cellscope_entries(libraries):
    """CellScope's list: each symbol with the address of its NID word."""
    nid_at = {}
    for headers, is_import in ((libraries.imports, True), (libraries.exports, False)):
        for h in headers:
            if is_import:
                pairs = [(h.nid_table, h.addr_table, h.num_func),
                         (h.var_nid_table, h.var_addr_table, h.num_var),
                         (h.tls_nid_table, h.tls_addr_table, h.num_tls)]
            else:
                pairs = [(h.nid_table, h.addr_table, h.num_func + h.num_var + h.num_tls)]
            for nids, slots, n in pairs:
                for i in range(n):
                    nid_at[is_import, slots + 4 * i] = nids + 4 * i
    return [{"at": nid_at.get((s.is_import, s.table_addr)), "nid": s.nid,
             "library": "" if s.library == NO_NAME else s.library or "", "kind": s.kind, "import": s.is_import,
             "slot": s.table_addr, "name": s.name or ""} for s in libraries.symbols]


def compare(image, label_at, mine):
    """*mine* is what :func:`cellscope_entries` gives."""
    labels_only = image.type == ET_SCE_PPURELEXEC or image.prx_info is None
    entries = ({a: {"nid": image.read(a, ">I")[0]} for a in label_at} if labels_only
               else image.entries())
    rows = collections.Counter()
    bad, diffs, missing, wrong, extra = [], [], [], [], []

    def hashes(tool, name, nid):
        fits = name_fits(name, nid)
        rows[f"{tool} names that DO NOT hash" if not fits else
             f"{tool} names of a fixed NID" if nid in MODULE_NIDS else
             f"{tool} names that hash"] += 1
        if not fits:
            bad.append((tool, f"0x{nid:08X}", name))

    listed = {}
    for e in mine:
        if e["at"] in entries and e["at"] not in listed:
            listed[e["at"]] = e
            continue
        # A second one for the same entry, or one the file does not have.
        extra.append((f"0x{e['nid']:08X}", e["library"], e["name"]))
        if e["name"]:
            hashes("CellScope", e["name"], e["nid"])
    for addr, entry in sorted(entries.items()):
        nid, own = entry["nid"], listed.get(addr)
        ours = own["name"] if own else ""
        theirs = label_at.get(addr, "")
        if theirs.endswith(f"_0x{nid:08X}"):
            theirs = ""
        if own is None:
            rows["entries CellScope leaves out"] += 1
            missing.append((f"0x{addr:X}", f"0x{nid:08X}", entry.get("library", "")))
        else:
            off = [f"{k}: {own[k]!r}, the file has {v!r}" for k, v in entry.items() if own[k] != v]
            if off:
                rows["entries CellScope describes differently"] += 1
                wrong.append((f"0x{addr:X}", f"0x{nid:08X}", off))
        if addr not in label_at:
            rows["entries with no Ps3GhidraScripts label"] += 1
        for tool, name in (("CellScope", ours), ("Ps3GhidraScripts", theirs)):
            if name:
                hashes(tool, name, nid)
        kind = ("same name" if ours and ours == theirs else
                "DIFFERENT" if ours and theirs else
                "only CellScope named" if ours else
                "only Ps3GhidraScripts named" if theirs else "neither named")
        rows[kind] += 1
        if kind != "same name":
            diffs.append((f"0x{nid:08X}", ours, theirs))
    if extra:
        rows["CellScope entries with no entry of their own"] = len(extra)
    return {"entry list": "labels only" if labels_only else "read from the file",
            "entries": len(entries), "rows": dict(sorted(rows.items())),
            "names that do not hash": bad, "left out by CellScope": missing,
            "described differently": wrong, "with no entry of their own": extra,
            "differences": diffs}


FAILURES = ("names that do not hash", "left out by CellScope", "described differently",
            "with no entry of their own")


def main(argv):
    src, binary, state, out = argv
    sys.path.insert(0, src)
    from cellscope.pipeline import Options, analyze
    with open(binary, "rb") as f:
        image = Image(f.read())
    libraries = analyze(binary, Options()).libraries
    result = compare(image, labels(state), cellscope_entries(libraries))
    with open(out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1)
    print(json.dumps({k: v for k, v in result.items() if k != "differences"}, indent=1))
    return 1 if any(result[k] for k in FAILURES) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
