"""C prototypes for library functions, keyed by NID.

An import that is only a name still decompiles as ``imp_cellFsOpen(param_1,
param_2, ...)``, with every parameter an ``undefined8``. With its prototype
applied, Ghidra types the arguments and the return value, and the decompiler
names them at every call site.

The shipped table is generated from PSL1GHT's headers by
``tools/gen_prototypes.py``. PSL1GHT uses its own function names, so the table
is keyed by NID, which is the same as the retail one. Add your own files in the
same format to a directory listed in ``CELLSCOPE_PROTOTYPE_PATH``; they are
read after the shipped table, so they win.

File format, one function per line, ``#`` starts a comment::

    NID|library|name|return type|parameters
    0x718BF5F8|sys_fs|sysFsOpen|int|const char *path, int oflags, int *fd, const void *arg, unsigned long long argsize
"""

from __future__ import annotations

import dataclasses
import os
import re
from typing import Dict, List, Optional, Sequence

_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclasses.dataclass(frozen=True)
class Prototype:
    nid: int
    library: str
    name: str  # the name in the source the prototype came from
    returns: str
    params: str  # "" means no parameters
    source: str = ""

    def c_declaration(self, name: Optional[str] = None) -> str:
        """``int name(const char *path, ...)``, with *name* in place of ours."""
        fname = name if name and _IDENT.match(name) else self.name
        params = self.params if self.params else "void"
        sep = "" if self.returns.endswith("*") else " "
        return "%s%s%s(%s)" % (self.returns, sep, fname, params)

    @property
    def param_count(self) -> int:
        if not self.params:
            return 0
        return len([p for p in self.params.split(",") if p.strip() and p.strip() != "..."])


class PrototypeDatabase:
    def __init__(self) -> None:
        self._by_nid: Dict[int, List[Prototype]] = {}
        self.sources: List[str] = []

    def __len__(self) -> int:
        return sum(len(v) for v in self._by_nid.values())

    def add(self, proto: Prototype) -> None:
        entries = self._by_nid.setdefault(proto.nid, [])
        # A later file replaces an entry for the same library.
        entries[:] = [p for p in entries if p.library != proto.library]
        entries.append(proto)

    def lookup(self, nid: int, library: str = "") -> Optional[Prototype]:
        """The prototype for *nid*. When two libraries share a NID, the one
        whose library name matches wins, and with no match nothing is
        returned rather than a guess."""
        entries = self._by_nid.get(nid)
        if not entries:
            return None
        if len(entries) == 1:
            return entries[0]
        for p in entries:
            if p.library == library:
                return p
        return None

    def load_text(self, path: str) -> int:
        added = 0
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split("|")
                if len(parts) != 5:
                    continue
                try:
                    nid = int(parts[0], 16)
                except ValueError:
                    continue
                library, name, returns, params = (p.strip() for p in parts[1:])
                if not _IDENT.match(name) or not returns:
                    continue
                self.add(Prototype(nid, library, name, returns, params, os.path.basename(path)))
                added += 1
        if added:
            self.sources.append(os.path.basename(path))
        return added

    @classmethod
    def load_default(cls, extra_dirs: Sequence[str] = ()) -> "PrototypeDatabase":
        db = cls()
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        search = [os.path.join(here, "data", "prototypes")] + list(extra_dirs)
        env = os.environ.get("CELLSCOPE_PROTOTYPE_PATH")
        if env:
            search.extend(env.split(os.pathsep))
        for d in search:
            if not os.path.isdir(d):
                continue
            for fn in sorted(os.listdir(d)):
                if fn.endswith(".txt"):
                    try:
                        db.load_text(os.path.join(d, fn))
                    except OSError:
                        continue
        return db


def attach(tables, db: PrototypeDatabase) -> int:
    """Give every function symbol in *tables* its prototype. Returns how many."""
    n = 0
    for sym in tables.symbols:
        if sym.kind != "func":
            continue
        proto = db.lookup(sym.nid, sym.library)
        if proto is not None:
            sym.prototype = proto
            n += 1
    return n
