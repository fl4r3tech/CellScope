"""NID resolution.

A NID is a hash of a function name: Sony ships the hash in the binary instead of
the name, so ``0xE6F2C1E7`` in an import table means some specific function whose
name you have to recover. There are three ways to recover it, and this module
does all three:

1. **Database lookup.** A name<->NID table someone already built. Fast, exact,
   and the only option for names nobody has guessed yet.
2. **Recomputation.** The hash is ``SHA-1(name || suffix)`` truncated to 4 bytes.
   Given a candidate *name*, you can compute its NID and check for a match. That
   turns "resolve this NID" into "guess this name", which is tractable when you
   have a wordlist: engine symbol dumps, header files, a debug build's strings.
3. **Self-verification.** The hash algorithm above is folklore-documented and has
   drifted between sources. Rather than trusting it, :func:`verify_algorithm`
   checks it against whatever database you loaded. If it doesn't reproduce known
   pairs, you find out immediately instead of chasing phantom mismatches.

Point 3 is deliberate: the old toolkit hardcoded a NID table and had no way to
tell you the table was stale.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple  # noqa: F401

# The 16-byte suffix appended before hashing on PS3 PPU.
PPU_NID_SUFFIX = bytes(
    [0x67, 0x59, 0x65, 0x99, 0x04, 0x25, 0x04, 0x90,
     0x56, 0x64, 0x27, 0x49, 0x94, 0x89, 0x74, 0x1A]
)

# Byte order for truncating the digest. This is LITTLE-endian even though the
# whole platform is big-endian, which is exactly the sort of detail folklore
# documentation gets wrong.
#
# Measured, not assumed: run against the 18 imported NIDs of a real retail PS3
# EBOOT, the little-endian truncation reproduced 16 of them from a hand-written
# wordlist (sys_initialize_tls, sys_lwmutex_lock, sys_process_exit,
# cellSysmoduleLoadModule, sceNpInit, cellSysutilCheckCallback, ...) while the
# big-endian truncation reproduced zero. See tests/test_nid_vectors.py, which
# pins those pairs so this can never silently regress.
PPU_NID_BYTEORDER = "little"


def nid_for_name(name: str, suffix: bytes = PPU_NID_SUFFIX) -> int:
    """Compute the 32-bit PPU NID for *name*."""
    digest = hashlib.sha1(name.encode("ascii") + suffix).digest()
    return int.from_bytes(digest[:4], PPU_NID_BYTEORDER)


def nid64_for_name(name: str, suffix: bytes = PPU_NID_SUFFIX) -> int:
    """The 64-bit form, used by some SPU/variable tables."""
    digest = hashlib.sha1(name.encode("ascii") + suffix).digest()
    return int.from_bytes(digest[:8], PPU_NID_BYTEORDER)


@dataclasses.dataclass(frozen=True)
class HashVariant:
    """One candidate name->NID hashing scheme.

    The PPU NID algorithm is folklore-documented and the details differ between
    sources: which suffix, and whether the leading digest bytes are read big- or
    little-endian. Rather than picking one and hoping, the toolkit enumerates the
    plausible variants and lets :func:`discover_hash_variant` decide empirically
    from name/NID pairs harvested out of a real binary.
    """

    label: str
    suffix: bytes
    byteorder: str = "big"
    note: str = ""

    def compute(self, name: str) -> int:
        digest = hashlib.sha1(name.encode("ascii", "ignore") + self.suffix).digest()
        return int.from_bytes(digest[:4], self.byteorder)


HASH_VARIANTS: Tuple[HashVariant, ...] = (
    HashVariant("ps3-suffix-le", PPU_NID_SUFFIX, "little",
                "confirmed against a retail PS3 EBOOT: 16/18 imports resolved"),
    HashVariant("ps3-suffix-be", PPU_NID_SUFFIX, "big",
                "same suffix, big-endian truncation: reproduced 0/18 on real data"),
    HashVariant("plain-be", b"", "big", "SHA-1 of the bare name, big-endian"),
    HashVariant("plain-le", b"", "little", "SHA-1 of the bare name (PSP convention)"),
)

DEFAULT_VARIANT = HASH_VARIANTS[0]


def discover_hash_variant(
    pairs: Iterable[Tuple[str, int]], variants: Sequence[HashVariant] = HASH_VARIANTS
) -> List[Tuple[HashVariant, int, int]]:
    """Rank hashing variants against known ``(name, nid)`` pairs.

    Returns ``(variant, matched, total)`` best first. Feed it pairs recovered by
    :mod:`cellscope.ps3.nidharvest` from a real module's symbol table. That is
    ground truth the algorithm cannot fake agreement with.
    """
    pairs = [(n, v & 0xFFFFFFFF) for n, v in pairs if n and n.isascii()]
    scored = []
    for variant in variants:
        matched = sum(1 for name, nid in pairs if variant.compute(name) == nid)
        scored.append((variant, matched, len(pairs)))
    scored.sort(key=lambda t: t[1], reverse=True)
    return scored


@dataclasses.dataclass
class NidEntry:
    nid: int
    name: str
    library: str = ""
    source: str = ""
    computed: bool = False  # True if we derived the NID from the name ourselves


class NidDatabase:
    """Name<->NID tables, per library plus a global fallback."""

    def __init__(self, variant: Optional[HashVariant] = None) -> None:
        self._by_lib: Dict[str, Dict[int, NidEntry]] = {}
        self._global: Dict[int, NidEntry] = {}
        self.sources: List[str] = []
        self.variant: HashVariant = variant or DEFAULT_VARIANT

    def known_pairs(self) -> List[Tuple[str, int]]:
        """Externally-sourced ``(name, nid)`` pairs, usable as ground truth."""
        return [(e.name, nid) for nid, e in self._global.items() if e.name and not e.computed]

    # -- population ---------------------------------------------------------

    def add(
        self, nid: int, name: str, library: str = "", source: str = "", computed: bool = False
    ) -> None:
        entry = NidEntry(nid & 0xFFFFFFFF, name, library, source, computed)
        if library:
            self._by_lib.setdefault(library, {})[entry.nid] = entry
        self._global.setdefault(entry.nid, entry)

    def add_names(self, names: Iterable[str], library: str = "", source: str = "computed") -> int:
        """Add entries by computing each name's NID. Returns how many were added."""
        n = 0
        for name in names:
            name = name.strip()
            if not name or not name.isascii():
                continue
            self.add(self.variant.compute(name), name, library, source, computed=True)
            n += 1
        return n

    # -- lookup -------------------------------------------------------------

    def resolve(self, library: str, nid: int) -> Optional[str]:
        nid &= 0xFFFFFFFF
        lib = self._by_lib.get(library)
        if lib:
            e = lib.get(nid)
            if e:
                return e.name
        e = self._global.get(nid)
        return e.name if e else None

    def entry(self, library: str, nid: int) -> Optional[NidEntry]:
        nid &= 0xFFFFFFFF
        lib = self._by_lib.get(library)
        if lib and nid in lib:
            return lib[nid]
        return self._global.get(nid)

    def __len__(self) -> int:
        return len(self._global)

    @property
    def libraries(self) -> List[str]:
        return sorted(self._by_lib)

    # -- loaders ------------------------------------------------------------

    @classmethod
    def load_default(cls, extra_dirs: Sequence[str] = ()) -> "NidDatabase":
        """Load the shipped seed database plus anything in *extra_dirs*."""
        db = cls()
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        search = [os.path.join(here, "data", "nids")] + list(extra_dirs)
        env = os.environ.get("CELLSCOPE_NID_PATH")
        if env:
            search.extend(env.split(os.pathsep))
        for d in search:
            if os.path.isdir(d):
                for fn in sorted(os.listdir(d)):
                    path = os.path.join(d, fn)
                    try:
                        if fn.endswith(".json"):
                            db.load_json(path)
                        elif fn.endswith((".txt", ".nids")):
                            db.load_text(path)
                    except OSError:
                        continue
        return db

    def load_json(self, path: str) -> int:
        """Load ``{"library": {"0xNID": "name", ...}, ...}`` or a flat mapping."""
        with open(path, "r", encoding="utf-8") as fh:
            blob = json.load(fh)
        added = 0
        if isinstance(blob, dict) and blob and all(isinstance(v, dict) for v in blob.values()):
            for lib, mapping in blob.items():
                for k, v in mapping.items():
                    self.add(_parse_nid(k), v, lib, path)
                    added += 1
        elif isinstance(blob, dict):
            for k, v in blob.items():
                self.add(_parse_nid(k), v, "", path)
                added += 1
        elif isinstance(blob, list):
            for item in blob:
                self.add(
                    _parse_nid(item.get("nid", 0)),
                    item.get("name", ""),
                    item.get("library", ""),
                    path,
                )
                added += 1
        if added:
            self.sources.append(f"{path} ({added})")
        return added

    def load_text(self, path: str) -> int:
        """Load a loose text table.

        Accepts the shapes that turn up in the wild::

            [libraryName]
            0x12345678 someFunction
            0x12345678,someFunction
            someFunction = 0x12345678
            someFunction            # bare name; NID is computed

        Blank lines and ``#``/``//`` comments are ignored.
        """
        added = 0
        current_lib = ""
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.split("#", 1)[0].split("//", 1)[0].strip()
                if not line:
                    continue
                m = re.fullmatch(r"\[(.+?)\]", line)
                if m:
                    current_lib = m.group(1).strip()
                    continue
                parts = [p for p in re.split(r"[\s,=:]+", line) if p]
                nid_val: Optional[int] = None
                name: Optional[str] = None
                for p in parts:
                    if re.fullmatch(r"(0[xX])?[0-9a-fA-F]{8}", p) and nid_val is None:
                        nid_val = _parse_nid(p)
                    elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_:\.$]*", p) and name is None:
                        name = p
                if name is None:
                    continue
                computed = nid_val is None
                if computed:
                    nid_val = nid_for_name(name)
                self.add(nid_val, name, current_lib, path, computed=computed)
                added += 1
        if added:
            self.sources.append(f"{path} ({added})")
        return added

    def save_json(self, path: str) -> None:
        out: Dict[str, Dict[str, str]] = {}
        for lib, mapping in self._by_lib.items():
            out[lib] = {f"0x{n:08X}": e.name for n, e in sorted(mapping.items())}
        unassigned = {
            f"0x{n:08X}": e.name for n, e in sorted(self._global.items()) if not e.library
        }
        if unassigned:
            out["<global>"] = unassigned
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=1, sort_keys=True)

    # -- validation ---------------------------------------------------------

    def verify_algorithm(self, sample: int = 200) -> Tuple[int, int, List[str]]:
        """Check that :func:`nid_for_name` reproduces the database.

        Returns ``(matched, checked, examples_of_mismatch)``. A low match rate
        means the suffix constant is wrong for this database's dialect, which is
        worth knowing *before* you trust a brute-force result.

        Entries whose NID we computed ourselves are excluded: verifying a hash
        against numbers produced by the same hash proves nothing, and a check
        that always passes is worse than no check at all. Only name->NID pairs
        that came from an external table count.
        """
        matched = 0
        checked = 0
        bad: List[str] = []
        for nid, entry in self._global.items():
            if checked >= sample:
                break
            if not entry.name or not entry.name.isascii():
                continue
            if entry.computed:
                continue  # self-referential; see docstring
            checked += 1
            if self.variant.compute(entry.name) == nid:
                matched += 1
            elif len(bad) < 5:
                bad.append(
                    f"{entry.name}: db=0x{nid:08X} computed=0x{self.variant.compute(entry.name):08X}"
                )
        return matched, checked, bad

    def adopt_best_variant(self) -> Optional[Tuple[HashVariant, int, int]]:
        """Pick the hashing variant that best reproduces this database's pairs.

        Returns the winning ``(variant, matched, total)`` when there is external
        ground truth to decide on, otherwise ``None``. Only a variant that beats
        the others *and* explains a clear majority is adopted. A coin-flip is
        left alone rather than being locked in.
        """
        pairs = self.known_pairs()
        if len(pairs) < 4:
            return None
        ranked = discover_hash_variant(pairs)
        best, matched, total = ranked[0]
        runner_up = ranked[1][1] if len(ranked) > 1 else 0
        if matched > runner_up and matched >= total * 0.8:
            self.variant = best
            return ranked[0]
        return None


def _parse_nid(value) -> int:
    if isinstance(value, int):
        return value & 0xFFFFFFFF
    s = str(value).strip()
    return int(s, 16) & 0xFFFFFFFF if s.lower().startswith("0x") else int(s, 16) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Brute-force / wordlist resolution
# ---------------------------------------------------------------------------


def resolve_by_wordlist(
    unknown_nids: Iterable[int],
    words: Iterable[str],
    suffix: bytes = PPU_NID_SUFFIX,
    variant: Optional[HashVariant] = None,
) -> Dict[int, str]:
    """Match unknown NIDs against candidate names.

    Feed it every identifier-looking string you can scrape (the binary's own
    string table, an SDK header dump, a symbol list from a related build) and it
    hands back the ones that hash to a NID you actually have.

    Each hit is self-verifying in practice: a 32-bit hash landing on a NID you
    actually hold, from a name that reads like a real function, is not a
    coincidence you will meet often. Read the names before you trust them anyway.
    """
    variant = variant or (
        DEFAULT_VARIANT if suffix == PPU_NID_SUFFIX else HashVariant("custom", suffix)
    )
    targets = {n & 0xFFFFFFFF for n in unknown_nids}
    found: Dict[int, str] = {}
    if not targets:
        return found
    for word in words:
        word = word.strip()
        if not word or not word.isascii():
            continue
        h = variant.compute(word)
        if h in targets and h not in found:
            found[h] = word
            if len(found) == len(targets):
                break
    return found


IDENTIFIER_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,63}")


def candidate_names_from_strings(strings: Iterable[str]) -> List[str]:
    """Extract identifier-shaped tokens from arbitrary strings.

    Useful input for :func:`resolve_by_wordlist`: a game binary's string table
    is full of the very function names its own asserts and logs mention.
    """
    seen = set()
    out: List[str] = []
    for s in strings:
        for m in IDENTIFIER_RE.finditer(s):
            tok = m.group(0)
            if tok not in seen:
                seen.add(tok)
                out.append(tok)
    return out
