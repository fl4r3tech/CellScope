"""Extract NID<->name pairs from the target binary itself.

The premise: you do not need someone else's NID table if the binary is willing to
tell you. Four sources, in descending order of trust.

**1. Symbol-table join (exact).**
A module that retained ``.symtab``/``.dynsym`` gives name↔address. Its libent
export table gives NID↔address. Join them on address, resolving ELFv1
descriptors through ``.opd`` first. For an export the symbol is the function's
own name, so the pair is ground truth. For an import the symbol only names the
stub the linker made, which need not be the function's name (PSL1GHT calls the
stub for ``cellPadGetData`` ``ioPadGetData_stub``), so an import pair is kept
only when the name, or the name without the stub's decorations, hashes to the
NID. Most retail modules are stripped, but SDK modules, debug builds and plenty
of third-party ``.sprx`` files are not, and one unstripped module seeds a
database that resolves every other module using the same library.

**2. Corpus cross-join (exact).**
Module A imports NID X from library ``cellFs``. Module B exports NID X from
``cellFs`` and B has symbols. A's import is now named, without A carrying any
symbol information at all. Point :func:`harvest_corpus` at a directory of modules
and this fires automatically.

**3. Own-strings brute force (verified by construction).**
Hash every identifier-shaped token in the binary's own string table and check for
NIDs you hold. A game binary's asserts, log lines and menu scripts mention a
surprising number of the function names it imports. Each hit is a name that
hashes to a NID actually present, which is not a coincidence you meet often. But
the names come back for you to read, not to be applied blindly.

**4. Hash-variant discovery.**
The export pairs from (1) are joined by address alone, so no hash had a say in
them. Run every candidate hashing variant against them and adopt the one that
reproduces them. Import names do not count: they were kept because they hash.
Without at least two such pairs the PS3's own hash is used.
"""

from __future__ import annotations

import dataclasses
import os
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import ElfFile
from ..elf.symbols import SymbolTable, parse_symbols
from .libraries import MODULE_SPECIAL_NIDS, LibraryTables, Symbol, parse_libraries
from .moduleinfo import parse_metadata
from .nid import (
    DEFAULT_VARIANT,
    HashVariant,
    NidDatabase,
    candidate_names_from_strings,
    discover_hash_variant,
    resolve_by_wordlist,
)
from .opd import OpdTable, find_opd_table

SRC_SYMTAB = "symbol-table join"
SRC_CORPUS = "corpus cross-join"
SRC_STRINGS = "own-strings brute force"
SRC_LIBNAME = "library name table"


@dataclasses.dataclass
class HarvestedPair:
    nid: int
    name: str
    library: str
    source: str
    address: int = 0
    exact: bool = True
    # True when the name was kept because it hashes to the NID. Such a pair says
    # nothing about which hash is the right one.
    hash_checked: bool = False

    @property
    def strength(self) -> Tuple[bool, bool]:
        """Sorts a name read from a symbol above one found by hashing, and a name
        that did not have to hash (an export's) above one that did."""
        return self.exact, not self.hash_checked

    def __str__(self) -> str:  # pragma: no cover - human output
        kind = "" if self.exact else " (inferred)"
        return f"0x{self.nid:08X}  {self.library or '-':<24} {self.name}{kind}"


@dataclasses.dataclass
class HarvestResult:
    pairs: List[HarvestedPair] = dataclasses.field(default_factory=list)
    libraries: List[str] = dataclasses.field(default_factory=list)
    symbol_count: int = 0
    symbol_sources: List[str] = dataclasses.field(default_factory=list)
    unresolved: List[Tuple[str, int]] = dataclasses.field(default_factory=list)
    variant_ranking: List[Tuple[HashVariant, int, int]] = dataclasses.field(default_factory=list)
    adopted_variant: Optional[HashVariant] = None
    warnings: List[str] = dataclasses.field(default_factory=list)

    @property
    def exact_pairs(self) -> List[HarvestedPair]:
        return [p for p in self.pairs if p.exact]

    @property
    def inferred_pairs(self) -> List[HarvestedPair]:
        return [p for p in self.pairs if not p.exact]

    def merge(self, other: "HarvestResult") -> None:
        """Add *other*'s pairs. Of two with the same NID and name the one that
        says more stays, so the order of the files does not matter."""
        at = {(p.nid, p.name): i for i, p in enumerate(self.pairs)}
        for p in other.pairs:
            i = at.setdefault((p.nid, p.name), len(self.pairs))
            if i == len(self.pairs):
                self.pairs.append(p)
            elif p.strength > self.pairs[i].strength:
                self.pairs[i] = p
        for lib in other.libraries:
            if lib not in self.libraries:
                self.libraries.append(lib)
        self.symbol_count += other.symbol_count
        self.symbol_sources.extend(other.symbol_sources)
        self.warnings.extend(other.warnings)

    def to_database(self, base: Optional[NidDatabase] = None) -> NidDatabase:
        # `base is not None`, not `base or ...`: NidDatabase defines __len__, so an
        # empty one is falsy and `or` would silently discard the caller's object.
        db = base if base is not None else NidDatabase()
        for p in self.pairs:
            db.add(p.nid, p.name, p.library, f"harvest:{p.source}", computed=not p.exact)
        return db

    def save_json(self, path: str) -> None:
        self.to_database().save_json(path)

    def summary(self) -> str:
        lines = [
            f"harvested {len(self.pairs)} NID pairs "
            f"({len(self.exact_pairs)} exact, {len(self.inferred_pairs)} inferred)"
        ]
        by_source: Dict[str, int] = {}
        for p in self.pairs:
            by_source[p.source] = by_source.get(p.source, 0) + 1
        for src, n in sorted(by_source.items(), key=lambda t: -t[1]):
            lines.append(f"  {n:5d}  {src}")
        if self.symbol_count:
            lines.append(
                f"  symbols: {self.symbol_count} from {', '.join(self.symbol_sources) or '?'}"
            )
        if self.variant_ranking:
            lines.append("  hash variant ranking (against exact pairs):")
            for variant, matched, total in self.variant_ranking:
                mark = " <-- adopted" if variant is self.adopted_variant else ""
                lines.append(f"    {variant.label:<16} {matched}/{total}{mark}")
        if self.unresolved:
            lines.append(f"  still unresolved: {len(self.unresolved)}")
        for w in self.warnings:
            lines.append(f"  ! {w}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Source 1: symbol-table join
# ---------------------------------------------------------------------------


def _address_candidates(sym_addr: int, opd: Optional[OpdTable]) -> Set[int]:
    """Every address a symbol might correspond to under ELFv1."""
    out = {sym_addr}
    if opd is not None:
        code = opd.code_for(sym_addr)
        if code:
            out.add(code)
        desc = opd.descriptor_for(sym_addr)
        if desc:
            out.add(desc)
    return out


def _import_name_matching(
    stub_name: str, nid: int, variant: HashVariant = DEFAULT_VARIANT
) -> Optional[str]:
    """The name an import stub's symbol stands for, if it hashes to *nid*.

    Tries the symbol as it is, then without the decorations toolchains put on
    stubs (a leading ``.`` or ``__``, a trailing ``_stub``), under *variant*
    only: the PS3's own hash unless the module's exports showed another one.
    ``None`` when none of them is the name the NID was made from.
    """
    candidates = [stub_name]
    bare = stub_name.lstrip(".")
    if bare.startswith("__"):
        bare = bare[2:]
    if bare.endswith("_stub"):
        bare = bare[: -len("_stub")]
    candidates.append(bare)
    for cand in candidates:
        if variant.compute(cand) == nid:
            return cand
    return None


def _rank_variants(
    pairs: Iterable[HarvestedPair],
) -> Tuple[List[Tuple[HashVariant, int, int]], Optional[HashVariant]]:
    """Rank the hash variants on the pairs that can tell them apart.

    Only names joined by address count (an export and its own symbol). A pair
    kept because it hashes would vote for the variant that let it in, and the
    module's own NIDs (``module_start`` and the rest) are not hashes at all.
    Two pairs that hash are enough to adopt a variant: one chance match of a 32
    bit hash is already 1 in 4 billion. Two or three that do not hash are too few
    to call the result inconclusive (an export may have a private symbol name).
    Returns the ranking (empty when there is too little to go on) and the variant
    to adopt, or ``None`` when no variant clearly wins.
    """
    evidence = {
        (p.name, p.nid) for p in pairs
        if p.exact and not p.hash_checked and p.nid not in MODULE_SPECIAL_NIDS
    }
    if len(evidence) < 2:
        return [], None
    ranking = discover_hash_variant(sorted(evidence))
    best, matched, total = ranking[0]
    runner_up = ranking[1][1] if len(ranking) > 1 else 0
    if matched >= 2 and matched > runner_up and matched >= total * 0.8:
        return ranking, best
    return (ranking if total >= 4 else []), None


def harvest_from_symbols(
    symbols: SymbolTable,
    tables: LibraryTables,
    opd: Optional[OpdTable] = None,
    variant: Optional[HashVariant] = None,
) -> List[HarvestedPair]:
    """Join retained symbols against the NID tables on address.

    An import's name must hash to its NID under *variant* (default: the PS3's).
    """
    if not symbols.symbols:
        return []

    # Index every address a function symbol claims, both descriptor and code
    # forms. Only function symbols: other symbols can share an address with a
    # function (a section-relative local label in a PRX does), and the first
    # one seen would win. ELFv1's code symbol is the function's name with a
    # leading dot (``.cellFsOpen``); the dot is not part of the name.
    #
    # A variable is named from data (STT_OBJECT) symbols, kept in their own
    # index so a data symbol never names a function and a function never names
    # a variable.
    #
    # A TLS entry is named from STT_TLS symbols. Their value is an offset into
    # the TLS template, 0 included. No reference seen says whether the entry's
    # own word is that offset or an address, so both are tried, and the name
    # counts only when it hashes to the entry's NID.
    by_addr: Dict[int, str] = {}
    var_by_addr: Dict[int, str] = {}
    tls_at: Dict[int, List[str]] = {}
    for sym in symbols.symbols:
        if sym.is_tls:
            if sym.name and sym.shndx != 0:
                tls_at.setdefault(sym.value, []).append(sym.name)
                if symbols.tls_base is not None:
                    tls_at.setdefault(symbols.tls_base + sym.value, []).append(sym.name)
            continue
        if not sym.name or not sym.is_defined:
            continue
        if sym.is_function:
            name = sym.name[1:] if sym.name.startswith(".") and len(sym.name) > 1 else sym.name
            for addr in _address_candidates(sym.value, opd):
                by_addr.setdefault(addr, name)
        elif sym.is_object:
            var_by_addr.setdefault(sym.value, sym.name)

    pairs: List[HarvestedPair] = []
    for entry in tables.symbols:
        if entry.kind == "tls":
            names = tls_at.get(entry.target, [])
            hashed = (_import_name_matching(n, entry.nid, variant or DEFAULT_VARIANT) for n in names)
            name = next(filter(None, hashed), None)
            if name:
                pairs.append(HarvestedPair(nid=entry.nid, name=name, library=entry.library,
                                           source=SRC_SYMTAB, address=entry.target, exact=True,
                                           hash_checked=True))
            continue
        index = by_addr if entry.kind == "func" else var_by_addr
        for addr in filter(None, (entry.code_addr, entry.target)):
            name = index.get(addr)
            if name and entry.is_import:
                name = _import_name_matching(name, entry.nid, variant or DEFAULT_VARIANT)
            elif name:
                # A module's own exports have fixed NIDs with one name each,
                # whatever this module calls the symbol (__psp_moduleinfo).
                name = MODULE_SPECIAL_NIDS.get(entry.nid, name)
            if name:
                pairs.append(
                    HarvestedPair(
                        nid=entry.nid,
                        name=name,
                        library=entry.library,
                        source=SRC_SYMTAB,
                        address=addr,
                        exact=True,
                        hash_checked=entry.is_import,
                    )
                )
                break
    return pairs


# ---------------------------------------------------------------------------
# Source 3: own-strings brute force
# ---------------------------------------------------------------------------


def harvest_from_strings(
    strings: Iterable[str],
    unresolved: Sequence[Tuple[str, int]],
    variant: Optional[HashVariant] = None,
    extra_words: Iterable[str] = (),
) -> List[HarvestedPair]:
    """Hash the binary's own identifier tokens against the NIDs it uses."""
    if not unresolved:
        return []
    words = candidate_names_from_strings(strings)
    words.extend(extra_words)
    # Common decorations: the same name with and without a library prefix, and
    # the `_` / `sys_` forms Sony mixes between the SDK and the module tables.
    derived: List[str] = []
    for w in words:
        if w.startswith("_"):
            derived.append(w.lstrip("_"))
        derived.append("sys_" + w)
        derived.append("cell" + w[:1].upper() + w[1:])
    words.extend(derived)

    by_nid = {nid: lib for lib, nid in unresolved}
    found = resolve_by_wordlist(list(by_nid), words, variant=variant)
    return [
        HarvestedPair(
            nid=nid,
            name=name,
            library=by_nid.get(nid, ""),
            source=SRC_STRINGS,
            exact=False,
        )
        for nid, name in sorted(found.items())
    ]


# ---------------------------------------------------------------------------
# Whole-file harvest
# ---------------------------------------------------------------------------


def harvest_file(
    elf: ElfFile,
    tables: Optional[LibraryTables] = None,
    opd: Optional[OpdTable] = None,
    strings: Optional[Iterable[str]] = None,
    use_strings: bool = True,
    discover_variant: bool = True,
) -> HarvestResult:
    """Harvest every NID<->name pair this one file can yield."""
    result = HarvestResult()

    if tables is None and opd is None:
        from .relocs import needs_relocation

        if needs_relocation(elf):
            result.warnings.append(
                "this module still carries unapplied relocations, so its table pointers "
                "are meaningless as-is. Use harvest_path()/harvest_corpus(), which "
                "relocate first, or relocate the ElfFile before calling harvest_file()."
            )

    if opd is None:
        opd = find_opd_table(elf)
    if tables is None:
        md = parse_metadata(elf)
        tables = parse_libraries(elf.address_space, md.libstub_range, md.libent_range, opd=opd)

    result.libraries = tables.libraries

    symbols = parse_symbols(elf)
    result.symbol_count = len(symbols)
    result.symbol_sources = list(symbols.sources)
    result.warnings.extend(symbols.warnings)

    pairs = harvest_from_symbols(symbols, tables, opd)

    # Hash-variant discovery comes first: it decides which hash an import's
    # name has to pass.
    if discover_variant:
        result.variant_ranking, result.adopted_variant = _rank_variants(pairs)
        if result.adopted_variant not in (None, DEFAULT_VARIANT):
            pairs = harvest_from_symbols(symbols, tables, opd, result.adopted_variant)
        elif result.variant_ranking and result.adopted_variant is None:
            best, matched, total = result.variant_ranking[0]
            result.warnings.append(
                "no hashing variant clearly explains the harvested pairs "
                f"(best {best.label}: {matched}/{total}); brute-force resolution "
                "will be unreliable until this is understood"
            )
    result.pairs.extend(pairs)

    # A library name string is itself worth keeping: it tells you which table a
    # future NID belongs to even when the function name is still unknown.
    for header in tables.imports + tables.exports:
        if header.name and header.name != "<NONAME>":
            result.libraries.append(header.name)

    named_nids = {p.nid for p in result.pairs}
    result.unresolved = [
        (s.library, s.nid) for s in tables.symbols if not s.name and s.nid not in named_nids
    ]

    if use_strings and result.unresolved:
        from ..analysis.xrefs import extract_strings

        pool = strings if strings is not None else extract_strings(elf.address_space).values()
        found = harvest_from_strings(
            pool, result.unresolved, variant=result.adopted_variant
        )
        result.pairs.extend(found)
        got = {p.nid for p in found}
        result.unresolved = [(lib, n) for lib, n in result.unresolved if n not in got]

    return result


def load_for_harvest(path_or_elf) -> ElfFile:
    """Load a module and relocate it if it needs it.

    A PRX read straight off disk has no valid pointers, so every table lookup
    fails and the harvest silently returns nothing. Relocating first is not
    optional here: it is the difference between a full harvest and an empty one.
    """
    from .relocs import needs_relocation, relocate_file

    elf = path_or_elf if isinstance(path_or_elf, ElfFile) else ElfFile.from_path(path_or_elf)
    if needs_relocation(elf):
        elf, _ = relocate_file(elf)
    return elf


def harvest_path(path: str, **kwargs) -> HarvestResult:
    return harvest_file(load_for_harvest(path), **kwargs)


# ---------------------------------------------------------------------------
# Corpus harvest
# ---------------------------------------------------------------------------

CORPUS_EXTENSIONS = (".elf", ".prx", ".sprx", ".self", ".bin")


def harvest_corpus(
    root: str,
    recursive: bool = True,
    use_strings: bool = False,
    on_file=None,
) -> HarvestResult:
    """Harvest a directory of modules, then cross-join them.

    The cross-join is where a corpus beats the sum of its files: an unstripped
    module that *exports* a NID names that NID for every stripped module that
    *imports* it. One good SDK module can name thousands of imports across a
    whole game.
    """
    combined = HarvestResult()
    per_file: List[Tuple[str, LibraryTables]] = []
    symbol_joins: List[Tuple[str, SymbolTable, LibraryTables, Optional[OpdTable]]] = []

    paths: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in sorted(filenames):
            if fn.lower().endswith(CORPUS_EXTENSIONS):
                paths.append(os.path.join(dirpath, fn))
        # os.walk gives folders in the disk's order, which is not the same everywhere.
        dirnames[:] = sorted(dirnames) if recursive else []

    for path in paths:
        try:
            elf = load_for_harvest(path)
        except Exception as exc:
            combined.warnings.append(f"{os.path.basename(path)}: {exc}")
            continue
        try:
            opd = find_opd_table(elf)
            md = parse_metadata(elf)
            tables = parse_libraries(elf.address_space, md.libstub_range, md.libent_range, opd=opd)
            res = harvest_file(
                elf, tables=tables, opd=opd, use_strings=use_strings, discover_variant=False
            )
        except Exception as exc:  # a bad module must not kill the corpus run
            combined.warnings.append(f"{os.path.basename(path)}: {exc}")
            continue
        for p in res.pairs:
            p.source = f"{p.source} [{os.path.basename(path)}]"
        combined.merge(res)
        per_file.append((path, tables))
        symbol_joins.append((path, parse_symbols(elf), tables, opd))
        if on_file is not None:
            on_file(path, res)

    # Which hash the whole corpus uses, from its exports. If it is not the PS3's,
    # the import names have to be checked again under it.
    combined.variant_ranking, combined.adopted_variant = _rank_variants(combined.pairs)
    if combined.adopted_variant not in (None, DEFAULT_VARIANT):
        combined.pairs = [p for p in combined.pairs if not p.hash_checked]
        for path, symbols, tables, opd in symbol_joins:
            again = HarvestResult(
                pairs=harvest_from_symbols(symbols, tables, opd, combined.adopted_variant)
            )
            for p in again.pairs:
                p.source = f"{p.source} [{os.path.basename(path)}]"
            combined.merge(again)

    # -- the cross-join ----------------------------------------------------
    known: Dict[Tuple[str, int], str] = {}
    for p in combined.pairs:
        if p.exact:
            known[(p.library, p.nid)] = p.name
            known[("", p.nid)] = p.name

    already = {(p.nid, p.library) for p in combined.pairs}
    added = 0
    for path, tables in per_file:
        for sym in tables.symbols:
            if sym.name or (sym.nid, sym.library) in already:
                continue
            name = known.get((sym.library, sym.nid)) or known.get(("", sym.nid))
            if name:
                combined.pairs.append(
                    HarvestedPair(
                        nid=sym.nid,
                        name=name,
                        library=sym.library,
                        source=f"{SRC_CORPUS} [{os.path.basename(path)}]",
                        exact=True,
                    )
                )
                already.add((sym.nid, sym.library))
                added += 1
    if added:
        combined.warnings.append(
            f"cross-join named {added} table entries that no module could name on its own"
        )
    return combined


def apply_to_tables(tables: LibraryTables, db: NidDatabase) -> int:
    """Re-resolve a parsed library table against a database. Returns names added."""
    n = 0
    for sym in tables.symbols:
        if sym.name:
            continue
        name = db.resolve(sym.library, sym.nid)
        if name:
            sym.name = name
            sym.resolved_from = "harvest"
            n += 1
    return n
