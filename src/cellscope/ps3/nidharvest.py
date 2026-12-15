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
The pairs from (1) and (2) are ground truth the hash function cannot fake
agreement with. Run every candidate hashing variant against them and adopt the
one that reproduces them. This turns the shakiest constant in the toolkit into a
measured value.
"""

from __future__ import annotations

import dataclasses
import os
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

from ..elf.elffile import ElfFile
from ..elf.symbols import SymbolTable, parse_symbols
from .libraries import LibraryTables, Symbol, parse_libraries
from .moduleinfo import parse_metadata
from .nid import (
    HASH_VARIANTS,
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
        known = {(p.nid, p.name) for p in self.pairs}
        for p in other.pairs:
            if (p.nid, p.name) not in known:
                self.pairs.append(p)
                known.add((p.nid, p.name))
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


def _import_name_matching(stub_name: str, nid: int) -> Optional[str]:
    """The name an import stub's symbol stands for, if it hashes to *nid*.

    Tries the symbol as it is, then without the decorations toolchains put on
    stubs (a leading ``.`` or ``__``, a trailing ``_stub``), under every known
    hash variant. ``None`` when none of them is the name the NID was made from.
    """
    candidates = [stub_name]
    bare = stub_name.lstrip(".")
    if bare.startswith("__"):
        bare = bare[2:]
    if bare.endswith("_stub"):
        bare = bare[: -len("_stub")]
    candidates.append(bare)
    # Any known hash variant counts: the pairs are what discover_hash_variant
    # grades the variants against, so they must not assume one.
    for cand in candidates:
        for variant in HASH_VARIANTS:
            if variant.compute(cand) == nid:
                return cand
    return None


def harvest_from_symbols(
    symbols: SymbolTable, tables: LibraryTables, opd: Optional[OpdTable] = None
) -> List[HarvestedPair]:
    """Join retained symbols against the NID tables on address."""
    if not symbols.symbols:
        return []

    # Index every address a function symbol claims, both descriptor and code
    # forms. Only function symbols: other symbols can share an address with a
    # function (a section-relative local label in a PRX does), and the first
    # one seen would win. ELFv1's code symbol is the function's name with a
    # leading dot (``.cellFsOpen``); the dot is not part of the name.
    #
    # A variable or TLS entry is named from data (STT_OBJECT) symbols, kept
    # in their own index so a data symbol never names a function and a
    # function never names a variable.
    by_addr: Dict[int, str] = {}
    var_by_addr: Dict[int, str] = {}
    for sym in symbols.symbols:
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
        index = by_addr if entry.kind == "func" else var_by_addr
        for addr in filter(None, (entry.code_addr, entry.target)):
            name = index.get(addr)
            if name and entry.is_import:
                name = _import_name_matching(name, entry.nid)
            if name:
                pairs.append(
                    HarvestedPair(
                        nid=entry.nid,
                        name=name,
                        library=entry.library,
                        source=SRC_SYMTAB,
                        address=addr,
                        exact=True,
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

    result.pairs.extend(harvest_from_symbols(symbols, tables, opd))

    # A library name string is itself worth keeping: it tells you which table a
    # future NID belongs to even when the function name is still unknown.
    for header in tables.imports + tables.exports:
        if header.name and header.name != "<NONAME>":
            result.libraries.append(header.name)

    # Hash-variant discovery, from the exact pairs only.
    exact = [(p.name, p.nid) for p in result.pairs if p.exact]
    if discover_variant and len(exact) >= 4:
        result.variant_ranking = discover_hash_variant(exact)
        best, matched, total = result.variant_ranking[0]
        runner_up = result.variant_ranking[1][1] if len(result.variant_ranking) > 1 else 0
        if matched > runner_up and matched >= total * 0.8:
            result.adopted_variant = best
        else:
            result.warnings.append(
                "no hashing variant clearly explains the harvested pairs "
                f"(best {best.label}: {matched}/{total}); brute-force resolution "
                "will be unreliable until this is understood"
            )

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

    paths: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        for fn in sorted(filenames):
            if fn.lower().endswith(CORPUS_EXTENSIONS):
                paths.append(os.path.join(dirpath, fn))
        if not recursive:
            dirnames[:] = []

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
        if on_file is not None:
            on_file(path, res)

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

    exact = [(p.name, p.nid) for p in combined.pairs if p.exact]
    if len(exact) >= 4:
        combined.variant_ranking = discover_hash_variant(exact)
        best, matched, total = combined.variant_ranking[0]
        runner_up = combined.variant_ranking[1][1] if len(combined.variant_ranking) > 1 else 0
        if matched > runner_up and matched >= total * 0.8:
            combined.adopted_variant = best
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
