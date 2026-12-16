"""End-to-end assertions against the synthetic image's known ground truth."""

from cellscope.analysis.sigs import ExecutableSearchSpace, make_signature, verify_signature
from cellscope.ps3.nid import NidDatabase, nid_for_name, resolve_by_wordlist


# ---------------------------------------------------------------------------
# metadata / opd / toc
# ---------------------------------------------------------------------------


def test_metadata_found_without_sections(program, truth):
    assert program.metadata.proc_prx is not None, "PT_PROC_PRX must be located by magic"
    assert program.metadata.proc_prx.magic == 0x1B434CEC


def test_opd_and_entry_point(program, truth):
    assert len(program.opd) == truth["opd_count"]
    assert program.entry_point == truth["entry_code"]
    assert program.opd.code_for(truth["entry_descriptor"]) == truth["entry_code"]


def test_toc_base_resolved_with_confidence(program, truth):
    assert program.toc_base == truth["toc_base"]
    assert program.toc_confidence >= 0.8, program.toc_source


# ---------------------------------------------------------------------------
# libraries / nids / syscalls
# ---------------------------------------------------------------------------


def test_imports_and_exports_parsed(program, truth):
    libs = program.libraries
    assert libs is not None
    assert len(libs.imports) == 1
    assert libs.imports[0].name == "cellFsUtility"
    assert libs.imports[0].num_func == len(truth["imports"])
    assert len(libs.exports) == 1
    imported = [s for s in libs.symbols if s.is_import]
    assert len(imported) == len(truth["imports"])
    for sym in imported:
        assert sym.code_addr is not None, "import stub must resolve through .opd"


def test_nid_selfcheck_refuses_to_grade_its_own_homework(truth):
    """Computed entries must not count toward the hash self-check.

    Verifying a hash against numbers the same hash produced always passes, which
    would give false confidence in the suffix constant. The check has to abstain.
    """
    db = NidDatabase()
    db.add_names(truth["imports"], library="cellFsUtility")
    matched, checked, bad = db.verify_algorithm()
    assert checked == 0
    # ... but the entries are still usable for lookup.
    assert db.resolve("cellFsUtility", nid_for_name("cellFsOpen")) == "cellFsOpen"


def test_nid_selfcheck_flags_a_bad_suffix():
    db = NidDatabase()
    db.add(0xDEADBEEF, "cellFsOpen", "cellFs", source="external.txt", computed=False)
    matched, checked, bad = db.verify_algorithm()
    assert checked == 1 and matched == 0 and bad


def test_nid_wordlist_bruteforce(truth):
    unknown = [nid_for_name(n) for n in truth["imports"]]
    found = resolve_by_wordlist(unknown, ["nope", "cellFsRead", "cellFsOpen", "other"])
    assert found[nid_for_name("cellFsOpen")] == "cellFsOpen"
    assert found[nid_for_name("cellFsRead")] == "cellFsRead"


def test_syscall_stubs_found_structurally(program, truth):
    numbers = {s.number for s in program.syscalls}
    assert 801 in numbers and 3 in numbers
    by_number = {s.number: s for s in program.syscalls}
    stub = truth["syscall_stubs"][801]
    assert by_number[801].function == stub
    assert by_number[801].addr == stub + 4  # the sc itself, after li r11
    assert by_number[801].name == "sys_fs_open"  # from the seed table
    assert by_number[3].name == "sys_process_exit"
    # the li/sc/blr stub is a wrapper, so its function takes the syscall's name
    assert program.analyzer.functions[stub].name == "sys_fs_open"


# ---------------------------------------------------------------------------
# code + the TOC-aware reference engine
# ---------------------------------------------------------------------------


def test_functions_discovered(program, truth):
    an = program.analyzer
    assert an is not None
    for name in ("main", "FS_ReadFile", "Dvar_RegisterBool", "Cmd_AddCommand"):
        addr = truth["functions"][name]
        assert addr in an.functions, f"{name} @ 0x{addr:08X} not discovered"


def test_direct_string_references_recovered(program, truth):
    an = program.analyzer
    fs = an.functions[truth["fs_read"]]
    texts = {s for _, s in fs.string_refs}
    assert "Couldn't open %s for reading" in texts
    assert "scripts/%s.gsc" in texts


def test_toc_only_string_reference_recovered(program, truth):
    """The regression test for the whole point of the rewrite.

    This string is referenced ONLY through `ld r3, off(r2)`. Without a correct
    TOC base and register tracking, it has zero cross-references, which is
    exactly the failure that makes string-anchored analysis stop working.
    """
    an = program.analyzer
    fn = an.functions[truth["toc_user"]]
    texts = {s for _, s in fn.string_refs}
    assert "script runtime error: TOC-only anchor" in texts

    hits = an.functions_referencing_string("TOC-only anchor")
    assert [f.start for f in hits] == [truth["toc_user"]]


def test_call_graph_links_callers(program, truth):
    an = program.analyzer
    fs = an.functions[truth["fs_read"]]
    assert truth["functions"]["main"] in fs.callers


# ---------------------------------------------------------------------------
# signatures
# ---------------------------------------------------------------------------


def test_signature_is_unique_and_verifies(program, truth):
    space = program.elf.address_space
    search = ExecutableSearchSpace(space)
    sig = make_signature(space, truth["fs_read"], "FS_ReadFile", search=search)
    ok, detail = verify_signature(sig, space, search)
    assert ok, detail
    assert sig.address == truth["fs_read"]
    assert sig.mask and set(sig.mask) <= {"x", "?"}
    assert not sig.mask.endswith("?"), "a signature must not end on a wildcard"


def test_signature_wildcards_the_volatile_bytes(program, truth):
    space = program.elf.address_space
    sig = make_signature(space, truth["dvar_init"], "RegisterAllDvars")
    # This function is nothing but address building and calls, so it must be
    # heavily wildcarded: if it isn't, the masking policy regressed.
    assert sig.wildcard_ratio > 0.3


def test_signature_survives_a_simulated_rebuild(program, truth):
    """Move the function's addresses and confirm the signature still matches.

    We rewrite every branch displacement and address immediate in the image, as
    a rebuild would, and check the signature is unaffected.
    """
    import struct

    from cellscope.elf.elffile import ElfFile

    space = program.elf.address_space
    sig = make_signature(space, truth["fs_read"], "FS_ReadFile")

    mutated = bytearray(program.elf.data)
    region = space.region_for(truth["fs_read"])
    base_off = region.offset + (truth["fs_read"] - region.vaddr)
    changed = 0
    for i in range(0, sig.length, 4):
        if sig.mask[i] == "?":
            # Perturb the wildcarded instruction's operand field only.
            off = base_off + i
            word = struct.unpack_from(">I", mutated, off)[0]
            struct.pack_into(">I", mutated, off, (word & 0xFFFF0000) | 0x0BAD)
            changed += 1
    assert changed, "test is vacuous if nothing was wildcarded"

    elf2 = ElfFile(bytes(mutated))
    ok, detail = verify_signature(sig, elf2.address_space)
    assert ok, f"signature broke under a simulated rebuild: {detail}"


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------


def test_report_and_json_export(program, tmp_path):
    text = program.report()
    assert "TOC base" in text and "entry point" in text

    from cellscope.report.exporters import program_to_dict, write_json, write_symbols

    doc = program_to_dict(program)
    assert doc["format"] == "cellscope/1"
    assert doc["toc"]["base"]
    assert doc["functions"]

    p = tmp_path / "map.json"
    write_json(program, str(p))
    assert p.stat().st_size > 1000

    s = tmp_path / "syms.txt"
    n = write_symbols(program, str(s))
    assert n > 0
    assert "TOC_BASE" in s.read_text()
