"""Relocation support, tested by round-tripping a linker."""

from cellscope import Options, analyze
from cellscope.elf.elffile import ElfFile
from cellscope.ps3.relocs import (
    apply_relocations,
    needs_relocation,
    parse_sce_relocations,
    relocate_file)

import synthetic_prx


def test_prx_is_detected_as_needing_relocation():
    prx, _, _ = synthetic_prx.build_prx()
    elf = ElfFile(prx)
    assert elf.classify() == "prx"
    assert needs_relocation(elf)


def test_exec_needs_no_relocation(elf_bytes):
    assert not needs_relocation(ElfFile(elf_bytes))


def test_relocations_parse(elf_bytes):
    prx, _, truth = synthetic_prx.build_prx()
    rels = parse_sce_relocations(ElfFile(prx))
    assert len(rels) == truth["relocation_count"]
    assert {r.type_name for r in rels} >= {"ADDR32", "ADDR16_HA", "ADDR16_LO"}


def test_applying_relocations_reproduces_the_linked_image():
    """The strongest assertion available: byte-exact reconstruction.

    The PRX is the linked image with every address field blanked and described by
    a relocation. Applying them must give back exactly what was there, so any
    relocation type encoded wrongly shows up as a byte mismatch rather than as a
    subtly wrong pointer nobody notices until an analysis is silently garbage.
    """
    prx, linked, truth = synthetic_prx.build_prx(with_symbols=False)
    elf = ElfFile(prx)
    result = apply_relocations(elf)

    assert result.applied == truth["relocation_count"]
    assert result.skipped == 0 and result.failed == 0
    assert not result.unsupported

    # Compare only the loaded segments; the PRX has extra trailing sections.
    for region in elf.address_space.regions:
        lo, hi = region.offset, region.offset + region.filesz
        assert result.data[lo:hi] == linked[lo:hi], (
            f"segment {region.name} differs after relocation"
        )


def test_ha_lo_pair_reconstructs_the_address():
    """`@ha` is the relocation everyone gets wrong; check it explicitly."""
    from cellscope.analysis import ppc

    prx, linked, _ = synthetic_prx.build_prx(with_symbols=False)
    relocated, result = relocate_file(ElfFile(prx))
    space = relocated.address_space

    checked = 0
    for region in space.executable_regions:
        data = space.read(region.vaddr, region.filesz)
        insns = ppc.decode_stream(data, region.vaddr)
        for a, b in zip(insns, insns[1:]):
            if a.mnemonic == "lis" and b.mnemonic == "addi" and a.rt == b.rt == b.ra:
                value = ((a.imm << 16) + b.imm) & 0xFFFFFFFF
                if value:
                    assert space.is_mapped(value), (
                        f"lis/addi at 0x{a.addr:08X} rebuilt 0x{value:08X}, unmapped"
                    )
                    checked += 1
    assert checked > 10, f"only {checked} address pairs checked; test is too weak"


def test_unrelocated_prx_analysis_is_broken_and_relocated_is_not():
    """The whole point, in one test."""
    prx, _, truth = synthetic_prx.build_prx(with_symbols=False)

    broken = analyze(prx, Options(relocate=False,
                                  harvest_nids=False))
    fixed = analyze(prx, Options(relocate=True,
                                 harvest_nids=False))

    assert len(fixed.opd) == truth["opd_count"]
    assert len(broken.opd) < len(fixed.opd)
    assert fixed.toc_base == truth["toc_base"]
    assert fixed.libraries and any(s.code_addr for s in fixed.libraries.symbols)


def test_pipeline_relocates_automatically():
    prx, _, truth = synthetic_prx.build_prx()
    pm = analyze(prx, Options())
    assert pm.relocations is not None
    assert pm.relocations.applied == truth["relocation_count"]
    assert pm.original_elf is not None
    assert "applied" in pm.report()
