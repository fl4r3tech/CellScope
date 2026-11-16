import pytest

from cellscope.elf.elffile import ElfFile, find_embedded_spu_elfs
from cellscope.errors import EncryptedFileError, NotAnElfError, ReadError
from cellscope.io.reader import BinaryReader


def test_reader_bounds():
    r = BinaryReader(b"\x00\x01\x02\x03")
    assert r.u32() == 0x00010203
    with pytest.raises(ReadError) as exc:
        r.u32()
    assert "out-of-bounds" in str(exc.value)


def test_reader_cstring():
    r = BinaryReader(b"hello\x00world\x00")
    assert r.cstring() == "hello"
    assert r.cstring() == "world"
    assert r.try_cstring_at(100) is None


def test_parses_synthetic_elf(elf_bytes):
    elf = ElfFile(elf_bytes)
    assert elf.is64 and elf.big_endian
    assert elf.classify() == "exec"
    assert elf.is_ppu
    assert len(elf.program_headers) == 4
    assert elf.sections == []  # deliberately built with no section table


def test_address_space_maps_and_reads(elf_bytes):
    elf = ElfFile(elf_bytes)
    space = elf.address_space
    assert space.is_executable(0x00010000)
    assert not space.is_executable(0x00020000)
    assert space.is_mapped(0x00030000)
    assert not space.is_mapped(0xDEAD0000)
    assert space.u32(0x00010000) >> 26 in range(64)


def test_encrypted_file_is_reported_clearly():
    fake_self = b"SCE\x00" + b"\x00" * 8 + b"\x00\x01" + b"\x00" * 64
    with pytest.raises(EncryptedFileError) as exc:
        ElfFile(fake_self)
    assert "decrypt" in str(exc.value).lower()


def test_non_elf_rejected():
    with pytest.raises(NotAnElfError):
        ElfFile(b"not an elf at all, really")


def test_embedded_spu_detection():
    # A tiny well-formed SPU ELF32 BE header with one program header.
    import struct

    spu = bytearray(0x34 + 32 + 0x400)
    spu[0:4] = b"\x7fELF"
    spu[4] = 1  # ELFCLASS32
    spu[5] = 2  # big endian
    spu[6] = 1
    struct.pack_into(">H", spu, 16, 2)
    struct.pack_into(">H", spu, 18, 23)  # EM_SPU
    struct.pack_into(">I", spu, 28, 0x34)  # e_phoff
    struct.pack_into(">H", spu, 42, 32)  # e_phentsize
    struct.pack_into(">H", spu, 44, 1)  # e_phnum
    struct.pack_into(">I", spu, 0x34 + 4, 0x54)  # p_offset
    struct.pack_into(">I", spu, 0x34 + 16, 0x400)  # p_filesz

    blob = b"\x00" * 0x200 + bytes(spu) + b"\x00" * 0x100
    found = find_embedded_spu_elfs(blob, min_size=0x100)
    assert len(found) == 1
    assert found[0][0] == 0x200
