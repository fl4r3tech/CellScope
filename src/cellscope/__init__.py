"""cellscope: PS3 PPU/SPU binary analysis toolkit.

A rewrite of the PS3 Ghidra script family with the dependency inverted: all the
analysis lives in plain, testable Python that never imports Ghidra, and a thin
adapter pushes the results *into* Ghidra. When Ghidra's API changes, the adapter
changes; the analysis does not.

Quick start::

    from cellscope import analyze
    pm = analyze("EBOOT.elf")
    print(pm.report())

    # signatures for your SPRX
    from cellscope.analysis.sigs import make_signature, emit_c_header
    sig = make_signature(pm.elf.address_space, 0x1234, "MyFunction")
    print(sig.to_c())
"""

from .errors import (
    EncryptedFileError,
    NotAnElfError,
    CellScopeError,
    ReadError,
    SignatureError,
    StructureError,
    UnsupportedElfError,
)
from .elf.elffile import ElfFile
from .pipeline import Options, ProgramMap, analyze

__version__ = "0.5.1"

__all__ = [
    "analyze",
    "Options",
    "ProgramMap",
    "ElfFile",
    "CellScopeError",
    "ReadError",
    "NotAnElfError",
    "EncryptedFileError",
    "UnsupportedElfError",
    "StructureError",
    "SignatureError",
    "__version__",
]
