"""The synthetic executable with one more export entry that exports only variables.

Real games and the PSL1GHT and Rust test programs carry no such entry, so this
file is how a variable-only export gets tested end to end: in CellScope's
pipeline, and in other tools that load an ELF (see docs/VERIFICATION_v0.6.2.md).

The extra entry is a 0x1C ``libent`` right after the existing one, with no
functions and two variables: ``module_info`` (special NID 0xD7F43016) and a
made-up ``cellscopeTestVariable``. The export range in ``sys_proc_prx_param``
is extended to cover it. Nothing else in the image moves.
"""

from __future__ import annotations

import struct
from typing import Dict, Tuple

import synthetic as syn
from cellscope.ps3.nid import nid_for_name

VAR_LIBRARY = "cellscopeTestVars"
VAR_NAMES = ["module_info", "cellscopeTestVariable"]
VAR_NIDS = [0xD7F43016, nid_for_name("cellscopeTestVariable")]  # module_info's NID is not a hash
ENTRY_VA = syn.LIBENT_VA + 0x1C
NIDS_VA = syn.NIDTAB_VA + 0x80
ADDRS_VA = syn.ADDRTAB_VA + 0x80
NAME_VA = syn.LIBNAME_VA + 0x20
VARS_VA = syn.DATA_VA + 0x1F00


def _offset(data: bytes, vaddr: int) -> int:
    phoff = struct.unpack_from(">Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from(">HH", data, 54)
    for i in range(phnum):
        base = phoff + i * phentsize
        if struct.unpack_from(">I", data, base)[0] != 1:
            continue
        off, va = struct.unpack_from(">QQ", data, base + 8)
        filesz = struct.unpack_from(">Q", data, base + 32)[0]
        if va <= vaddr < va + filesz:
            return off + vaddr - va
    raise ValueError(f"0x{vaddr:X} is not in the file")


def build() -> Tuple[bytes, Dict]:
    data, truth = syn.build()
    out = bytearray(data)

    def put(vaddr: int, blob: bytes) -> None:
        off = _offset(data, vaddr)
        assert not any(out[off:off + len(blob)]), f"0x{vaddr:X} is not free"
        out[off:off + len(blob)] = blob

    ent = bytearray(0x1C)
    ent[0x00] = 0x1C
    struct.pack_into(">HHHH", ent, 0x02, 1, 0x0001, 0, len(VAR_NAMES))
    struct.pack_into(">III", ent, 0x10, NAME_VA, NIDS_VA, ADDRS_VA)
    put(ENTRY_VA, bytes(ent))
    put(NIDS_VA, b"".join(struct.pack(">I", n) for n in VAR_NIDS))
    put(ADDRS_VA, b"".join(struct.pack(">I", VARS_VA + 8 * i) for i in range(len(VAR_NAMES))))
    put(NAME_VA, VAR_LIBRARY.encode() + b"\0")
    # sys_proc_prx_param: libent_end (5th word) now covers the extra entry
    end_off = _offset(data, syn.PROCPRX_VA + 0x14)
    assert struct.unpack_from(">I", out, end_off)[0] == syn.LIBENT_VA + 0x1C
    struct.pack_into(">I", out, end_off, ENTRY_VA + 0x1C)
    truth = dict(truth, var_exports=list(zip(VAR_NIDS, [VARS_VA + 8 * i for i in range(len(VAR_NAMES))])))
    return bytes(out), truth


if __name__ == "__main__":  # write the file for a side-by-side run
    import sys

    blob, _ = build()
    with open(sys.argv[1], "wb") as fh:
        fh.write(blob)
