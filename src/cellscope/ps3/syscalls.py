"""PS3 syscall identification.

The old toolkit resolved syscalls from a library table. This module does that
*and* finds them structurally, because the structural method cannot go stale.

A PS3 PPU syscall stub is three instructions::

    li  r11, <number>     # 0x39 0x60 nn nn
    sc                    # 0x44 0x00 0x00 0x02
    blr                   # 0x4E 0x80 0x00 0x20

That is a 12-byte pattern with a 16-bit hole in it. Scanning executable memory
for it enumerates every syscall the module can make, with its number, in one
pass: no table, no NID database, no version dependency. The name table is then
only used to put a label on a number you already recovered.
"""

from __future__ import annotations

import dataclasses
import json
import os
from typing import Dict, Iterable, List, Optional

from ..elf.elffile import AddressSpace

SC_INSN = 0x44000002
BLR_INSN = 0x4E800020
LI_R11_MASK = 0xFFFF0000
LI_R11_OP = 0x39600000  # li r11, imm

# A small seed table of the syscalls that matter most for homebrew/plugin work.
# Extend by dropping a JSON file of {"number": "name"} into the data dir or by
# pointing CELLSCOPE_SYSCALL_PATH at one. The shipped table is deliberately small
# rather than pretending to be authoritative.
#
# Every entry is checked against two independent references: the names are
# psdevwiki's (https://www.psdevwiki.com/ps3/LV2_Functions_and_Syscalls), and
# each number is one RPCS3's syscall table (rpcs3/Emu/Cell/lv2/lv2.cpp) gives
# the same call. A number the two disagree on is left out rather than guessed.
# tools/check_syscalls.py repeats the RPCS3 check against any copy of lv2.cpp.
# Last checked Dec 12, 2026 (RPCS3 33afa21). Tables before v1.0 had 13 numbers
# wrong (90 was named sys_timer_usleep, which is 141; 90 is sys_semaphore_create).
SEED_SYSCALLS: Dict[int, str] = {
    1: "sys_process_getpid",
    2: "sys_process_wait_for_child",
    3: "sys_process_exit",
    18: "sys_process_getppid",
    19: "sys_process_kill",
    25: "sys_process_get_sdk_version",
    41: "sys_ppu_thread_exit",
    43: "sys_ppu_thread_yield",
    44: "sys_ppu_thread_join",
    46: "sys_ppu_thread_get_join_state",
    47: "sys_ppu_thread_set_priority",
    49: "sys_ppu_thread_get_stack_information",
    52: "sys_ppu_thread_create",
    56: "sys_ppu_thread_rename",
    90: "sys_semaphore_create",
    141: "sys_timer_usleep",
    142: "sys_timer_sleep",
    145: "sys_time_get_current_time",
    147: "sys_time_get_timebase_frequency",
    182: "sys_spu_thread_read_ls",
    193: "sys_spu_thread_bind_queue",
    330: "sys_mmapper_allocate_address",
    332: "sys_mmapper_allocate_shared_memory",
    337: "sys_mmapper_search_and_map",
    341: "_sys_memory_container_create",
    348: "sys_memory_allocate",
    349: "sys_memory_free",
    352: "sys_memory_get_user_memory_size",
    403: "sys_tty_write",
    480: "sys_prx_load_module",
    481: "sys_prx_start_module",
    482: "sys_prx_stop_module",
    483: "sys_prx_unload_module",
    484: "sys_prx_register_module",
    486: "sys_prx_register_library",
    494: "sys_prx_get_module_list",
    495: "sys_prx_get_module_info",
    496: "sys_prx_get_module_id_by_name",
    801: "sys_fs_open",
    802: "sys_fs_read",
    803: "sys_fs_write",
    804: "sys_fs_close",
    805: "sys_fs_opendir",
    806: "sys_fs_readdir",
    807: "sys_fs_closedir",
    808: "sys_fs_stat",
    809: "sys_fs_fstat",
    811: "sys_fs_mkdir",
    812: "sys_fs_rename",
    813: "sys_fs_rmdir",
    814: "sys_fs_unlink",
    817: "sys_fs_fcntl",
    818: "sys_fs_lseek",
    831: "sys_fs_truncate",
    834: "sys_fs_chmod",
    871: "sys_ss_access_control_engine",
    872: "sys_ss_get_open_psid",
}

# Where RPCS3's name for the same call differs only in spelling: RPCS3 names
# the raw kernel entry (leading underscore, version suffix), psdevwiki the call.
RPCS3_SPELLINGS: Dict[int, str] = {
    3: "sys_process_exit3",
    41: "_sys_ppu_thread_exit",
    52: "_sys_ppu_thread_create",
    341: "sys_memory_container_create",
    480: "_sys_prx_load_module",
    481: "_sys_prx_start_module",
    482: "_sys_prx_stop_module",
    483: "_sys_prx_unload_module",
    484: "_sys_prx_register_module",
    486: "_sys_prx_register_library",
    494: "_sys_prx_get_module_list",
    495: "_sys_prx_get_module_info",
    496: "_sys_prx_get_module_id_by_name",
}


@dataclasses.dataclass
class SyscallStub:
    addr: int  # address of the `li r11` instruction
    number: int
    name: str = ""

    @property
    def display_name(self) -> str:
        return self.name or f"syscall_{self.number}"


class SyscallTable:
    def __init__(self, mapping: Optional[Dict[int, str]] = None) -> None:
        self._map: Dict[int, str] = dict(SEED_SYSCALLS)
        if mapping:
            self._map.update(mapping)

    @classmethod
    def load_default(cls) -> "SyscallTable":
        table = cls()
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        paths = [os.path.join(here, "data", "syscalls.json")]
        env = os.environ.get("CELLSCOPE_SYSCALL_PATH")
        if env:
            paths.extend(env.split(os.pathsep))
        for p in paths:
            if os.path.isfile(p):
                try:
                    with open(p, "r", encoding="utf-8") as fh:
                        blob = json.load(fh)
                    table._map.update({int(k): v for k, v in blob.items()})
                except (OSError, ValueError):
                    continue
        return table

    def name_for(self, number: int) -> str:
        return self._map.get(number, "")

    def __len__(self) -> int:
        return len(self._map)


def find_syscall_stubs(
    space: AddressSpace, table: Optional[SyscallTable] = None
) -> List[SyscallStub]:
    """Scan executable memory for ``li r11, N; sc; blr`` stubs."""
    # `is not None`: SyscallTable defines __len__, so an empty one is falsy.
    table = table if table is not None else SyscallTable.load_default()
    out: List[SyscallStub] = []
    sc_bytes = SC_INSN.to_bytes(4, "big")
    for region in space.executable_regions:
        data = space.try_read(region.vaddr, region.filesz)
        if not data:
            continue
        pos = 0
        while True:
            hit = data.find(sc_bytes, pos)
            if hit < 0:
                break
            pos = hit + 4
            if hit % 4 or hit < 4 or hit + 8 > len(data):
                continue
            li = int.from_bytes(data[hit - 4 : hit], "big")
            after = int.from_bytes(data[hit + 4 : hit + 8], "big")
            if (li & LI_R11_MASK) != LI_R11_OP:
                continue
            if after != BLR_INSN:
                continue
            number = li & 0xFFFF
            addr = region.vaddr + hit - 4
            out.append(SyscallStub(addr, number, table.name_for(number)))
    out.sort(key=lambda s: s.addr)
    return out


def annotate_functions(stubs: Iterable[SyscallStub], analyzer) -> int:
    """Name any analyzed function whose body is a syscall stub. Returns count."""
    n = 0
    for stub in stubs:
        fn = analyzer.functions.get(stub.addr) or analyzer.function_containing(stub.addr)
        if fn is not None and not fn.name:
            fn.name = stub.display_name
            fn.syscall = stub.number
            n += 1
    return n
