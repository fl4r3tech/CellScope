"""PS3 syscall identification.

A PPU program enters the kernel with the ``sc`` instruction (0x44000002), after
loading the syscall number into ``r11``. In real code the load is rarely right
before the ``sc``: compilers set ``r11`` several instructions earlier, with the
argument setup in between, and the ``sc`` is often followed by error handling
or a branch rather than ``blr``. Measured on a retail game and on PSL1GHT and
Rust builds, none of the ``sc`` sites had the textbook ``li r11, N`` / ``sc`` /
``blr`` shape.

So syscalls are found during code analysis: every ``sc`` inside an analyzed
function is a site, and its number is the value the analyzer's register
tracking holds in ``r11`` at that instruction. When ``r11`` is not a known
constant there (it was set on another path into a merge point, or loaded from
memory), the site is still reported, with no number, rather than guessed.

The name table is then only used to put a label on a number already recovered.
"""

from __future__ import annotations

import bisect
import dataclasses
import json
import os
import re
from typing import Dict, Iterable, List, Optional


SC_INSN = 0x44000002
BLR_INSN = 0x4E800020
TRAP_INSN = 0x7FE00008  # tw 31, 0, 0: never falls through
EXTSW_MASKED = 0x7C0007B4  # extsw rA, rS: opcode 31, extended opcode 986

# RPCS3's syscall table (rpcs3/Emu/Cell/lv2/lv2.cpp) has 1024 entries, so a
# value in r11 outside 0..1023 is not a syscall number.
MAX_SYSCALL = 1023

# A function is named after its syscall only when it is a small wrapper: a
# leaf (it calls nothing) of at most this many instructions with exactly one
# resolved ``sc``. Larger functions that make a syscall keep their own name.
WRAPPER_MAX_INSNS = 24

# A small table of the syscalls that matter most for homebrew/plugin work, not
# a complete one: only numbers both references below agree on are listed, and
# any other number is shown as syscall_<N>. Extend it by dropping a JSON file of
# {"number": "name"} into the data dir or by pointing CELLSCOPE_SYSCALL_PATH at
# one.
#
# Every entry is checked against two independent references: the names are
# psdevwiki's (https://www.psdevwiki.com/ps3/LV2_Functions_and_Syscalls), and
# each number is one RPCS3's syscall table (rpcs3/Emu/Cell/lv2/lv2.cpp) gives
# the same call. A number the two disagree on is left out rather than guessed.
# tools/check_syscalls.py repeats the RPCS3 check against any copy of lv2.cpp.
# Last checked Dec 14, 2026 (RPCS3 33afa21), when the 55 numbers the test
# programs (a retail game, PSL1GHT and Rust builds) make that were missing here
# were added. 880 to 884 (DECI3, debug units) are not implemented by RPCS3 but
# named the same in both. Tables before v0.6.1 had 13
# numbers wrong (90 was named sys_timer_usleep, which is 141; 90 is
# sys_semaphore_create).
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
    48: "sys_ppu_thread_get_priority",
    49: "sys_ppu_thread_get_stack_information",
    52: "sys_ppu_thread_create",
    56: "sys_ppu_thread_rename",
    90: "sys_semaphore_create",
    91: "sys_semaphore_destroy",
    92: "sys_semaphore_wait",
    93: "sys_semaphore_trywait",
    94: "sys_semaphore_post",
    100: "sys_mutex_create",
    101: "sys_mutex_destroy",
    102: "sys_mutex_lock",
    103: "sys_mutex_trylock",
    104: "sys_mutex_unlock",
    114: "sys_semaphore_get_value",
    128: "sys_event_queue_create",
    129: "sys_event_queue_destroy",
    130: "sys_event_queue_receive",
    133: "sys_event_queue_drain",
    134: "sys_event_port_create",
    135: "sys_event_port_destroy",
    136: "sys_event_port_connect_local",
    137: "sys_event_port_disconnect",
    138: "sys_event_port_send",
    141: "sys_timer_usleep",
    142: "sys_timer_sleep",
    144: "sys_time_get_timezone",
    145: "sys_time_get_current_time",
    146: "sys_time_set_current_time",
    147: "sys_time_get_timebase_frequency",
    169: "sys_spu_initialize",
    170: "sys_spu_thread_group_create",
    171: "sys_spu_thread_group_destroy",
    172: "sys_spu_thread_initialize",
    173: "sys_spu_thread_group_start",
    177: "sys_spu_thread_group_terminate",
    178: "sys_spu_thread_group_join",
    181: "sys_spu_thread_write_ls",
    182: "sys_spu_thread_read_ls",
    184: "sys_spu_thread_write_snr",
    187: "sys_spu_thread_set_spu_cfg",
    190: "sys_spu_thread_write_spu_mb",
    191: "sys_spu_thread_connect_event",
    192: "sys_spu_thread_disconnect_event",
    193: "sys_spu_thread_bind_queue",
    330: "sys_mmapper_allocate_address",
    331: "sys_mmapper_free_address",
    332: "sys_mmapper_allocate_shared_memory",
    337: "sys_mmapper_search_and_map",
    341: "_sys_memory_container_create",
    348: "sys_memory_allocate",
    349: "sys_memory_free",
    351: "sys_memory_get_page_attribute",
    352: "sys_memory_get_user_memory_size",
    402: "sys_tty_read",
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
    700: "sys_net_bnet_accept",
    701: "sys_net_bnet_bind",
    702: "sys_net_bnet_connect",
    706: "sys_net_bnet_listen",
    707: "sys_net_bnet_recvfrom",
    710: "sys_net_bnet_sendto",
    712: "sys_net_bnet_shutdown",
    713: "sys_net_bnet_socket",
    714: "sys_net_bnet_close",
    801: "sys_fs_open",
    802: "sys_fs_read",
    803: "sys_fs_write",
    804: "sys_fs_close",
    805: "sys_fs_opendir",
    806: "sys_fs_readdir",
    807: "sys_fs_closedir",
    808: "sys_fs_stat",
    809: "sys_fs_fstat",
    810: "sys_fs_link",
    811: "sys_fs_mkdir",
    812: "sys_fs_rename",
    813: "sys_fs_rmdir",
    814: "sys_fs_unlink",
    815: "sys_fs_utime",
    817: "sys_fs_fcntl",
    818: "sys_fs_lseek",
    820: "sys_fs_fsync",
    831: "sys_fs_truncate",
    832: "sys_fs_ftruncate",
    834: "sys_fs_chmod",
    871: "sys_ss_access_control_engine",
    872: "sys_ss_get_open_psid",
    880: "sys_deci3_open",
    881: "sys_deci3_create_event_path",
    883: "sys_deci3_send",
    884: "sys_deci3_receive",
}

# Where RPCS3's name for the same call differs only in spelling. RPCS3 has a
# leading underscore that psdevwiki does not have on 11 of them, has none at 341
# where psdevwiki has one, and has a version number at 3.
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


def same_call(name: str, rpcs3: str) -> bool:
    """Whether RPCS3's name is *name*, or differs by one of three spellings.

    RPCS3's may have one leading underscore more (``_sys_prx_load_module``), one
    less (``sys_memory_container_create``), or a version number at the end that
    *name* lacks (``sys_process_exit3``). Only one of them at a time, so a wrong
    number or a second underscore in *name* is a different name.
    """
    if name == rpcs3 or (name.lstrip("_") == rpcs3.lstrip("_")
                         and {name[:2].count("_"), rpcs3[:2].count("_")} == {0, 1}):
        return True
    return not name[-1:].isdigit() and re.sub(r"\d+$", "", rpcs3) == name


@dataclasses.dataclass
class SyscallStub:
    """One ``sc`` instruction in the analyzed code."""

    addr: int  # address of the ``sc`` instruction
    number: Optional[int]  # r11 at the ``sc``, or None when it is not a known constant
    name: str = ""
    function: Optional[int] = None  # start of the function holding the ``sc``

    @property
    def display_name(self) -> str:
        if self.name:
            return self.name
        if self.number is None:
            return "syscall_unknown"
        return f"syscall_{self.number}"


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


# How far back from an ``sc`` outside every analyzed function to look for the
# ``li r11, N`` that sets its number (measured: up to 12 instructions earlier).
OUTSIDE_LOOKBACK = 16

_LI_R11_MASK = 0xFFFF0000
_LI_R11 = 0x39600000  # addi r11, r0, N (li r11, N)


def _number_before(space, sc_addr: int) -> Optional[int]:
    """``N`` from an ``li r11, N`` in the straight-line code before *sc_addr*.

    Used only for an ``sc`` that no analyzed function holds, where there is no
    register tracking. The walk back stops (with no answer) at anything that
    ends straight-line code (a branch or a return) and at any other write of
    ``r11``, so a value set on another path is never taken.
    """
    from ..analysis import ppc

    for k in range(1, OUTSIDE_LOOKBACK + 1):
        word = space.try_u32(sc_addr - 4 * k)
        if word is None:
            return None
        if (word & _LI_R11_MASK) == _LI_R11:
            num = word & 0xFFFF
            return num if num <= MAX_SYSCALL else None
        ins = ppc.decode(word, sc_addr - 4 * k)
        if ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND, ppc.CAT_BRANCH_REG,
                            ppc.CAT_SYSCALL) or ins.is_return:
            return None
        if _writes_r11(ins):
            return None
    return None


def _writes_r11(ins) -> bool:
    """Whether a decoded instruction can change ``r11``."""
    from ..analysis import ppc

    return 11 in ppc.flow_writes(ins).gpr


def _number_on_every_path(space, lo: int, hi: int, sc_addr: int) -> Optional[int]:
    """``N`` when every path inside ``[lo, hi)`` into *sc_addr* loads ``li r11, N``.

    The code walk clears ``r11`` where paths merge, so an ``sc`` after a merge
    point gets no number from it. This walks backwards instead, over every way
    into each instruction (the one before it, when that falls through, and
    every branch in the function that targets it). A path that reaches the
    function's start, a call (conditional ones too), another ``sc`` or any other write of ``r11``
    before an ``li r11`` gives no answer, and so do two different numbers.
    """
    from ..analysis import ppc

    if hi - lo > 0x20000:
        return None
    insns = {}
    preds: Dict[int, List[int]] = {}
    for x in range(lo, hi, 4):
        ins = insns[x] = ppc.decode_at(space.try_u32, x, lo, hi)
        if ins is None:
            return None
        if (ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND) and not ins.link
                and ins.target is not None and lo <= ins.target < hi):
            preds.setdefault(ins.target, []).append(x)

    def falls_through(ins) -> bool:
        if ins.category == ppc.CAT_BRANCH and not ins.link:
            return False
        if ins.category == ppc.CAT_BRANCH_REG and not ins.link and ins.branches_always:
            return False
        return True

    found = set()
    seen = set()
    stack = []

    def ways_in(x: int) -> bool:
        if x == lo:
            return False  # the function's own start: the caller set r11
        if x - 4 >= lo and falls_through(insns[x - 4]):
            stack.append(x - 4)
        stack.extend(preds.get(x, ()))
        return True

    if not ways_in(sc_addr):
        return None
    while stack:
        x = stack.pop()
        if x in seen:
            continue
        seen.add(x)
        word = space.u32(x)
        ins = insns[x]
        if (word & _LI_R11_MASK) == _LI_R11:
            found.add(word & 0xFFFF)
            if len(found) > 1:
                return None
            continue
        if (_writes_r11(ins) or ins.category == ppc.CAT_SYSCALL
                or (ins.link and ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND,
                                                  ppc.CAT_BRANCH_REG))):
            return None
        if not ways_in(x):
            return None
    if len(found) != 1:
        return None
    num = found.pop()
    return num if num <= MAX_SYSCALL else None


def _reached_from_later(space, lo: int, hi: int, sc_addr: int) -> bool:
    """Whether a branch after *sc_addr* in ``[lo, hi)`` goes back to it or before it."""
    from ..analysis import ppc

    for x in range(sc_addr, hi, 4):
        ins = ppc.decode_at(space.try_u32, x, lo, hi)
        if ins is None:
            return True
        if (ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND) and not ins.link
                and ins.target is not None and lo <= ins.target <= sc_addr):
            return True
    return False


def _follow(analyzer, fn, entries) -> Optional[set]:
    """Every instruction address in *fn* that some path from *entries* gets to.

    The code walk reads a function from top to bottom, so it also decodes data
    that a branch jumps over. This follows the branches and the recovered switch
    cases instead. None means it cannot be told: a computed jump whose targets
    are not known could go anywhere in the function.
    """
    from ..analysis import ppc

    cases = {sw.addr: sw.targets for sw in fn.switches}
    stack = list(entries)
    reached = set()
    while stack:
        x = stack.pop()
        if x in reached or not fn.start <= x < fn.end:
            continue
        ins = ppc.decode_at(analyzer.space.try_u32, x, fn.start, fn.end)
        if ins is None:
            return None
        reached.add(x)
        if not ins.link:
            if ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND) and ins.target is not None:
                stack.append(ins.target)
            elif ins.category == ppc.CAT_BRANCH_REG and ins.mnemonic in ("bctr", "bcctr"):
                if x not in cases:
                    return None
                stack.extend(cases[x])
            if (ins.category == ppc.CAT_BRANCH or ins.raw == TRAP_INSN
                    or (ins.category == ppc.CAT_BRANCH_REG and ins.branches_always)):
                continue
        stack.append(x + 4)
    return reached


def _reached_code(analyzer, starts) -> Dict[int, Optional[set]]:
    """What :func:`_follow` finds in each function of *starts*.

    A function is entered where a jump or call of another function lands in it,
    and that jump has to run itself, so the functions it comes from are followed
    too, until nothing new is reached. One that a descriptor, a symbol or the
    sweep found is entered at its start whoever calls it. A data reference
    never counts: reading a word does not make it code.
    """
    from ..analysis.xrefs import CONTROL_FLOW

    functions = analyzer.functions
    ways_in = {}  # function start -> jumps into it from other functions
    todo = [s for s in starts if functions[s].end > functions[s].start]
    while todo:
        start = todo.pop()
        if start in ways_in:
            continue
        fn = functions[start]
        ways_in[start] = [ref for x in range(fn.start, fn.end, 4)
                          for ref in analyzer.refs_to.get(x, ())
                          if ref.kind in CONTROL_FLOW and ref.func != start]
        todo.extend(ref.func for ref in ways_in[start] if ref.func in functions)

    entries = {}
    for start, refs in ways_in.items():
        only_called = (functions[start].source.startswith("call from")
                       and any(ref.to == start for ref in refs))
        entries[start] = set() if only_called else {start}
    reached = {start: _follow(analyzer, functions[start], entries[start]) for start in ways_in}
    changed = True
    while changed:
        changed = False
        for start, refs in ways_in.items():
            for ref in refs:
                # A jump from a function that is not listed, or that cannot be
                # followed, may run.
                source = reached.get(ref.func)
                if ref.to not in entries[start] and (source is None or ref.frm in source):
                    entries[start].add(ref.to)
                    reached[start] = _follow(analyzer, functions[start], entries[start])
                    changed = True
    return reached


def _is_trampoline(space, sc_addr: int) -> bool:
    """A shared syscall entry whose callers load ``r11``: right after a return,
    ``sc``, a sign extend of the result (``extsw``), then a return or a branch
    (``sc; extsw r0,r3; b <shared tail>`` in a retail game)."""
    after = space.try_u32(sc_addr + 4)
    then = space.try_u32(sc_addr + 8)
    return (space.try_u32(sc_addr - 4) == BLR_INSN
            and after is not None and (after & 0xFC0007FE) == EXTSW_MASKED
            and then is not None and (then == BLR_INSN or (then & 0xFC000003) == 0x48000000))


def find_syscalls(analyzer, table: Optional[SyscallTable] = None) -> List[SyscallStub]:
    """Every ``sc`` in the code, with the number in ``r11`` there.

    Sites inside analyzed functions take ``r11`` from the analyzer's register
    tracking, or, where paths merge before the ``sc``, from
    :func:`_number_on_every_path`. An ``sc`` that no analyzed function holds is
    reported (with no function) only when an ``li r11, N`` sits in the
    straight-line code just before it, or when it is a shared ``sc`` /
    ``extsw`` / ``blr`` entry right after a return (reported with no number);
    otherwise it may be data that happens to equal ``sc``.

    ``Function.syscall_sites`` and ``Function.syscall`` are brought in line with
    the result, so a function never reports a number its site does not have.
    """
    # `is not None`: SyscallTable defines __len__, so an empty one is falsy.
    table = table if table is not None else SyscallTable.load_default()
    out: List[SyscallStub] = []
    seen = set()
    with_sites = [a for a in sorted(analyzer.functions) if analyzer.functions[a].syscall_sites]
    reached_in = _reached_code(analyzer, with_sites)
    for start in with_sites:
        fn = analyzer.functions[start]
        reached = reached_in.get(start)
        if reached is not None:
            # A word no path gets to is data between the instructions.
            fn.syscall_sites = {a: n for a, n in fn.syscall_sites.items() if a in reached}
        for addr, number in sorted(fn.syscall_sites.items()):
            if number is not None and not 0 <= number <= MAX_SYSCALL:
                number = None
            if (number is not None and fn.end > fn.start
                    and _reached_from_later(analyzer.space, fn.start, fn.end, addr)):
                # The walk recorded r11 the first time it reached the sc. A
                # branch from later code back to it (or to a point before it)
                # is a way in that walk never saw, so the number has to hold
                # on every path or the site stays unknown.
                if _number_on_every_path(analyzer.space, fn.start, fn.end, addr) != number:
                    number = None
            elif number is None and fn.end > fn.start:
                number = _number_on_every_path(analyzer.space, fn.start, fn.end, addr)
            fn.syscall_sites[addr] = number
            if addr in seen:
                continue  # listed already, for another function that holds it
            seen.add(addr)
            name = table.name_for(number) if number is not None else ""
            out.append(SyscallStub(addr, number, name, start))
        # The walk's first guess may be gone by now: report what the sites say.
        fn.syscall = next((n for _, n in sorted(fn.syscall_sites.items()) if n is not None), None)

    bodies = sorted((f.start, f.end) for f in analyzer.functions.values() if f.end > f.start)
    out.extend(_scan_outside(analyzer.space, table, bodies, seen))
    out.sort(key=lambda s: s.addr)
    return out


def _scan_outside(space, table: SyscallTable, bodies, seen) -> List[SyscallStub]:
    """``sc`` words outside every ``(start, end)`` in *bodies*, by straight-line code."""
    out: List[SyscallStub] = []
    starts = [b[0] for b in bodies]
    sc_bytes = SC_INSN.to_bytes(4, "big")
    for region in space.executable_regions:
        data = space.try_read(region.vaddr, region.filesz)
        if not data:
            continue
        pos = data.find(sc_bytes)
        while pos >= 0:
            addr = region.vaddr + pos
            pos = data.find(sc_bytes, pos + 4)
            if (addr % 4) or addr in seen:
                continue
            i = bisect.bisect_right(starts, addr) - 1
            if i >= 0 and bodies[i][0] <= addr < bodies[i][1]:
                continue  # inside a function: its walk decides
            number = _number_before(space, addr)
            if number is None and not _is_trampoline(space, addr):
                continue
            seen.add(addr)
            name = table.name_for(number) if number is not None else ""
            out.append(SyscallStub(addr, number, name, None))
    return out


def find_syscalls_in_space(space, table: Optional[SyscallTable] = None) -> List[SyscallStub]:
    """Syscall sites without code analysis (``analyze_code=False``).

    Only the straight-line rule applies: an ``sc`` with ``li r11, N`` in the
    code just before it, or a shared ``sc`` / ``extsw`` entry after a return.
    Sites have no function. :func:`find_syscalls` finds more when the code has
    been analyzed.
    """
    table = table if table is not None else SyscallTable.load_default()
    out = _scan_outside(space, table, [], set())
    out.sort(key=lambda s: s.addr)
    return out


def find_syscall_stubs(space, table: Optional[SyscallTable] = None) -> List[SyscallStub]:
    """Removed in 0.6.2, kept so old callers still run. Use :func:`find_syscalls`.

    The old scan only took ``li r11, N; sc; blr`` written back to back and set
    ``addr`` to the ``li``. This now returns :func:`find_syscalls_in_space`,
    where ``addr`` is the ``sc`` itself and ``number`` can be None.
    """
    import warnings

    warnings.warn(
        "find_syscall_stubs is deprecated: use find_syscalls (with an analyzer) or "
        "find_syscalls_in_space. SyscallStub.addr is now the sc instruction, not the "
        "li before it, and number is None when r11 is not a known constant.",
        DeprecationWarning, stacklevel=2,
    )
    return find_syscalls_in_space(space, table)


# What a syscall wrapper may do besides the ``sc``. Anything not listed is work
# of its own, and the function keeps its own name.
#
# Before the call, with no way around it:
#   * put a constant in a register (``li`` / ``lis``)
#   * move a register, or sign or zero extend one to its type
#   * set up the stack frame, load from it, and save registers on it
# After the call, on every path:
#   * return, with ``r3`` still holding what the kernel returned. Widening it
#     from 32 to 64 bits is allowed, any other write of it is not
#   * compare, branch forward, and store through the stack (r1). A thread-local
#     store cannot be identified as errno from its base register alone
#   * put back the link register and the stack frame
#
# Adding to, scaling, shifting or masking a value is refused on both sides: a
# sleep in milliseconds is not sys_timer_usleep.
_WIDENS_ARGUMENT = ("extsw", "extsh", "extsb")


def _wrapper_step(ins, called: bool) -> bool:
    """Whether a wrapper may hold *ins* before (or, *called*, after) its ``sc``."""
    from ..analysis import ppc

    m, cat = ins.mnemonic, ins.category
    if cat in (ppc.CAT_NOP, ppc.CAT_COMPARE) or m == "mtlr":
        return True
    if cat == ppc.CAT_STORE:
        return ins.ra == 1
    if m == "addi" and ins.rt == ins.ra == 1:
        return True  # opens or closes the stack frame
    # A replacement SP makes later r1-relative accesses arbitrary.
    if 1 in ppc.writes(ins).gpr:
        return False
    zero_extends = m == "rldicl" and ins.sh == 0 and ins.mb == 32
    if called and ins.rt == 3:
        return ins.ra == 3 and (m == "extsw" or zero_extends)
    if cat == ppc.CAT_LOAD:
        return ins.ra == 1
    return m in ("li", "lis", "mr", "mflr") or m in _WIDENS_ARGUMENT or zero_extends


def _only_makes_the_call(space, lo: int, hi: int, sc: int) -> bool:
    """Whether every path through ``[lo, hi)`` makes the call at *sc* and returns its result."""
    from ..analysis import ppc

    x, before = lo, set()
    while x != sc:
        word = space.try_u32(x) if lo <= x < hi and x not in before else None
        if word is None:
            return False
        before.add(x)
        ins = ppc.decode(word, x)
        if ins.category == ppc.CAT_BRANCH and not ins.link:
            x = ins.target
        elif _wrapper_step(ins, called=False):
            x += 4
        else:
            return False  # a conditional branch too: it may skip the call

    stack, after = [sc + 4], set()
    while stack:
        x = stack.pop()
        if x in after:
            continue
        word = space.try_u32(x) if lo <= x < hi else None
        if word is None or x in before or x == sc:
            return False  # leaves the function, or goes back to call again
        after.add(x)
        ins = ppc.decode(word, x)
        if ins.link:
            return False
        if ins.category in (ppc.CAT_BRANCH, ppc.CAT_BRANCH_COND):
            if ins.target is None or ins.target <= x:
                return False
            stack.append(ins.target)
            if ins.category == ppc.CAT_BRANCH:
                continue
        elif ins.category == ppc.CAT_BRANCH_REG:
            if (ins.raw >> 1) & 0x3FF != 16:
                return False  # bctr: goes somewhere else. bclr returns
            if ins.branches_always:
                continue
        elif not _wrapper_step(ins, called=True):
            return False
        stack.append(x + 4)
    return True


def annotate_functions(stubs: Iterable[SyscallStub], analyzer) -> int:
    """Name each unnamed syscall wrapper after its syscall. Returns the count.

    A wrapper is a leaf function of at most :data:`WRAPPER_MAX_INSNS`
    instructions whose only ``sc`` has a known number, that makes the call on
    every path and returns its result, and that does no other work (see
    :func:`_wrapper_step` for what is allowed). The name says which call the
    function makes. It does not say the function passes every argument
    through: one may be a constant. A function that does more than that keeps
    its own (or no) name: the syscall is noted at the ``sc`` instead.
    """
    by_fn: Dict[int, List[SyscallStub]] = {}
    for stub in stubs:
        if stub.function is not None:
            by_fn.setdefault(stub.function, []).append(stub)
    n = 0
    for start, sites in by_fn.items():
        fn = analyzer.functions.get(start)
        if fn is None or fn.name or len(sites) != 1:
            continue
        site = sites[0]
        if site.number is None or fn.calls or fn.insn_count > WRAPPER_MAX_INSNS:
            continue
        if not _only_makes_the_call(analyzer.space, fn.start, fn.end, site.addr):
            continue
        fn.name = site.display_name
        fn.syscall = site.number
        n += 1
    return n
