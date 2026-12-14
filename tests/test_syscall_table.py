"""The built-in syscall names, and tools/check_syscalls.py that checks them.

The table is checked against RPCS3's by the tool (which needs a copy of
lv2.cpp, not shipped). These tests check the tool on a small stand-in and pin
the entries that were wrong before v0.6.1, so they cannot drift back.
"""

import importlib.util
import os

from cellscope.ps3.syscalls import RPCS3_SPELLINGS, SEED_SYSCALLS, SyscallTable

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tool():
    spec = importlib.util.spec_from_file_location(
        "check_syscalls", os.path.join(ROOT, "tools", "check_syscalls.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_entries_wrong_before_v0_6_1_stay_right():
    # psdevwiki and RPCS3 agree on each of these.
    assert SEED_SYSCALLS[90] == "sys_semaphore_create"  # was sys_timer_usleep
    assert SEED_SYSCALLS[141] == "sys_timer_usleep"  # was sys_timer_sleep
    assert SEED_SYSCALLS[142] == "sys_timer_sleep"
    assert SEED_SYSCALLS[25] == "sys_process_get_sdk_version"  # was sys_process_kill
    assert SEED_SYSCALLS[46] == "sys_ppu_thread_get_join_state"
    assert SEED_SYSCALLS[182] == "sys_spu_thread_read_ls"
    assert SEED_SYSCALLS[330] == "sys_mmapper_allocate_address"
    assert SEED_SYSCALLS[834] == "sys_fs_chmod" and SEED_SYSCALLS[817] == "sys_fs_fcntl"
    assert 0 not in SEED_SYSCALLS and 22 not in SEED_SYSCALLS  # not confirmed: left out
    assert set(RPCS3_SPELLINGS) <= set(SEED_SYSCALLS)


def test_numbers_psl1ght_programs_use_are_named():
    # Added in v0.6.2; psdevwiki and RPCS3 agree on each. Seen in the PSL1GHT
    # test programs: __librt_read_r (402), socket (713), __librt_fsync_r (820).
    assert SEED_SYSCALLS[402] == "sys_tty_read"
    assert SEED_SYSCALLS[713] == "sys_net_bnet_socket"
    assert SEED_SYSCALLS[700] == "sys_net_bnet_accept"
    assert SEED_SYSCALLS[820] == "sys_fs_fsync"
    assert SEED_SYSCALLS[331] == "sys_mmapper_free_address"
    # ... and the retail game (mutexes, event queues, SPU thread groups)
    assert SEED_SYSCALLS[104] == "sys_mutex_unlock"
    assert SEED_SYSCALLS[130] == "sys_event_queue_receive"
    assert SEED_SYSCALLS[190] == "sys_spu_thread_write_spu_mb"
    assert len(SEED_SYSCALLS) == 112


def test_an_unknown_number_is_named_by_number():
    assert SyscallTable().name_for(90) == "sys_semaphore_create"
    assert SyscallTable().name_for(9999) == ""  # shown by number (display_name)


def test_the_checker_reads_rpcs3s_table_and_finds_a_difference():
    tool = _tool()
    text = "\n".join([
        "\tnull_func,                                              //0   (0x000)",
        "\tBIND_SYSC(sys_process_getpid),                          //1   (0x001)",
        "\tNULL_FUNC(sys_process_get_number_of_object),            //12  (0x00C)",
        "\tBIND_SYSC(sys_semaphore_create),                        //90  (0x05A)",
        "\tBIND_SYSC(sys_timer_sleep),                             //141 (0x08D)",
    ])
    table = tool.rpcs3_table(text)
    assert table == {0: None, 1: "sys_process_getpid",
                     12: "sys_process_get_number_of_object",
                     90: "sys_semaphore_create", 141: "sys_timer_sleep"}
    bad = tool.differences(table)
    assert "  90: CellScope sys_semaphore_create, RPCS3 sys_semaphore_create" not in bad
    assert " 141: CellScope sys_timer_usleep, RPCS3 sys_timer_sleep" in bad
    assert "   3: CellScope sys_process_exit, RPCS3 nothing" in bad  # missing counts too
