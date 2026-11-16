"""Real-world NID vectors.

These are not synthetic. They are the imported NIDs of an actual retail PS3
``EBOOT.ELF``, paired with the names that reproduce them. They exist to pin the
hashing algorithm: the toolkit originally shipped a *big-endian* digest
truncation, which reproduced **zero** of these, and the error was invisible until
it met real data.

If any of these ever fails, the hash constants have been changed incorrectly.
Do not "fix" the test.
"""

from cellscope.ps3.nid import (
    HASH_VARIANTS,
    DEFAULT_VARIANT,
    discover_hash_variant,
    nid_for_name,
    resolve_by_wordlist,
)

# (library, name, nid): observed in a shipped PS3 executable.
REAL_VECTORS = [
    ("cellSysmodule", "cellSysmoduleLoadModule", 0x32267A31),
    ("sceNp", "sceNpInit", 0xBD28FDBF),
    ("sceNp", "sceNpDrmProcessExitSpawn2", 0xE6C8F3F9),
    ("cellSysutil", "cellSysutilCheckCallback", 0x189A74DA),
    ("cellSysutil", "cellSysutilRegisterCallback", 0x9D98AFA0),
    ("sysPrxForUser", "sys_initialize_tls", 0x744680A2),
    ("sysPrxForUser", "sys_lwmutex_create", 0x2F85C0EF),
    ("sysPrxForUser", "sys_lwmutex_destroy", 0xC3476D0C),
    ("sysPrxForUser", "sys_lwmutex_lock", 0x1573DC3F),
    ("sysPrxForUser", "sys_lwmutex_unlock", 0x1BC200F4),
    ("sysPrxForUser", "sys_ppu_thread_get_id", 0x350D454E),
    ("sysPrxForUser", "sys_process_exit", 0xE6F2C1E7),
    ("sysPrxForUser", "sys_prx_register_library", 0x42B23552),
    ("sysPrxForUser", "sys_prx_exitspawn_with_level", 0xA2C7BA64),
    ("sysPrxForUser", "sys_game_process_exitspawn2", 0x67F9FEDB),
    ("sysPrxForUser", "sys_time_get_system_time", 0x8461E528),
]


def test_default_hash_reproduces_every_real_vector():
    bad = [
        (name, nid, nid_for_name(name))
        for _, name, nid in REAL_VECTORS
        if nid_for_name(name) != nid
    ]
    assert not bad, "\n".join(
        f"{n}: expected 0x{want:08X}, computed 0x{got:08X}" for n, want, got in bad
    )


def test_default_variant_is_the_one_that_works():
    ranked = discover_hash_variant([(name, nid) for _, name, nid in REAL_VECTORS])
    best, matched, total = ranked[0]
    assert matched == total == len(REAL_VECTORS)
    assert best.label == DEFAULT_VARIANT.label == "ps3-suffix-le"


def test_the_big_endian_variant_reproduces_nothing():
    """The shipped-then-corrected mistake, pinned so it cannot come back."""
    be = next(v for v in HASH_VARIANTS if v.label == "ps3-suffix-be")
    matched = sum(1 for _, name, nid in REAL_VECTORS if be.compute(name) == nid)
    assert matched == 0


def test_wordlist_resolution_on_real_nids():
    """The end-to-end path a user takes: names in, NIDs resolved."""
    nids = [nid for _, _, nid in REAL_VECTORS]
    words = [name for _, name, _ in REAL_VECTORS] + [
        "not_a_real_function", "cellFsOpen", "sys_ppu_thread_create",
    ]
    found = resolve_by_wordlist(nids, words)
    assert len(found) == len(REAL_VECTORS)
    for _, name, nid in REAL_VECTORS:
        assert found[nid] == name
