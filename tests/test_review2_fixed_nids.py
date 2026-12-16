"""Finding R2-10 of the second review: nine names in Ps3GhidraScripts' nids.txt
belong to fixed NIDs, and ``compare_imports.py`` knew six of them."""

import importlib.util

from cellscope.ps3.libraries import MODULE_SPECIAL_NIDS
from cellscope.ps3.nid import nid_for_name
from test_review_nid_checks import SCRIPT

# The entries of nids.txt at ea29835 whose name does not hash to the NID.
NOT_HASHES = {
    0x6D0F6CAE: "module_stop_level", 0xBC9A0086: "module_start", 0xF976EBDB: "fini",
    0x3AB9A95E: "module_exit", 0x330F7005: "module_epilogue", 0xAFABAB6D: "init",
    0x0D10FD3F: "module_prologue", 0xAB779874: "module_stop", 0xD7F43016: "module_info",
}


def _script():
    spec = importlib.util.spec_from_file_location("compare_imports", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_all_nine_fixed_nids_pass_under_their_own_name_only():
    script = _script()
    for nid, name in NOT_HASHES.items():
        assert nid_for_name(name) != nid, name
        assert script.name_fits(name, nid), name
        assert not script.name_fits("cellFsOpen", nid), name
    assert script.MODULE_NIDS == NOT_HASHES


def test_the_three_with_one_source_are_not_names_cellscope_gives():
    # RPCS3 does not have them. Only nids.txt does, so CellScope leaves them alone.
    assert set(NOT_HASHES.values()) - set(MODULE_SPECIAL_NIDS.values()) == {
        "module_stop_level", "fini", "init"}


def test_a_fixed_nid_is_not_counted_as_a_hash():
    script = _script()

    class Prx:  # a PRX: the entries are the labeled words
        type, prx_info = script.ET_SCE_PPURELEXEC, None
        words = {0x10: 0xBC9A0086, 0x14: nid_for_name("cellFsOpen")}

        def read(self, addr, _fmt):
            return (self.words[addr],)

    mine = [{"at": at, "nid": nid, "library": "", "name": name}
            for (at, nid), name in zip(Prx.words.items(), ("module_start", "cellFsOpen"))]
    result = script.compare(Prx(), {0x10: "module_start", 0x14: "cellFsOpen"}, mine)
    for tool in ("CellScope", "Ps3GhidraScripts"):
        assert result["rows"][f"{tool} names that hash"] == 1
        assert result["rows"][f"{tool} names of a fixed NID"] == 1
    assert result["names that do not hash"] == []
