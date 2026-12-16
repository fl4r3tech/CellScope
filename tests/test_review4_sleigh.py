"""The write table against Ghidra's SLEIGH p-code, on every word the table has.

Runs where GHIDRA_INSTALL_DIR names a Ghidra folder and pyghidra is installed, and is
skipped elsewhere. The Capstone and manual checks in test_review3_register_writes.py
run everywhere.
"""
import importlib.util
import os
import subprocess
import sys

import pytest

TOOL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                    "tools", "verification", "check_sleigh.py")


def test_sleigh_agrees_or_the_difference_has_a_reason():
    ghidra = os.environ.get("GHIDRA_INSTALL_DIR", "")
    if not os.path.isdir(ghidra) or importlib.util.find_spec("pyghidra") is None:
        pytest.skip("needs GHIDRA_INSTALL_DIR and pyghidra")
    run = subprocess.run([sys.executable, TOOL, ghidra], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "differences without a reason: 0" in run.stdout
