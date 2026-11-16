import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pytest  # noqa: E402

import synthetic  # noqa: E402


@pytest.fixture(scope="session")
def image():
    return synthetic.build()


@pytest.fixture(scope="session")
def elf_bytes(image):
    return image[0]


@pytest.fixture(scope="session")
def truth(image):
    return image[1]


@pytest.fixture(scope="session")
def program(elf_bytes):
    from cellscope import Options, analyze

    return analyze(elf_bytes, Options(verbose=False))
