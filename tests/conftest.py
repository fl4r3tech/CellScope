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


@pytest.fixture(scope="session")
def v06_image():
    import synthetic_v06

    return synthetic_v06.build()


@pytest.fixture(scope="session")
def v06_program(v06_image):
    from cellscope import Options, analyze

    return analyze(v06_image[0], Options())


@pytest.fixture(scope="session")
def two_toc_image():
    return synthetic.build_two_toc()


@pytest.fixture(scope="session")
def two_toc_program(two_toc_image):
    from cellscope import Options, analyze

    return analyze(two_toc_image[0], Options())
