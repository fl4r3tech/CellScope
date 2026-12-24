"""Finding R2-11 of the second review: a name seen as an import first hid the
export with the same name, so a corpus gave different results in another order."""

import itertools
import os
import tempfile

import synthetic_prx

from cellscope.ps3 import nidharvest
from cellscope.ps3.nid import DEFAULT_VARIANT, nid_for_name
from cellscope.ps3.nidharvest import HarvestedPair, HarvestResult

NAMES = ("cellFsOpen", "cellFsRead", "cellFsClose")


def _file(source, **kind):
    return HarvestResult(pairs=[
        HarvestedPair(nid=nid_for_name(n), name=n, library="sys_fs", source=source, **kind)
        for n in NAMES])


def _merged(files):
    result = HarvestResult()
    for f in files:
        result.merge(f)
    return result


def test_an_export_is_kept_whatever_came_first():
    files = [_file("import", hash_checked=True), _file("export"), _file("strings", exact=False)]
    for order in itertools.permutations(files):
        result = _merged(order)
        assert [p.source for p in result.pairs] == ["export"] * 3
        assert nidharvest._rank_variants(result.pairs)[1] is DEFAULT_VARIANT


def test_imports_alone_still_show_no_hash_variant():
    result = _merged([_file("strings", exact=False), _file("import", hash_checked=True)])
    assert [p.source for p in result.pairs] == ["import"] * 3
    assert nidharvest._rank_variants(result.pairs) == ([], None)


def test_the_first_of_two_equal_pairs_stays():
    assert {p.source for p in _merged([_file("a"), _file("b")]).pairs} == {"a"}


def test_a_corpus_reads_its_folders_in_name_order():
    prx = synthetic_prx.build_prx(with_symbols=True)[0]
    real = os.walk

    def backwards(root):  # a disk that lists its folders the other way round
        _, folders, files = next(real(root))
        folders.sort(reverse=True)
        yield root, folders, files
        for name in folders:
            yield from backwards(os.path.join(root, name))

    with tempfile.TemporaryDirectory() as d:
        for name in ("a", "b"):
            os.mkdir(os.path.join(d, name))
            with open(os.path.join(d, name, name + ".prx"), "wb") as f:
                f.write(prx)
        seen = []
        os.walk = backwards
        try:
            nidharvest.harvest_corpus(d, on_file=lambda p, _: seen.append(os.path.basename(p)))
        finally:
            os.walk = real
    assert seen == ["a.prx", "b.prx"]
