#!/usr/bin/env python3
"""Minimal test runner.

Prefers real pytest. If pytest is not installed (offline box, locked-down
environment), it falls back to a tiny built-in runner that supports the subset
of the pytest API this suite uses: `@pytest.fixture` with session scope,
`pytest.raises`, and the `tmp_path` fixture. That keeps the suite runnable
anywhere, which matters for a toolkit whose whole selling point is not breaking
when the environment shifts.

    python run_tests.py            # run everything
    python run_tests.py test_ppc   # run one module
"""

from __future__ import annotations

import importlib.util
import inspect
import os
import shutil
import sys
import tempfile
import traceback
import types

ROOT = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(ROOT, "src")
TESTS = os.path.join(ROOT, "tests")


def _install_pytest_shim() -> types.ModuleType:
    mod = types.ModuleType("pytest")

    def fixture(*args, **kwargs):
        def wrap(fn):
            fn.__is_fixture__ = True
            fn.__fixture_scope__ = kwargs.get("scope", "function")
            return fn

        if args and callable(args[0]):
            return wrap(args[0])
        return wrap

    class _Raises:
        def __init__(self, expected):
            self.expected = expected
            self.value = None

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            if exc_type is None:
                raise AssertionError(f"DID NOT RAISE {self.expected}")
            if not issubclass(exc_type, self.expected):
                return False
            self.value = exc
            return True

    def raises(expected):
        return _Raises(expected)

    def skip(reason=""):
        raise _Skip(reason)

    class _Skip(Exception):
        pass

    mod.fixture = fixture
    mod.raises = raises
    mod.skip = skip
    mod.Skipped = _Skip
    sys.modules["pytest"] = mod
    return mod


def _load(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def run_builtin(selection=None) -> int:
    pytest = _install_pytest_shim()
    sys.path.insert(0, SRC)
    sys.path.insert(0, TESTS)

    conftest = _load(os.path.join(TESTS, "conftest.py"), "conftest")
    fixtures = {
        name: fn
        for name, fn in vars(conftest).items()
        if callable(fn) and getattr(fn, "__is_fixture__", False)
    }
    cache: dict = {}
    tmp_root = tempfile.mkdtemp(prefix="cellscope-tests-")

    class _TmpPath:
        def __init__(self, base):
            self.base = base

        def __truediv__(self, other):
            return _TmpFile(os.path.join(self.base, other))

        def __str__(self):
            return self.base

        def __fspath__(self):
            return self.base

    class _TmpFile:
        def __init__(self, path):
            self.path = path

        def __str__(self):
            return self.path

        def stat(self):
            return os.stat(self.path)

        def read_text(self):
            with open(self.path, "r", encoding="utf-8") as fh:
                return fh.read()

    def resolve(name, test_name):
        if name == "tmp_path":
            d = os.path.join(tmp_root, test_name)
            os.makedirs(d, exist_ok=True)
            return _TmpPath(d)
        if name in cache:
            return cache[name]
        fn = fixtures.get(name)
        if fn is None:
            raise KeyError(f"unknown fixture {name!r}")
        args = [resolve(p, test_name) for p in inspect.signature(fn).parameters]
        value = fn(*args)
        if getattr(fn, "__fixture_scope__", "function") == "session":
            cache[name] = value
        return value

    modules = sorted(
        f[:-3]
        for f in os.listdir(TESTS)
        if f.startswith("test_") and f.endswith(".py")
    )
    if selection:
        modules = [m for m in modules if any(s in m for s in selection)]

    passed = failed = skipped = 0
    failures = []
    for mod_name in modules:
        module = _load(os.path.join(TESTS, mod_name + ".py"), mod_name)
        tests = [
            (n, f)
            for n, f in sorted(vars(module).items())
            if n.startswith("test_") and callable(f)
        ]
        print(f"\n{mod_name}  ({len(tests)} tests)")
        for name, fn in tests:
            try:
                args = [resolve(p, f"{mod_name}.{name}") for p in inspect.signature(fn).parameters]
                fn(*args)
                passed += 1
                print(f"  .  {name}")
            except pytest.Skipped as exc:
                skipped += 1
                print(f"  s  {name}  ({exc})")
            except Exception:
                failed += 1
                print(f"  F  {name}")
                failures.append((f"{mod_name}::{name}", traceback.format_exc()))

    shutil.rmtree(tmp_root, ignore_errors=True)

    if failures:
        print("\n" + "=" * 72)
        for title, tb in failures:
            print(f"FAIL {title}")
            print(tb)
            print("-" * 72)
    print(f"\n{passed} passed, {failed} failed, {skipped} skipped")
    return 1 if failed else 0


def main() -> int:
    args = sys.argv[1:]
    try:
        import pytest  # noqa: F401

        import subprocess

        return subprocess.call([sys.executable, "-m", "pytest", "-q", TESTS] + args)
    except ImportError:
        print("pytest not installed, so using the built-in runner\n")
        return run_builtin(args or None)


if __name__ == "__main__":
    sys.exit(main())
