"""Extensions: game- or engine-specific analyses that plug into the pipeline.

The core toolkit understands the *platform*: ELF/SELF, PRX metadata, NIDs,
relocations, the TOC, PPC64 code. What it deliberately does not know about is
any particular game. Engine knowledge (script VMs, console variables, entity
structs, ...) belongs in an extension, so the core stays small, testable and
useful on every title.

An extension is any object with a ``name`` and a ``run`` method::

    class MyEngine:
        name = "myengine"

        def run(self, pm, options):
            # pm is the ProgramMap built so far: pm.elf, pm.analyzer,
            # pm.call_sites, pm.opd, pm.toc_base, pm.strings, ...
            return MyResult(...)

    pm = analyze("EBOOT.elf", Options(extensions=[MyEngine()]))
    pm.extensions["myengine"]          # whatever run() returned

``run`` executes after code analysis and call-site recovery, inside its own
timed stage. Returning ``None`` records nothing.

The returned object can opt in to any of these hooks; each is optional and is
looked up with ``getattr``, so a bare dataclass is a valid result:

    report_lines() -> list[str]            lines for ProgramMap.report()
    to_dict() -> dict                      included in the JSON export
    markdown_lines() -> list[str]          a section in the Markdown report
    suggested_names() -> dict[int, str]    function names, keyed by address
    apply_to_ghidra(facade, A, rep, apply_comments=True)
                                           push annotations into Ghidra
    warnings: list[str]                    merged into the program warnings

From the command line, load one with ``--ext package.module:OBJECT`` or
``--ext path/to/file.py:OBJECT``. In Ghidra, set the environment variable
``CELLSCOPE_EXTENSIONS`` to one or more specs separated by ``;`` before starting
Ghidra, or pass ``--ext SPEC`` as a script argument in headless mode. If OBJECT
is a class it is instantiated with no arguments.

docs/EXTENSIONS.md is the full guide.
"""

from __future__ import annotations

import importlib
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable


@runtime_checkable
class Extension(Protocol):
    name: str

    def run(self, pm: Any, options: Any) -> Any: ...


def load_extension(spec: str) -> Extension:
    r"""Resolve an extension spec into an extension instance.

    Two forms are accepted:

    * ``package.module:OBJECT``, for an extension that is installed or importable;
    * ``path/to/file.py:OBJECT``, for a single file anywhere on disk, with no
      packaging needed. Windows paths such as ``C:\src\mine.py:Mine`` work too.

    If OBJECT is a class it is instantiated with no arguments.
    """
    if ":" not in spec:
        raise ValueError(f"expected MODULE:OBJECT or FILE.py:OBJECT, got {spec!r}")
    target, attr = spec.rsplit(":", 1)
    if not attr or not target:
        raise ValueError(f"expected MODULE:OBJECT or FILE.py:OBJECT, got {spec!r}")
    if target.endswith(".py") or "/" in target or "\\" in target:
        module = _load_file(target)
    else:
        module = importlib.import_module(target)
    try:
        obj = getattr(module, attr)
    except AttributeError:
        raise AttributeError(f"{target} has no object named {attr!r}") from None
    if isinstance(obj, type):
        obj = obj()
    if not isinstance(obj, Extension):
        raise TypeError(f"{spec} has no `name` attribute and `run(pm, options)` method")
    return obj


def _load_file(path: str):
    import importlib.util
    import os
    import sys

    path = os.path.abspath(os.path.expanduser(path))
    if not os.path.isfile(path):
        raise FileNotFoundError(f"extension file not found: {path}")
    name = "cellscope_ext_" + os.path.splitext(os.path.basename(path))[0]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def specs_from_env(value: Optional[str]) -> List[str]:
    """Split ``CELLSCOPE_EXTENSIONS`` into specs.

    Specs are separated by ``;`` on every platform, because ``:`` already
    separates a module from its object and appears in Windows drive letters.
    """
    return [part.strip() for part in (value or "").split(";") if part.strip()]


def _call(result: Any, hook: str, default):
    fn = getattr(result, hook, None)
    return fn() if callable(fn) else default


def report_lines(results: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for name, result in results.items():
        lines = _call(result, "report_lines", None)
        if lines:
            out.append(f"[{name}]")
            out.extend(f"  {line}" for line in lines)
    return out


def suggested_names(results: Dict[str, Any]) -> Dict[int, str]:
    out: Dict[int, str] = {}
    for result in results.values():
        out.update(_call(result, "suggested_names", {}) or {})
    return out
