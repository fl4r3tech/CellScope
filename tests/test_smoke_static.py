"""tools/ghidra_smoke.py only runs inside a real Ghidra, so its own mistakes
show up only on a Ghidra run. These checks catch the two kinds it has had,
without Ghidra: a name used where it is not defined, and main() rebinding
``args`` (a loop once reused the name, and the script crashed at the end).
"""

import ast
import builtins
import pathlib

SMOKE = pathlib.Path(__file__).resolve().parent.parent / "tools" / "ghidra_smoke.py"


def _tree():
    return ast.parse(SMOKE.read_text(encoding="utf-8"))


def _module_names(tree):
    names = set()
    for n in tree.body:
        if isinstance(n, (ast.FunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            names |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, (ast.Assign, ast.AnnAssign)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            for t in targets:
                names |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
    for n in ast.walk(tree):
        if isinstance(n, ast.Global):
            names |= set(n.names)
    return names


def _bound_in(fn):
    names = {a.arg for a in fn.args.args + fn.args.kwonlyargs}
    if fn.args.vararg:
        names.add(fn.args.vararg.arg)
    if fn.args.kwarg:
        names.add(fn.args.kwarg.arg)
    for n in ast.walk(fn):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            names |= {(a.asname or a.name).split(".")[0] for a in n.names}
        elif isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            names.add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
        elif isinstance(n, (ast.FunctionDef, ast.Lambda)) and n is not fn:
            args = n.args
            names |= {a.arg for a in args.args + args.kwonlyargs}
            if isinstance(n, ast.FunctionDef):
                names.add(n.name)
    return names


def test_every_name_the_smoke_test_uses_is_defined():
    tree = _tree()
    known = _module_names(tree) | set(dir(builtins))
    problems = []
    for fn in (n for n in tree.body if isinstance(n, ast.FunctionDef)):
        local = _bound_in(fn)
        for n in ast.walk(fn):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if n.id not in local and n.id not in known:
                    problems.append("%s(): %s at line %d" % (fn.name, n.id, n.lineno))
    assert not problems, "undefined in tools/ghidra_smoke.py: " + ", ".join(problems)


def test_main_never_rebinds_args():
    tree = _tree()
    main = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main")
    binds = [n.lineno for n in ast.walk(main)
             if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id == "args"]
    assert len(binds) == 1, "main() binds args at lines %s; only the parse_args line may" % binds
