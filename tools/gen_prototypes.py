#!/usr/bin/env python3
"""Build CellScope's import prototype table from PSL1GHT.

PSL1GHT is the open-source PS3 SDK (MIT License). Every library it wraps has an
``exports.h`` that pairs a function name with its NID, and its headers declare
those functions. PSL1GHT names them its own way (``sysFsOpen``), but the NID is
the retail one (``cellFsOpen`` is 0x718BF5F8 in both). So the table is keyed by
NID, and CellScope keeps its own name for an import while taking the prototype
from here.

    python tools/gen_prototypes.py --psl1ght PATH_TO_PSL1GHT

Needs a C preprocessor (``gcc`` or ``cpp`` on PATH) and ``pycparser``
(``pip install pycparser``). Neither is needed to *use* CellScope: the output
is a plain text file that ships in the package.

Every header is preprocessed and parsed on its own. Types are reduced to plain
C that Ghidra's parser knows without any extra type archive: fixed-width
integers become their C equivalents, pointers to PSL1GHT structs become
``void *``, enums become ``int``. A prototype that passes a struct by value is
left out instead of guessed.
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "src" / "cellscope" / "data" / "prototypes" / "psl1ght.txt"

# Stand-ins for the toolchain's own headers. PSL1GHT builds for LP64 PPC64, so
# long and pointers are 8 bytes; only the type sizes matter here.
FAKE_HEADERS = {
    "stdint.h": """
typedef signed char int8_t; typedef unsigned char uint8_t;
typedef short int16_t; typedef unsigned short uint16_t;
typedef int int32_t; typedef unsigned int uint32_t;
typedef long long int64_t; typedef unsigned long long uint64_t;
typedef long intptr_t; typedef unsigned long uintptr_t;
typedef long long intmax_t; typedef unsigned long long uintmax_t;
""",
    "stdbool.h": "typedef unsigned char _cs_bool;\n#define bool _cs_bool\n#define true 1\n#define false 0\n",
    "stddef.h": "typedef unsigned long size_t; typedef long ssize_t; typedef long ptrdiff_t;"
                " typedef int wchar_t;\n#define NULL ((void*)0)\n"
                "#define offsetof(t,m) ((size_t)&((t*)0)->m)\n",
    "stdarg.h": "typedef char *va_list;\n",
    "sys/types.h": "#include <stddef.h>\n#include <stdint.h>\n"
                   "typedef long off_t; typedef long time_t; typedef unsigned int mode_t;"
                   " typedef int pid_t; typedef unsigned int uid_t; typedef unsigned int gid_t;"
                   " typedef long suseconds_t; typedef unsigned long useconds_t;"
                   " typedef long clock_t; typedef unsigned int socklen_t;"
                   " typedef unsigned long sigset_t;\n"
                   "#define howmany(x, y) (((x) + ((y) - 1)) / (y))\n",
    "vec_types.h": "typedef struct { float f[4]; } vec_float4;"
                   " typedef struct { unsigned int u[4]; } vec_uint4;"
                   " typedef struct { int i[4]; } vec_int4;\n",
}
EMPTY_HEADERS = ("stdlib.h", "string.h", "stdio.h", "unistd.h", "time.h", "errno.h",
                 "limits.h", "malloc.h", "math.h", "assert.h", "ctype.h", "signal.h",
                 "reent.h", "ppu_intrinsics.h", "altivec.h", "sys/time.h", "fcntl.h")

CPP_DEFINES = [
    "-D__PPU__", "-D__powerpc64__", "-D__LP64__",
    "-D__attribute__(x)=", "-D__extension__=", "-D__inline__=inline", "-D__inline=inline",
    "-D__restrict=", "-D__restrict__=", "-Drestrict=", "-D__volatile__=volatile",
    "-D__const=const", "-D__asm__(...)=", "-D__builtin_va_list=char*",
]

# The only type spellings that reach the output.
BASE = {
    ("void",): "void",
    ("char",): "char", ("signed", "char"): "char", ("unsigned", "char"): "unsigned char",
    ("_cs_bool",): "unsigned char",
    ("short",): "short", ("short", "int"): "short", ("signed", "short"): "short",
    ("unsigned", "short"): "unsigned short", ("unsigned", "short", "int"): "unsigned short",
    ("int",): "int", ("signed",): "int", ("signed", "int"): "int",
    ("unsigned",): "unsigned int", ("unsigned", "int"): "unsigned int",
    ("long",): "long long", ("long", "int"): "long long", ("signed", "long"): "long long",
    ("unsigned", "long"): "unsigned long long", ("unsigned", "long", "int"): "unsigned long long",
    ("long", "long"): "long long", ("long", "long", "int"): "long long",
    ("signed", "long", "long"): "long long",
    ("unsigned", "long", "long"): "unsigned long long",
    ("unsigned", "long", "long", "int"): "unsigned long long",
    ("float",): "float", ("double",): "double",
}
C_WORDS = {"int", "char", "void", "short", "long", "float", "double", "signed", "unsigned",
           "const", "volatile", "struct", "union", "enum", "register", "default", "case"}


class Skip(Exception):
    """This declaration can't be written as plain C without guessing."""


def find_cpp() -> List[str]:
    for exe in ("gcc", "cc", "clang"):
        if shutil.which(exe):
            return [exe, "-E", "-P", "-x", "c"]
    if shutil.which("cpp"):
        return ["cpp", "-P"]
    sys.exit("error: no C preprocessor found (install gcc, clang or cpp)")


def read_exports(psl1ght: Path) -> Dict[str, Tuple[int, str]]:
    """``{name: (nid, library)}`` from every ``ppu/sprx/*/exports.h``."""
    out: Dict[str, Tuple[int, str]] = {}
    for d in sorted(glob.glob(str(psl1ght / "ppu" / "sprx" / "*"))):
        exports = Path(d) / "exports.h"
        if not exports.is_file():
            continue
        library = Path(d).name
        config = Path(d) / "config.h"
        if config.is_file():
            m = re.search(r'#define\s+LIBRARY_NAME\s+"([^"]+)"', config.read_text(errors="replace"))
            if m:
                library = m.group(1)
        for line in exports.read_text(errors="replace").splitlines():
            m = re.match(r"\s*EXPORT(?:_VA)?\(\s*(\w+)\s*,\s*(0x[0-9A-Fa-f]+)", line)
            if m:
                out[m.group(1)] = (int(m.group(2), 16), library)
    return out


def strip_bodies(text: str) -> str:
    """Replace every top-level function body with ``;``.

    Only declarations are needed, and PSL1GHT's inline functions hold inline
    assembly that no C parser reads. A top-level ``{`` right after ``)`` opens a
    function body; any other top-level ``{`` (struct, union, enum) is kept.
    """
    out: List[str] = []
    i, n, depth = 0, len(text), 0
    skipping = False
    last = ""  # last non-blank character written
    while i < n:
        c = text[i]
        if c == '"' or c == "'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            if not skipping:
                out.append(text[i:j + 1])
                last = c
            i = j + 1
            continue
        if c == "{":
            if depth == 0 and not skipping and last == ")":
                skipping = True
                out.append(";")
                last = ";"
            depth += 1
            if not skipping:
                out.append(c)
            i += 1
            continue
        if c == "}":
            depth -= 1
            if skipping:
                if depth == 0:
                    skipping = False
            else:
                out.append(c)
                last = c
            i += 1
            continue
        if not skipping:
            out.append(c)
            if not c.isspace():
                last = c
        i += 1
    return "".join(out)


class Renderer:
    def __init__(self, typedefs: Dict[str, object]) -> None:
        self.typedefs = typedefs

    def _resolve(self, node):
        """Follow typedef names until a non-typedef type node."""
        from pycparser import c_ast

        seen = set()
        while isinstance(node, c_ast.TypeDecl) and isinstance(node.type, c_ast.IdentifierType):
            names = tuple(node.type.names)
            if names in BASE:
                return node
            if len(names) == 1 and names[0] in self.typedefs and names[0] not in seen:
                seen.add(names[0])
                td = self.typedefs[names[0]]
                quals = list(node.quals) + list(getattr(td, "quals", []) or [])
                node = td
                if isinstance(node, c_ast.TypeDecl):
                    node = c_ast.TypeDecl(node.declname, quals, None, node.type)
                continue
            raise Skip("unknown type %s" % " ".join(names))
        return node

    def scalar(self, node) -> Tuple[str, bool]:
        """(C type text, is_pointer_like) for a value of this type."""
        from pycparser import c_ast

        node = self._resolve(node)
        if isinstance(node, (c_ast.PtrDecl, c_ast.ArrayDecl)):
            return self.pointer(node.type), True
        if isinstance(node, c_ast.FuncDecl):
            return "void *", True  # a function used as a parameter decays to a pointer
        if isinstance(node, c_ast.TypeDecl):
            t = node.type
            if isinstance(t, c_ast.IdentifierType):
                return BASE[tuple(t.names)], False
            if isinstance(t, c_ast.Enum):
                return "int", False
            raise Skip("struct or union passed by value")
        raise Skip("unhandled type %s" % type(node).__name__)

    def pointer(self, target) -> str:
        """``T *`` for a primitive pointee, ``void *`` for anything else."""
        from pycparser import c_ast

        try:
            target = self._resolve(target)
        except Skip:
            return "void *"
        if isinstance(target, c_ast.TypeDecl) and isinstance(target.type, c_ast.IdentifierType):
            base = BASE[tuple(target.type.names)]
            const = "const " if "const" in (target.quals or []) else ""
            return "%s%s *" % (const, base)
        if isinstance(target, (c_ast.PtrDecl, c_ast.ArrayDecl)):
            return "void **"
        return "void *"

    def prototype(self, decl) -> Tuple[str, str]:
        """``(return type, parameter list)`` for a function declaration."""
        from pycparser import c_ast

        func = decl.type
        ret, _ = self.scalar(func.type)
        params: List[str] = []
        args = func.args.params if func.args is not None else []
        for i, p in enumerate(args):
            if isinstance(p, c_ast.EllipsisParam):
                params.append("...")
                continue
            if isinstance(p, c_ast.Typename) and _is_void(p.type):
                continue  # f(void)
            text, _ = self.scalar(p.type)
            name = getattr(p, "name", None) or "arg%d" % (i + 1)
            if name in C_WORDS or not re.match(r"^[A-Za-z_]\w*$", name):
                name = "arg%d" % (i + 1)
            params.append(text + ("" if text.endswith("*") else " ") + name)
        return ret, ", ".join(params)


def _is_void(node) -> bool:
    from pycparser import c_ast

    return (isinstance(node, c_ast.TypeDecl) and isinstance(node.type, c_ast.IdentifierType)
            and node.type.names == ["void"])


def scan(psl1ght: Path, exports: Dict[str, Tuple[int, str]], cpp: List[str], fake: Path):
    from pycparser import c_ast, c_parser

    include = psl1ght / "ppu" / "include"
    sources = sorted(glob.glob(str(include / "**" / "*.h"), recursive=True))
    sources += sorted(glob.glob(str(psl1ght / "ppu" / "sprx" / "*" / "*.c")))
    found: Dict[str, Tuple[str, str, str]] = {}
    skipped: Dict[str, str] = {}
    failed: List[str] = []

    def parse(src: str, extra: List[str]):
        # Some PSL1GHT headers use u32 and friends, or LV2_SYSCALL, without
        # including the header that defines them, so those two always come first.
        cmd = cpp + ["-nostdinc", "-I", str(fake), "-I", str(include), "-I", os.path.dirname(src),
                     "-include", "ppu-types.h", "-include", "ppu-lv2.h"]
        for e in extra:
            cmd += ["-include", e]
        r = subprocess.run(cmd + CPP_DEFINES + [src], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("preprocessor: %s" % (r.stderr.strip().splitlines() or ["?"])[-1])
        return c_parser.CParser().parse(strip_bodies(r.stdout), os.path.relpath(src, psl1ght))

    for src in sources:
        rel = os.path.relpath(src, psl1ght)
        try:
            ast = parse(src, [])
        except Exception as exc:  # pycparser raises its own ParseError
            # lv2/X.h and sys/X.h sometimes share one include guard, so the
            # second one is skipped and its types go missing. Load the twin first.
            twin = include / "sys" / os.path.basename(src)
            retried = None
            if os.sep + "lv2" + os.sep in src and twin.is_file():
                try:
                    retried = parse(src, [str(twin)])
                except Exception:
                    retried = None
            if retried is None:
                failed.append("%s: %s" % (rel, str(exc)[:120]))
                continue
            ast = retried
        typedefs = {e.name: e.type for e in ast.ext if isinstance(e, c_ast.Typedef)}
        render = Renderer(typedefs)
        for e in ast.ext:
            if not (isinstance(e, c_ast.Decl) and isinstance(e.type, c_ast.FuncDecl)):
                continue
            if e.name not in exports or e.name in found:
                continue
            try:
                ret, params = render.prototype(e)
            except Skip as why:
                skipped.setdefault(e.name, str(why))
                continue
            found[e.name] = (ret, params, rel)
            skipped.pop(e.name, None)
    return found, skipped, failed


def license_text(psl1ght: Path) -> List[str]:
    for name in ("LICENSE", "COPYING", "LICENSE.txt"):
        p = psl1ght / name
        if p.is_file():
            return p.read_text(errors="replace").strip().splitlines()
    sys.exit("error: no LICENSE file in %s" % psl1ght)


def psl1ght_revision(psl1ght: Path) -> str:
    try:
        r = subprocess.run(["git", "-C", str(psl1ght), "log", "-1", "--format=%H %cs"],
                           capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            return r.stdout.strip()
    except OSError:
        pass
    return "unknown revision"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--psl1ght", required=True, help="a PSL1GHT checkout")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="where to write the table")
    ap.add_argument("--verbose", action="store_true", help="list skipped functions and failed files")
    args = ap.parse_args(argv)

    try:
        import pycparser  # noqa: F401
    except ImportError:
        sys.exit("error: needs pycparser (pip install pycparser)")
    psl1ght = Path(args.psl1ght)
    exports = read_exports(psl1ght)
    if not exports:
        sys.exit("error: no ppu/sprx/*/exports.h under %s" % psl1ght)

    fake = Path(tempfile.mkdtemp(prefix="cellscope_fakeinc_"))
    try:
        for name, body in FAKE_HEADERS.items():
            (fake / name).parent.mkdir(parents=True, exist_ok=True)
            (fake / name).write_text("#pragma once\n" + body)
        for name in EMPTY_HEADERS:
            p = fake / name
            p.parent.mkdir(parents=True, exist_ok=True)
            if not p.exists():
                p.write_text("#pragma once\n#include <stddef.h>\n")
        found, skipped, failed = scan(psl1ght, exports, find_cpp(), fake)
    finally:
        shutil.rmtree(fake, ignore_errors=True)

    lines = [
        "# CellScope import prototypes, keyed by NID.",
        "# Generated by tools/gen_prototypes.py from PSL1GHT",
        "# (https://github.com/ps3dev/PSL1GHT), %s." % psl1ght_revision(psl1ght),
        "# Format: NID|library|PSL1GHT name|return type|parameters",
        "#",
        "# The prototypes come from PSL1GHT, which is distributed under this license:",
        "#",
    ]
    lines += ["#   " + l if l else "#" for l in license_text(psl1ght)]
    lines.append("")
    for name, (nid, library) in sorted(exports.items(), key=lambda kv: (kv[1][1], kv[1][0])):
        if name in found:
            ret, params, _src = found[name]
            lines.append("0x%08X|%s|%s|%s|%s" % (nid, library, name, ret, params))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    missing = sorted(set(exports) - set(found) - set(skipped))
    print("PSL1GHT exports        : %d" % len(exports))
    print("prototypes written     : %d" % len(found))
    print("left out, not plain C  : %d" % len(skipped))
    print("no declaration found   : %d" % len(missing))
    print("files that did not parse: %d" % len(failed))
    if args.verbose:
        for n, why in sorted(skipped.items()):
            print("  skipped %s: %s" % (n, why))
        for n in missing:
            print("  no declaration: %s" % n)
        for f in failed:
            print("  " + f)
    print("wrote %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
