#!/usr/bin/env python3
"""Assess a list of patch sites in a PS3 executable before you hook them.

Answers, for each address, the two questions that decide whether a trampoline
hook is survivable:

  1. Does anything in the binary branch *into* the region the patch overwrites?
  2. Are the displaced instructions position-independent, or must the trampoline
     rewrite them?

Plus the scratch-register question specific to a long jump: does any displaced
instruction write r12 or ctr, which ``lis/ori/mtctr/bctr`` clobbers?

Usage::

    python tools/assess_hook_sites.py EBOOT.elf \\
        LoadAsset=0x00123450 RunScript=0x00234560

    # or read them from a file, one NAME=ADDR per line
    python tools/assess_hook_sites.py EBOOT.elf --sites sites.txt

Options::

    --width N       instructions the patch overwrites (default 4, the long jump)
    --json PATH     write the full machine-readable assessment
    --also-width N  assess a second width too, for comparison

Exit status is 1 if any site is UNSAFE, so it can gate a build.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from cellscope import Options, analyze  # noqa: E402
from cellscope.analysis import ppc  # noqa: E402
from cellscope.analysis.caves import best_cave_for, find_caves  # noqa: E402
from cellscope.analysis.hooks import UNSAFE, assess_many  # noqa: E402


def _parse_site(text: str):
    if "=" not in text:
        raise argparse.ArgumentTypeError(f"expected NAME=ADDRESS, got {text!r}")
    name, _, addr = text.partition("=")
    return name.strip(), int(addr, 0)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("elf")
    ap.add_argument("sites", nargs="*", type=_parse_site, metavar="NAME=ADDR")
    ap.add_argument("--sites-file", help="file of NAME=ADDR lines")
    ap.add_argument("--width", type=int, default=4)
    ap.add_argument("--also-width", type=int, action="append", default=[])
    ap.add_argument("--json", dest="json_path")
    ap.add_argument("--no-caves", action="store_true",
                    help="skip the in-range padding-cave search")
    ap.add_argument("--cave-size", type=lambda s: int(s, 0), default=0x40,
                    help="bytes a cave must hold to count (default 0x40)")
    args = ap.parse_args(argv)

    sites = list(args.sites)
    if args.sites_file:
        with open(args.sites_file) as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line:
                    sites.append(_parse_site(line))
    if not sites:
        ap.error("no sites given")

    # The assessment needs the reference graph and the function map.
    pm = analyze(args.elf, Options())
    an, space = pm.analyzer, pm.elf.address_space

    widths = [args.width] + [w for w in args.also_width if w != args.width]
    out = {}
    worst_unsafe = False

    for width in widths:
        print(f"\n{'=' * 66}\npatch width = {width} instruction(s) "
              f"({width * 4} bytes)\n{'=' * 66}")
        for name, a in assess_many(space, an, sites, width=width).items():
            print(f"\n{name}")
            print(a.summary())
            out[f"{name}@w{width}"] = a.to_dict()
            if a.verdict == UNSAFE:
                worst_unsafe = True

    if not args.no_caves:
        print(f"\n{'=' * 66}\nin-range code caves (relative branch reaches "
              f"+/-32 MiB)\n{'=' * 66}")
        every = find_caves(space, an, min_size=args.cave_size, elf=pm.elf,
                          include_hazardous=True)
        caves = [c for c in every if c.usable]
        print(f"  {len(every)} padding run(s) of >= {args.cave_size} bytes outside any "
              f"discovered function; {len(caves)} usable\n")
        for c in every:
            print(f"    {c.describe()}")
        print()
        for name, addr in sites:
            cave = best_cave_for(caves, addr, need=args.cave_size)
            if cave is None:
                print(f"  {name:<24} no usable cave in range -> the site patch must "
                      f"itself be a long jump (16 bytes, 4 stolen instructions)")
            else:
                print(f"  {name:<24} relay via 0x{cave.start:08X} "
                      f"({cave.size} bytes, {cave.kind}, delta {cave.start - addr:+d}) "
                      f"-> 4-byte site patch, 1 stolen instruction")

    print(f"\n{'=' * 66}\ndisassembly of each patch region\n{'=' * 66}")
    for name, addr in sites:
        print(f"\n{name}  0x{addr:08X}")
        data = space.try_read(addr, max(widths) * 4)
        if not data:
            print("   <unreadable>")
            continue
        for ins in ppc.decode_stream(data, addr):
            print(f"   {ins}")

    if args.json_path:
        with open(args.json_path, "w") as fh:
            json.dump(out, fh, indent=1)
        print(f"\nwrote {args.json_path}")

    return 1 if worst_unsafe else 0


if __name__ == "__main__":
    raise SystemExit(main())
