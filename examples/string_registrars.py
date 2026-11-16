r"""String registrars: an example CellScope extension.

A *registrar* is a function that a program calls many times, each time with a
different string literal as its first argument. Console commands, settings
variables, asset tables, and script functions are registered this way in almost
every game engine, so finding the registrars is often the fastest way into a
stripped binary. Each one hands you a list of names, and each name leads to the
code that uses it.

This file is a complete, working extension and the reference example for
docs/EXTENSIONS.md. It uses every hook an extension can offer, so you can copy
it as a starting point for your own.

Run it from the command line:

    cellscope analyze EBOOT.elf --ext examples/string_registrars.py:StringRegistrars

Or in Ghidra, by setting this before you start Ghidra:

    CELLSCOPE_EXTENSIONS=C:\src\CellScope\examples\string_registrars.py:StringRegistrars
"""

from __future__ import annotations

import dataclasses
from typing import Dict, List


@dataclasses.dataclass
class Registrar:
    """One function that registers things by name."""

    address: int
    calls: int  # call sites that pass a string literal as the first argument
    distinct: int  # how many different strings those call sites pass
    site_strings: Dict[int, str]  # call-site address -> the string it passes

    @property
    def name(self) -> str:
        return f"registrar_{self.address:08X}"

    @property
    def samples(self) -> List[str]:
        return sorted(set(self.site_strings.values()))


@dataclasses.dataclass
class RegistrarsResult:
    """What ``run`` returns. Every method below is an optional hook."""

    registrars: List[Registrar]
    warnings: List[str] = dataclasses.field(default_factory=list)

    # -- shown in `cellscope analyze` and at the top of the Markdown report --
    def report_lines(self) -> List[str]:
        if not self.registrars:
            return ["no registrars found"]
        lines = [f"{len(self.registrars)} registrar(s) found"]
        for r in self.registrars:
            examples = ", ".join(repr(s) for s in r.samples[:3])
            lines.append(
                f"0x{r.address:08X}  {r.calls} calls, {r.distinct} distinct strings, e.g. {examples}"
            )
        return lines

    # -- included in the JSON export (`cellscope analyze --json`) --
    def to_dict(self) -> dict:
        return {
            "registrars": [
                {
                    "address": f"0x{r.address:08X}",
                    "name": r.name,
                    "calls": r.calls,
                    "distinct": r.distinct,
                    "strings": r.samples,
                }
                for r in self.registrars
            ]
        }

    # -- its own section in the Markdown report (`cellscope analyze --markdown`) --
    def markdown_lines(self) -> List[str]:
        if not self.registrars:
            return ["No registrars found."]
        lines = ["| registrar | calls | distinct | examples |", "|---|---|---|---|"]
        for r in self.registrars:
            examples = ", ".join(f"`{s}`" for s in r.samples[:5])
            lines.append(f"| `0x{r.address:08X}` | {r.calls} | {r.distinct} | {examples} |")
        return lines

    # -- function names, merged into the symbol export and applied in Ghidra --
    def suggested_names(self) -> Dict[int, str]:
        return {r.address: r.name for r in self.registrars}

    # -- annotations pushed into Ghidra by PS3_Analyze.py --
    def apply_to_ghidra(self, facade, A, rep, apply_comments=True) -> None:
        # A() turns an address from the ELF into the address Ghidra loaded it
        # at. Always pass addresses through it.
        for r in self.registrars:
            facade.create_function(A(r.address), r.name)
            rep.bump("registrars named")
            if not apply_comments:
                continue
            facade.set_comment(
                A(r.address),
                "cellscope registrar: called %d times with %d different strings\n"
                "examples: %s" % (r.calls, r.distinct, ", ".join(r.samples[:8])),
                "plate",
            )
            for site, text in r.site_strings.items():
                facade.set_comment(A(site), 'registers "%s"' % text, "eol")
            rep.bump("registration sites commented", len(r.site_strings))


class StringRegistrars:
    """The extension itself: a ``name`` and a ``run`` method are all it needs."""

    name = "string_registrars"

    def __init__(self, min_calls: int = 4, min_distinct_ratio: float = 0.75, top: int = 25):
        self.min_calls = min_calls
        self.min_distinct_ratio = min_distinct_ratio
        self.top = top

    def run(self, pm, options) -> RegistrarsResult:
        if pm.call_sites is None:
            return RegistrarsResult([], ["call-site analysis did not run, so no registrars"])

        # Names CellScope already knows (library imports, syscalls). Never
        # overwrite them: an extension's names are merged in after the core's.
        known = pm.function_names()

        found: List[Registrar] = []
        ranked = pm.call_sites.callees_ranked_by_string_first_arg(min_sites=self.min_calls)
        for callee, calls, distinct in ranked:
            if callee in known:
                continue
            # A registrar passes a different string almost every time. A
            # logging function called with the same format string does not.
            if distinct < self.min_distinct_ratio * calls:
                continue
            site_strings = {
                s.addr: s.arg_strings[3]
                for s in pm.call_sites.sites_for(callee)
                if 3 in s.arg_strings
            }
            found.append(Registrar(callee, calls, distinct, site_strings))
            if len(found) >= self.top:
                break
        return RegistrarsResult(found)
