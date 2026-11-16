#!/usr/bin/env python3
"""Generate docs/CLI.md from CellScope's real command-line parser.

    python tools/gen_cli_docs.py           # rewrite docs/CLI.md
    python tools/gen_cli_docs.py --check   # exit 1 if docs/CLI.md is out of date

The reference is built from the same argparse parser the `cellscope` command
uses, so it can never describe an option that does not exist. The release check
runs `--check`, so a changed command without regenerated docs fails the release.
"""

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "CLI.md")

INTRO = """# Command-line reference

This page lists every `cellscope` command and every option it accepts. It is
generated from the command-line parser itself by `tools/gen_cli_docs.py`, so it
always matches the tool. For worked examples, see the README.

Run any command with `--help` to see the same text in your terminal.
"""


def _help(parser) -> str:
    text = parser.format_help()
    # Older Pythons print "optional arguments:", newer ones "options:". Normalize,
    # so the generated file is the same whichever Python 3.9+ builds it.
    return text.replace("optional arguments:", "options:").rstrip() + "\n"


def _sentence(text: str) -> str:
    text = text.strip().rstrip(".")
    return (text[:1].upper() + text[1:] + ".") if text else ""


def render() -> str:
    os.environ["COLUMNS"] = "88"  # fixed width, so the output is reproducible
    sys.path.insert(0, os.path.join(ROOT, "src"))
    from cellscope.cli import build_parser

    parser = build_parser()
    parser.prog = "cellscope"
    sub = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    helps = {c.dest: (c.help or "") for c in sub._choices_actions}

    lines = [INTRO, "## Commands", "", "| command | what it does |", "|---|---|"]
    for name in sub.choices:
        lines.append(f"| [`{name}`](#{name}) | {helps.get(name, '')} |")
    lines.append("")
    for name, subparser in sub.choices.items():
        subparser.prog = f"cellscope {name}"
        lines += [f"## {name}", "", _sentence(helps.get(name, "")), "",
                  "```text", _help(subparser).rstrip(), "```", ""]
    return "\n".join(lines).rstrip() + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if docs/CLI.md is out of date")
    args = ap.parse_args(argv)
    text = render()
    if args.check:
        current = open(OUT, encoding="utf-8").read() if os.path.exists(OUT) else ""
        if current != text:
            print("docs/CLI.md is out of date: run python tools/gen_cli_docs.py")
            return 1
        print("docs/CLI.md is up to date")
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
