"""The only file in this package that knows Ghidra exists.

Everything Ghidra-version-sensitive is isolated here behind small functions with
stable names. When an API moves between releases you fix it once, here, and the
rest of the toolkit is unaffected. That is the entire architectural bet of this
rewrite, so keep this file boring: no analysis logic, no heuristics, just
adaptation.

Works under both script runtimes:

* **PyGhidra** (Python 3, the supported path from Ghidra 11.3 onward and the
  default in 12.x): real CPython, so it can ``import cellscope`` from your
  environment directly.
* **Jython 2.7** (legacy, ships as an optional extension in recent Ghidra): no
  f-strings, no dataclasses. The entry scripts stay Python-2-compatible so they
  can at least *report* that they need PyGhidra rather than dying on a syntax
  error.
"""

from __future__ import annotations

import bisect
import re
import sys
from typing import Any, List, Optional, Tuple


def runtime() -> str:
    """``"pyghidra"``, ``"jython"``, or ``"standalone"``."""
    if sys.platform.startswith("java"):
        return "jython"
    try:
        import ghidra  # noqa: F401
    except ImportError:
        return "standalone"
    return "pyghidra"


# The PS3 PPU has 64-bit registers and 32-bit addresses. Measured on a retail
# game (Nov 23, 2026): the 64-bit-address PowerPC languages import in about
# 105 s and disassemble about 75 instructions a second, so analysis takes many
# hours; the 32-bit-address ones import in 2 s and disassemble about 40,000 a
# second. Of those, 64-32addr and A2ALT-32addr decoded every AltiVec and float
# instruction checked (A2 and VLE missed over half of the AltiVec ones), and
# 64-32addr is the classic PowerPC with AltiVec, the Cell PPU's own family.
PPU_LANGUAGE = "PowerPC:BE:64:64-32addr"


def language_warning(language_id) -> Optional[str]:
    """A warning when a program's language has 64-bit addresses, else None."""
    lid = str(language_id)
    if not lid.startswith("PowerPC:BE:64:") or lid.endswith("32addr"):
        return None
    return (
        "this program is loaded as %s, which has 64-bit addresses. On a big PS3 "
        "game Ghidra disassembles that about 500 times slower than %s, and pointers "
        "come out 8 bytes instead of the PS3's 4. Re-import with %s (or use "
        "cellscope ghidra-import, which does)." % (lid, PPU_LANGUAGE, PPU_LANGUAGE)
    )


# The bookmark types that Ghidra's loaders and analyzers set. The bookmark dialog makes
# a "Note", and a script can make a type of its own.
ANALYZER_BOOKMARKS = ("Analysis", "Error", "Info", "Warning")


def in_ghidra() -> bool:
    return runtime() != "standalone"


def ghidra_version(program: Any = None) -> Tuple[int, ...]:
    """Ghidra's version as a tuple, or ``()`` if it can't be determined."""
    try:
        from ghidra.framework import Application  # type: ignore

        return tuple(int(p) for p in Application.getApplicationVersion().split(".")[:3])
    except Exception:
        return ()


# ---------------------------------------------------------------------------
# Thin wrappers over the flat API
# ---------------------------------------------------------------------------


class GhidraFacade:
    """Wraps a GhidraScript/FlatProgramAPI instance.

    Every method degrades to a no-op returning ``False`` rather than raising, so
    a partial API mismatch downgrades to "some annotations were skipped" instead
    of "the script died on function 3 of 4,000".
    """

    def __init__(self, flat: Any, program: Any = None, monitor: Any = None) -> None:
        self.flat = flat
        self.program = program if program is not None else flat.getCurrentProgram()
        self.monitor = monitor
        self.errors: list = []
        #: Functions that another one, which was kept, sits inside.
        self._split: set = set()
        #: How many pieces of data move_symbols deleted.
        self.data_cleared = 0
        self.version = ghidra_version(self.program)

    # -- addresses ----------------------------------------------------------

    def addr(self, value: int):
        return self.program.getAddressFactory().getDefaultAddressSpace().getAddress(value)

    # -- symbols ------------------------------------------------------------

    def create_label(self, address: int, name: str, primary: bool = True) -> bool:
        try:
            from ghidra.program.model.symbol import SourceType  # type: ignore

            self.flat.createLabel(self.addr(address), name, primary, SourceType.USER_DEFINED)
            return True
        except Exception as exc:
            self.errors.append("label 0x%08X %s: %s" % (address, name, exc))
            return False

    def move_symbols(self, symbols, delta: int = 0, *, clean_conflicting_data: bool = False,
                     log=print, kept=None) -> int:
        """Put symbols that Ghidra's loader misplaced where they belong. Returns
        how many of them were at the wrong address.

        An imported name does not establish who created the data. Report data
        left behind. Only explicit cleanup may clear matching undefined units.
        PS3_ImportSymbols.py has a copy of this that runs under Jython:
        change both.
        """
        try:
            from ghidra.program.model.data import Undefined  # type: ignore
            from ghidra.program.model.symbol import SourceType  # type: ignore

            table = self.program.getSymbolTable()
            listing = self.program.getListing()
            functions = self.program.getFunctionManager()
            moved = 0
            if kept is None:
                kept = {}
            freed = []  # (first, last) address of each piece of data removed
            # All the wrong ones go first: a right place can be under one of them.
            for s in symbols:
                if s.name_belongs_there:
                    continue
                was = self.addr(s.was + delta)
                fn = functions.getFunctionAt(was)
                if (fn is not None and str(fn.getName()) == s.name
                        and fn.getSymbol().getSource() == SourceType.IMPORTED):
                    functions.removeFunction(was)  # leaves its name as a label
                found = [x for x in table.getSymbols(was)
                         if str(x.getName()) == s.name and x.getSource() == SourceType.IMPORTED]
                if not found:
                    continue
                moved += 1
                for x in found:
                    x.delete()
                if s.is_global and not s.global_belongs_there:
                    table.removeExternalEntryPoint(was)
                data = listing.getDefinedDataAt(was)
                if data is None:
                    continue
                if (clean_conflicting_data and s.is_object and s.size > 0
                        and data.getLength() == s.size
                        and data.getDataType().isEquivalent(Undefined.getUndefinedDataType(s.size))):
                    listing.clearCodeUnits(was, data.getMaxAddress(), False)
                    freed.append((s.was + delta, s.was + delta + s.size - 1))
                    self.data_cleared += 1
                    kept.pop(s.was + delta, None)
                else:
                    kept[s.was + delta] = data.getLength()
            for address, length in sorted(kept.items()):
                log("cellscope: kept data at 0x%08X (%d bytes), may block disassembly"
                    % (address, length))
            if not moved:
                return 0  # the corrected copy was loaded, or this ran before
            # The first label at an address is the one Ghidra shows: a variable's own
            # name before the compiler's (.LANCHOR0).
            for s in sorted(symbols, key=lambda s: (not s.is_object, not s.is_global)):
                at = self.addr(s.address + delta)
                if not self.program.getMemory().contains(at):
                    continue
                if not [x for x in table.getSymbols(at) if str(x.getName()) == s.name]:
                    table.createLabel(at, s.name, SourceType.IMPORTED)
                if s.is_global:
                    table.addExternalEntryPoint(at)
                if s.is_object and s.size > 0 and listing.getDefinedDataAt(at) is None:
                    try:
                        listing.createData(at, Undefined.getUndefinedDataType(s.size))
                    except Exception:
                        pass  # something else is defined there
            # When auto-analysis ran first, it stopped at the data that lay over
            # the code and left a mark there. The way is free now, but only where
            # an instruction would have run into data removed above.
            marks = self.program.getBookmarkManager()
            for mark in list(marks.getBookmarksIterator("Error")):
                if (str(mark.getCategory()) != "Bad Instruction"
                        or "conflicting data" not in str(mark.getComment())):
                    continue
                at = mark.getAddress()
                if not self._runs_into(at, freed):
                    continue
                if listing.getInstructionAt(at) is None:
                    self.flat.disassemble(at)
                if listing.getInstructionAt(at) is not None:
                    marks.removeBookmark(mark)
            return moved
        except Exception as exc:
            self.errors.append("moving symbols: %s" % exc)
            return 0

    def functions_inside(self, bodies, delta: int = 0, own=()) -> list:
        """The functions that start inside another one, as ``(address, name, start of
        the function around it, why)``. *bodies* is start -> end for the functions
        CellScope found. *own* is what ``ProgramMap.ghidra_references`` gives.

        Auto-analysis makes them at global labels in assembly, and behind a function
        whose first instruction branches to the next one, which it takes for a thunk.
        *why* is empty for one that has nothing but what auto-analysis gives it.
        Pressing F there makes exactly the same function, down to its source, so
        nothing in the program says who made it. Otherwise *why* is what shows that
        auto-analysis did not leave it like that.
        PS3_ImportSymbols.py has a copy of this that runs under Jython: change both.
        """
        out = []
        own = {(frm + delta, to + delta, kind) for frm, to, kind in own}
        try:
            starts = sorted(bodies)
            for fn in self.program.getFunctionManager().getFunctions(True):
                at = int(fn.getEntryPoint().getOffset()) - delta
                i = bisect.bisect_left(starts, at) - 1
                if i >= 0 and at not in bodies and at < bodies[starts[i]]:
                    out.append((at + delta, str(fn.getName()), starts[i] + delta,
                                self._not_from_auto_analysis(
                                    fn, starts[i] + delta, bodies[starts[i]] + delta, own)))
        except Exception as exc:
            self.errors.append("functions inside others: %s" % exc)
        return out

    def _not_from_auto_analysis(self, fn, start: int, end: int, own=()) -> str:
        """Why the function *fn* inside ``[start, end)`` has to stay, or ``""`` when
        nothing in it is anyone's work and nothing outside needs it."""
        from ghidra.app.cmd.function import CreateFunctionCmd  # type: ignore
        from ghidra.program.model.symbol import SourceType  # type: ignore

        symbol, user = fn.getSymbol(), SourceType.USER_DEFINED
        if not self.is_analyzed():
            return "auto-analysis has not run"
        if symbol.getSource() == user:
            return "you named it"
        if symbol.getSource() == SourceType.IMPORTED and not symbol.isExternalEntryPoint():
            return "its label is no entry point"
        if (fn.getSignatureSource() in (user, SourceType.IMPORTED) or fn.hasCustomVariableStorage()
                or fn.isInline() or fn.hasNoReturn() or fn.getCallFixup() is not None
                or [v for v in fn.getAllVariables() if v.getSource() == user]):
            return "its flags, signature or variables are set"
        if fn.getComment() or fn.getRepeatableComment() or not fn.getTags().isEmpty():
            return "it has a comment or a tag"
        if [a for a in fn.getFunctionThunkAddresses(False) or [] if int(a.getOffset()) != start]:
            return "another function is a thunk to it"
        if [r for r in self.program.getReferenceManager().getReferencesTo(fn.getEntryPoint())
                if r.getReferenceType().isFlow()
                and not start <= int(r.getFromAddress().getOffset()) < end]:
            return "code outside calls it or jumps to it"
        work = self._your_work_in(fn.getBody(), own)
        if work:
            return work
        # Ghidra follows the code from the entry and leaves out what is in other functions.
        entry = fn.getEntryPoint()
        body = CreateFunctionCmd.getFunctionBody(self.program, entry, False, self._monitor())
        for other in self.program.getFunctionManager().getFunctionsOverlapping(body):
            if not other.getEntryPoint().equals(entry):
                body = body.subtract(other.getBody())
        return "" if fn.getBody().equals(body) else "its body is not the one Ghidra finds"

    def _your_work_in(self, body, own) -> str:
        """What in *body* only you can have put there: a bookmark that is not of an
        analyzer, or a user-defined reference of any kind to or from it. CellScope's own
        references are user-defined too. *own* has those, as (from, to, type), and an
        earlier run may have left them."""
        from ghidra.program.model.symbol import SourceType  # type: ignore

        marks = self.program.getBookmarkManager()
        for kind in [str(k.getTypeString()) for k in marks.getBookmarkTypes()]:
            if kind not in ANALYZER_BOOKMARKS and body.intersects(marks.getBookmarkAddresses(kind)):
                return "it has a bookmark"
        refs = self.program.getReferenceManager()
        found = [r for at in refs.getReferenceSourceIterator(body, True)
                 for r in refs.getReferencesFrom(at)]
        found += [r for at in refs.getReferenceDestinationIterator(body, True)
                  for r in refs.getReferencesTo(at)]
        for r in found:
            if r.getSource() == SourceType.USER_DEFINED and not (r.isMemoryReference() and (
                    int(r.getFromAddress().getOffset()), int(r.getToAddress().getOffset()),
                    str(r.getReferenceType())) in own):
                return "a reference to or from it is yours"
        return ""

    def is_analyzed(self) -> bool:
        """Whether Ghidra's auto-analysis has run on this program."""
        try:
            from ghidra.program.util import GhidraProgramUtilities  # type: ignore

            return bool(GhidraProgramUtilities.isAnalyzed(self.program))
        except Exception:
            return False

    def settle_functions_inside(self, found, *, clean: bool = False, log=print) -> int:
        """Remove what auto-analysis made inside other functions, when asked to.
        *found* is what :meth:`functions_inside` returned. Everything else stays, and
        so do the other pieces of a function around one that stays: it keeps the body
        Ghidra gave it. Returns how many stayed."""
        kept = 0
        try:
            functions = self.program.getFunctionManager()
            # move_symbols can have taken one away since, with a symbol of another place.
            found = [f for f in found if functions.getFunctionAt(self.addr(f[0])) is not None]
            # A function can only be put together when none of its pieces is yours.
            yours = {start for _, _, start, why in found if why}
            for address, name, start, why in found:
                if clean and start not in yours:
                    around = functions.getFunctionAt(self.addr(start))
                    if around is not None and around.isThunk():
                        # Ghidra deletes a thunk with its function. This one is a function.
                        around.setThunkedFunction(None)
                    functions.removeFunction(self.addr(address))  # leaves its name as a label
                    continue
                kept += 1
                self._split.add(start)
                if clean and not why:
                    why = "another function in there stays"
                log("cellscope: kept function %s at 0x%08X, inside the function at 0x%08X%s"
                    % (name, address, start, " (%s)" % why if why else ""))
        except Exception as exc:
            self.errors.append("functions inside others: %s" % exc)
        return kept

    @staticmethod
    def _runs_into(at, freed) -> bool:
        """Whether the 4 bytes at *at* touch one of the ``(first, last)`` ranges."""
        first = int(at.getOffset())
        return any(first <= hi and lo <= first + 3 for lo, hi in freed)

    def create_function(self, address: int, name: str = "", end: Optional[int] = None) -> bool:
        """Make a function at *address*. With *end*, its body is exactly
        ``[address, end)`` as CellScope found it, and Ghidra skips tracing the
        code to find the body itself, which on a big game takes most of an hour."""
        try:
            a = self.addr(address)
            fn = self.flat.getFunctionAt(a)
            if fn is not None and end is not None and end > address:
                # Ghidra's ELF loader makes a function at every .opd entry with
                # a body of one address. Left like that, nothing is inside any
                # function until auto-analysis, and every switch fails.
                self._grow_body(fn, a, end)
            if fn is None and end is not None and end > address:
                fn = self._create_with_body(a, address, end, name)
            if fn is None:
                self.flat.disassemble(a)
                fn = self.flat.createFunction(a, name or None)
            if fn is not None and name:
                from ghidra.program.model.symbol import SourceType  # type: ignore

                fn.setName(name, SourceType.USER_DEFINED)
            if fn is None:
                self.errors.append("function 0x%08X %s: Ghidra did not create it" % (address, name))
            return fn is not None
        except Exception as exc:
            self.errors.append("function 0x%08X %s: %s" % (address, name, exc))
            return False

    def _create_with_body(self, a, address: int, end: int, name: str):
        """The function with body ``[address, end)``, or ``None`` if Ghidra
        refuses it (the caller then lets Ghidra find the body itself)."""
        try:
            from ghidra.program.model.address import AddressSet  # type: ignore
            from ghidra.program.model.symbol import SourceType  # type: ignore

            body = AddressSet(a, self.addr(end - 1))
            if self.program.getListing().getInstructionAt(a) is None:
                # Only inside this body: Ghidra's own disassemble follows the
                # code everywhere it leads, and that is what took the hour.
                from ghidra.app.cmd.disassemble import DisassembleCommand  # type: ignore

                DisassembleCommand(AddressSet(a), body, True).applyTo(self.program, self._monitor())
            source = SourceType.USER_DEFINED if name else SourceType.DEFAULT
            return self.program.getFunctionManager().createFunction(name or None, a, body, source)
        except Exception:
            return None

    def _grow_body(self, fn, a, end: int) -> None:
        """Give an existing function the body ``[a, end)`` when its own is
        smaller. A body Ghidra refuses (it would overlap another function)
        leaves the function as it was. That is no error where a function inside
        it was kept: settle_functions_inside has said so."""
        if int(a.getOffset()) in self._split:
            return
        try:
            from ghidra.program.model.address import AddressSet  # type: ignore

            body = AddressSet(a, self.addr(end - 1))
            if fn.getBody().getNumAddresses() < body.getNumAddresses():
                fn.setBody(body)
        except Exception as exc:
            self.errors.append("body 0x%08X: %s" % (a.getOffset(), exc))

    def disassemble_bodies(self, bodies) -> bool:
        """Disassemble every ``(start, end)`` in one pass, following the code
        only inside those ranges, so switch tables and data between functions
        stay data."""
        try:
            from ghidra.app.cmd.disassemble import DisassembleCommand  # type: ignore
            from ghidra.program.model.address import AddressSet  # type: ignore

            starts, within = AddressSet(), AddressSet()
            for start, end in bodies:
                if end <= start:
                    continue
                starts.add(self.addr(start))
                within.add(self.addr(start), self.addr(end - 1))
            DisassembleCommand(starts, within, True).applyTo(self.program, self._monitor())
            return True
        except Exception as exc:
            self.errors.append("disassembly: %s" % exc)
            return False

    def set_comment(self, address: int, text: str, kind: str = "plate") -> bool:
        try:
            a = self.addr(address)
            if kind == "plate":
                self.flat.setPlateComment(a, text)
            elif kind == "pre":
                self.flat.setPreComment(a, text)
            else:
                self.flat.setEOLComment(a, text)
            return True
        except Exception as exc:
            self.errors.append("comment 0x%08X: %s" % (address, exc))
            return False

    def create_data_string(self, address: int) -> bool:
        try:
            from ghidra.program.model.data import TerminatedStringDataType  # type: ignore

            self.flat.createData(self.addr(address), TerminatedStringDataType())
            return True
        except Exception:
            return False

    # -- references ---------------------------------------------------------

    def add_reference(self, from_addr: int, to_addr: int, kind: str = "data") -> bool:
        """Add a reference Ghidra's analyzer missed (the TOC-relative ones)."""
        try:
            from ghidra.program.model.symbol import RefType, SourceType  # type: ignore

            ref_type = {
                "data": RefType.DATA,
                "read": RefType.READ,
                "call": RefType.UNCONDITIONAL_CALL,
                "branch": RefType.UNCONDITIONAL_JUMP,
            }.get(kind, RefType.DATA)
            self.program.getReferenceManager().addMemoryReference(
                self.addr(from_addr), self.addr(to_addr), ref_type, SourceType.USER_DEFINED, 0
            )
            return True
        except Exception as exc:
            self.errors.append("ref 0x%08X->0x%08X: %s" % (from_addr, to_addr, exc))
            return False

    def _monitor(self):
        if self.monitor is not None:
            return self.monitor
        from ghidra.util.task import TaskMonitor  # type: ignore

        return TaskMonitor.DUMMY

    def set_switch_targets(self, branch_addr: int, targets) -> bool:
        """Tell Ghidra where a computed jump goes, the way its SwitchOverride
        script does: a COMPUTED_JUMP reference to every case, a jump-table
        override the decompiler reads, then a fix-up of the function body so
        the cases become part of the function instead of loose code."""
        try:
            from java.util import ArrayList  # type: ignore

            from ghidra.app.cmd.function import CreateFunctionCmd  # type: ignore
            from ghidra.program.model.pcode import JumpTable  # type: ignore
            from ghidra.program.model.symbol import RefType, SourceType  # type: ignore

            a = self.addr(branch_addr)
            listing = self.program.getListing()
            if listing.getInstructionAt(a) is None:
                self.flat.disassemble(a)
            instr = listing.getInstructionAt(a)
            func = self.program.getFunctionManager().getFunctionContaining(a)
            if instr is None or func is None:
                self.errors.append("switch 0x%08X: no instruction or no function there" % branch_addr)
                return False
            dests = ArrayList()
            for t in targets:
                ta = self.addr(t)
                if listing.getInstructionAt(ta) is None:
                    self.flat.disassemble(ta)
                instr.addMnemonicReference(ta, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED)
                dests.add(ta)
            JumpTable(a, dests, True, 0).writeOverride(func)
            CreateFunctionCmd.fixupFunctionBody(self.program, func, self._monitor())
            return True
        except Exception as exc:
            self.errors.append("switch 0x%08X: %s" % (branch_addr, exc))
            return False

    def set_call_target(self, call_addr: int, target: int, tail: bool = False) -> bool:
        """Point a call through a register at its real target.

        A ``bctrl`` gets a primary CALL_OVERRIDE_UNCONDITIONAL reference, which
        turns the decompiler's indirect call into a direct call to the target.
        A tail call (``bctr``) only gets a COMPUTED_CALL reference: an override
        there would change how the jump is decompiled, and the reference alone
        already shows the target in the listing and in its callers.
        """
        try:
            from ghidra.program.model.listing import CodeUnit  # type: ignore
            from ghidra.program.model.symbol import RefType, SourceType  # type: ignore

            rm = self.program.getReferenceManager()
            ref_type = RefType.COMPUTED_CALL if tail else RefType.CALL_OVERRIDE_UNCONDITIONAL
            ref = rm.addMemoryReference(
                self.addr(call_addr), self.addr(target), ref_type,
                SourceType.USER_DEFINED, CodeUnit.MNEMONIC,
            )
            if not tail:
                rm.setPrimary(ref, True)
            return True
        except Exception as exc:
            self.errors.append("call 0x%08X->0x%08X: %s" % (call_addr, target, exc))
            return False

    def apply_signature(self, address: int, c_declaration: str) -> bool:
        """Parse a C prototype and apply it to the function at *address*."""
        try:
            from ghidra.app.cmd.function import ApplyFunctionSignatureCmd  # type: ignore
            from ghidra.app.util.cparser.C import CParserUtils  # type: ignore
            from ghidra.program.model.symbol import SourceType  # type: ignore

            sig = CParserUtils.parseSignature(None, self.program, c_declaration, True)
            if sig is None:
                self.errors.append("signature 0x%08X: could not parse %s" % (address, c_declaration))
                return False
            cmd = ApplyFunctionSignatureCmd(self.addr(address), sig, SourceType.USER_DEFINED)
            if not cmd.applyTo(self.program, self._monitor()):
                self.errors.append("signature 0x%08X: %s" % (address, cmd.getStatusMsg()))
                return False
            return True
        except Exception as exc:
            self.errors.append("signature 0x%08X: %s" % (address, exc))
            return False

    # -- data types ---------------------------------------------------------

    def create_structure(self, name: str, size: int, fields) -> bool:
        """Create (or replace) a structure type and add it to the program.

        ``fields`` is an iterable of ``(offset, size, field_name, comment)``.
        Gaps are left as undefined bytes, which is what you want: an undefined
        byte reads as "not yet identified", whereas a padding array would claim
        we know something about it.
        """
        try:
            from ghidra.program.model.data import (  # type: ignore
                ByteDataType,
                CategoryPath,
                DataTypeConflictHandler,
                QWordDataType,
                StructureDataType,
                UnsignedIntegerDataType,
                UnsignedShortDataType,
            )

            by_size = {
                1: ByteDataType(),
                2: UnsignedShortDataType(),
                4: UnsignedIntegerDataType(),
                8: QWordDataType(),
            }
            struct = StructureDataType(CategoryPath("/cellscope"), name, size)
            for offset, fsize, fname, comment in fields:
                dt = by_size.get(fsize)
                if dt is None or offset + fsize > size:
                    continue
                try:
                    struct.replaceAtOffset(offset, dt, fsize, fname, comment)
                except Exception:
                    continue
            self.program.getDataTypeManager().addDataType(
                struct, DataTypeConflictHandler.REPLACE_HANDLER
            )
            return True
        except Exception as exc:
            self.errors.append("structure %s: %s" % (name, exc))
            return False

    # -- register context ---------------------------------------------------

    def set_register_everywhere(self, register: str, value: int) -> bool:
        """Set a register's assumed value across every memory block.

        This is how ``r2`` gets applied. Do it *before* auto-analysis if you can:
        the decompiler and the reference analyzer both consult register context,
        so setting r2 first is what makes TOC-relative references resolve on
        their own instead of needing to be injected one at a time.
        """
        try:
            from java.math import BigInteger  # type: ignore

            ctx = self.program.getProgramContext()
            reg = ctx.getRegister(register)
            if reg is None:
                self.errors.append("no register named %s" % register)
                return False
            big = BigInteger(str(value))
            for block in self.program.getMemory().getBlocks():
                try:
                    ctx.setValue(reg, block.getStart(), block.getEnd(), big)
                except Exception:
                    continue
            return True
        except Exception as exc:
            self.errors.append("set %s=0x%X: %s" % (register, value, exc))
            return False

    def set_register_range(self, register: str, start: int, end: int, value: int) -> bool:
        """Set a register's assumed value over ``start..end`` (inclusive).

        For programs with more than one TOC: after the main r2 goes on every
        block, each function in another TOC group gets its own r2 over its
        own body.
        """
        try:
            from java.math import BigInteger  # type: ignore

            ctx = self.program.getProgramContext()
            reg = ctx.getRegister(register)
            if reg is None:
                self.errors.append("no register named %s" % register)
                return False
            ctx.setValue(reg, self.addr(start), self.addr(end), BigInteger(str(value)))
            return True
        except Exception as exc:
            self.errors.append("set %s=0x%X at 0x%08X: %s" % (register, value, start, exc))
            return False

    # -- memory -------------------------------------------------------------

    def image_base(self) -> int:
        try:
            return int(self.program.getImageBase().getOffset())
        except Exception:
            return 0

    def loaded_block_starts(self) -> List[int]:
        """Where each loaded, initialized memory block starts (the real code
        and data, not Ghidra's own header blocks)."""
        try:
            return [int(b.getStart().getOffset()) for b in self.program.getMemory().getBlocks()
                    if b.isInitialized() and b.isLoaded()]
        except Exception:
            return []

    def read_bytes(self, address: int, length: int) -> Optional[bytes]:
        try:
            raw = self.flat.getBytes(self.addr(address), length)
            return bytes((b & 0xFF) for b in raw)
        except Exception:
            return None

    def original_file_bytes(self) -> Optional[bytes]:
        """The file exactly as it was imported, from the copy Ghidra keeps.

        Ghidra stores the original bytes of every imported file inside the
        program, so this works even if the file on disk has since been moved,
        renamed or edited. Unlike the loaded image, it still starts with the ELF
        header, which the analysis core needs.
        """
        try:
            all_file_bytes = list(self.program.getMemory().getAllFileBytes())
            if not all_file_bytes:
                return None
            name = str(self.program.getName())
            chosen = next((fb for fb in all_file_bytes if str(fb.getFilename()) == name), None)
            if chosen is None:
                chosen = max(all_file_bytes, key=lambda fb: int(fb.getSize()))
            size = int(chosen.getSize())
            import jpype  # only reached inside PyGhidra

            buf = jpype.JArray(jpype.JByte)(size)
            got = int(chosen.getOriginalBytes(0, buf))
            return bytes(memoryview(buf))[:got]
        except Exception as exc:
            self.errors.append("original file bytes: %s" % exc)
            return None

    def export_program_bytes(self) -> Optional[bytes]:
        """Dump the loaded program's initialized memory back out as a flat image.

        Lets the analysis core work on exactly what Ghidra has loaded (after any
        manual fixups) instead of re-reading the file from disk.
        """
        try:
            mem = self.program.getMemory()
            blocks = [b for b in mem.getBlocks() if b.isInitialized()]
            if not blocks:
                return None
            lo = min(int(b.getStart().getOffset()) for b in blocks)
            hi = max(int(b.getEnd().getOffset()) + 1 for b in blocks)
            buf = bytearray(hi - lo)
            for b in blocks:
                start = int(b.getStart().getOffset())
                size = int(b.getSize())
                data = self.flat.getBytes(b.getStart(), size)
                buf[start - lo : start - lo + size] = bytes((x & 0xFF) for x in data)
            return bytes(buf)
        except Exception as exc:
            self.errors.append("export bytes: %s" % exc)
            return None


_GHIDRA_DRIVE_PATH = re.compile(r"^/[A-Za-z]:[/\\]")


def native_path(path: Any) -> Optional[str]:
    """Turn a path as Ghidra reports it into one Python's open() accepts.

    Ghidra stores Windows paths URL-style, as ``/C:/dir/file.elf``. Python on
    Windows cannot open that (the leading slash makes it invalid), so drop the
    slash in front of a drive letter. Every other path is returned unchanged.
    """
    if path is None:
        return None
    text = str(path)
    if _GHIDRA_DRIVE_PATH.match(text):
        text = text[1:]
    return text


def _lookup(g: Any, name: str) -> Any:
    """``g[name]``, or None.

    Never ``g.get(name)``: PyGhidra passes a script's globals as a ``dict``
    subclass that creates ``currentProgram`` and the flat-API methods on demand
    in ``__missing__``. ``dict.get`` bypasses ``__missing__``, so every name
    looked up that way comes back as None and the script concludes no program
    is open. Found by running the scripts inside Ghidra 12.2 / PyGhidra 3.2.
    """
    try:
        return g[name]
    except (KeyError, AttributeError):
        return None


def facade_from_globals(g: dict) -> Optional[GhidraFacade]:
    """Build a facade from a script's injected globals.

    PyGhidra and Jython both inject ``currentProgram`` plus the flat API methods
    into the script's namespace; ``GhidraScript`` itself is not always reachable
    as an object, so we synthesise a shim exposing the calls we use.
    """
    program = _lookup(g, "currentProgram")
    if program is None:
        return None

    class _FlatShim:
        def __getattr__(self, item):
            fn = _lookup(g, item)
            if fn is None:
                raise AttributeError(item)
            return fn

        def getCurrentProgram(self):
            return program

    return GhidraFacade(_FlatShim(), program, _lookup(g, "monitor"))
