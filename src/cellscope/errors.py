"""Error types for cellscope.

Design rule: the parser never raises bare ValueError/IndexError out to a caller.
Every failure carries enough context (offset, structure, what was expected) that
you can tell "this file is not what I think it is" apart from "this file is fine
and my parser is wrong". That distinction is the whole reason the old toolkit
was painful to debug.
"""

from __future__ import annotations


class CellScopeError(Exception):
    """Base class for everything this package raises."""


class ReadError(CellScopeError):
    """A read went outside the buffer, or the buffer was too short."""

    def __init__(self, offset: int, size: int, limit: int, what: str = "") -> None:
        self.offset = offset
        self.size = size
        self.limit = limit
        self.what = what
        detail = f" while reading {what}" if what else ""
        super().__init__(
            f"out-of-bounds read{detail}: "
            f"{size} byte(s) at 0x{offset:X} exceeds buffer of 0x{limit:X}"
        )


class NotAnElfError(CellScopeError):
    """The file does not start with an ELF magic."""


class EncryptedFileError(CellScopeError):
    """The file is a signed/encrypted SELF (fSELF), not a plain ELF.

    Carries the detected SCE header info so the caller can print something
    actionable instead of "invalid ELF".
    """

    def __init__(self, sce_type: str, detail: str = "") -> None:
        self.sce_type = sce_type
        super().__init__(
            f"file is a {sce_type} (signed/encrypted SCE container), not a decrypted ELF. "
            f"Decrypt it first (scetool / a CFW memory dump of the running module). {detail}".strip()
        )


class UnsupportedElfError(CellScopeError):
    """A valid ELF, but not one this toolkit knows how to analyze."""


class StructureError(CellScopeError):
    """A PS3 metadata structure failed a sanity check.

    ``soft`` marks a failure that the caller is expected to tolerate (skip this
    one table and keep going) rather than abort on.
    """

    def __init__(self, what: str, offset: int, reason: str, soft: bool = False) -> None:
        self.what = what
        self.offset = offset
        self.reason = reason
        self.soft = soft
        super().__init__(f"{what} at 0x{offset:X}: {reason}")


class SignatureError(CellScopeError):
    """Signature generation could not produce a usable pattern."""
