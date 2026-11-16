"""Bounds-checked, endian-explicit binary reader.

Everything above this layer reads through ``BinaryReader``. There is no raw
``struct.unpack`` scattered through the parsers, so a malformed file produces a
``ReadError`` naming the field instead of a traceback from somewhere in the
middle of a struct definition.
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple

from ..errors import ReadError

BIG = ">"
LITTLE = "<"


class BinaryReader:
    """A cursor over an immutable byte buffer.

    Parameters
    ----------
    data:
        The bytes to read.
    endian:
        ``">"`` (big) or ``"<"`` (little). PS3 PPU images are always big-endian;
        the parameter exists so the same reader can chew on little-endian
        artifacts (host-side caches, some tool outputs) without a second class.
    base:
        Value added to ``offset`` when reporting errors, so a reader created as a
        window into a larger file still reports file-absolute offsets.
    """

    __slots__ = ("_data", "_endian", "_pos", "_base")

    def __init__(self, data: bytes, endian: str = BIG, base: int = 0) -> None:
        if endian not in (BIG, LITTLE):
            raise ValueError(f"endian must be '>' or '<', got {endian!r}")
        self._data = data
        self._endian = endian
        self._pos = 0
        self._base = base

    # -- properties ---------------------------------------------------------

    @property
    def data(self) -> bytes:
        return self._data

    @property
    def endian(self) -> str:
        return self._endian

    @property
    def size(self) -> int:
        return len(self._data)

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def big_endian(self) -> bool:
        return self._endian == BIG

    # -- cursor -------------------------------------------------------------

    def seek(self, offset: int) -> "BinaryReader":
        if offset < 0 or offset > len(self._data):
            raise ReadError(offset + self._base, 0, len(self._data), "seek")
        self._pos = offset
        return self

    def skip(self, n: int) -> "BinaryReader":
        return self.seek(self._pos + n)

    def tell(self) -> int:
        return self._pos

    def at(self, offset: int) -> "BinaryReader":
        """Return an independent reader over the same buffer, positioned at *offset*."""
        r = BinaryReader(self._data, self._endian, self._base)
        r.seek(offset)
        return r

    def window(self, offset: int, size: int) -> "BinaryReader":
        """A reader over ``data[offset:offset+size]``, reporting absolute offsets."""
        self._check(offset, size, "window")
        return BinaryReader(
            self._data[offset : offset + size], self._endian, self._base + offset
        )

    # -- primitives ---------------------------------------------------------

    def _check(self, offset: int, size: int, what: str) -> None:
        if offset < 0 or size < 0 or offset + size > len(self._data):
            raise ReadError(offset + self._base, size, len(self._data), what)

    def bytes(self, n: int, what: str = "bytes") -> bytes:
        self._check(self._pos, n, what)
        out = self._data[self._pos : self._pos + n]
        self._pos += n
        return out

    def bytes_at(self, offset: int, n: int, what: str = "bytes") -> bytes:
        self._check(offset, n, what)
        return self._data[offset : offset + n]

    def _unpack(self, fmt: str, size: int, what: str) -> int:
        self._check(self._pos, size, what)
        (value,) = struct.unpack_from(self._endian + fmt, self._data, self._pos)
        self._pos += size
        return value

    def u8(self, what: str = "u8") -> int:
        return self._unpack("B", 1, what)

    def i8(self, what: str = "i8") -> int:
        return self._unpack("b", 1, what)

    def u16(self, what: str = "u16") -> int:
        return self._unpack("H", 2, what)

    def i16(self, what: str = "i16") -> int:
        return self._unpack("h", 2, what)

    def u32(self, what: str = "u32") -> int:
        return self._unpack("I", 4, what)

    def i32(self, what: str = "i32") -> int:
        return self._unpack("i", 4, what)

    def u64(self, what: str = "u64") -> int:
        return self._unpack("Q", 8, what)

    def i64(self, what: str = "i64") -> int:
        return self._unpack("q", 8, what)

    # -- offset-addressed variants (no cursor movement) ---------------------

    def u8_at(self, offset: int, what: str = "u8") -> int:
        return self.at(offset).u8(what)

    def u16_at(self, offset: int, what: str = "u16") -> int:
        return self.at(offset).u16(what)

    def u32_at(self, offset: int, what: str = "u32") -> int:
        return self.at(offset).u32(what)

    def u64_at(self, offset: int, what: str = "u64") -> int:
        return self.at(offset).u64(what)

    # -- strings ------------------------------------------------------------

    def cstring(self, max_len: int = 4096, what: str = "cstring") -> str:
        start = self._pos
        end = self._data.find(b"\x00", start, min(start + max_len, len(self._data)))
        if end < 0:
            raise ReadError(start + self._base, max_len, len(self._data), what)
        raw = self._data[start:end]
        self._pos = end + 1
        return raw.decode("utf-8", errors="replace")

    def cstring_at(self, offset: int, max_len: int = 4096, what: str = "cstring") -> str:
        return self.at(offset).cstring(max_len, what)

    def try_cstring_at(self, offset: int, max_len: int = 4096) -> Optional[str]:
        """Like :meth:`cstring_at` but returns ``None`` instead of raising."""
        try:
            return self.cstring_at(offset, max_len)
        except ReadError:
            return None

    # -- searching ----------------------------------------------------------

    def find(self, needle: bytes, start: int = 0, end: Optional[int] = None) -> int:
        return self._data.find(needle, start, end if end is not None else len(self._data))

    def find_all(self, needle: bytes, align: int = 1):
        pos = 0
        n = len(self._data)
        while pos < n:
            hit = self._data.find(needle, pos)
            if hit < 0:
                return
            if align == 1 or hit % align == 0:
                yield hit
            pos = hit + 1

    def __len__(self) -> int:  # pragma: no cover - trivial
        return len(self._data)

    def __repr__(self) -> str:  # pragma: no cover - debug aid
        return (
            f"<BinaryReader size=0x{len(self._data):X} pos=0x{self._pos:X} "
            f"endian={'BE' if self.big_endian else 'LE'}>"
        )


def hexdump(data: bytes, base: int = 0, width: int = 16, limit: int = 256) -> str:
    """Small hexdump helper used in diagnostics and CLI output."""
    lines = []
    view = data[:limit]
    for off in range(0, len(view), width):
        chunk = view[off : off + width]
        hexs = " ".join(f"{b:02X}" for b in chunk).ljust(width * 3 - 1)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + off:08X}  {hexs}  |{text}|")
    if len(data) > limit:
        lines.append(f"... ({len(data) - limit} more bytes)")
    return "\n".join(lines)


def align_up(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


def split_hi_lo(value: int) -> Tuple[int, int]:
    """Split a 32-bit address into the (hi, lo) pair a ``lis``/``ori`` uses."""
    return (value >> 16) & 0xFFFF, value & 0xFFFF
