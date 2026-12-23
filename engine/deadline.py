"""A time budget per file, so one strange file cannot block the tool."""

from __future__ import annotations

from time import perf_counter


class ScanTimeout(Exception):
    """Raised inside an analyzer when a file uses up its time budget."""


class Deadline:
    __slots__ = ("_end", "_count")

    def __init__(self, seconds: float) -> None:
        self._end = perf_counter() + seconds
        self._count = 0

    def check(self) -> None:
        """Cheap enough to call for every syntax node: looks at the clock every 64 calls."""
        self._count += 1
        if self._count & 63 == 0 and perf_counter() > self._end:
            raise ScanTimeout

    @property
    def expired(self) -> bool:
        return perf_counter() > self._end
