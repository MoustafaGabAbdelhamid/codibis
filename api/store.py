"""Keeps recent scans in memory so their reports can be opened. Nothing goes to disk."""

from __future__ import annotations

import secrets
import threading
import time
from collections import OrderedDict

from engine.models import ScanResult


class ScanStore:
    def __init__(self, size: int, lifetime: float) -> None:
        self._size = size
        self._lifetime = lifetime
        self._items: OrderedDict[str, tuple[float, ScanResult]] = OrderedDict()
        self._lock = threading.Lock()

    def add(self, result: ScanResult) -> str:
        """Store a scan under an id that cannot be guessed."""
        result.scan_id = secrets.token_urlsafe(16)
        with self._lock:
            self._forget_old()
            self._items[result.scan_id] = (time.monotonic(), result)
            while len(self._items) > self._size:
                self._items.popitem(last=False)
        return result.scan_id

    def get(self, scan_id: str) -> ScanResult | None:
        with self._lock:
            self._forget_old()
            entry = self._items.get(scan_id)
        return entry[1] if entry else None

    def _forget_old(self) -> None:
        limit = time.monotonic() - self._lifetime
        while self._items and next(iter(self._items.values()))[0] < limit:
            self._items.popitem(last=False)
