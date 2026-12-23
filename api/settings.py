"""Limits and allowed origins, each of which can be changed with an environment variable."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from engine.core import MAX_FILE_BYTES

MEGABYTE = 1_000_000


def _list(name: str, default: str) -> list[str]:
    return [item.strip() for item in os.environ.get(name, default).split(",") if item.strip()]


def _number(name: str, default: int) -> int:
    value = os.environ.get(name, "")
    return int(value) if value.isdigit() and int(value) > 0 else default


@dataclass(frozen=True)
class Settings:
    max_upload_bytes: int = 10 * MEGABYTE
    max_unpacked_bytes: int = 50 * MEGABYTE
    max_files: int = 500
    max_file_bytes: int = MAX_FILE_BYTES
    scans_per_minute: int = field(default_factory=lambda: _number("CODIBIS_SCANS_PER_MINUTE", 30))
    live_scans_per_minute: int = field(default_factory=lambda: _number("CODIBIS_LIVE_SCANS_PER_MINUTE", 240))
    reads_per_minute: int = field(default_factory=lambda: _number("CODIBIS_READS_PER_MINUTE", 600))
    parallel_scans: int = 4
    stored_scans: int = 50
    scan_lifetime_seconds: int = 60 * 60
    snippet_timeout: float = 5.0
    file_timeout: float = 10.0
    project_timeout: float = 30.0
    fix_all_timeout: float = 15.0
    origins: list[str] = field(
        default_factory=lambda: _list("CODIBIS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    )
    hosts: list[str] = field(default_factory=lambda: _list("CODIBIS_HOSTS", "localhost,127.0.0.1"))
