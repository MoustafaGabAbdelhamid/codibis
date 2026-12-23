"""Reads uploads safely. Nothing is ever written to disk.

Archives are unpacked in memory. An archive is refused as a whole when one
entry would leave its folder (zip slip), is a symbolic link, or when the
unpacked data would exceed the limits (zip bomb).
"""

from __future__ import annotations

import io
import re
import stat
import struct
import zipfile
import zlib
from dataclasses import dataclass, field

from engine.collect import display_name, is_ignored
from engine.core import detect_language
from engine.models import FileIssue

from .settings import Settings

_CHUNK = 64 * 1024
# Python limits how much it unpacks at a time only for these two. With bzip2 or LZMA one
# small read can fill the memory before any check runs.
_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")


class UploadError(Exception):
    """The upload is refused. ``status`` is the HTTP status code for the client."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status = status


@dataclass
class Unpacked:
    files: dict[str, bytes] = field(default_factory=dict)
    issues: list[FileIssue] = field(default_factory=list)
    project: str = ""


def is_archive(name: str, data: bytes) -> bool:
    return data.startswith(_MAGIC) or name.lower().endswith(".zip")


def _check_name(name: str) -> str:
    """Refuse names that point outside the archive's own folder."""
    path = name.replace("\\", "/")
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path) or ".." in path.split("/") or "\0" in path:
        raise UploadError("The archive was refused: one entry points outside its own folder.")
    return display_name(path)


def _read_entry(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, limit: int) -> bytes:
    """Read at most ``limit`` bytes, whatever size the archive claims."""
    parts, size = [], 0
    with archive.open(entry) as stream:
        while chunk := stream.read(_CHUNK):
            size += len(chunk)
            if size > limit:
                raise UploadError("The archive was refused: it unpacks to more data than allowed.", 413)
            parts.append(chunk)
    return b"".join(parts)


def unpack(data: bytes, settings: Settings) -> Unpacked:
    result = Unpacked()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [entry for entry in archive.infolist() if not entry.is_dir()]
            if len(entries) > settings.max_files:
                raise UploadError(f"The archive has more than {settings.max_files} files.", 413)
            if sum(entry.file_size for entry in entries) > settings.max_unpacked_bytes:
                raise UploadError("The archive was refused: it unpacks to more data than allowed.", 413)
            remaining = settings.max_unpacked_bytes
            for entry in entries:
                name = _check_name(entry.filename)
                if stat.S_ISLNK(entry.external_attr >> 16):
                    raise UploadError("The archive was refused: it contains a symbolic link.")
                if entry.flag_bits & 0x1:
                    raise UploadError("The archive is protected with a password.")
                if entry.compress_type not in _METHODS:
                    raise UploadError("The archive uses an unusual compression method. Make a normal .zip file.")
                if is_ignored(name):
                    continue
                if detect_language(name) is None:
                    result.files.setdefault(name, b"")  # listed as unsupported, content not needed
                    continue
                if entry.file_size > settings.max_file_bytes:
                    result.issues.append(_too_large(name, settings))
                    continue
                if name in result.files:
                    message = "Skipped, because the archive has a second file with this name."
                    result.issues.append(FileIssue(file=name, kind="unsupported", message=message))
                    continue
                content = _read_entry(archive, entry, min(remaining, settings.max_file_bytes))
                remaining -= len(content)
                result.files[name] = content
    except (zipfile.BadZipFile, zlib.error, struct.error, EOFError, OSError, RuntimeError, NotImplementedError, ValueError, OverflowError) as exc:
        raise UploadError("The archive is damaged or is not a real .zip file.") from exc
    _drop_common_folder(result)
    return result


def _too_large(name: str, settings: Settings) -> FileIssue:
    limit = settings.max_file_bytes // 1_000_000
    return FileIssue(file=name, kind="too_large", message=f"Skipped, because the file is larger than {limit} MB.")


def _drop_common_folder(result: Unpacked) -> None:
    """``shop/app.py`` and ``shop/tools/a.c`` become ``app.py`` and ``tools/a.c`` in project "shop"."""
    names = [*result.files, *[issue.file for issue in result.issues]]
    folders = {name.split("/", 1)[0] for name in names}
    if len(folders) != 1 or not names or any("/" not in name for name in names):
        return
    folder = folders.pop()
    result.project = folder
    result.files = {name.split("/", 1)[1]: content for name, content in result.files.items()}
    for issue in result.issues:
        issue.file = issue.file.split("/", 1)[1]


def _free_name(name: str, taken: dict[str, bytes]) -> str:
    """Two uploads with one name must both be scanned, so the second becomes "app (2).py"."""
    if name not in taken:
        return name
    stem, dot, suffix = name.rpartition(".")
    number = 2
    while (candidate := f"{stem or suffix} ({number}){dot + suffix if stem else ''}") in taken:
        number += 1
    return candidate


def gather(uploads: list[tuple[str, bytes]], settings: Settings) -> Unpacked:
    """Combine uploaded files and archives into one set of project files."""
    result = Unpacked()
    for name, data in uploads:
        if is_archive(name, data):
            inner = unpack(data, settings)
            for inner_name, content in inner.files.items():
                result.files[_free_name(inner_name, result.files)] = content
            result.issues.extend(inner.issues)
            result.project = result.project or inner.project or display_name(name).rsplit("/", 1)[-1].removesuffix(".zip")
        elif len(data) > settings.max_file_bytes:
            result.issues.append(_too_large(display_name(name), settings))
        else:
            result.files[_free_name(display_name(name), result.files)] = data
    if len(result.files) > settings.max_files:
        raise UploadError(f"The project has more than {settings.max_files} files.", 413)
    return result
