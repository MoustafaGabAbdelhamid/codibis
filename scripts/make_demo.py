"""Packs the demo project into the two archives used in the demo and by the web app.

Run it again after changing anything in samples/project.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROJECT = ROOT / "samples" / "project"
TARGETS = (ROOT / "samples" / "demo", ROOT / "web" / "public" / "demo")
ARCHIVES = {"vulnerable": "corner-shop.zip", "fixed": "corner-shop-fixed.zip"}
FIXED_DATE = (2026, 1, 1, 0, 0, 0)  # the same input always gives the same archive


def pack(folder: Path, target: Path) -> int:
    files = sorted(path for path in folder.rglob("*") if path.is_file() and "__pycache__" not in path.parts)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in files:
            name = f"corner-shop/{path.relative_to(folder).as_posix()}"
            entry = zipfile.ZipInfo(name, FIXED_DATE)
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, path.read_bytes())
    return len(files)


def main() -> None:
    for target in TARGETS:
        target.mkdir(parents=True, exist_ok=True)
        for version, name in ARCHIVES.items():
            count = pack(PROJECT / version, target / name)
            print(f"{(target / name).relative_to(ROOT).as_posix()}: {count} files")


if __name__ == "__main__":
    main()
