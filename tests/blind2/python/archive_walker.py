"""Generators for browsing unpacked archives."""
import shutil
import tarfile
from pathlib import Path

WORKDIR = Path("/var/lib/unpack")


def members(bundle: str):
    with tarfile.open(WORKDIR / bundle) as tar:
        for info in tar:
            if info.isfile():
                yield info.name


def read_member(job: str, member: str) -> bytes:
    source = WORKDIR.joinpath(job, member)
    return source.read_bytes()


def read_member_safe(job: str, member: str) -> bytes:
    base = (WORKDIR / "jobs").resolve()
    source = (base / job / member).resolve()
    source.relative_to(base)
    return source.read_bytes()


def purge(job: str) -> None:
    if job in {".", ".."} or "/" in job or "\\" in job:
        raise ValueError("bad job name")
    shutil.rmtree(WORKDIR / job)


def manifest_lines():
    with (WORKDIR / "manifest.lst").open() as handle:
        for line in handle:
            yield line.rstrip()


def copy_listed(destination: Path):
    for name in manifest_lines():
        shutil.copy(WORKDIR / name, destination / name)
