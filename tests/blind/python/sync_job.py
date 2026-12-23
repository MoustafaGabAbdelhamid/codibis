"""Pushes build artefacts to the mirror hosts."""
import logging
import subprocess
import sys
from pathlib import Path

log = logging.getLogger("sync")

HOSTS = ("mirror-a", "mirror-b")
BUILD = Path("/opt/build/out")


def run(cmd):
    log.info("running %s", cmd)
    return subprocess.run(cmd, shell=True, check=False).returncode


def push(host):
    if host not in HOSTS:
        raise ValueError(host)
    return subprocess.run(["rsync", "-az", f"{BUILD}/", f"{host}:/srv/www/"]).returncode


def tag(version):
    subprocess.check_call("git tag v" + version, shell=True, cwd=BUILD)


def clean():
    subprocess.check_call("rm -rf /opt/build/tmp/*", shell=True)


def read_manifest():
    return (BUILD / "manifest.txt").read_text()


def read_artifact(name):
    return (BUILD / name).read_bytes()


def main():
    for host in HOSTS:
        code = push(host)
        if code:
            sys.exit(code)
    clean()


if __name__ == "__main__":
    main()
