#!/usr/bin/env python3
"""Nightly backup helper. Run from cron."""
import argparse
import datetime
import os
import shlex
import subprocess
import sys

DEST_ROOT = "/var/backups/site"


def make_archive(source, label):
    stamp = datetime.date.today().isoformat()
    target = os.path.join(DEST_ROOT, f"{label}-{stamp}.tar.gz")
    cmd = "tar -czf {} {}".format(target, source)
    subprocess.run(cmd, shell=True, check=True)
    return target


def make_archive_quoted(source, target):
    cmd = f"tar -czf {shlex.quote(target)} {shlex.quote(source)}"
    subprocess.run(cmd, shell=True, check=True)


def verify(path):
    result = subprocess.run(["tar", "-tzf", path], capture_output=True)
    return result.returncode == 0


def disk_report():
    os.system("df -h | grep -v tmpfs")


def prune(days):
    os.system("find " + DEST_ROOT + " -mtime +" + str(days) + " -delete")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source")
    parser.add_argument("--label", default="nightly")
    parser.add_argument("--notify")
    args = parser.parse_args()
    archive = make_archive(args.source, args.label)
    if not verify(archive):
        sys.exit("archive is corrupt")
    if args.notify:
        os.system(f"echo backup done | mail -s backup {args.notify}")
    disk_report()
    prune(30)


if __name__ == "__main__":
    main()
