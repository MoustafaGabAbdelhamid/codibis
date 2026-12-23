import argparse
import os
import pickle
import subprocess

import yaml


def load_state(path):
    with open(path, "rb") as handle:
        return pickle.load(handle)


def load_jobs(text):
    return yaml.safe_load(text)


def start(program, *arguments):
    return subprocess.call([program, *arguments])


def archive(folder, name):
    os.system("tar czf /backup/" + name + ".tgz " + folder)


def rotate(days):
    os.system("find /backup -mtime +%d -delete" % days)


def label(kind):
    if kind == "full":
        return "full"
    return "partial"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder")
    parser.add_argument("--kind")
    parser.add_argument("--days", type=int, default=30)
    options = parser.parse_args()
    archive(options.folder, label(options.kind))
    rotate(options.days)
    start("sync")


if __name__ == "__main__":
    main()
