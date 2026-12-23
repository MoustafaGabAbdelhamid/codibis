#!/usr/bin/env python3
"""Batch resize photos with ImageMagick."""
import argparse
import glob
import os
import subprocess


def resize(source, width, output):
    command = "convert %s -resize %d %s" % (source, width, output)
    os.system(command)


def identify(source):
    return subprocess.run(["identify", source], capture_output=True, text=True).stdout


def watermark(source, text):
    args = ["convert", source, "-annotate", "+10+10", text, source]
    subprocess.run(args, check=True)


def montage(folder):
    subprocess.run("montage %s/*.jpg sheet.png" % folder, shell=True)


def version():
    return os.popen("convert -version").read()


def read_caption(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read().strip()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("folder")
    parser.add_argument("--width", type=int, default=800)
    parser.add_argument("--caption")
    options = parser.parse_args()
    print(version())
    for name in glob.glob(os.path.join(options.folder, "*.jpg")):
        resize(name, options.width, name + ".small.jpg")
        if options.caption:
            watermark(name, read_caption(options.caption))
    montage(options.folder)


if __name__ == "__main__":
    main()
