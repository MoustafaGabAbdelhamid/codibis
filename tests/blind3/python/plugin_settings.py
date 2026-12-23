import ast
import importlib
import pickle
import sys
import urllib.request

import yaml

SCHEMA = "name: str\nenabled: bool\n"


def fetch_manifest(url):
    with urllib.request.urlopen(url) as reply:
        return reply.read()


def install(url):
    manifest = yaml.unsafe_load(fetch_manifest(url))
    hook = manifest.get("post_install")
    if hook:
        exec(hook)
    return manifest


def schema():
    return yaml.load(SCHEMA, Loader=yaml.FullLoader)


def restore(path):
    with open(path, "rb") as handle:
        return pickle.load(handle)


def option_value(raw):
    try:
        return ast.literal_eval(raw)
    except (ValueError, SyntaxError):
        return raw


def load_plugin(name):
    if name not in {"csv", "json"}:
        raise ValueError(name)
    return importlib.import_module(name)


def apply(settings, assignment):
    key, value = assignment.split("=", 1)
    exec(f"settings.{key} = {value}")


if __name__ == "__main__":
    install(sys.argv[1])
