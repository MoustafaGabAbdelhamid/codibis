import os

import yaml

DEFAULTS = """
retries: 3
timeout: 10
"""


def load_defaults():
    return yaml.load(DEFAULTS, Loader=yaml.Loader)


def load_user_config(path):
    with open(path) as handle:
        return yaml.load(handle, Loader=yaml.FullLoader)


def load_strict(path):
    with open(path) as handle:
        return yaml.safe_load(handle)


def parse_upload(text):
    return yaml.load(text, Loader=yaml.SafeLoader)


def parse_message(body):
    document = body.decode("utf-8")
    return yaml.load(document, Loader=yaml.Loader)


def apply_overrides(config, pairs):
    for pair in pairs:
        key, _, value = pair.partition("=")
        config[key] = eval(value)
    return config


def env_flags():
    raw = os.environ.get("APP_FLAGS", "{}")
    return eval(raw, {"__builtins__": {}})


def version_tuple():
    return eval("(2, 4, 1)")
