import marshal
import os
import pickle
import sys

import dill

PLUGIN_DIR = os.path.join(os.path.dirname(__file__), "plugins")
BUILTIN = {"hello": "print('hello from plugin')"}


def run_builtin(name):
    source = BUILTIN["hello"]
    exec(source)


def run_plugin(name):
    path = os.path.join(PLUGIN_DIR, name + ".py")
    with open(path) as fh:
        code = fh.read()
    exec(compile(code, path, "exec"), {"__name__": name})


def run_compiled(blob):
    code = marshal.loads(blob)
    exec(code)


def restore_job(stream):
    job = dill.load(stream)
    return job()


def restore_from_stdin():
    payload = sys.stdin.buffer.read()
    header, body = payload[:4], payload[4:]
    if header != b"JOB1":
        raise SystemExit("bad header")
    return pickle.loads(body)


def call_hook(expression, context):
    return eval(expression, {}, context)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        run_plugin(sys.argv[1])
    else:
        run_builtin("hello")
