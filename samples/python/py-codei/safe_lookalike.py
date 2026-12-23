"""Functions called eval or exec that do not run visitor text as Python."""

import re

from flask import Flask, abort, request

app = Flask(__name__)


@app.route("/sum")
def total():
    terms = request.args["terms"]
    if not re.fullmatch(r"[0-9+\- ]{1,40}", terms):
        abort(400)
    return {"result": eval(terms)}


def constant_table():
    return [eval(text) for text in ("2 ** 8", "2 ** 16")]


def evaluate(model, frame):
    model.eval()
    return frame.eval("price * amount")


def describe():
    return "Never call eval(request.args['x']) or exec(code)."
