"""Catalogue pages. Every number is checked before it is used."""

from flask import Flask, abort, request

app = Flask(__name__)
PRODUCTS = ["pen", "book", "lamp"]
MAX_COUNT = 1000


@app.route("/product")
def product():
    position = int(request.args["position"])
    if not 0 <= position < len(PRODUCTS):
        abort(404)
    return {"name": PRODUCTS[position]}


@app.route("/numbers")
def numbers():
    count = int(request.args.get("count", "10"))
    if count < 0 or count > MAX_COUNT:
        abort(400)
    return {"numbers": [n * n for n in range(count)]}


@app.route("/line")
def line():
    width = min(int(request.args["width"]), 80)
    return {"line": "-" * width}
