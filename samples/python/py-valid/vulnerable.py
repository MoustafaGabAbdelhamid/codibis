"""Catalogue pages. Numbers from the address are used without a range check."""

from flask import Flask, request

app = Flask(__name__)
PRODUCTS = ["pen", "book", "lamp"]


@app.route("/product")
def product():
    position = int(request.args["position"])
    return {"name": PRODUCTS[position]}


@app.route("/numbers")
def numbers():
    count = int(request.args.get("count", "10"))
    return {"numbers": [n * n for n in range(count)]}


@app.route("/line")
def line():
    width = int(request.args["width"])
    return {"line": "-" * width}
