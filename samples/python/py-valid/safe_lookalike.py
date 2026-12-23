"""Numbers from the address that can never leave a sensible range."""

from flask import Flask, abort, request

app = Flask(__name__)
COLOURS = ["red", "green", "blue"]
STOCK = {1: "pen", 2: "book"}


@app.route("/colour")
def colour():
    number = int(request.args["number"])
    return {"colour": COLOURS[number % len(COLOURS)]}


@app.route("/page")
def page():
    start = int(request.args["start"])
    return {"items": COLOURS[start : start + 10]}


@app.route("/stock")
def stock():
    try:
        return {"name": COLOURS[int(request.args["id"])]}
    except IndexError:
        abort(404)


@app.route("/article")
def article():
    number = int(request.args["id"])
    if number in STOCK:
        return {"name": STOCK[number]}
    abort(404)
