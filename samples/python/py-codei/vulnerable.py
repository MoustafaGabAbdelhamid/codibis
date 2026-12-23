"""Price calculator. The formula is run as Python code."""

from flask import Flask, request

app = Flask(__name__)


@app.route("/calculate")
def calculate():
    formula = request.args["formula"]
    return {"result": eval(formula)}


@app.route("/discount", methods=["POST"])
def discount():
    scope = {"price": 100}
    exec(request.form["rule"], scope)
    return {"price": scope["price"]}


def filter_rows(rows, condition):
    return [row for row in rows if eval(condition, {"row": row})]
