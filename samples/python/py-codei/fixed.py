"""Price calculator. Input is read as a value or chosen from known actions."""

import ast

from flask import Flask, abort, request

app = Flask(__name__)
DISCOUNTS = {
    "none": lambda price: price,
    "student": lambda price: price * 0.8,
    "sale": lambda price: price - 10,
}
CONDITIONS = {
    "in_stock": lambda row: row["stock"] > 0,
    "cheap": lambda row: row["price"] < 20,
}


@app.route("/calculate")
def calculate():
    formula = request.args["formula"]
    return {"result": ast.literal_eval(formula)}


@app.route("/discount", methods=["POST"])
def discount():
    rule = DISCOUNTS.get(request.form["rule"])
    if rule is None:
        abort(400)
    return {"price": rule(100)}


def filter_rows(rows, condition):
    return [row for row in rows if CONDITIONS[condition](row)]
