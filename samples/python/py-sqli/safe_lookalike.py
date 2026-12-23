"""Looks like string-built SQL, but no visitor text can reach the query."""

import sqlite3

from flask import Flask, abort, jsonify, request

app = Flask(__name__)
TABLE = "products"
SORTABLE = {"name", "price", "stock"}


def cursor():
    return sqlite3.connect("shop.db").cursor()


@app.route("/products")
def products():
    column = request.args.get("sort", "name")
    if column not in SORTABLE:
        abort(400)
    cur = cursor()
    cur.execute(f"SELECT id, name FROM {TABLE} ORDER BY {column}")
    return jsonify(cur.fetchall())


@app.route("/product")
def product():
    pid = int(request.args["id"])
    cur = cursor()
    cur.execute("SELECT id, name FROM products WHERE id = " + str(pid))
    return jsonify(cur.fetchall())


@app.route("/several")
def several():
    ids = request.args.getlist("id")
    marks = ",".join("?" * len(ids))
    cur = cursor()
    cur.execute(f"SELECT id, name FROM products WHERE id IN ({marks})", ids)
    return jsonify(cur.fetchall())
