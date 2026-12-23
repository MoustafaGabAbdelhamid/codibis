"""Shop search. The SQL text is built from what the visitor sends."""

import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def cursor():
    return sqlite3.connect("shop.db").cursor()


@app.route("/user")
def get_user():
    uid = request.args["id"]
    query = "SELECT id, name FROM users WHERE id = " + uid
    cur = cursor()
    cur.execute(query)
    return jsonify(cur.fetchall())


@app.route("/search")
def search():
    term = request.args.get("q", "")
    cur = cursor()
    cur.execute(f"SELECT id, name FROM products WHERE name LIKE '%{term}%'")
    return jsonify(cur.fetchall())


@app.route("/orders", methods=["POST"])
def orders():
    status = request.form["status"]
    cur = cursor()
    cur.execute("SELECT id, total FROM orders WHERE status = '%s'" % status)
    return jsonify(cur.fetchall())
