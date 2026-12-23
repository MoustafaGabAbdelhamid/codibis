"""Shop search. Every value is passed separately from the SQL text."""

import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def cursor():
    return sqlite3.connect("shop.db").cursor()


@app.route("/user")
def get_user():
    uid = request.args["id"]
    cur = cursor()
    cur.execute("SELECT id, name FROM users WHERE id = ?", (uid,))
    return jsonify(cur.fetchall())


@app.route("/search")
def search():
    term = request.args.get("q", "")
    cur = cursor()
    cur.execute("SELECT id, name FROM products WHERE name LIKE ?", (f"%{term}%",))
    return jsonify(cur.fetchall())


@app.route("/orders", methods=["POST"])
def orders():
    status = request.form["status"]
    cur = cursor()
    cur.execute("SELECT id, total FROM orders WHERE status = ?", (status,))
    return jsonify(cur.fetchall())
