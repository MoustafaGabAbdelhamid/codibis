"""The same SQL injection written in ways that a line-based search misses."""

import sqlite3

from flask import Flask, request

app = Flask(__name__)
BASE = "SELECT id, name FROM users"


@app.route("/a")
def through_four_variables():
    raw = request.args["name"]
    trimmed = raw.strip()
    lowered = trimmed.lower()
    clause = " WHERE name = '" + lowered + "'"
    query = BASE + clause
    rows = sqlite3.connect("shop.db").execute(query)
    return {"rows": rows.fetchall()}


@app.route("/b")
def across_lines():
    rows = sqlite3.connect("shop.db").execute(
        """
        SELECT id, name
        FROM users
        WHERE city = '{city}'
        """.format(
            city=request.args["city"]
        )
    )
    return {"rows": rows.fetchall()}


@app.route("/c")
def built_from_a_list():
    parts = ["SELECT id FROM users WHERE active = 1"]
    if request.args.get("role"):
        parts.append("AND role = '" + request.args["role"] + "'")
    query = " ".join(parts)
    rows = sqlite3.connect("shop.db").execute(query)
    return {"rows": rows.fetchall()}


@app.route("/d")
def wrong_check():
    name = request.args["name"]
    if "'" in name:
        return {"error": "no quotes, please"}
    rows = sqlite3.connect("shop.db").execute(f"SELECT id FROM users WHERE id = {name}")
    return {"rows": rows.fetchall()}
