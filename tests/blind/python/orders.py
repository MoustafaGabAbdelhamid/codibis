"""Order lookup endpoints for the internal shop dashboard."""
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)
DB_PATH = "shop.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/orders")
def list_orders():
    status = request.args.get("status", "open")
    sort = request.args.get("sort", "created")
    if sort not in ("created", "total"):
        sort = "created"
    conn = get_db()
    query = "SELECT * FROM orders WHERE status = ? ORDER BY " + sort
    rows = conn.execute(query, (status,)).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/orders/search")
def search_orders():
    term = request.args.get("q", "")
    clause = "customer LIKE '%" + term + "%'"
    conn = get_db()
    sql = "SELECT id, total FROM orders WHERE " + clause
    rows = conn.execute(sql).fetchall()
    return jsonify([dict(r) for r in rows])


@app.route("/orders/<order_id>")
def show_order(order_id):
    conn = get_db()
    row = conn.execute(f"SELECT * FROM orders WHERE id = {order_id}").fetchone()
    if row is None:
        return "<p>No order " + order_id + "</p>", 404
    return jsonify(dict(row))


@app.route("/orders/page")
def page_orders():
    page = int(request.args.get("page", 0))
    size = int(request.args.get("size", 20))
    size = max(1, min(size, 100))
    conn = get_db()
    rows = conn.execute("SELECT id FROM orders LIMIT ? OFFSET ?", (size, page * size)).fetchall()
    blanks = [None] * (size - len(rows))
    return jsonify([r["id"] for r in rows] + blanks)
