import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


class Repository:
    def __init__(self, path):
        self.connection = sqlite3.connect(path)

    def query(self, sql, values=()):
        return self.connection.execute(sql, values).fetchall()

    def by_name(self, name):
        cursor = self.connection.cursor()
        cursor.execute("SELECT id, price FROM items WHERE name = '" + name + "'")
        return cursor.fetchall()

    def by_id(self, item_id):
        cursor = self.connection.cursor()
        cursor.execute("SELECT id, price FROM items WHERE id = " + str(int(item_id)))
        return cursor.fetchone()

    def count(self, table):
        cursor = self.connection.cursor()
        cursor.execute(f"SELECT COUNT(*) FROM {table}")
        return cursor.fetchone()[0]


@app.get("/item")
def item():
    shop = Repository("shop.db")
    return jsonify(shop.by_name(request.args.get("name", "")))


@app.get("/item/<item_id>")
def item_by_id(item_id):
    return jsonify(Repository("shop.db").by_id(item_id))


@app.get("/stats")
def stats():
    shop = Repository("shop.db")
    return jsonify(items=shop.count("items"), orders=shop.count("orders"))


@app.get("/orders")
def orders():
    state = request.args.get("state", "open")
    shop = Repository("shop.db")
    return jsonify(shop.query("SELECT id FROM orders WHERE state = ?", (state,)))


@app.get("/customers")
def customers():
    town = request.args.get("town", "")
    shop = Repository("shop.db")
    return jsonify(shop.query("SELECT id FROM customers WHERE town = '%s'" % town))
