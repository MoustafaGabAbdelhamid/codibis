"""Corner Shop: a small Flask application that is insecure on purpose."""

import base64
import os
import pickle
import sqlite3

import yaml
from flask import Flask, request, send_file

from accounts import find_account

app = Flask(__name__)
INVOICES = "/srv/shop/invoices"
PRODUCTS = ["pen", "book", "lamp", "chair"]


def database():
    return sqlite3.connect("shop.db")


@app.route("/customer")
def customer():
    uid = request.args["id"]
    query = "SELECT name, email FROM customers WHERE id = " + uid
    row = database().execute(query).fetchone()
    return {"customer": row}


@app.route("/search")
def search():
    term = request.args.get("q", "")
    return f"<h1>Results for {term}</h1>"


@app.route("/status")
def status():
    host = request.args["host"]
    os.system("ping -c 1 " + host)
    return {"checked": True}


@app.route("/invoice")
def invoice():
    path = os.path.join(INVOICES, request.args["file"])
    return send_file(path)


@app.route("/basket")
def basket():
    saved = base64.b64decode(request.cookies["basket"])
    return {"items": pickle.loads(saved)}


@app.route("/import", methods=["POST"])
def import_prices():
    prices = yaml.load(request.data, Loader=yaml.Loader)
    return {"imported": len(prices)}


@app.route("/discount")
def discount():
    formula = request.args["formula"]
    return {"price": eval(formula)}


@app.route("/product")
def product():
    position = int(request.args["position"])
    return {"name": PRODUCTS[position]}


@app.route("/login", methods=["POST"])
def login():
    account = find_account(database(), request.form["email"], request.form["password"])
    return {"welcome": account is not None}


if __name__ == "__main__":
    app.run(debug=True)
