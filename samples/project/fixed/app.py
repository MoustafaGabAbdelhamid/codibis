"""Corner Shop: the corrected version of the demo application."""

import ast
import base64
import html
import json
import os
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests
import yaml
from flask import Flask, abort, redirect, request, send_file
from lxml import etree

from accounts import find_account

app = Flask(__name__)
INVOICES = "/srv/shop/invoices"
CARRIERS = {"post.example.com", "bike.example.com"}
PRODUCTS = ["pen", "book", "lamp", "chair"]


def database():
    return sqlite3.connect("shop.db")


def safe_join(base, name):
    """Join name to base and refuse any path that leaves base."""
    root = os.path.realpath(base)
    target = os.path.realpath(os.path.join(root, name))
    if os.path.commonpath([root, target]) != root:
        raise ValueError("path leaves the base folder")
    return target


@app.route("/customer")
def customer():
    uid = request.args["id"]
    query = "SELECT name, email FROM customers WHERE id = ?"
    row = database().execute(query, (uid,)).fetchone()
    return {"customer": row}


@app.route("/search")
def search():
    term = request.args.get("q", "")
    return f"<h1>Results for {html.escape(term)}</h1>"


@app.route("/status")
def status():
    host = request.args["host"]
    subprocess.run(["ping", "-c", "1", host], check=True)
    return {"checked": True}


@app.route("/invoice")
def invoice():
    path = safe_join(INVOICES, request.args["file"])
    return send_file(path)


@app.route("/basket")
def basket():
    saved = base64.b64decode(request.cookies["basket"])
    return {"items": json.loads(saved)}


@app.route("/import", methods=["POST"])
def import_prices():
    prices = yaml.safe_load(request.data)
    return {"imported": len(prices)}


@app.route("/discount")
def discount():
    formula = request.args["formula"]
    return {"price": ast.literal_eval(formula)}


@app.route("/product")
def product():
    position = int(request.args["position"])
    if not 0 <= position < len(PRODUCTS):
        abort(404)
    return {"name": PRODUCTS[position]}


@app.route("/login", methods=["POST"])
def login():
    account = find_account(database(), request.form["email"], request.form["password"])
    return {"welcome": account is not None}


def ask_carrier(address):
    if urlparse(address).hostname not in CARRIERS:
        raise ValueError("this carrier is not known")
    return requests.get(address, timeout=5, allow_redirects=False).json()


@app.route("/delivery")
def delivery():
    return {"delivery": ask_carrier(request.args["carrier"])}


@app.route("/logout")
def logout():
    target = request.args.get("next", "/")
    if not target.startswith("/") or target.startswith("//"):
        target = "/"
    return redirect(target)


@app.route("/orders", methods=["POST"])
def orders():
    parser = etree.XMLParser(resolve_entities=False)
    document = etree.fromstring(request.data, parser)
    return {"orders": len(document)}


if __name__ == "__main__":
    app.run(debug=False)
