"""Visitor text is returned here too, but the browser never reads it as HTML."""

from flask import Flask, Response, jsonify, render_template_string, request
from markupsafe import Markup, escape

app = Flask(__name__)
ROW = "<tr><td>{}</td><td>{}</td></tr>"


@app.route("/api/echo")
def echo():
    return jsonify(message=request.args.get("message", ""))


@app.route("/robots.txt")
def robots():
    path = request.args.get("path", "/")
    return Response("Disallow: " + path, mimetype="text/plain")


@app.route("/profile")
def profile():
    name = request.args.get("name", "guest")
    return render_template_string("<h1>{{ name }}</h1>", name=name)


@app.route("/row")
def row():
    quantity = int(request.args["quantity"])
    product = escape(request.args["product"])
    return ROW.format(product, quantity)


@app.route("/bold")
def bold():
    return Markup("<b>{}</b>").format(request.args["text"])
