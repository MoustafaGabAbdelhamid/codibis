"""Redirects with input in them that always stay on a known site."""

from flask import Flask, redirect, request, url_for

app = Flask(__name__)


@app.route("/order")
def order():
    return redirect(url_for("details", number=request.args["id"]))


@app.route("/details")
def details():
    return redirect("/orders/" + request.args["number"])


@app.route("/upload", methods=["POST"])
def upload():
    return redirect(request.url)


@app.route("/help")
def help_page():
    return redirect("https://help.example/search?q=" + request.args["q"])
