"""Web requests with input in them, but the server is always the same one."""

import os

import requests
from flask import Flask, request, session

app = Flask(__name__)
API = os.environ.get("API", "https://api.example")


@app.route("/user")
def user():
    return requests.get(f"https://api.example/users/{request.args['name']}", timeout=5).json()


@app.route("/search")
def search():
    return requests.get("https://api.example/search", params={"q": request.args["q"]}, timeout=5).json()


@app.route("/order")
def order():
    return requests.get(API + "/orders/" + request.args["id"], timeout=5).json()


@app.route("/setting")
def setting():
    return {"value": session.get(request.args["key"])}
