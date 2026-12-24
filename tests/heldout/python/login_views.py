from urllib.parse import urlparse

from flask import Flask, redirect, request, session, url_for

app = Flask(__name__)
app.secret_key = None
AFTER_LOGIN = {"home": "/home", "orders": "/orders"}


def is_local(target):
    parts = urlparse(target)
    return not parts.netloc and not parts.scheme


@app.post("/login")
def login():
    session["user"] = request.form["user"]
    return redirect(request.args.get("next") or url_for("home"))


@app.post("/login2")
def login_checked():
    target = request.args.get("next", "/")
    if not is_local(target):
        target = "/"
    return redirect(target)


@app.get("/go")
def go():
    where = AFTER_LOGIN.get(request.args.get("to"), "/")
    return redirect(where)


@app.get("/logout")
def logout():
    session.clear()
    back = request.referrer
    url = request.args.get("url", "/")
    if url.startswith("/") and not url.startswith("//"):
        return redirect(url)
    return redirect(url_for("home"))


@app.get("/lang/<code>")
def language(code):
    session["lang"] = code
    return redirect("/start?lang=" + code)


@app.get("/out")
def out():
    site = request.args["site"]
    response = redirect(f"http://{site}/", code=302)
    return response


@app.get("/home")
def home():
    return "home"
