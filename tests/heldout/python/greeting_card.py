from html import escape

from flask import Flask, request

app = Flask(__name__)


def paragraph(text):
    return f"<p>{text}</p>"


def shell(title, *blocks):
    body = "\n".join(blocks)
    return "<html><head><title>" + title + "</title></head><body>" + body + "</body></html>"


def visitor():
    return request.args.get("name", "friend")


@app.get("/hello")
def hello():
    return shell("Hello", paragraph("Welcome " + visitor()))


@app.get("/hello-safe")
def hello_safe():
    name = escape(visitor())
    return shell("Hello", paragraph("Welcome " + name))


@app.get("/about")
def about():
    return shell("About", paragraph("Cards for everybody"))
