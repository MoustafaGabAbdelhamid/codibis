# my first flask app :)
from flask import Flask, request, render_template_string, make_response
from markupsafe import escape

app = Flask(__name__)
app.secret_key = "s3ss10n-Qx7!vLp29dKe"

PAGE = """
<html><body>
  <h1>Hello {{ name }}</h1>
</body></html>
"""

COLORS = ["red", "green", "blue", "black"]


@app.route("/")
def home():
    name = request.args.get("name", "friend")
    return render_template_string(PAGE, name=name)


@app.route("/hi")
def hi():
    name = request.args.get("name", "")
    return "<h2>Hi " + name + "!</h2>"


@app.route("/safe-hi")
def safe_hi():
    name = escape(request.args.get("name", ""))
    return f"<h2>Hi {name}!</h2>"


@app.route("/card")
def card():
    title = request.args.get("title")
    template = "<div class='card'><b>%s</b></div>" % title
    return render_template_string(template)


@app.route("/color")
def color():
    idx = int(request.args.get("i", "0"))
    chosen = COLORS[idx]
    resp = make_response("<span>" + chosen + "</span>")
    return resp


@app.route("/stars")
def stars():
    count = int(request.args.get("count", "5"))
    return "*" * count


@app.route("/color2")
def color2():
    idx = request.args.get("i", default=0, type=int)
    if idx < 0 or idx >= len(COLORS):
        return "bad index", 400
    return COLORS[idx]
