"""Guest book. Visitor text is copied straight into the page."""

from flask import Flask, make_response, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return f"<h1>Hello {name}</h1>"


@app.route("/preview", methods=["POST"])
def preview():
    text = request.form["text"]
    page = "<article>" + text + "</article>"
    return make_response(page)


@app.route("/card")
def card():
    title = request.args["title"]
    return render_template_string("<div class='card'>" + title + "</div>")


@app.route("/badge")
def badge():
    label = Markup("<b>" + request.args["label"] + "</b>")
    return render_template_string("<p>{{ label }}</p>", label=label)
