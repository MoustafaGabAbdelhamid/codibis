"""Guest book. Visitor text is escaped before it becomes part of the page."""

import html

from flask import Flask, make_response, render_template_string, request
from markupsafe import Markup

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "guest")
    return f"<h1>Hello {html.escape(name)}</h1>"


@app.route("/preview", methods=["POST"])
def preview():
    text = request.form["text"]
    page = "<article>" + html.escape(text) + "</article>"
    return make_response(page)


@app.route("/card")
def card():
    title = request.args["title"]
    return render_template_string("<div class='card'>{{ title }}</div>", title=title)


@app.route("/badge")
def badge():
    label = Markup("<b>" + html.escape(request.args["label"]) + "</b>")
    return render_template_string("<p>{{ label }}</p>", label=label)
