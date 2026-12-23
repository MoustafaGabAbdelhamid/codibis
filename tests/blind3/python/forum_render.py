from html import escape

from flask import Flask, request

from forum_parts import wrap_layout

app = Flask(__name__)


def bold(text):
    return "<strong>" + text + "</strong>"


def safe_bold(text):
    return "<strong>" + escape(text) + "</strong>"


@app.route("/user")
def user():
    nickname = request.args.get("nick", "")
    heading = bold(nickname)
    return heading + "<p>profile</p>"


@app.route("/user2")
def user2():
    nickname = request.args.get("nick", "")
    return safe_bold(nickname)


class Post:
    def __init__(self, form):
        self.subject = form.get("subject", "")
        self.body = form.get("body", "")

    def preview(self):
        return f"<h3>{self.subject}</h3><div>{escape(self.body)}</div>"


@app.route("/preview", methods=["POST"])
def preview():
    post = Post(request.form)
    return post.preview()


@app.route("/layout")
def layout():
    return wrap_layout(escape(request.args.get("msg", "")))


@app.route("/layout-raw")
def layout_raw():
    return wrap_layout(request.args.get("msg", ""))


@app.route("/avatar")
def avatar():
    size = request.args.get("size", default=64, type=int)
    return f"<img src=/static/a.png width={size}>"
