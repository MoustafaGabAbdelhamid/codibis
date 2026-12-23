import html
import json
import sqlite3

from bottle import Bottle, request, static_file

app = Bottle()
db = sqlite3.connect("recipes.db")


@app.route("/recipe")
def recipe():
    title = request.query.get("title", "")
    row = db.execute("SELECT body FROM recipes WHERE title = ?", (title,)).fetchone()
    body = row[0] if row else "not found"
    return "<h2>{}</h2><p>{}</p>".format(title, html.escape(body))


@app.route("/share")
def share():
    link = html.escape(request.query.get("link", "/"))
    return f'<a href="{link}">open</a>'


@app.route("/share-safe")
def share_safe():
    slug = html.escape(request.query.get("slug", ""))
    return f'<a href="/recipes/{slug}">open</a>'


@app.route("/servings")
def servings():
    amount = html.escape(request.query.get("amount", "2"))
    return "<input name=amount value=" + amount + ">"


@app.route("/servings-safe")
def servings_safe():
    amount = html.escape(request.query.get("amount", "2"), quote=True)
    return '<input name="amount" value="' + amount + '">'


@app.route("/timer")
def timer():
    label = html.escape(request.query.get("label", "egg"))
    return "<script>startTimer('%s');</script>" % label


@app.route("/timer-safe")
def timer_safe():
    minutes = int(request.query.get("minutes", "5"))
    return "<script>startTimer(%d);</script>" % minutes


@app.route("/by-tag")
def by_tag():
    tag = request.query.get("tag", "")
    cur = db.execute("SELECT title FROM recipes WHERE tag LIKE '%{}%'".format(tag))
    names = [html.escape(r[0]) for r in cur]
    return "<br>".join(names)


@app.route("/img/<name>")
def image(name):
    return static_file(name, root="./images")


@app.route("/state")
def state():
    pantry = {"query": request.query.get("q", "")}
    return "<script>window.state = " + json.dumps(pantry) + ";</script>"
