import sqlite3

from flask import Flask, g, request, redirect, url_for
from markupsafe import escape

app = Flask(__name__)
DATABASE = "gym.db"


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
    return g.db


def find_by_phone(phone):
    sql = "SELECT id, name FROM members WHERE phone = '" + phone + "'"
    return get_db().execute(sql).fetchall()

@app.route("/lookup", methods=["POST"])
def lookup():
    rows = find_by_phone(request.form["phone"])
    out = ""
    for member_id, name in rows:
        out += "<li>" + escape(name) + "</li>"
    return "<ul>" + out + "</ul>"


@app.route("/join", methods=["POST"])
def join():
    name = request.form.get("name", "").strip()
    plan = request.form.get("plan", "basic")
    db = get_db()
    db.execute("INSERT INTO members (name, plan) VALUES (?, ?)", (name, plan))
    db.commit()
    return redirect(url_for("welcome", name=name))


@app.route("/welcome")
def welcome():
    name = request.args.get("name", "")
    return "<h1>Welcome, %s</h1>" % name


@app.route("/plan")
def plan():
    plan_name = request.args.get("plan", "basic")
    table = {"basic": "20", "plus": "35"}
    price = table.get(plan_name)
    if price is None:
        return "Unknown plan", 404
    return "<p>Price: " + price + "</p>"


@app.route("/visits")
def visits():
    member = request.args.get("member", type=int)
    days = request.args.get("days", "30")
    query = f"SELECT day FROM visits WHERE member = {member} AND day > date('now', '-{days} day')"
    rows = get_db().execute(query).fetchall()
    return {"days": [r[0] for r in rows]}
