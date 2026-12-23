from flask import Flask, request, session
import os
import sqlite3

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("PORTAL_SECRET")
ATTACH_ROOT = "/var/tickets"


def query(sql, args=()):
    conn = sqlite3.connect("tickets.db")
    return conn.execute(sql, args).fetchall()


@app.route("/tickets")
def tickets():
    owner = request.args.get("owner")
    state = request.args.get("state")
    sql = "SELECT id, subject FROM tickets WHERE 1=1"
    params = []
    if owner:
        sql += " AND owner = ?"
        params.append(owner)
    if state:
        sql += " AND state = '%s'" % state
    conn = sqlite3.connect("tickets.db")
    rows = conn.execute(sql, params).fetchall()
    return {"rows": rows}


@app.route("/tickets/count")
def ticket_count():
    return {"count": query("SELECT COUNT(*) FROM tickets")[0][0]}


@app.route("/ticket/file")
def ticket_file():
    ticket = request.args.get("id", "")
    if not ticket.isdigit():
        return "bad id", 400
    path = os.path.join(ATTACH_ROOT, ticket, "log.txt")
    with open(path) as fh:
        return fh.read(), 200, {"Content-Type": "text/plain"}


@app.route("/ticket/raw")
def ticket_raw():
    relative = request.args.get("path", "")
    if ".." in relative:
        return "no", 400
    full = os.path.join(ATTACH_ROOT, relative)
    with open(full, "rb") as fh:
        return fh.read(), 200, {"Content-Type": "application/octet-stream"}


@app.route("/welcome")
def welcome():
    user = session.get("user") or request.cookies.get("user", "guest")
    return f"<p>Signed in as {user}</p>"
