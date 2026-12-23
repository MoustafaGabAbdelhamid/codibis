import re
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)


def run(command):
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


def clean_host(text):
    if not re.fullmatch(r"[A-Za-z0-9.-]+", text):
        abort(400)
    return text


def digits(text):
    return "".join(c for c in text if c.isdigit())


def wanted_host():
    return request.args.get("host", "localhost")


def ping_command(host, count=1):
    return f"ping -c {count} {host}"


@app.get("/ping")
def ping():
    return {"out": run(ping_command(wanted_host()))}


@app.get("/ping-safe")
def ping_safe():
    host = clean_host(wanted_host())
    return {"out": run(ping_command(host))}


@app.get("/uptime")
def uptime():
    return {"out": run("uptime")}


@app.get("/trace")
def trace():
    host = wanted_host()
    return {"out": subprocess.getoutput("traceroute " + host)}
