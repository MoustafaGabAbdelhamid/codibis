"""Network tools page. The host name is one plain argument, never shell text."""

import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args["host"]
    subprocess.run(["ping", "-c", "1", host], check=True)
    return "done"


@app.route("/lookup")
def lookup():
    host = request.args["host"]
    result = subprocess.run(["nslookup", host], capture_output=True, text=True)
    return {"output": result.stdout}


@app.route("/whois")
def whois():
    domain = request.args["domain"]
    result = subprocess.run(["whois", domain], capture_output=True, text=True)
    return {"output": result.stdout}
