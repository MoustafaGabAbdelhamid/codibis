"""Network tools page. The host name ends up in a shell command."""

import os
import subprocess

from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args["host"]
    os.system("ping -c 1 " + host)
    return "done"


@app.route("/lookup")
def lookup():
    host = request.args["host"]
    command = f"nslookup {host}"
    result = subprocess.run(command, shell=True, capture_output=True, text=True)
    return {"output": result.stdout}


@app.route("/whois")
def whois():
    domain = request.args["domain"]
    return {"output": os.popen("whois %s" % domain).read()}
