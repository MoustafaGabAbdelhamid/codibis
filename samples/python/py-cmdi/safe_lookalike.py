"""Shell commands that no visitor can change."""

import ipaddress
import os
import shlex
import subprocess

from flask import Flask, abort, request

app = Flask(__name__)
REPORTS = {"disk": "df -h", "memory": "free -m"}


@app.route("/report")
def report():
    command = REPORTS[request.args["kind"]]
    return {"output": subprocess.check_output(command, shell=True, text=True)}


@app.route("/ping")
def ping():
    host = request.args["host"]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        abort(400)
    os.system("ping -c 1 " + host)
    return "done"


@app.route("/find")
def find():
    word = shlex.quote(request.args["word"])
    subprocess.run(f"grep -r {word} /srv/docs | sort", shell=True, check=True)
    return "done"


def clear_cache():
    subprocess.run("rm -rf /tmp/shop-cache/*", shell=True, check=True)
