import ipaddress
import os
import re
import subprocess

from flask import Flask, request, Response

app = Flask(__name__)
HOSTNAME = re.compile(r"^[A-Za-z0-9.-]{1,253}$")
TOOLS = {"uptime": "uptime", "disk": "df -h", "mem": "free -m"}


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = os.popen("ping -c 2 " + host).read()
    return Response(out, mimetype="text/plain")


@app.route("/trace")
def trace():
    target = request.args["target"]
    options = "-m 15"
    command = f"traceroute {options} {target}"
    out = subprocess.check_output(command, shell=True, text=True)
    return "<pre>" + out + "</pre>"


@app.route("/lookup")
def lookup():
    name = request.args.get("name", "")
    if not HOSTNAME.match(name) or name.startswith("-"):
        return "bad name", 400
    out = subprocess.run(["nslookup", name], capture_output=True, text=True).stdout
    return Response(out, mimetype="text/plain")


@app.route("/reverse")
def reverse():
    addr = str(ipaddress.ip_address(request.args.get("ip", "127.0.0.1")))
    out = subprocess.getoutput("host " + addr)
    return Response(out, mimetype="text/plain")


@app.route("/tool")
def tool():
    key = request.args.get("name")
    if key not in TOOLS:
        return "unknown tool", 404
    out = subprocess.check_output(TOOLS[key], shell=True)
    return Response(out, mimetype="text/plain")


@app.route("/logs")
def logs():
    pattern = request.args.get("grep", "error")
    proc = subprocess.Popen("journalctl -n 200 | grep {}".format(pattern), shell=True, stdout=subprocess.PIPE)
    out, _ = proc.communicate()
    return Response(out, mimetype="text/plain")
