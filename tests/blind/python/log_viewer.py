from flask import Flask, request, render_template, send_file
import os
import subprocess

app = Flask(__name__)
LOG_DIR = "/var/log/myapp"
FILES = {"app": "app.log", "worker": "worker.log"}


@app.route("/tail")
def tail():
    name = request.args.get("file", "app.log")
    lines = request.args.get("n", "50")
    full = "%s/%s" % (LOG_DIR, name)
    cmd = "tail -n " + str(int(lines)) + " " + full
    output = os.popen(cmd).read()
    return render_template("tail.html", output=output)


@app.route("/get")
def get_log():
    key = request.args.get("log", "app")
    filename = FILES.get(key)
    if filename is None:
        return "unknown", 404
    return send_file(os.path.join(LOG_DIR, filename))


@app.route("/count")
def count():
    name = request.args.get("file", "app.log")
    path = os.path.join(LOG_DIR, name)
    total = 0
    for _ in open(path):
        total += 1
    return {"lines": total}


@app.route("/size")
def size():
    name = os.path.basename(request.args.get("file", "app.log"))
    out = subprocess.run(["du", "-h", os.path.join(LOG_DIR, name)], capture_output=True, text=True)
    return {"size": out.stdout}
