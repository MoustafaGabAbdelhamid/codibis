"""safe_join() refuses paths that leave the folder."""

from flask import Flask, abort, send_file
from werkzeug.utils import safe_join

app = Flask(__name__)
FOLDER = "/srv/files"


@app.route("/download/<path:name>")
def download(name):
    path = safe_join(FOLDER, name)
    if path is None:
        abort(404)
    return send_file(path)
