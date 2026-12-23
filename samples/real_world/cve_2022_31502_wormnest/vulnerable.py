"""Pattern behind CVE-2022-31502 (wormnest up to 0.4.7).

os.path.join() drops the base folder when the second part is an absolute path,
so /download//etc/passwd leaves the folder. Our own small example of the
pattern, not code from the project.
"""

import os

from flask import Flask, send_file

app = Flask(__name__)
FOLDER = "/srv/files"


@app.route("/download/<path:name>")
def download(name):
    path = os.path.join(FOLDER, name)
    return send_file(path)
