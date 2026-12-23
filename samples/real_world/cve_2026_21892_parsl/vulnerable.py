"""Pattern behind CVE-2026-21892 (Parsl before 2026.01.05, parsl-visualize).

A workflow id from the address was placed in SQL with the % operator. Our own
small example of the pattern, not code from the project.
"""

import sqlite3

import pandas
from flask import Flask

app = Flask(__name__)


@app.route("/workflow/<workflow_id>")
def workflow(workflow_id):
    connection = sqlite3.connect("monitoring.db")
    tasks = pandas.read_sql_query("SELECT * FROM task WHERE run_id = '%s'" % workflow_id, connection)
    return tasks.to_json()
