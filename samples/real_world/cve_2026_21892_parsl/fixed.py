"""The workflow id is passed as a parameter."""

import sqlite3

import pandas
from flask import Flask

app = Flask(__name__)


@app.route("/workflow/<workflow_id>")
def workflow(workflow_id):
    connection = sqlite3.connect("monitoring.db")
    tasks = pandas.read_sql_query("SELECT * FROM task WHERE run_id = ?", connection, params=(workflow_id,))
    return tasks.to_json()
