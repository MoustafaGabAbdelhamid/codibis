import ast
import os
import subprocess

from flask import Flask, render_template_string, request

app = Flask(__name__)
RESULTS = "results"
QUESTIONS = ["Food", "Music", "Venue", "Price"]


class Export:
    def __init__(self):
        self.name = request.args.get("survey", "spring")

    def read(self):
        with open(f"{RESULTS}/{self.name}.csv", encoding="utf-8") as handle:
            return handle.read()

    def count_lines(self):
        return subprocess.check_output("wc -l results/" + self.name + ".csv", shell=True)


@app.get("/export")
def export():
    return Export().read(), 200, {"Content-Type": "text/csv"}


@app.get("/lines")
def lines():
    return {"lines": Export().count_lines().decode()}


@app.get("/question")
def question():
    number = int(request.args.get("n", 0))
    return {"text": QUESTIONS[number - 1]}


@app.get("/weights")
def weights():
    values = ast.literal_eval(request.args.get("w", "[1, 2]"))
    return {"sum": sum(values)}


@app.get("/title")
def title():
    heading = request.args.get("h", "Survey")
    return render_template_string("<h1>{{ h }}</h1>", h=heading)


@app.get("/version")
def version():
    return {"git": os.popen("git rev-parse --short HEAD").read()}


@app.get("/constants")
def constants():
    return {"total": eval("len(QUESTIONS) * 5")}
