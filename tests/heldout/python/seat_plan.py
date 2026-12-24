from flask import Flask, abort, jsonify, request

app = Flask(__name__)
SEATS = ["free"] * 120
ROWS = ["A", "B", "C", "D"]


def number(name, default=0):
    return int(request.args.get(name, default))


def seat_at(position):
    return SEATS[position]


def clamp(value, low, high):
    return max(low, min(value, high))


@app.get("/seat")
def seat():
    return jsonify(state=seat_at(number("pos")))


@app.get("/row")
def row():
    index = number("row")
    if index < 0 or index >= len(ROWS):
        abort(404)
    return jsonify(row=ROWS[index])


@app.get("/map")
def seat_map():
    width = clamp(number("width", 10), 1, 40)
    return jsonify(map=["." * width for _ in range(4)])


@app.get("/blank")
def blank():
    size = number("size", 10)
    return jsonify(map="." * size)


@app.get("/wait")
def wait():
    rounds = int(request.args["rounds"])
    total = 0
    for step in range(rounds):
        total += step
    return jsonify(total=total)
