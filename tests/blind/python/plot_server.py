from flask import Flask, request, jsonify

app = Flask(__name__)

SERIES = [12, 18, 7, 22, 31, 14, 9, 27]
LABELS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun", "hol"]


class Params:
    def __init__(self, args):
        self.start = int(args.get("start", 0))
        self.length = int(args.get("length", 7))
        self.scale = int(args.get("scale", 1))


@app.route("/point")
def point():
    p = Params(request.args)
    return jsonify(value=SERIES[p.start])


@app.route("/window")
def window():
    p = Params(request.args)
    out = []
    for i in range(p.length):
        out.append(SERIES[i % len(SERIES)])
    return jsonify(out)


@app.route("/bar")
def bar():
    p = Params(request.args)
    width = p.scale * 10
    return jsonify(bar="#" * width)


@app.route("/buffer")
def buffer():
    size = int(request.args["size"])
    data = bytearray(size)
    return jsonify(length=len(data))


@app.route("/label")
def label():
    day = int(request.args.get("day", 0))
    if day >= len(LABELS):
        return jsonify(error="range"), 400
    if day < 0:
        return jsonify(error="range"), 400
    return jsonify(label=LABELS[day])


@app.route("/cycle")
def cycle():
    n = int(request.args.get("n", 0))
    return jsonify(label=LABELS[n % len(LABELS)])


@app.route("/pad")
def pad():
    amount = min(max(int(request.args.get("n", 1)), 0), 40)
    return jsonify(pad=" " * amount)
