import io
import xml.etree.ElementTree as ET

import defusedxml.ElementTree as SafeET
from flask import Flask, jsonify, request
from lxml import etree

app = Flask(__name__)


def total_of(root):
    return sum(float(item.get("amount", 0)) for item in root.iter("line"))


@app.post("/import")
def import_invoice():
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    root = etree.fromstring(request.data, parser)
    return jsonify(total=total_of(root))


@app.post("/import-dtd")
def import_with_dtd():
    options = etree.XMLParser(load_dtd=True)
    tree = etree.parse(io.BytesIO(request.get_data()), options)
    return jsonify(total=total_of(tree.getroot()))


@app.post("/import-safe")
def import_safe():
    parser = etree.XMLParser(resolve_entities=False, no_network=True)
    root = etree.fromstring(request.data, parser=parser)
    return jsonify(total=total_of(root))


@app.post("/import-defused")
def import_defused():
    root = SafeET.fromstring(request.data)
    return jsonify(total=total_of(root))


@app.get("/rates")
def rates():
    tree = ET.parse("rates.xml")
    return jsonify({rate.get("code"): rate.text for rate in tree.getroot()})
