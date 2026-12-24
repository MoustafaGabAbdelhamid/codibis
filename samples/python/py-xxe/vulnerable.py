"""Order import. The XML documents may name files that the parser then opens."""

import xml.sax
from xml.sax.handler import ContentHandler, feature_external_ges

from flask import Flask, request
from lxml import etree

app = Flask(__name__)


@app.route("/orders", methods=["POST"])
def orders():
    parser = etree.XMLParser(resolve_entities=True)
    tree = etree.fromstring(request.data, parser)
    return {"orders": len(tree)}


@app.route("/prices", methods=["POST"])
def prices():
    parser = xml.sax.make_parser()
    parser.setFeature(feature_external_ges, True)
    parser.setContentHandler(ContentHandler())
    parser.parse(request.stream)
    return {"done": True}


@app.route("/stock", methods=["POST"])
def stock():
    tree = etree.fromstring(request.data)
    return {"items": len(tree)}
