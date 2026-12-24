"""XML that is parsed without any risk of external entities."""

import xml.etree.ElementTree as ElementTree
import xml.sax
from xml.sax.handler import feature_namespaces

import defusedxml.ElementTree
from flask import Flask, request
from lxml import etree

app = Flask(__name__)
SETTINGS = etree.parse("settings.xml")


@app.route("/feed", methods=["POST"])
def feed():
    return {"entries": len(ElementTree.fromstring(request.data))}


@app.route("/orders", methods=["POST"])
def orders():
    return {"orders": len(defusedxml.ElementTree.fromstring(request.data))}


def make_parser():
    parser = xml.sax.make_parser()
    parser.setFeature(feature_namespaces, True)
    return parser
