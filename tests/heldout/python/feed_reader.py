import xml.sax
from xml.sax import handler, make_parser

from flask import Flask, request
from lxml import etree

app = Flask(__name__)


class Counter(handler.ContentHandler):
    def __init__(self):
        super().__init__()
        self.items = 0

    def startElement(self, name, attrs):
        if name == "item":
            self.items += 1


@app.post("/count")
def count():
    reader = make_parser()
    reader.setFeature(handler.feature_external_ges, True)
    counter = Counter()
    reader.setContentHandler(counter)
    reader.parse(request.stream)
    return {"items": counter.items}


@app.post("/count-safe")
def count_safe():
    reader = make_parser()
    reader.setFeature(handler.feature_external_ges, False)
    counter = Counter()
    reader.setContentHandler(counter)
    reader.parse(request.stream)
    return {"items": counter.items}


@app.post("/title")
def title():
    feed = etree.fromstring(request.get_data())
    return {"title": feed.findtext("channel/title")}
