"""debug used as an ordinary name."""

import logging

debug = True


def start(app):
    logging.basicConfig(level=logging.DEBUG if debug else logging.INFO)
    app.run(host="127.0.0.1")
