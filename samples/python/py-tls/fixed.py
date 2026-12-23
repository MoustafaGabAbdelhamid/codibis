"""Price feed that checks the server certificate."""

import requests


def prices(url):
    return requests.get(url, timeout=10).json()
