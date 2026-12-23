"""Price feed that talks to any server that answers."""

import requests


def prices(url):
    return requests.get(url, timeout=10, verify=False).json()
