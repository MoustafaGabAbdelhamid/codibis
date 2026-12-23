"""verify=False that has nothing to do with TLS, and a private authority."""

import requests


def prices(url):
    return requests.get(url, timeout=10, verify="/etc/ssl/shop-ca.pem").json()


def import_rows(reader):
    return reader.load("rows.csv", verify=False)
