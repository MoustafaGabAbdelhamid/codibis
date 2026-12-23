"""Payment client that reads its credentials from the environment."""

import os

import requests

DB_PASSWORD = os.environ["DB_PASSWORD"]
PAYMENT = {
    "url": "https://pay.example.com/v1",
    "api_key": os.environ["PAYMENT_API_KEY"],
}
DATABASE_URL = os.environ["DATABASE_URL"]


def charge(amount):
    return requests.post(
        PAYMENT["url"],
        json={"amount": amount},
        auth=("shop", DB_PASSWORD),
        timeout=10,
    )


def connect(driver):
    return driver.connect(host="db.example.com", user="shop", password=os.environ["DB_PASSWORD"])
