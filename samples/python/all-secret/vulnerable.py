"""Payment client with its credentials in the code."""

import requests

DB_PASSWORD = "S3cr3t!Shop"
PAYMENT = {
    "url": "https://pay.example.com/v1",
    "api_key": "sk_live_EXAMPLE_9f8a7b6c",
}
DATABASE_URL = "postgresql://shop:Blu3Lamp42@db.example.com/shop"


def charge(amount):
    return requests.post(
        PAYMENT["url"],
        json={"amount": amount},
        auth=("shop", DB_PASSWORD),
        timeout=10,
    )


def connect(driver):
    return driver.connect(host="db.example.com", user="shop", password="Blu3Lamp42")
