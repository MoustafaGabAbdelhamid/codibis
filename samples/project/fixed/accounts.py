"""Accounts of the Corner Shop: passwords, tokens and the payment service."""

import hashlib
import hmac
import os
import secrets

import requests

PAYMENT_API_KEY = os.environ["PAYMENT_API_KEY"]


def hash_password(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def find_account(connection, email, password):
    statement = "SELECT id, salt, hash FROM accounts WHERE email = ?"
    account = connection.execute(statement, (email,)).fetchone()
    if account is None or not hmac.compare_digest(account[2], hash_password(password, account[1])):
        return None
    return account


def new_reset_token():
    return secrets.token_urlsafe(24)


def charge(amount):
    return requests.post(
        "https://pay.example.com/v1/charge",
        json={"amount": amount},
        headers={"Authorization": PAYMENT_API_KEY},
        timeout=10,
    )
