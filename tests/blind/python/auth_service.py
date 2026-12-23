import hashlib
import hmac
import os
import sqlite3

import jwt
from Crypto.Cipher import AES, ARC4, DES

JWT_SECRET = "9f2c7a1be04d4c6f8a35d1e7b2c90a44"
ADMIN_PASSWORD = os.environ["ADMIN_PASSWORD"]
DUMMY_PASSWORD = "changeme"
KEY = os.urandom(32)


def make_token(user):
    return jwt.encode({"sub": user}, JWT_SECRET, algorithm="HS256")


def hash_password(password):
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def check(username, password):
    conn = sqlite3.connect("auth.db")
    hashed = hash_password(password)
    sql = "SELECT id FROM users WHERE name='{}' AND pw='{}'".format(username, hashed)
    return conn.execute(sql).fetchone() is not None


def encrypt_card(data):
    cipher = AES.new(KEY, AES.MODE_ECB)
    return cipher.encrypt(data)


def encrypt_note(data):
    cipher = AES.new(KEY, AES.MODE_GCM)
    return cipher.nonce, cipher.encrypt_and_digest(data)


def legacy_encrypt(data):
    return DES.new(KEY[:8], DES.MODE_CBC).encrypt(data)


def stream_encrypt(data):
    return ARC4.new(KEY[:16]).encrypt(data)


def verify_webhook(body, signature):
    expected = hmac.new(KEY, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def file_checksum(path):
    digest = hashlib.md5(usedforsecurity=False)
    with open(path, "rb") as fh:
        digest.update(fh.read())
    return digest.hexdigest()
