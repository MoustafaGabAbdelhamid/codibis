"""Accounts module with current algorithms."""

import hashlib
import hmac
import os

from Crypto.Cipher import AES


def hash_password(password):
    salt = os.urandom(16)
    return salt + hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def sign_token(user, secret):
    return hmac.new(secret.encode(), user.encode(), hashlib.sha256).hexdigest()


def encrypt_card(key, number):
    cipher = AES.new(key, AES.MODE_GCM)
    data, tag = cipher.encrypt_and_digest(number)
    return cipher.nonce + tag + data
