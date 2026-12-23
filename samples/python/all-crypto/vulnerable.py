"""Accounts module with hashes and ciphers that can be broken."""

import hashlib

from Crypto.Cipher import AES, DES


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def sign_token(user, secret):
    return hashlib.sha1((user + secret).encode()).hexdigest()


def encrypt_card(key, number):
    return AES.new(key, AES.MODE_ECB).encrypt(number)


def encrypt_old(key, number):
    return DES.new(key, DES.MODE_CBC, b"8bytesiv").encrypt(number)
