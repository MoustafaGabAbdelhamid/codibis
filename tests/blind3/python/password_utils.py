import hashlib
import hmac
import random
import secrets

from Crypto.Cipher import AES, Blowfish, DES3

PEPPER = b"copper-lantern-meadow-31"


def quick_hash(value):
    return hashlib.md5(value).hexdigest()


def store_password(password):
    return quick_hash(password.encode())


def session_id(username):
    seed = username + str(random.random())
    return hashlib.sha1(seed.encode()).hexdigest()


def better_session_id():
    return secrets.token_hex(32)


def hash_new(password, salt):
    return hashlib.pbkdf2_hmac("sha512", password.encode() + PEPPER, salt, 210000)


def seal_old(key, block):
    return AES.new(key, AES.MODE_ECB).encrypt(block)


def seal(key, data):
    return AES.new(key, AES.MODE_EAX).encrypt_and_digest(data)


def reset_signature(secret, user_id):
    return hashlib.md5(secret + str(user_id).encode()).hexdigest()


def webhook_mac(secret, body):
    return hmac.new(secret, body, "sha1").hexdigest()


def download_checksum(data):
    return hashlib.sha256(data).hexdigest()
