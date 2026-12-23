"""Token and checksum helpers shared by two services."""
import hashlib
import hmac
import secrets

from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AWS_SECRET_ACCESS_KEY = "h7Kp2mQx9Rt4Wn6Ys1Ua3Bd5Ef8Gj0Lc2Vz4XqT"
EXAMPLE_KEY = "xxxxxxxxxxxxxxxx"


def new_token():
    return secrets.token_urlsafe(32)


def legacy_token(user_id, stamp):
    raw = "%s:%s" % (user_id, stamp)
    return hashlib.md5(raw.encode()).hexdigest()


def sign_request(key, message):
    return hmac.new(key, message, hashlib.sha1).hexdigest()


def git_blob_id(data):
    header = b"blob %d\0" % len(data)
    return hashlib.sha1(header + data).hexdigest()


def new_hash(data):
    return hashlib.new("md5", data).hexdigest()


def block_encrypt(key, data):
    engine = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return engine.update(data) + engine.finalize()


def sealed(key, data):
    return AES.new(key, AES.MODE_GCM).encrypt_and_digest(data)
