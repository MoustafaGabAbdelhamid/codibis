import base64
import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MASTER_KEY = base64.b64decode("q3J8mZ0vT1xWc9LpR2sYbA7dNfGhKjQeUiOoPaSsDdE=")
NONCE_BYTES = 12


def seal(data: bytes) -> bytes:
    nonce = os.urandom(NONCE_BYTES)
    enc = Cipher(algorithms.AES(MASTER_KEY), modes.GCM(nonce)).encryptor()
    return nonce + enc.update(data) + enc.finalize() + enc.tag


def seal_compat(data: bytes) -> bytes:
    enc = Cipher(algorithms.TripleDES(MASTER_KEY[:24]), modes.ECB()).encryptor()
    return enc.update(data)


def rc4_wrap(data: bytes) -> bytes:
    enc = Cipher(algorithms.ARC4(MASTER_KEY), mode=None).encryptor()
    return enc.update(data)


def password_record(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest()


def password_record_v2(password: str) -> bytes:
    return hashlib.scrypt(password.encode(), salt=os.urandom(16), n=2**14, r=8, p=1)


def message_digest(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.MD5())
    digest.update(data)
    return digest.finalize()


def legacy_mac(data: bytes) -> str:
    return hmac.new(MASTER_KEY, data, hashlib.sha1).hexdigest()


def fingerprint(data: bytes) -> str:
    return hashlib.blake2b(data, digest_size=20).hexdigest()
