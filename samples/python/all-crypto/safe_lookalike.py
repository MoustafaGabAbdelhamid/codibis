"""MD5 and friends in places where they protect nothing, or not used at all."""

import hashlib

OLD_ALGORITHMS = ("md5", "sha1", "des")
md5_label = "MD5 checksum (for download errors only)"


def etag(body):
    return hashlib.md5(body, usedforsecurity=False).hexdigest()


def file_digest(path):
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def is_outdated(name):
    # hashlib.md5(password) would be reported, this text is not
    return name.lower() in OLD_ALGORITHMS


def fingerprint(password):
    return hashlib.new("sha256", password.encode()).hexdigest()
