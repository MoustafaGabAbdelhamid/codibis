"""Cache objects for the worker processes."""
import base64
import hashlib
import json
import pickle
from pathlib import Path

CACHE_DIR = Path("/tmp/app-cache")


class SessionCache:
    def __init__(self, redis_client):
        self.redis = redis_client
        self.prefix = "sess:"

    def key_for(self, url):
        return hashlib.md5(url.encode()).hexdigest()

    def load(self, sid):
        blob = self.redis.get(self.prefix + sid)
        if blob is None:
            return {}
        return pickle.loads(blob)

    def load_json(self, sid):
        blob = self.redis.get(self.prefix + sid)
        return json.loads(blob or "{}")

    def from_cookie(self, cookie_value):
        raw = base64.b64decode(cookie_value)
        state = pickle.loads(raw)
        return state

    def from_disk(self, name):
        path = CACHE_DIR / name
        with path.open("rb") as fh:
            return pickle.load(fh)

    def defaults(self):
        frozen = b"\x80\x04}\x94."
        return pickle.loads(frozen)

    def sign(self, payload, secret):
        return hashlib.sha1(secret + payload).hexdigest()

    def etag(self, body):
        return hashlib.sha256(body).hexdigest()
