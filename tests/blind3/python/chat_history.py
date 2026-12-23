import base64
import json
import pickle
import socket

import yaml

HISTORY_FILE = "history.pkl"


def load_history():
    try:
        with open(HISTORY_FILE, "rb") as handle:
            return pickle.load(handle)
    except FileNotFoundError:
        return []


def receive(conn):
    chunks = []
    while True:
        chunk = conn.recv(4096)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def unpack(raw):
    return pickle.loads(base64.b64decode(raw))


def import_settings(conn):
    return yaml.load(receive(conn), Loader=yaml.Loader)


def import_profile(conn):
    return yaml.safe_load(receive(conn))


def serve(port):
    history = load_history()
    server = socket.create_server(("", port))
    while True:
        conn, _ = server.accept()
        with conn:
            message = unpack(receive(conn))
            history.append(message)
            conn.sendall(json.dumps(history[-5:]).encode())


def parse_line(line):
    return json.loads(line)
