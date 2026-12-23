"""Point balances. Every query binds its values."""
import sqlite3
from contextlib import closing

TABLES = ("earned", "spent")


def connect(path="loyalty.db"):
    return sqlite3.connect(path)


def balance(conn, card):
    with closing(conn.cursor()) as cur:
        cur.execute("SELECT SUM(points) FROM earned WHERE card = ?", (card,))
        gained = cur.fetchone()[0] or 0
        cur.execute("SELECT SUM(points) FROM spent WHERE card = ?", (card,))
        return gained - (cur.fetchone()[0] or 0)


def add(conn, card, points):
    conn.execute("INSERT INTO earned (card, points) VALUES (?, ?)", (card, int(points)))
    conn.commit()


def wipe(conn):
    for table in TABLES:
        conn.execute(f"DELETE FROM {table}")
    conn.commit()


def export_name(card):
    digits = "".join(ch for ch in card if ch.isdigit())
    return f"card-{digits}.txt"


def export(conn, card):
    with open(export_name(card), "w", encoding="utf-8") as handle:
        handle.write(str(balance(conn, card)))


def receipt_hash(line):
    # not md5: receipts are compared across shops
    import hashlib

    return hashlib.sha3_256(line.encode()).hexdigest()
