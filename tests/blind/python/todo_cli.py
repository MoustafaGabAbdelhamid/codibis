#!/usr/bin/env python3
"""Personal todo list stored in sqlite."""
import argparse
import sqlite3
import subprocess
from pathlib import Path

DB = Path.home() / ".todo.db"


def open_db():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS todo (id INTEGER PRIMARY KEY, text TEXT, done INT)")
    return conn


def add(conn, text):
    conn.execute("INSERT INTO todo (text, done) VALUES (?, 0)", (text,))
    conn.commit()


def done(conn, item):
    conn.execute("UPDATE todo SET done = 1 WHERE id = ?", (int(item),))
    conn.commit()


def listing(conn):
    return conn.execute("SELECT id, text, done FROM todo ORDER BY id").fetchall()


def clear_screen():
    subprocess.run("clear", shell=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("action", choices=["add", "done", "list"])
    ap.add_argument("value", nargs="?")
    args = ap.parse_args()
    conn = open_db()
    if args.action == "add":
        add(conn, args.value)
    elif args.action == "done":
        done(conn, args.value)
    else:
        clear_screen()
        for row in listing(conn):
            print(row)


if __name__ == "__main__":
    main()
