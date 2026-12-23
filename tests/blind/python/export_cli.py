#!/usr/bin/env python
import argparse
import csv
import sqlite3
import subprocess
from pathlib import Path

OUT = Path("exports")


def fetch(conn, table, since):
    allowed = {"invoices", "payments", "refunds"}
    if table not in allowed:
        raise ValueError("unknown table")
    return conn.execute(f"SELECT * FROM {table} WHERE day >= ?", (since,)).fetchall()


def fetch_where(conn, where):
    query = "SELECT * FROM invoices WHERE "
    query += where
    return conn.execute(query).fetchall()


def write_csv(rows, filename):
    OUT.mkdir(exist_ok=True)
    with open(OUT / filename, "w", newline="") as fh:
        csv.writer(fh).writerows(rows)


def compress(filename):
    subprocess.call("gzip -f exports/%s" % filename, shell=True)


def checksum(filename):
    return subprocess.check_output(["sha256sum", str(OUT / filename)])


def main():
    ap = argparse.ArgumentParser(description="export tables. Never use os.system(user) here.")
    ap.add_argument("table")
    ap.add_argument("--since", default="2000-01-01")
    ap.add_argument("--where")
    ap.add_argument("--out", default="out.csv")
    args = ap.parse_args()
    conn = sqlite3.connect("finance.db")
    rows = fetch_where(conn, args.where) if args.where else fetch(conn, args.table, args.since)
    write_csv(rows, args.out)
    compress(args.out)
    subprocess.run("ls -lh exports", shell=True)


if __name__ == "__main__":
    main()
