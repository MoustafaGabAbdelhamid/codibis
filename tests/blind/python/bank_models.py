"""Ledger helpers for the accounting tool. All queries use placeholders."""
import hashlib
import sqlite3
from dataclasses import dataclass


@dataclass
class Account:
    number: str
    owner: str
    balance: int = 0


class Ledger:
    INSERT = "INSERT INTO ledger (account, amount, memo) VALUES (?, ?, ?)"

    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS ledger (account TEXT, amount INT, memo TEXT)")

    def post(self, account: Account, amount: int, memo: str):
        self.db.execute(self.INSERT, (account.number, amount, memo))
        self.db.commit()

    def history(self, account: Account, newest_first=False):
        direction = "DESC" if newest_first else "ASC"
        query = f"SELECT amount, memo FROM ledger WHERE account = ? ORDER BY rowid {direction}"
        return self.db.execute(query, (account.number,)).fetchall()

    def total(self, accounts):
        marks = ", ".join("?" for _ in accounts)
        query = "SELECT SUM(amount) FROM ledger WHERE account IN ({})".format(marks)
        return self.db.execute(query, [a.number for a in accounts]).fetchone()[0]

    def fingerprint(self, rows):
        h = hashlib.sha256()
        for amount, memo in rows:
            h.update(f"{amount}|{memo}\n".encode())
        return h.hexdigest()
