"""Expense approval rules kept in the database."""
import sqlite3

LIMITS = {"travel": "amount < 500", "meals": "amount < 40"}


class RuleBook:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.cache = {}

    def refresh(self):
        for name, formula in self.db.execute("SELECT name, formula FROM rules"):
            self.cache[name] = formula

    def approve(self, name, amount):
        return eval(self.cache[name], {"amount": amount})

    def approve_builtin(self, kind, amount):
        return eval(LIMITS[kind], {"amount": amount})

    def total(self, expression):
        compiled = compile(expression, "<expense>", "eval")
        return eval(compiled)

    def add_rule(self, name, formula):
        self.db.execute("INSERT INTO rules VALUES (?, ?)", (name, formula))
        self.db.commit()

    def remove_rules(self, names):
        for name in names:
            self.db.execute('DELETE FROM rules WHERE name = "' + name + '"')
        self.db.commit()


def demo():
    book = RuleBook(":memory:")
    print(book.total("12 + 30"))
