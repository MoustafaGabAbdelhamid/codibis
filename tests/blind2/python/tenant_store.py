"""Read-only queries for the tenant portal; every value is bound."""
import sqlite3
from contextlib import closing

COLUMNS = frozenset({"name", "created_at", "plan"})


class TenantStore:
    def __init__(self, database):
        self.database = database

    def _run(self, statement, values=()):
        with closing(sqlite3.connect(self.database)) as conn:
            return conn.execute(statement, values).fetchall()

    def one(self, tenant_id):
        return self._run("SELECT * FROM tenants WHERE id = :id", {"id": tenant_id})

    def listing(self, column):
        if column not in COLUMNS:
            raise KeyError(column)
        return self._run("SELECT id FROM tenants ORDER BY " + column)

    def many(self, ids):
        marks = ",".join("?" * len(ids))
        return self._run(f"SELECT * FROM tenants WHERE id IN ({marks})", tuple(ids))

    def search(self, needle):
        pattern = "%" + needle.replace("%", "") + "%"
        return self._run("SELECT * FROM tenants WHERE name LIKE ?", (pattern,))
