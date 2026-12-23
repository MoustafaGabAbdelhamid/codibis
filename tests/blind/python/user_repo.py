import hashlib
import secrets

import psycopg2
from psycopg2 import sql


class UserRepository:
    table = "users"

    def __init__(self, dsn):
        self.conn = psycopg2.connect(dsn)

    def by_email(self, email):
        with self.conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE email = '" + email + "'")
            return cur.fetchone()

    def by_id(self, user_id):
        with self.conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
            return cur.fetchone()

    def count(self):
        with self.conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) FROM {self.table}")
            return cur.fetchone()[0]

    def column(self, name):
        with self.conn.cursor() as cur:
            query = sql.SQL("SELECT {} FROM users").format(sql.Identifier(name))
            cur.execute(query)
            return cur.fetchall()

    def filter(self, filters):
        parts = []
        for field, value in filters.items():
            parts.append("{} = '{}'".format(field, value))
        where = " AND ".join(parts)
        with self.conn.cursor() as cur:
            cur.execute("SELECT * FROM users WHERE %s" % where)
            return cur.fetchall()

    def set_password(self, user_id, password):
        digest = hashlib.sha1(password.encode()).hexdigest()
        with self.conn.cursor() as cur:
            cur.execute("UPDATE users SET pw = %s WHERE id = %s", (digest, user_id))
        self.conn.commit()

    def set_password_v2(self, user_id, password):
        salt = secrets.token_bytes(16)
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)
        with self.conn.cursor() as cur:
            cur.execute("UPDATE users SET pw = %s, salt = %s WHERE id = %s", (digest, salt, user_id))
        self.conn.commit()

    def reset_token(self, email):
        return hashlib.md5(email.encode()).hexdigest()
