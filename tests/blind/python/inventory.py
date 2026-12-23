"""Warehouse stock queries (pymysql)."""
import pymysql

SORTABLE = {"name": "item_name", "qty": "quantity"}


def connect():
    return pymysql.connect(host="db.internal", user="stock", password="Wh7#mZr2qLx9", database="stock")


def find_item(conn, sku):
    cur = conn.cursor()
    statement = "SELECT * FROM items WHERE sku = '%s'"
    statement = statement % sku
    cur.execute(statement)
    return cur.fetchone()


def find_items(conn, skus):
    cur = conn.cursor()
    marks = ",".join(["%s"] * len(skus))
    cur.execute("SELECT * FROM items WHERE sku IN (" + marks + ")", skus)
    return cur.fetchall()


def sorted_items(conn, order):
    cur = conn.cursor()
    column = SORTABLE.get(order, "item_name")
    cur.execute(f"SELECT * FROM items ORDER BY {column}")
    return cur.fetchall()


def adjust(conn, sku, delta):
    cur = conn.cursor()
    delta = int(delta)
    cur.execute("UPDATE items SET quantity = quantity + %d WHERE sku = %%s" % delta, (sku,))
    conn.commit()


def purge(conn, warehouse):
    queries = [
        "DELETE FROM items WHERE warehouse = '" + warehouse + "'",
        "DELETE FROM bins WHERE warehouse = '" + warehouse + "'",
    ]
    cur = conn.cursor()
    for q in queries:
        cur.execute(q)
    conn.commit()


def audit(conn, user, action):
    cur = conn.cursor()
    cur.execute(
        f"INSERT INTO audit (who, what) VALUES ('{user}', '{action}')"
    )
    conn.commit()
