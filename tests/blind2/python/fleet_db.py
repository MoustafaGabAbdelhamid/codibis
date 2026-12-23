import os
from contextlib import contextmanager

import mysql.connector

DB_SETTINGS = {
    "host": os.getenv("FLEET_HOST", "localhost"),
    "user": "dispatcher",
    "password": "Orchid-Truck-4471!",
}
REPLICA_PASSWORD = os.getenv("FLEET_REPLICA_PASSWORD", "")
SAMPLE_PASSWORD = "********"


@contextmanager
def cursor():
    conn = mysql.connector.connect(**DB_SETTINGS)
    try:
        yield conn.cursor(dictionary=True)
        conn.commit()
    finally:
        conn.close()


def vehicles_by_plate(plate):
    with cursor() as cur:
        cur.execute("SELECT * FROM vehicles WHERE plate = %(plate)s", {"plate": plate})
        return cur.fetchall()


def vehicles_by_depot(depot):
    query = "SELECT * FROM vehicles WHERE depot = \"{d}\"".format(d=depot)
    with cursor() as cur:
        cur.execute(query)
        return cur.fetchall()


def update_fields(vehicle_id, changes):
    assignments = ", ".join(f"{name} = '{value}'" for name, value in changes.items())
    with cursor() as cur:
        cur.execute("UPDATE vehicles SET " + assignments + " WHERE id = %s", (vehicle_id,))


def recent_trips(limit):
    limit = max(1, min(int(limit), 200))
    with cursor() as cur:
        cur.execute(f"SELECT * FROM trips ORDER BY started DESC LIMIT {limit}")
        yield from cur.fetchall()
