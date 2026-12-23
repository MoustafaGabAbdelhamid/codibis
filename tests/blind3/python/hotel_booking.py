from dataclasses import dataclass

from fastapi import FastAPI
from sqlalchemy import create_engine, text

app = FastAPI()
engine = create_engine("postgresql:///hotel")
COLUMNS = {"price": "price", "floor": "floor_no"}


@dataclass
class Search:
    city: str
    order: str = "price"


def run(statement, **params):
    with engine.connect() as conn:
        return conn.execute(text(statement), params).fetchall()


def build_search(search):
    return f"SELECT id FROM rooms WHERE city = '{search.city}'"


@app.get("/rooms")
def rooms(city: str):
    statement = build_search(Search(city=city))
    with engine.connect() as conn:
        rows = conn.execute(text(statement)).fetchall()
    return [r.id for r in rows]


@app.get("/rooms-sorted")
def rooms_sorted(order: str = "price"):
    column = COLUMNS.get(order, "price")
    return [r.id for r in run(f"SELECT id FROM rooms ORDER BY {column}")]


@app.get("/guest")
def guest(email: str):
    rows = run("SELECT id FROM guests WHERE email = :email", email=email)
    return {"found": bool(rows)}


@app.get("/cancel")
def cancel(code: str):
    statement = "DELETE FROM bookings WHERE code = '{}'".format(code)
    with engine.begin() as conn:
        conn.execute(text(statement))
    return {"ok": True}


@app.get("/nights")
def nights(booking: int):
    with engine.connect() as conn:
        rows = conn.execute(text(f"SELECT night FROM nights WHERE booking = {booking}"))
        return [str(r.night) for r in rows]
