import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

app = FastAPI()
CONTRACTS = Path("contracts")
CARS = ["polo", "golf", "corsa", "yaris", "clio"]


def contract_path(reference: str) -> Path:
    return CONTRACTS / f"{reference}.pdf"


@app.get("/contract/{reference}")
def contract(reference: str):
    return FileResponse(contract_path(reference))


@app.get("/invoice")
def invoice(number: int):
    return FileResponse(CONTRACTS / f"invoice-{number}.pdf")


@app.get("/scan")
def scan(folder: str, page: str):
    full = os.path.join("scans", folder, page)
    if not os.path.isfile(full):
        raise HTTPException(404)
    with open(full, "rb") as handle:
        return {"size": len(handle.read())}


@app.get("/scan-safe")
def scan_safe(page: str):
    base = os.path.realpath("scans")
    full = os.path.realpath(os.path.join(base, page))
    if not full.startswith(base + os.sep):
        raise HTTPException(403)
    return FileResponse(full)


@app.get("/car/{slot}")
def car(slot: int):
    return {"car": CARS[slot]}


@app.get("/fleet")
def fleet(limit: int = 3):
    limit = min(limit, len(CARS))
    limit = max(limit, 0)
    return {"cars": [CARS[i] for i in range(limit)]}


@app.get("/calendar")
def calendar(weeks: int = 4):
    grid = [[None] * 7 for _ in range(weeks)]
    return {"weeks": grid}


@app.get("/name", response_class=HTMLResponse)
def name_tag(customer: str = ""):
    return "<b>" + customer + "</b>"
