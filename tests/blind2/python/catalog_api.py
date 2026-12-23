from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Path, Query
from fastapi.responses import HTMLResponse, PlainTextResponse

app = FastAPI()
ITEMS = [f"item-{n}" for n in range(100)]
COLOURS = ("teal", "amber", "plum")


class Page:
    def __init__(self, offset: int = 0, width: int = 10):
        self.offset = offset
        self.width = width


@app.get("/items")
def items(page: Page = Depends()):
    return [ITEMS[page.offset + i] for i in range(page.width)]


@app.get("/colour/{number}")
def colour(number: Annotated[int, Path(ge=0, lt=3)]):
    return COLOURS[number]


@app.get("/stripes")
def stripes(times: Annotated[int, Query()] = 3):
    return PlainTextResponse("=" * times)


@app.get("/nth")
def nth(number: int):
    if number < 0 or number >= len(ITEMS):
        raise HTTPException(404)
    return ITEMS[number]


@app.get("/card/{sku}")
def card(sku: str):
    page = """<main data-sku="%(sku)s"></main>""" % {"sku": sku}
    return HTMLResponse(page)


@app.get("/card-int/{sku}")
def card_int(sku: int):
    return HTMLResponse(f"<main data-sku='{sku}'></main>")


@app.get("/swatch", response_class=HTMLResponse)
def swatch(name: str = "teal"):
    if name not in COLOURS:
        name = COLOURS[0]
    return f"<div style='color:{name}'>sample</div>"
