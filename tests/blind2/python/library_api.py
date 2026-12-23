from fastapi import APIRouter, Depends, Query
from sqlalchemy import create_engine, select, column, table, text
from sqlalchemy.orm import Session

router = APIRouter(prefix="/library")
engine = create_engine("sqlite:///library.sqlite")
books = table("books", column("title"), column("isbn"))


def get_session():
    with Session(engine) as session:
        yield session


@router.get("/by-author")
def by_author(author: str = Query(...), session: Session = Depends(get_session)):
    stmt = text("SELECT title FROM books WHERE author = '" + author + "'")
    return [row.title for row in session.execute(stmt)]


@router.get("/by-isbn")
def by_isbn(isbn: str, session: Session = Depends(get_session)):
    stmt = text("SELECT title FROM books WHERE isbn = :isbn")
    return session.execute(stmt, {"isbn": isbn}).scalars().all()


@router.get("/by-year")
def by_year(year: str, session: Session = Depends(get_session)):
    condition = "published = {}".format(year)
    return session.execute(text(f"SELECT title FROM books WHERE {condition}")).all()


@router.get("/like")
def like(q: str, session: Session = Depends(get_session)):
    stmt = select(books.c.title).where(books.c.title.contains(q))
    return session.execute(stmt).scalars().all()


@router.get("/shelf")
def shelf(
    position: int = Query(...),
    depth: int = Query(1, ge=1, le=5),
    session: Session = Depends(get_session),
):
    shelves = session.execute(text("SELECT code FROM shelves ORDER BY code")).scalars().all()
    chosen = shelves[position]
    return {"shelf": chosen, "slots": [None] * depth}


@router.get("/placeholders")
def placeholders(copies: int = 1):
    return {"labels": ["label"] * copies}
