import os
from pathlib import Path

from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse

app = FastAPI()
STORE = Path("/srv/files")


@app.get("/read")
def read_file(name: str):
    target = STORE / name
    return {"content": target.read_text()}


@app.get("/download")
def download(name: str):
    full = os.path.join(str(STORE), name)
    if not os.path.exists(full):
        raise HTTPException(status_code=404)
    return FileResponse(full)


@app.get("/safe-download")
def safe_download(name: str):
    full = (STORE / name).resolve()
    if not full.is_relative_to(STORE.resolve()):
        raise HTTPException(status_code=403)
    return FileResponse(full)


@app.delete("/file")
def remove_file(name: str):
    os.remove(f"/srv/files/{name}")
    return {"ok": True}


@app.post("/upload")
async def upload(file: UploadFile):
    dest = STORE / file.filename
    data = await file.read()
    with open(dest, "wb") as fh:
        fh.write(data)
    return {"saved": file.filename}


@app.post("/avatar")
async def avatar(file: UploadFile):
    clean = os.path.basename(file.filename or "avatar.png")
    with open(STORE / "avatars" / clean, "wb") as fh:
        fh.write(await file.read())
    return {"saved": clean}


@app.get("/preview", response_class=HTMLResponse)
def preview(name: str):
    return HTMLResponse(f"<h3>Preview of {name}</h3>")
