import os
import re
import subprocess
from pathlib import Path
from typing import Annotated

import typer

app = typer.Typer()
LIBRARY = Path.home() / "media-library"
SLUG = re.compile(r"[a-z0-9_-]+")


@app.command()
def probe(clip: Annotated[str, typer.Argument()]):
    info = subprocess.getoutput("ffprobe -hide_banner " + clip)
    typer.echo(info)


@app.command()
def remove(album: str):
    for entry in (LIBRARY / album).iterdir():
        entry.unlink()


@app.command()
def create(album: str):
    if not SLUG.fullmatch(album):
        raise typer.BadParameter("lowercase letters, digits, - and _ only")
    (LIBRARY / album).mkdir(exist_ok=True)
    (LIBRARY / album / "index.txt").write_text("")


@app.command()
def convert(source: str, preset: str = "web"):
    presets = {"web": "-crf 28", "archive": "-crf 18"}
    match preset:
        case "web" | "archive":
            extra = presets[preset]
        case _:
            raise typer.Exit(2)
    os.system("nice ffmpeg -version " + extra)
    os.system(f"nice ffmpeg -i '{source}' {extra} out.mp4")


@app.command()
def tags(album: str):
    command = ["grep", "-r", "tag:", str(LIBRARY)]
    subprocess.run(command, check=False)
