"""Release helper built on click."""
import shlex
import subprocess
from pathlib import Path

import click


@click.group()
def cli():
    pass


@cli.command()
@click.argument("branch")
def checkout(branch):
    subprocess.run(f"git switch {branch}", shell=True, check=True)


@cli.command()
@click.argument("branch")
def fetch(branch):
    subprocess.run(["git", "fetch", "origin", branch], check=True)


@cli.command()
@click.option("--message", "-m", required=True)
def announce(message):
    line = "logger -t release " + shlex.quote(message)
    subprocess.run(line, shell=True, check=False)


@cli.command()
@click.option("--remote", default="staging")
@click.option("--flags", multiple=True)
def ship(remote, flags):
    parts = ["rsync", "-a"]
    parts.extend(flags)
    parts.append(f"dist/ {remote}:/srv/app/")
    subprocess.check_call(" ".join(parts), shell=True)


@cli.command()
def lint():
    with click.progressbar(["ruff check .", "mypy src"]) as steps:
        for step in steps:
            subprocess.run(step, shell=True)


@cli.command()
@click.argument("notes", type=click.Path())
def changelog(notes):
    click.echo(Path(notes).read_text())
