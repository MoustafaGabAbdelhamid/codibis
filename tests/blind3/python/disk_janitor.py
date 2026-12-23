import os
import shlex
import subprocess

import click

CACHE_HOME = os.path.expanduser("~/.cache/janitor")


@click.group()
def main():
    """Free some disk space. Never runs rm -rf / for you."""


@main.command()
@click.argument("pattern")
def sweep(pattern):
    os.system("find /tmp -name '" + pattern + "' -delete")


@main.command()
@click.argument("pattern")
def preview(pattern):
    os.system("find /tmp -name " + shlex.quote(pattern))


@main.command()
@click.argument("days", type=int)
def expire(days):
    subprocess.run(f"find /var/tmp -mtime +{days} -print", shell=True)


@main.command()
@click.argument("name")
def forget(name):
    target = os.path.join(CACHE_HOME, name)
    if os.path.exists(target):
        os.remove(target)


@main.command()
@click.argument("unit")
def logs(unit):
    command = ["journalctl", "--vacuum-time=2d", "-u", unit]
    subprocess.call(command)


@main.command()
def usage():
    subprocess.call("du -sh ~/.cache | sort -h", shell=True)


@main.command()
def scheduled():
    extra = os.environ.get("JANITOR_EXTRA", "true")
    subprocess.call(extra, shell=True)


if __name__ == "__main__":
    main()
