from pathlib import Path

from flask import Blueprint, abort, current_app, request, send_file
from markupsafe import Markup

bp = Blueprint("admin", __name__, url_prefix="/admin")


def exports_root() -> Path:
    return Path(current_app.instance_path) / "exports"


@bp.get("/export/<path:relpath>")
def export(relpath):
    return send_file(exports_root() / relpath)


@bp.get("/export-checked/<path:relpath>")
def export_checked(relpath):
    root = exports_root().resolve()
    candidate = root.joinpath(relpath).resolve()
    if root not in candidate.parents:
        abort(403)
    return send_file(candidate)


@bp.post("/template")
def save_template():
    title = request.form["title"]
    target = exports_root() / f"{title}.tpl"
    target.write_text(request.form["content"], encoding="utf-8")
    return "", 204


@bp.get("/motd")
def motd():
    banner = request.args.get("banner", "")
    return Markup("<div class=motd>{}</div>").format(banner)


@bp.get("/flash")
def flash_preview():
    level = request.args.get("level", "info")
    return Markup(f"<p class='{level}'>saved</p>")


@bp.errorhandler(404)
def missing(error):
    wanted = request.args.get("next") or request.path
    return f"<a href='{wanted}'>retry</a>", 404


@bp.get("/readme")
def readme():
    return (Path(__file__).parent / "README.txt").read_text()
