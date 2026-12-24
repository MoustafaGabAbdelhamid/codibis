"""Creates the web application: API, protection and the built web interface."""

from __future__ import annotations

import logging
from pathlib import Path

import anyio
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.formparsers import MultiPartParser
from starlette.middleware.trustedhost import TrustedHostMiddleware

from engine import default_rules
from engine.version import TOOL_NAME, VERSION

from .guard import FORM_OVERHEAD, Guard
from .routes import router
from .settings import Settings
from .store import ScanStore

log = logging.getLogger("codibis.api")
_HERE = Path(__file__).resolve().parent
NOT_BUILT = """<!DOCTYPE html><title>Codibis</title><body style="font: 18px/1.5 sans-serif; margin: 3em">
<h1>The API is running</h1><p>The web interface has not been built yet. Run <code>npm ci</code> and
<code>npm run build</code> in the <code>web</code> folder, then reload this page.</p>"""


def web_folder() -> Path | None:
    for folder in (_HERE / "_web", _HERE.parent / "web" / "dist"):
        if (folder / "index.html").is_file():
            return folder
    return None


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    default_rules()  # a broken rule file must stop the start, not the first scan
    # Uploads stay in memory. By default everything above 1 MB would go to a temporary file.
    MultiPartParser.spool_max_size = settings.max_upload_bytes + FORM_OVERHEAD
    app = FastAPI(
        title=TOOL_NAME,
        version=VERSION,
        description="Finds, explains and fixes security problems in Python, C and JavaScript code.",
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )
    app.state.settings = settings
    app.state.store = ScanStore(settings.stored_scans, settings.scan_lifetime_seconds)
    app.state.scan_slots = anyio.CapacityLimiter(settings.parallel_scans)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
    app.add_middleware(Guard, settings=settings)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.hosts)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        """Say which field is wrong, but do not send the submitted code back."""
        problems = [f"{'.'.join(str(p) for p in e['loc'][1:]) or 'request'}: {e['msg']}" for e in exc.errors()[:5]]
        return JSONResponse({"detail": "; ".join(problems)}, status_code=422)

    @app.exception_handler(Exception)
    async def unexpected(_: Request, exc: Exception) -> JSONResponse:
        """Details stay in the server log."""
        log.error("request failed", exc_info=exc)
        return JSONResponse({"detail": "Something went wrong on the server."}, status_code=500)

    app.include_router(router)

    folder = web_folder()
    if folder is not None:
        app.mount("/", StaticFiles(directory=folder, html=True), name="web")
    else:

        @app.get("/", include_in_schema=False)
        def not_built() -> HTMLResponse:
            return HTMLResponse(NOT_BUILT)

    return app
