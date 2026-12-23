"""Protection in front of every route: body size, origin, request rate and headers."""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .settings import Settings

_WHOLE_PROJECT = {"/api/analyze", "/api/fix/all"}
FORM_OVERHEAD = 200_000  # multipart boundaries and headers

APP_POLICY = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; "
    "img-src 'self' data:; worker-src 'self' blob:; connect-src 'self'; frame-src 'self'; object-src 'none'; "
    "base-uri 'none'; form-action 'self'; frame-ancestors 'self'"
)
REPORT_POLICY = (
    "sandbox allow-popups allow-popups-to-escape-sandbox; default-src 'none'; style-src 'unsafe-inline'; "
    "font-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"
)
DOCS_POLICY = (
    "default-src 'none'; script-src 'unsafe-inline' https://cdn.jsdelivr.net; connect-src 'self'; "
    "style-src 'unsafe-inline' https://cdn.jsdelivr.net; img-src 'self' data: https://fastapi.tiangolo.com; "
    "frame-ancestors 'self'"
)


class _TooLarge(Exception):
    pass


class Guard:
    """ASGI middleware. Runs before any request body is parsed."""

    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.limit = settings.max_upload_bytes + FORM_OVERHEAD
        self.megabytes = settings.max_upload_bytes // 1_000_000
        self.origins = set(settings.origins)
        self._scans = RateLimiter(settings.scans_per_minute)
        self._live = RateLimiter(settings.live_scans_per_minute)
        self._reads = RateLimiter(settings.reads_per_minute)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        path = scope["path"]
        send = self._with_headers(send, path)
        if scope["method"] not in {"GET", "HEAD", "OPTIONS"} and not self._origin_allowed(headers):
            await self._refuse(403, "Requests from this website are not allowed.")(scope, receive, send)
            return
        wait = self._wait_time(scope, path)
        if wait:
            message = f"Too many requests. Try again in {wait} seconds."
            await self._refuse(429, message, {"retry-after": str(wait)})(scope, receive, send)
            return
        declared = headers.get("content-length", "")
        too_large = self._refuse(413, f"The upload is larger than {self.megabytes} MB.")
        if declared.isdigit() and int(declared) > self.limit:
            await too_large(scope, receive, send)
            return

        received = 0
        started = False

        async def counted() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.limit:
                    raise _TooLarge
            return message

        async def watched(message: Message) -> None:
            """Send the clear answer, even if the framework turned the stop into its own error."""
            nonlocal started
            if received > self.limit:
                if not started:
                    started = True
                    await too_large(scope, receive, send)
                return
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, counted, watched)
        except _TooLarge:
            if not started:
                await too_large(scope, receive, send)

    def _wait_time(self, scope: Scope, path: str) -> int:
        if not path.startswith("/api/") or path == "/api/health":
            return 0
        client = scope["client"][0] if scope.get("client") else "unknown"
        if scope["method"] != "POST":
            return self._reads.wait_time(client)
        return (self._scans if path in _WHOLE_PROJECT else self._live).wait_time(client)

    @staticmethod
    def _refuse(status: int, detail: str, extra: dict[str, str] | None = None) -> JSONResponse:
        return JSONResponse({"detail": detail}, status_code=status, headers={"connection": "close", **(extra or {})})

    def _origin_allowed(self, headers: Headers) -> bool:
        """Browsers always send Origin with a cross-site POST. curl and the VS Code extension send none."""
        origin = headers.get("origin")
        if origin is None or origin in self.origins:
            return True
        return urlsplit(origin).netloc == headers.get("host")

    @staticmethod
    def _with_headers(send: Send, path: str) -> Send:
        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers.setdefault("X-Content-Type-Options", "nosniff")
                headers.setdefault("Referrer-Policy", "no-referrer")
                headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
                headers.setdefault("Content-Security-Policy", DOCS_POLICY if path == "/api/docs" else APP_POLICY)
                if path.startswith("/api/"):
                    headers.setdefault("Cache-Control", "no-store")
            await send(message)

        return wrapped


class RateLimiter:
    """At most ``limit`` requests per client in any 60 seconds."""

    WINDOW = 60.0
    MAX_CLIENTS = 10_000

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self._seen: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def wait_time(self, client: str) -> int:
        """Seconds until the next request is allowed, or 0 if this one is."""
        now = time.monotonic()
        with self._lock:
            times = self._seen.setdefault(client, deque())
            self._seen.move_to_end(client)
            while len(self._seen) > self.MAX_CLIENTS:
                self._seen.popitem(last=False)
            while times and now - times[0] > self.WINDOW:
                times.popleft()
            if len(times) >= self.limit:
                return max(1, round(self.WINDOW - (now - times[0])))
            times.append(now)
            return 0
