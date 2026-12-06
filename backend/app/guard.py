"""Two cheap protections for a tool that is meant to be local: a Host check and a request-size cap.

  * Host check: only the names in CLOUDDOCTOR_ALLOWED_HOSTS (default localhost, 127.0.0.1, [::1]) are served. A web page that
    uses DNS rebinding to reach 127.0.0.1 still sends its own host name, so it gets 400 instead of your saved scans.
  * Size cap: writes need a Content-Length of at most MAX_BODY_BYTES. Chunked uploads (no length) are refused with 411, because
    the size could not be known before the whole body was read into memory.
"""

from __future__ import annotations

import os

from fastapi import Request
from fastapi.responses import JSONResponse

MAX_BODY_BYTES = 300_000  # a little over the 256 KB policy limit enforced in main.py
WRITE_METHODS = {"POST", "PUT", "PATCH"}


def allowed_hosts() -> set[str]:
    raw = os.environ.get("CLOUDDOCTOR_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def host_name(header: str) -> str:
    """The host without its port; understands [::1]:8000."""
    header = header.strip().lower()
    if header.startswith("["):
        end = header.find("]")
        return header[: end + 1] if end != -1 else header
    return header.split(":", 1)[0]


async def guard(request: Request, call_next):
    if host_name(request.headers.get("host", "")) not in allowed_hosts():
        return JSONResponse({"detail": "Invalid host header."}, status_code=400)
    if request.method in WRITE_METHODS:
        if "chunked" in request.headers.get("transfer-encoding", "").lower():
            return JSONResponse({"detail": "Send a Content-Length; chunked uploads are not accepted."}, status_code=411)
        try:
            size = int(request.headers.get("content-length", "0"))
        except ValueError:
            return JSONResponse({"detail": "Invalid Content-Length."}, status_code=400)
        if size > MAX_BODY_BYTES:
            return JSONResponse({"detail": "Request body too large."}, status_code=413)
    return await call_next(request)
