"""X-Request-ID middleware for audit correlation (ADR-0011, IMPL-027).

Generates a UUID-based ``X-Request-ID`` when the inbound request does not
carry one, and echoes it (or the inbound value) on the response so clients
and audit logs can correlate a request with its recorded events.
"""

from uuid import uuid4

from fastapi import Request, Response


async def request_id_middleware(request: Request, call_next):
    request_id = request.headers.get("X-Request-ID") or str(uuid4())
    request.state.request_id = request_id
    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    return response
