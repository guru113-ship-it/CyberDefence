"""Authenticate gateway roles and the write-only host sensor."""
import logging
import os
import secrets
from fastapi.responses import JSONResponse

logger = logging.getLogger("axiom.audit")
INGEST = "/api/v1/telemetry/ingest"


def role_for(header):
    if not header.startswith("Bearer "):
        return None
    token = header[7:].encode()
    for role in ("sensor", "viewer", "admin"):
        key = os.getenv(role.upper() + "_KEY", "").encode()
        if len(key) >= 32 and secrets.compare_digest(key, token):
            return role
    return None


async def authorize(request, call_next):
    path = request.url.path
    if path == "/health":
        return await call_next(request)
    role = role_for(request.headers.get("authorization", ""))
    request.state.role = role
    write = request.method != "GET"
    if not role:
        status = 401
    elif role == "sensor" and (path != INGEST or request.method != "POST"):
        status = 403
    elif role == "viewer" and write:
        status = 403
    else:
        status = 0
    if status:
        response = JSONResponse({"detail": "Access denied"}, status_code=status)
    else:
        response = await call_next(request)
    if write or response.status_code >= 400:
        route = request.scope.get("route")
        logger.info("role=%s method=%s route=%s status=%s", role or "anonymous", request.method,
                    getattr(route, "path", "protected"), response.status_code)
    return response
