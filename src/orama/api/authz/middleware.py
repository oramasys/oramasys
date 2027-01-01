"""ASGI middleware: route capability → bearer enforcement."""
from __future__ import annotations

import logging

from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from orama.api.public_errors import (
    DENY_STATUS,
    DENY_UNAUTHORIZED_CALLER,
    SERVING_NOT_READY,
    error_response,
    new_correlation_id,
)
from orama.api.authz.manifest import capability_for, requires_auth
from orama.api.authz.tokens import (
    auth_enforced,
    extract_bearer,
    get_control_plane_token,
    token_matches,
    token_setup_hint,
)

_log = logging.getLogger("orama.authz")


AUTHENTICATED_CONTROL_PLANE_PRINCIPAL = "local-operator"
_AUTHENTICATED_PRINCIPAL_STATE_KEY = "orama_authenticated_principal"


def authenticated_control_plane_principal(request: Request) -> str | None:
    """Return the capability principal established by this middleware, if any.

    The bearer itself is deliberately not exposed to application handlers.  A
    request only receives this principal after the configured control-plane
    capability has been verified.
    """
    principal = getattr(request.state, _AUTHENTICATED_PRINCIPAL_STATE_KEY, None)
    return principal if isinstance(principal, str) and principal else None


async def _route_auth_failure(request: Request) -> Response | None:
    """Let a route that registered a handler shape its own authentication failure (e.g. audit it).

    The status stays a refusal and the bearer is never exposed; a missing handler, a ``None`` answer
    or any handler error falls back to the plain 401.
    """
    registry = getattr(request.app.state, "auth_failure_handlers", None)
    handler = registry.get(request.url.path) if isinstance(registry, dict) else None
    if handler is None:
        return None
    try:
        answer = await run_in_threadpool(handler, request)
    except Exception:  # noqa: BLE001 - a failing handler must never turn a denial into an allow
        return None
    return answer if isinstance(answer, Response) and answer.status_code == 401 else None


class AuthzMiddleware(BaseHTTPMiddleware):
    """Protect non-public routes with Authorization: Bearer.

    Optional AuthProviders never authorize mutate alone — Bearer remains the
    HTTP control-plane root. Cookie / S-Session acceptance is out of scope.
    """

    async def dispatch(self, request: Request, call_next) -> Response:
        # CORS preflight (if ever added) skips auth; no CORS middleware here.
        """Authorize the request's capability before the handler runs; refuse with the public envelope.

        A missing token configuration is ``503 serving.not_ready``; a missing or wrong bearer is
        ``401 deny.unauthorized_caller`` (a route's auth-failure hook may add the audit ``receipt_ref``).
        """
        if request.method.upper() == "OPTIONS":
            return await call_next(request)

        capability = capability_for(request.method, request.url.path)
        if not requires_auth(capability):
            return await call_next(request)

        if not auth_enforced(request.scope):
            return await call_next(request)

        configured = get_control_plane_token()
        if configured is None:
            # The public envelope stays generic; the operator reads the fix here.
            _log.warning("control-plane token not configured. %s", token_setup_hint())
            return error_response(503, SERVING_NOT_READY, new_correlation_id())

        presented = extract_bearer(request.headers.get("authorization"))
        if presented is None or not token_matches(presented, (configured,)):
            routed = await _route_auth_failure(request)
            if routed is not None:
                return routed
            return error_response(
                DENY_STATUS[DENY_UNAUTHORIZED_CALLER], DENY_UNAUTHORIZED_CALLER, new_correlation_id()
            )

        setattr(
            request.state,
            _AUTHENTICATED_PRINCIPAL_STATE_KEY,
            AUTHENTICATED_CONTROL_PLANE_PRINCIPAL,
        )
        return await call_next(request)


def install_authz(app) -> None:
    """Attach S-AuthZ middleware to a FastAPI/Starlette app."""
    app.add_middleware(AuthzMiddleware)
