"""Deterministic guards for ADR-0018 V-02 endpoint contracts (reviewer round 3).

These complement the HTTP-level probes in tests/test_service_accounts.py and
tests/test_service_accounts_failclosed.py: they pin the two defects that only a
source/contract inspection catches — the credential surface of POST /auth, and
handlers that would run blocking bcrypt/DB work on the event loop.
"""
import ast
from pathlib import Path

from app.main import app

ROUTER_PATH = Path(__file__).resolve().parents[1] / "app" / "api" / "v1" / "service_accounts.py"


class TestAuthEndpointContract:
    """Defect 4: POST /auth used to declare an unused Body token."""

    def test_auth_endpoint_declares_no_request_body(self):
        schema = app.openapi()
        op = schema["paths"]["/api/v1/service-accounts/auth"]["post"]
        assert "requestBody" not in op, (
            "POST /auth must authenticate via the Authorization header only"
        )

    def test_auth_endpoint_is_registered(self):
        schema = app.openapi()
        assert "/api/v1/service-accounts/auth" in schema["paths"]


class TestServiceAccountHandlersAreSynchronous:
    """Blocking bcrypt/DB work must not run on the event loop (test_operations.py).

    Every service-account handler calls bcrypt and the database synchronously,
    so declaring them ``async def`` would block the loop; FastAPI runs plain
    ``def`` routes in the threadpool instead.
    """

    def test_no_handler_is_declared_async(self):
        tree = ast.parse(ROUTER_PATH.read_text(encoding="utf-8"))
        async_handlers = [
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and any(
                isinstance(decorator, ast.Call)
                and getattr(decorator.func, "attr", "") in {"get", "post", "put", "delete"}
                for decorator in node.decorator_list
            )
            and isinstance(node, ast.AsyncFunctionDef)
        ]
        assert not async_handlers, f"route handlers must be sync def: {async_handlers}"
