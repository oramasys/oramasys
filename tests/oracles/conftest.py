"""One network guard for every offline oracle."""
from __future__ import annotations

import socket

import pytest
from pydantic_ai import models


@pytest.fixture(autouse=True)
def offline_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any socket attempt and disable model requests for the entire oracle.

    ``socket.socketpair`` stays usable: an event loop needs one to wake itself, and on Windows
    Python builds it from a loopback connection. Only the dial inside that call is allowed.
    """
    monkeypatch.setattr(models, "ALLOW_MODEL_REQUESTS", False)
    dial, pair = socket.socket.connect, socket.socketpair

    def blocked(*args: object, **kwargs: object) -> None:
        """Fail a socket dial instead of accidentally using a real provider."""
        pytest.fail("offline oracle attempted a network connection")

    def local_pair(*args: int) -> tuple[socket.socket, socket.socket]:
        """Create a connected pair, the one dial that never leaves the process."""
        with monkeypatch.context() as allowed:
            allowed.setattr(socket.socket, "connect", dial)
            return pair(*args)

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket, "socketpair", local_pair)
