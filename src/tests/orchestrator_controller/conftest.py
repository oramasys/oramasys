"""IC-29 header attachment hook (test-only).

When ``C3C_HEADER_ATTACHED=1``, every ``ControllerService.submit`` and direct
``ClaimRequest.from_mapping`` call that does not explicitly pass a header receives a fresh Doc 69 claim header built and validated by the
Core validator in the doc69-header worktree. The controller package never imports Core;
this hook lives in the tests and injects the callable validator. Header construction and the
patch itself live in ``harness.py`` so subprocess workers apply the identical hook.
"""
from __future__ import annotations

from typing import Any

import pytest

from .harness import HeaderValidatorUnavailable, attach_headers, header_mode


@pytest.fixture(scope="session", autouse=True)
def _attach_valid_headers(request: pytest.FixtureRequest) -> Any:
    """Give every submitted or parsed request a Core-validated header."""
    if not header_mode():
        yield
        return
    try:
        undo = attach_headers()
    except HeaderValidatorUnavailable as error:
        pytest.skip(str(error))
        return
    request.addfinalizer(undo)
    yield
