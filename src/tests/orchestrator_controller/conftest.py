"""IC-29 header attachment hook (test-only).

When ``C3C_HEADER_ATTACHED=1``, every ``ClaimRequest.from_mapping`` call that does not
explicitly pass a header receives a fresh Doc 69 claim header built and validated by the
Core validator in the doc69-header worktree. The controller package never imports Core;
this hook lives in the tests and injects the callable validator.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
from collections.abc import Mapping
from typing import Any

import pytest

_HEADER_ENV = "C3C_HEADER_ATTACHED"
_CREATED_AT = "2026-11-06T00:00:00Z"
_EXPIRES_AT = "2027-01-01T00:00:00Z"
_COUNTER = itertools.count(1)


def _signed(header: dict[str, Any]) -> dict[str, Any]:
    """Attach the Doc 69 wire digest over the complete header minus ``digest``."""
    covered = {key: value for key, value in header.items() if key != "digest"}
    header["digest"] = hashlib.sha256(
        json.dumps(covered, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    ).hexdigest()
    return header


def _build_header(task_id: str, principal_id: str, allowlist_digest: str) -> dict[str, Any]:
    """Build a valid, lineage-free header bound to one claim's task and principal."""
    return _signed({
        "envelope_id": f"ic29-{next(_COUNTER):04d}",
        "envelope_schema_version": "1",
        "envelope_kind": "claim",
        "created_at": _CREATED_AT,
        "expires_at": _EXPIRES_AT,
        "privacy_tier": "internal_only",
        "content_class": None,
        "author": {"agent_id": "author-1", "model": "model-1", "availability": "unknown"},
        "actor": {"agent_id": "author-1", "instance_id": "instance-1",
                  "identity_verified": False, "principal_id": principal_id},
        "redaction": {"applied": False, "policy_version": None, "fields_dropped": [],
                      "allowlist_digest": allowlist_digest},
        "correlation": {"trace_id": None, "span_id": None, "run_id": None,
                        "task_id": task_id, "round_ref": None},
        "lineage": None, "takeover": None, "superseded_ref": None, "round_ref": None,
        "supersedes_round_ref": None, "out_of_scope_refs": [], "stop_condition_detail_refs": [],
        "pr_url": None, "monitorability": None,
    })


@pytest.fixture(scope="session", autouse=True)
def _attach_valid_headers(request: pytest.FixtureRequest) -> Any:
    """Monkeypatch ClaimRequest.from_mapping to attach a Core-validated header."""
    if os.environ.get(_HEADER_ENV) != "1":
        yield
        return
    try:
        from perpetua_core.agent_envelope import (
            CLAIM_HEADER_ALLOWLIST_DIGEST,
            validate_claim_header,
        )
    except Exception as error:  # noqa: BLE001 - a clear skip beats a cryptic import error
        pytest.skip(f"IC-29: Core claim-header validator is unavailable: {error}")
        return

    from orama.orchestrator_controller.envelope import ClaimRequest

    original = ClaimRequest.from_mapping
    monkeypatch = pytest.MonkeyPatch()

    def attached(cls: type, body: Mapping[str, object], *, header: object = None,
                header_validator: object = None) -> Any:
        if header is None and header_validator is None:
            if isinstance(body, Mapping) and isinstance(body.get("task_id"), str) \
                    and isinstance(body.get("principal"), str):
                header = _build_header(body["task_id"], body["principal"], CLAIM_HEADER_ALLOWLIST_DIGEST)
                header_validator = validate_claim_header
        return original(body, header=header, header_validator=header_validator)  # type: ignore[arg-type]

    monkeypatch.setattr(ClaimRequest, "from_mapping", classmethod(attached))
    request.addfinalizer(monkeypatch.undo)
    yield