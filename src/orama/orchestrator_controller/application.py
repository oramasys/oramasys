"""Application composition adapter: submit declared jobs and render controller state.

This is the sanctioned application composition path for IC-27. It imports no store,
SQLite, outbox publisher or expiry worker: every write goes through the injected
ControllerService and every read through an injected read-only model. Claim semantics
stay in the service and store; this adapter only composes and renders.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import fields
from typing import Protocol, runtime_checkable

from orama.orchestrator_controller.envelope import ClaimRequest, HeaderValidator
from orama.orchestrator_controller.ports import TransportAttestation
from orama.orchestrator_controller.service import ControllerService


@runtime_checkable
class ClaimReceipt(Protocol):
    """The read-only receipt surface returned by ``submit_job``."""

    receipt_id: str
    operation: str
    task_id: str
    task_version: int
    task_state: str
    lease_id: str | None
    lease_token: str | None
    lease_expires_at: object
    result_digest: str | None
    failure_class: str | None
    replayed: bool


@runtime_checkable
class TaskView(Protocol):
    """The read-only task snapshot surface rendered by ``render_view``."""

    task_id: str
    state: str
    version: int
    source_ref: str
    expected_base_sha: str
    payload_digest: str
    effect_class: str
    result_digest: str | None
    failure_class: str | None


class TaskReadModel(Protocol):
    """The read-only facade used by the application adapter."""

    def task(self, task_id: str) -> TaskView | None:
        """Return one task snapshot or ``None`` when it is not declared."""
        ...


class ApplicationAdapter:
    """Compose job submissions through ControllerService and render read-only views."""

    def __init__(self, service: ControllerService, read_model: TaskReadModel) -> None:
        """Store the admitting service and the read-only model."""
        self._service = service
        self._read_model = read_model

    def submit_job(
        self,
        declaration: Mapping[str, object] | ClaimRequest,
        transport: TransportAttestation | None = None,
        *,
        header: Mapping[str, object] | None = None,
        header_validator: HeaderValidator | None = None,
    ) -> ClaimReceipt:
        """Submit one already-declared job through ControllerService and return its receipt.

        A validated header already attached to a parsed request is evidence, not a claim
        field, so it is not copied into the body. To attach a header to this submission,
        pass ``header`` and ``header_validator``; the service validates it (IC-29).
        """
        body = self._declaration_body(declaration)
        if header is None and header_validator is None:
            return self._service.submit(body, transport=transport)  # type: ignore[return-value]
        return self._service.submit(  # type: ignore[return-value]
            body, transport=transport, header=header, header_validator=header_validator
        )

    def render_view(self, task_id: str) -> TaskView | None:
        """Return the read-only snapshot for ``task_id`` or ``None`` when undeclared."""
        reader = getattr(self._read_model, "task", None)
        if reader is None:
            reader = getattr(self._read_model, "get_task", None)
        if reader is None:
            raise TypeError("read model must expose task(task_id) or get_task(task_id)")
        return reader(task_id)

    def _declaration_body(
        self, declaration: Mapping[str, object] | ClaimRequest
    ) -> dict[str, object]:
        """Normalize a declaration mapping or parsed request to the service body shape."""
        if isinstance(declaration, Mapping):
            return dict(declaration)
        if isinstance(declaration, ClaimRequest):
            body = {
                item.name: getattr(declaration, item.name)
                for item in fields(declaration)
                if item.name != "claim_header"
            }
            body["lineage"] = None if body["lineage"] is None else dict(body["lineage"])
            return {key: value for key, value in body.items() if value is not None}
        raise TypeError("declaration must be a mapping or ClaimRequest")
