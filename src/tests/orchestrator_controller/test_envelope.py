"""C2a: the claim request envelope (doc 68 section 4.2, IC-7/IC-8 partial, IC-28, IC-29)."""
from __future__ import annotations

from collections import UserDict
from collections.abc import Iterator, Mapping
from datetime import timedelta
from pathlib import Path
from types import MappingProxyType

import pytest

from orama.orchestrator_controller.envelope import ClaimRequest
from orama.orchestrator_controller.refusals import ClaimRefused
from orama.orchestrator_controller.service import ControllerService

from .doubles import ATTESTED, AUDIENCE, Grant, GrantTableVerifier, TransportDouble
from .support import DROP, FakeClock, START, declare, open_store, raw, request, table_snapshot

REQUIRED = (
    "schema_version",
    "operation",
    "task_id",
    "principal",
    "idempotency_key",
    "expected_task_version",
    "source_ref",
    "expected_base_sha",
)


def _refused(body: dict) -> ClaimRefused:
    """Parse ``body`` expecting a refusal and return it."""
    with pytest.raises(ClaimRefused) as caught:
        ClaimRequest.from_mapping(body)
    return caught.value


def test_valid_claim_parses_with_exact_fields() -> None:
    """A complete section 4.2 claim parses into the frozen request."""
    parsed = request()
    assert parsed.operation == "claim"
    assert parsed.task_id == "task-1"
    assert parsed.expected_task_version == 1
    assert parsed.lease_id is None and parsed.lineage is None


@pytest.mark.parametrize("name", REQUIRED)
def test_required_field_has_no_default(name: str) -> None:
    """IC-7 (claim panel): a missing required field is invalid, never defaulted."""
    refusal = _refused(raw(**{name: DROP}))
    assert (refusal.code, refusal.status) == ("envelope.invalid", 400)


@pytest.mark.parametrize("extra", ["availability", "heartbeat", "lease_expires_at"])
def test_unknown_fields_are_forbidden(extra: str) -> None:
    """IC-8 (claim panel): unknown claim fields are refused rather than ignored."""
    assert _refused(raw(**{extra: "x"})).code == "envelope.invalid"


def test_header_field_in_body_without_opt_in_is_unknown() -> None:
    """IC-29: an embedded header stays unknown unless the caller opts in via the header kwarg."""
    assert _refused(raw(header={"envelope_kind": "claim"})).code == "envelope.invalid"


def _refused_with_header(body: dict, header: object, validator: object) -> ClaimRefused:
    """Parse ``body`` with an explicit header/validator pair expecting a refusal."""
    with pytest.raises(ClaimRefused) as caught:
        ClaimRequest.from_mapping(body, header=header, header_validator=validator)  # type: ignore[arg-type]
    return caught.value


def _stub_header(task_id: str, principal: str, envelope_id: str) -> dict[str, object]:
    """Build a syntactically complete header for the controller stub validator."""
    return {
        "envelope_id": envelope_id,
        "envelope_schema_version": "1",
        "envelope_kind": "claim",
        "created_at": "2026-11-06T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z",
        "privacy_tier": "internal_only",
        "content_class": None,
        "author": {"agent_id": "author-1", "model": "model-1", "availability": "unknown"},
        "actor": {"agent_id": "author-1", "instance_id": "instance-1",
                  "identity_verified": False, "principal_id": principal},
        "redaction": {"applied": False, "policy_version": None, "fields_dropped": [],
                      "allowlist_digest": "0" * 64},
        "correlation": {"trace_id": None, "span_id": None, "run_id": None,
                        "task_id": task_id, "round_ref": None},
        "lineage": None, "takeover": None, "superseded_ref": None, "round_ref": None,
        "supersedes_round_ref": None, "out_of_scope_refs": [], "stop_condition_detail_refs": [],
        "pr_url": None, "monitorability": None,
    }


def _stub_validator(header: Mapping[str, object], *, task_id: str, principal_id: str) -> Mapping[str, object]:
    """Accept only a header whose projections match the canonical claim, sealed immutably."""
    if header["correlation"]["task_id"] != task_id or header["actor"]["principal_id"] != principal_id:
        raise ValueError("header projection mismatch")
    return MappingProxyType(header)


def test_header_without_validator_is_refused() -> None:
    """IC-29: a supplied header without an injected validator fails closed with 400."""
    refusal = _refused_with_header(raw(), {"envelope_kind": "claim"}, None)
    assert (refusal.code, refusal.status) == ("header.missing_validator", 400)


def test_valid_header_with_stub_validator_is_accepted_and_semantics_unchanged() -> None:
    """IC-29: a validated immutable header is evidence, not a change to claim semantics."""
    header = _stub_header("task-1", "agent-a", "card-stub-1")
    parsed = ClaimRequest.from_mapping(raw(), header=header, header_validator=_stub_validator)
    baseline = request()
    assert parsed.claim_header is not None
    assert _thaw(parsed.claim_header) == header  # lists become tuples in the sealed snapshot
    assert parsed.request_digest() == baseline.request_digest()
    assert parsed.operation == baseline.operation
    assert parsed.task_id == baseline.task_id
    assert parsed.principal == baseline.principal
    assert parsed.idempotency_key == baseline.idempotency_key
    assert parsed.expected_task_version == baseline.expected_task_version
    assert parsed.source_ref == baseline.source_ref
    assert parsed.expected_base_sha == baseline.expected_base_sha
    assert parsed.lineage == baseline.lineage


def test_mutable_header_returned_by_validator_is_refused() -> None:
    """IC-29: the validator must return an immutable header, not a mutable mapping."""
    mutable = {"envelope_kind": "claim"}

    def validator(header: Mapping[str, object], *, task_id: str, principal_id: str) -> Mapping[str, object]:
        return mutable

    refusal = _refused_with_header(raw(), {"envelope_kind": "claim"}, validator)
    assert (refusal.code, refusal.status) == ("header.invalid", 400)


def _thaw(value: object) -> object:
    """Convert a sealed header snapshot back to plain dicts and lists for comparison."""
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple):
        return [_thaw(item) for item in value]
    return value


def _snapshot_of(result: object) -> Mapping[str, object]:
    """Parse with a validator returning ``result`` and return the stored header snapshot."""
    def validator(header: Mapping[str, object], *, task_id: str, principal_id: str) -> object:
        """Return the configured result regardless of input."""
        return result

    parsed = ClaimRequest.from_mapping(raw(), header={"x": 1}, header_validator=validator)
    assert parsed.claim_header is not None
    return parsed.claim_header


def _assert_sealed(header: Mapping[str, object]) -> None:
    """Assert the root and a nested mapping and sequence reject mutation."""
    with pytest.raises(TypeError):
        header["new"] = 1  # type: ignore[index]
    with pytest.raises(TypeError):
        header["nested"]["inner"] = 2  # type: ignore[index]
    with pytest.raises(TypeError):
        header["nested"]["items"][0] = 9  # type: ignore[index]
    with pytest.raises(AttributeError):
        header["nested"]["items"].append(9)  # type: ignore[index,attr-defined]


def test_header_snapshot_is_detached_and_recursively_immutable() -> None:
    """IC-29: mutating the caller's header or the validator's result cannot change the evidence."""
    original = {"nested": {"inner": 1, "items": [1, {"deep": "a"}]}, "flag": True, "none": None}
    sealed_input = _stub_header("task-1", "agent-a", "card-stub-1")
    parsed = ClaimRequest.from_mapping(raw(), header=sealed_input, header_validator=_stub_validator)
    assert parsed.claim_header is not None
    sealed_input["actor"]["principal_id"] = "someone-else"  # type: ignore[index]
    sealed_input["out_of_scope_refs"].append("late")  # type: ignore[attr-defined]
    assert parsed.claim_header["actor"]["principal_id"] == "agent-a"  # type: ignore[index]
    assert parsed.claim_header["out_of_scope_refs"] == ()
    result = MappingProxyType(original)
    header = _snapshot_of(result)
    original["nested"]["inner"] = 99  # type: ignore[index]
    original["nested"]["items"].append(3)  # type: ignore[index,attr-defined]
    original["nested"]["items"][1]["deep"] = "b"  # type: ignore[index]
    original["added"] = 1
    assert _thaw(header) == {"nested": {"inner": 1, "items": [1, {"deep": "a"}]}, "flag": True, "none": None}
    _assert_sealed(header)
    with pytest.raises(TypeError):
        header["nested"]["items"][1]["deep"] = "c"  # type: ignore[index]


def test_header_user_dict_result_is_detached_not_trusted() -> None:
    """IC-29: a UserDict is not a ``dict`` but is still mutable, so only a snapshot is stored."""
    source = UserDict({"nested": {"inner": 1, "items": [1]}})
    header = _snapshot_of(source)
    source["nested"]["inner"] = 5
    source["nested"]["items"].append(2)
    source["other"] = 1
    assert _thaw(header) == {"nested": {"inner": 1, "items": [1]}}
    assert not isinstance(header, UserDict)
    _assert_sealed(header)


def test_header_snapshot_works_with_nested_mapping_proxies_and_tuples() -> None:
    """IC-29: an already sealed header (the Core validator's shape) is re-sealed without loss."""
    sealed = MappingProxyType({"nested": MappingProxyType({"inner": 1, "items": (1, 2.5, "x", None, False)})})
    header = _snapshot_of(sealed)
    assert _thaw(header) == {"nested": {"inner": 1, "items": [1, 2.5, "x", None, False]}}
    _assert_sealed(header)


def _cyclic() -> Mapping[str, object]:
    """Build a mapping that contains itself."""
    loop: dict[str, object] = {}
    loop["self"] = loop
    return MappingProxyType({"loop": loop})


def _deep(depth: int) -> Mapping[str, object]:
    """Build a mapping nested ``depth`` levels."""
    value: object = 1
    for _ in range(depth):
        value = [value]
    return MappingProxyType({"deep": value})


class _RaisingMapping(Mapping):
    """A mapping whose iteration fails."""

    def __getitem__(self, key: str) -> object:
        """Fail like a broken validator result."""
        raise RuntimeError("broken")

    def __iter__(self):
        """Yield a key whose value then fails."""
        yield "a"

    def __len__(self) -> int:
        """Report one entry."""
        return 1


@pytest.mark.parametrize("result", [
    MappingProxyType({1: "non-string key"}),
    MappingProxyType({"nested": {2: "non-string key"}}),
    MappingProxyType({"value": object()}),
    MappingProxyType({"value": {"a", "set"}}),
    MappingProxyType({"value": b"bytes"}),
    MappingProxyType({"value": ("ok", frozenset())}),
    _cyclic(),
    _deep(100),
    _RaisingMapping(),
])
def test_header_with_unsupported_or_unfreezable_content_is_refused(result: Mapping[str, object]) -> None:
    """IC-29: non-string keys, unsupported types, cycles and excessive depth refuse ``header.invalid``."""
    def validator(header: Mapping[str, object], *, task_id: str, principal_id: str) -> object:
        """Return the configured result regardless of input."""
        return result

    refusal = _refused_with_header(raw(), {"x": 1}, validator)
    assert (refusal.code, refusal.status) == ("header.invalid", 400)


def test_header_shared_substructure_is_not_mistaken_for_a_cycle() -> None:
    """IC-29: the same list referenced twice is a DAG, not a cycle, and is accepted."""
    shared = [1, 2]
    header = _snapshot_of(MappingProxyType({"a": shared, "b": shared}))
    assert _thaw(header) == {"a": [1, 2], "b": [1, 2]}


def test_digest_excludes_the_header() -> None:
    """IC-29: the header is evidence and never part of the Doc 68 section 4.2 digest."""
    first = ClaimRequest.from_mapping(raw(), header=_stub_header("task-1", "agent-a", "card-1"),
                                     header_validator=_stub_validator)
    second = ClaimRequest.from_mapping(raw(), header=_stub_header("task-1", "agent-a", "card-2"),
                                       header_validator=_stub_validator)
    assert first.request_digest() == second.request_digest()
    assert first.request_digest() == request().request_digest()


def test_malformed_body_is_reported_before_a_missing_header_validator() -> None:
    """A bad body refuses first, whatever is wrong with the header."""
    with pytest.raises(ClaimRefused) as caught:
        ClaimRequest.from_mapping({}, header={"envelope_kind": "claim"})
    assert caught.value.code == "envelope.invalid"


class _UntouchableHeader(Mapping[str, object]):
    """A header that fails the test if anything reads it."""

    def __getitem__(self, key: str) -> object:
        """Refuse a lookup."""
        raise AssertionError("header read")

    def __iter__(self) -> Iterator[str]:
        """Refuse a traversal."""
        raise AssertionError("header read")

    def __len__(self) -> int:
        """Refuse a size check."""
        raise AssertionError("header read")


@pytest.mark.parametrize("with_validator", [True, False])
def test_header_is_not_examined_for_an_unverified_transport(
    tmp_path: Path, with_validator: bool,
) -> None:
    """IC-29: a caller without a verified transport gets 401 and never reaches the validator."""
    store = open_store(tmp_path)
    declare(store)
    service = ControllerService(
        store, audience=AUDIENCE, clock=FakeClock(), transport_verifier=TransportDouble(),
    )
    calls: list[object] = []

    def validator(header: Mapping[str, object], *, task_id: str, principal_id: str) -> Mapping[str, object]:
        """Record the call, then refuse, as an oracle would."""
        calls.append(header)
        raise ValueError("not a validated header")

    with pytest.raises(ClaimRefused) as caught:
        service.submit(raw(), transport=None, header=_UntouchableHeader(),
                       header_validator=validator if with_validator else None)
    assert (caught.value.code, caught.value.status) == ("transport.unverified", 401)
    assert calls == []
    store.close()


def test_invalid_header_refused_before_capability_or_state(tmp_path: Path) -> None:
    """IC-29: an invalid header refuses 400 before the capability port or any state change."""
    store = open_store(tmp_path)
    declare(store)
    clock = FakeClock()
    verifier = GrantTableVerifier({
        "agent-a": Grant(frozenset({"claim"}), frozenset({"task-1"}), START + timedelta(hours=1)),
    })
    service = ControllerService(
        store, audience=AUDIENCE, clock=clock,
        capability_verifier=verifier, transport_verifier=TransportDouble(),
    )
    before = table_snapshot(store, "tasks", "leases", "idempotency")

    def invalid_validator(header: Mapping[str, object], *, task_id: str, principal_id: str) -> Mapping[str, object]:
        raise ValueError("not a validated header")

    with pytest.raises(ClaimRefused) as caught:
        service.submit(raw(), transport=ATTESTED, header={"envelope_kind": "claim"},
                       header_validator=invalid_validator)
    assert (caught.value.code, caught.value.status) == ("header.invalid", 400)
    assert verifier.calls == []
    assert table_snapshot(store, "tasks", "leases", "idempotency") == before
    store.close()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", "2"),
        ("schema_version", 1),
        ("operation", "recover-expired"),
        ("operation", "handoff"),
        ("expected_task_version", 0),
        ("expected_task_version", True),
        ("expected_task_version", "1"),
        ("task_id", ""),
        ("task_id", "/tmp/task"),
        ("task_id", "a b"),
        ("task_id", "host:8080"),
        ("principal", "~agent"),
        ("idempotency_key", "x" * 129),
        ("source_ref", "/abs/ref"),
        ("source_ref", "~/ref"),
        ("source_ref", "refs\\heads"),
        ("source_ref", "refs/../main"),
        ("source_ref", ""),
        ("expected_base_sha", "abc123"),
        ("expected_base_sha", "A" * 40),
        ("expected_base_sha", "a" * 41),
        ("capability_proof", 7),
    ],
)
def test_malformed_values_are_invalid(field: str, value: object) -> None:
    """Every field is validated before any lookup."""
    assert _refused(raw(**{field: value})).code == "envelope.invalid"


def test_source_ref_accepts_a_reviewed_ref_with_slashes() -> None:
    """An ordinary reviewed ref is an allowed opaque source line."""
    assert request(source_ref="refs/heads/main").source_ref == "refs/heads/main"


def test_operation_specific_fields() -> None:
    """Lease fields belong to lease-bound operations; completion and failure fields to their own."""
    assert _refused(raw("claim", lease_id="lease-1", lease_token="t" * 43)).code == "envelope.invalid"
    assert _refused(raw("renew")).code == "envelope.invalid"
    assert _refused(raw("complete", lease_id="lease-1", lease_token="t" * 43, result_digest=DROP)).status == 400
    assert _refused(raw("claim", result_digest="e" * 64)).status == 400
    assert _refused(raw("fail", lease_id="lease-1", lease_token="t" * 43, failure_class="oops")).status == 400
    assert _refused(raw("release", lease_id="lease-1", lease_token="t" * 43, failure_class="timeout")).status == 400


def test_lineage_is_allowlisted() -> None:
    """Lineage carries only the doc 69 keys with opaque values."""
    ok = request(lineage={"on_behalf_of": "agent-z", "takeover": True})
    assert ok.lineage_dict() == {"on_behalf_of": "agent-z", "takeover": True}
    assert _refused(raw(lineage={"workspace": "x"})).status == 400
    assert _refused(raw(lineage={"prior_agent": "/opt/agent"})).status == 400
    assert _refused(raw(lineage="agent-z")).status == 400


def test_projection_mismatch_is_its_own_400() -> None:
    """IC-28: projected task and principal values must equal the canonical ones exactly."""
    assert request(correlation_task_id="task-1", actor_principal_id="agent-a").task_id == "task-1"
    for field, value in (("correlation_task_id", "task-2"), ("actor_principal_id", "agent-b")):
        refusal = _refused(raw(**{field: value}))
        assert (refusal.code, refusal.status) == ("envelope.projection_mismatch", 400)


def test_digest_is_canonical_and_excludes_proof() -> None:
    """IC-12/13: the digest covers request content, not the rotating capability proof."""
    first = request()
    assert first.request_digest() == request(capability_proof="another-proof").request_digest()
    assert first.request_digest() != request(expected_task_version=2).request_digest()
    assert first.request_digest() == ClaimRequest.from_mapping(dict(reversed(list(raw().items())))).request_digest()


def test_digest_covers_the_lease_token() -> None:
    """A retry that presents a different token is different content."""
    one = request("renew", lease_id="lease-1", lease_token="a" * 43)
    two = request("renew", lease_id="lease-1", lease_token="b" * 43)
    assert one.request_digest() != two.request_digest()


def test_repr_never_shows_secret_material() -> None:
    """Proof and lease token stay out of reprs and therefore out of logs."""
    text = repr(request("renew", lease_id="lease-1", lease_token="token-secret-xyz"))
    assert "proof-secret-material" not in text and "token-secret-xyz" not in text


def test_non_mapping_is_invalid() -> None:
    """A non-mapping body is an invalid envelope."""
    assert _refused(["claim"]).code == "envelope.invalid"  # type: ignore[arg-type]
