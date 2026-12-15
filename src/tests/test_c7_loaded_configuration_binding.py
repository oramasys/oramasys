"""C7 loaded-configuration binding: synthetic no-effect boundary tests.

Fixtures are inert. No network, no host service manager, and serving stays off.
Workstation identifiers must not appear in public or restricted evidence.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
from typing import Any, IO

import pytest

from orama.deploy import profile as prof
from orama.deploy.binding import consume_bound
from orama.deploy.captures import capture_installed_fixture, capture_policy_bytes
from orama.deploy.identity import load_with_identity
from orama.deploy.projection import (
    ProjectionError,
    canonical_public_bytes,
    parse_public_mapping,
    public_fingerprint,
)
from orama.deploy.synthetic_runtime import (
    CAPTURE_FAILURE_EFFECT,
    ENTRYPOINT,
    consume_mutated_effective,
    consume_stale,
    run_inert,
)

ROOT = Path(__file__).resolve().parents[2]
CORE_PIN = "6d75cfe08af95992dddffab13ae3019aa9c41350"
GEN2_RECORD = "661371f533c9a9f3ec1d9de070580ffaef95076db79597d90de22a81290efb17"
GRAPH_ID = "0" * 64
POLICY_FIXTURE = json.dumps({"graph_id": GRAPH_ID}, separators=(",", ":")).encode("utf-8")
INSTALLED_A = "a" * 64
INSTALLED_B = "b" * 64
SECRET_MARKERS = (
    "secret-token-c7",
    "secret-path-c7",
    "secret-node-c7",
    "secret-host-c7",
    "secret-account-c7",
)


def _profile_text(*, node_id: str = "fixture-node", role: str = "client") -> str:
    """Return a minimal valid profile without real host identifiers."""
    extra = ""
    if role in prof.SERVER_ROLES:
        extra = "    endpoint: fixture-host:8080\n    state_root: /fixture-state-root\n"
    return (
        "version: 1\n"
        "nodes:\n"
        f"  - id: {node_id}\n"
        "    os: linux\n"
        f"    role: {role}\n"
        f"{extra}"
    )


def _secret_profile_text() -> str:
    """Return a valid profile that embeds recognizable secret markers."""
    return (
        "version: 1\n"
        "nodes:\n"
        "  - id: secret-node-c7\n"
        "    os: linux\n"
        "    role: primary-server\n"
        "    endpoint: secret-host-c7:1234\n"
        "    state_root: /secret-path-c7\n"
        "    identity:\n"
        "      server_account: secret-account-c7\n"
        "      signer_account: other-account-c7\n"
    )


def _write_profile(tmp_path: Path, text: str, name: str = "fixture.yml") -> Path:
    """Write a fixture profile under pytest's temporary directory."""
    path = tmp_path / name
    path.write_text(text)
    return path


def _env(path: Path, **extra: str) -> dict[str, str]:
    """Build a fixture environment that always names a node id."""
    env = {"ORAMA_SERVING_PROFILE": str(path), "ORAMA_NODE_ID": extra.pop("ORAMA_NODE_ID", "fixture-node")}
    env.update(extra)
    return env


def test_pins_and_generation_bytes_are_unchanged() -> None:
    """C7 must not regenerate or re-pin Core or accepted generation records."""
    pin = (ROOT / "requirements" / "compatibility-core-production.txt").read_text()
    assert pin.strip() == CORE_PIN
    pyproject = (ROOT / "pyproject.toml").read_text()
    assert f"perpetua-core.git@{CORE_PIN}" in pyproject
    active = json.loads((ROOT / "requirements" / "ACTIVE-GENERATION.json").read_text())
    assert active["generation"] == "m1-gen2"
    assert active["record_sha256"] == GEN2_RECORD
    generation_path = ROOT / "requirements" / "generations" / "m1-gen2" / "generation.json"
    record = json.loads(generation_path.read_text())
    assert record["producers"]["neutral-mechanics"]["commit"] == CORE_PIN
    assert record["pins"]["neutral-mechanics"]["production_pin"] == CORE_PIN
    digest = hashlib.sha256(generation_path.read_bytes()).hexdigest()
    assert digest == GEN2_RECORD


def test_unbound_mutation_is_the_reproduced_failure_then_binding_refuses(
    tmp_path: Path,
) -> None:
    """Reproduce the PR #92 gap, then prove the C7 consumer refuses it.

    On the unbound API, mutating ``effective.role`` after capture still lets
    ``serving_permitted`` observe the mutated role. Bound consumption must
    refuse that object as ``projection-mismatch``.
    """
    path = _write_profile(tmp_path, _profile_text())
    env = _env(path)
    orig_os = prof.running_os
    prof.running_os = lambda: "linux"
    try:
        loaded = load_with_identity(env)
    finally:
        prof.running_os = orig_os
    assert loaded.projection.role == "client"
    loaded.effective.role = "primary-server"
    # Reproduced failure on the unbound legacy consumer:
    assert prof.serving_permitted(
        loaded.effective, {"ORAMA_GRANT_SERVING": "enabled"}, lambda _: True,
    ) is True
    run = run_inert(
        env, os_name="linux", policy_bytes=POLICY_FIXTURE, installed_digest=INSTALLED_A,
    )
    mutated = run.loaded.effective
    assert mutated is not None
    mutated.role = "primary-server"
    decision = consume_mutated_effective(run, mutated)
    assert decision.outcome == "refused"
    assert decision.refusal == "projection-mismatch"
    assert decision.serving == "inert"
    assert CAPTURE_FAILURE_EFFECT == "refuse-qualification-synthetic-only"


def test_matching_synthetic_consumption_is_inert(tmp_path: Path) -> None:
    """A matching bind/consume is incomplete synthetic qualification, never serving."""
    path = _write_profile(tmp_path, _profile_text())
    run = run_inert(
        _env(path), os_name="linux", policy_bytes=POLICY_FIXTURE, installed_digest=INSTALLED_A,
    )
    assert run.entrypoint == ENTRYPOINT
    assert run.decision.outcome == "bound-inert"
    assert run.decision.serving == "inert"
    assert run.decision.qualification == "incomplete-synthetic"
    assert run.serving_permitted is False
    assert run.grant_flag_present is False
    assert "generation_id" not in json.dumps(run.public)
    assert run.restricted["filesystem_identity"] == "unsupported"
    assert run.restricted["host_binding"] == "unobserved"


def test_missing_binding_refuses() -> None:
    """A consumer without a capture cannot qualify."""
    decision = consume_bound(None)
    assert decision.outcome == "refused"
    assert decision.refusal == "missing-binding"
    assert decision.serving == "inert"


def test_fallback_and_malformed_are_distinct(tmp_path: Path) -> None:
    """Missing profile falls back; malformed profile refuses qualification."""
    missing = tmp_path / "missing-fixture.yml"
    fallback = run_inert(_env(missing), os_name="linux")
    assert fallback.loaded.projection.outcome == "fallback"
    assert fallback.loaded.projection.source == "no-profile"
    assert fallback.decision.outcome == "bound-inert"
    bad = _write_profile(tmp_path, "password: secret-token-c7\npassword: secret-token-c7\n", "bad.yml")
    refused = run_inert(_env(bad), os_name="linux")
    assert refused.loaded.effective is None
    assert refused.decision.outcome == "refused"
    assert refused.decision.refusal == "load-refused"
    assert "secret-token-c7" not in json.dumps(refused.public)
    assert "secret-token-c7" not in json.dumps(refused.restricted)


def test_unreadable_and_os_mismatch(tmp_path: Path) -> None:
    """Unreadable files fall back; OS mismatch refuses without leaking details."""
    directory = tmp_path / "not-a-file"
    directory.mkdir()
    unreadable = run_inert(_env(directory), os_name="linux")
    assert unreadable.loaded.projection.source == "unreadable-profile"
    assert unreadable.decision.outcome == "bound-inert"
    path = _write_profile(tmp_path, _profile_text())
    mismatch = run_inert(_env(path), os_name="windows")
    assert mismatch.decision.refusal == "load-refused"
    assert mismatch.loaded.effective is None


def test_profile_replacement_before_during_and_after(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Replacement before load is observed; during load is one read; after load is unobserved."""
    path = _write_profile(tmp_path, _profile_text(role="client"))
    path.write_text(_profile_text(role="primary-server"))
    before = run_inert(_env(path), os_name="linux")
    assert before.loaded.projection.role == "primary-server"
    original = Path.open
    reads: list[Path] = []
    opened_bytes = path.read_bytes()
    replacement_path = tmp_path / "replacement.yml"
    replacement_path.write_text(_profile_text(role="client"), encoding="utf-8")

    def counted(self: Path, *args: Any, **kwargs: Any) -> IO[Any]:
        """Replace the pathname while the loader holds the original bytes."""
        handle = original(self, *args, **kwargs)
        if self != path:
            return handle
        reads.append(self)
        # Windows may deny replacing an open path. Emulate a retained handle
        # there and exercise actual replacement under the open handle on POSIX.
        if os.name == "nt":
            with handle:
                handle = io.BytesIO(handle.read())
        try:
            replacement_path.replace(path)
        except OSError:
            handle.close()
            raise
        return handle

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", counted)
        during = run_inert(_env(path), os_name="linux")
    assert len(reads) == 1
    assert during.loaded.effective is not None
    assert during.loaded.effective.profile_sha256 == hashlib.sha256(opened_bytes).hexdigest()
    assert during.loaded.projection.role == "primary-server"
    assert during.decision.outcome == "bound-inert"
    monkeypatch.setattr("orama.deploy.profile.running_os", lambda: "linux")
    replacement = load_with_identity(_env(path))
    decision = consume_bound(
        during.binding,
        offered_load=replacement,
        offered_generation=during.binding.generation.identifier,
        offered_sequence=during.binding.generation.sequence,
    )
    assert decision.refusal == "unobserved-replacement"
    assert decision.serving == "inert"


def test_environment_change_after_capture_does_not_rewrite_binding(tmp_path: Path) -> None:
    """Later env mutation is not the bound generation; a new load must not silently attach."""
    path = _write_profile(tmp_path, _profile_text())
    env = _env(path, ORAMA_NODE_ROLE="client")
    run = run_inert(env, os_name="linux")
    env["ORAMA_NODE_ROLE"] = "off"
    assert run.binding.projection.role_override == "same"
    second = run_inert(env, os_name="linux")
    assert second.binding.projection.role == "off"
    decision = consume_bound(
        run.binding,
        offered_load=second.loaded,
        offered_generation=run.binding.generation.identifier,
    )
    assert decision.refusal == "unobserved-replacement"


def test_reload_creates_a_new_generation_and_stales_the_prior(tmp_path: Path) -> None:
    """Restart/reload is a new sequence; offering the old generation refuses."""
    path = _write_profile(tmp_path, _profile_text())
    first = run_inert(_env(path), os_name="linux", installed_digest=INSTALLED_A)
    second = run_inert(
        _env(path), os_name="linux", installed_digest=INSTALLED_A, prior=first.binding,
    )
    assert second.binding.generation.sequence == first.binding.generation.sequence + 1
    assert second.binding.generation.identifier != first.binding.generation.identifier
    stale = consume_stale(first.binding, second)
    assert stale.refusal == "stale-generation"
    assert second.decision.outcome == "bound-inert"


def test_policy_and_installed_mismatch(tmp_path: Path) -> None:
    """Mismatched synthetic policy or installed fixture refuse qualification."""
    path = _write_profile(tmp_path, _profile_text())
    run = run_inert(
        _env(path), os_name="linux", policy_bytes=POLICY_FIXTURE, installed_digest=INSTALLED_A,
    )
    other_policy = capture_policy_bytes(
        json.dumps({"graph_id": "1" * 64}, separators=(",", ":")).encode("utf-8")
    )
    policy_decision = consume_bound(
        run.binding,
        offered_generation=run.binding.generation.identifier,
        offered_policy=other_policy,
        offered_installed=run.binding.installed,
        offered_effective=run.loaded.effective,
    )
    assert policy_decision.refusal == "policy-mismatch"
    installed_decision = consume_bound(
        run.binding,
        offered_generation=run.binding.generation.identifier,
        offered_policy=run.binding.policy,
        offered_installed=capture_installed_fixture(INSTALLED_B),
        offered_effective=run.loaded.effective,
    )
    assert installed_decision.refusal == "provenance-mismatch"
    absent = consume_bound(
        run.binding,
        offered_generation=run.binding.generation.identifier,
        offered_installed=capture_installed_fixture(None),
        offered_effective=run.loaded.effective,
    )
    assert absent.refusal == "provenance-mismatch"


def test_unknown_schema_fields_refuse(tmp_path: Path) -> None:
    """Unknown keys and versions cannot be smuggled into public consumption."""
    path = _write_profile(tmp_path, _profile_text())
    run = run_inert(_env(path), os_name="linux")
    mapping = json.loads(run.binding.public_bytes)
    mapping["extra"] = "nope"
    extra = consume_bound(
        run.binding,
        offered_public=mapping,
        offered_generation=run.binding.generation.identifier,
    )
    assert extra.refusal == "unknown-field"
    mapping.pop("extra")
    mapping["schema"] = 2
    version = consume_bound(
        run.binding,
        offered_public=mapping,
        offered_generation=run.binding.generation.identifier,
    )
    assert version.refusal == "unknown-schema"
    with pytest.raises(ProjectionError):
        parse_public_mapping({"schema": 1})


def test_secret_markers_are_absent_from_public_and_restricted(tmp_path: Path) -> None:
    """Recognizable secrets in profile and env must not appear in either packet."""
    path = _write_profile(tmp_path, _secret_profile_text(), "secret-path-c7.yml")
    env = _env(
        path,
        ORAMA_NODE_ID="secret-node-c7",
        ORAMA_NODE_ROLE="client",
    )
    env["ORAMA_EXTRA"] = "secret-token-c7"
    run = run_inert(
        env, os_name="linux", policy_bytes=POLICY_FIXTURE, installed_digest=INSTALLED_A,
    )
    public = json.dumps(run.public)
    restricted = json.dumps(run.restricted)
    for marker in SECRET_MARKERS:
        assert marker not in public
        assert marker not in restricted
    assert run.public["projection"]["role"] == "client"
    assert run.public["projection"]["role_override"] == "downgraded"
    assert "[redacted]" in restricted
    assert run.restricted["dropped_raw_inputs"]["ORAMA_NODE_ID"] == "[redacted]"
    fingerprint = public_fingerprint(canonical_public_bytes(run.binding.projection))
    assert fingerprint == run.restricted["public_fingerprint"]
    again = canonical_public_bytes(run.binding.projection)
    assert again == run.binding.public_bytes


def test_grant_flag_does_not_enable_serving_or_process_environment(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Even a fixture grant flag leaves the harness inert and does not export enablement."""
    monkeypatch.delenv("ORAMA_GRANT_SERVING", raising=False)
    path = _write_profile(tmp_path, _profile_text(role="primary-server"))
    run = run_inert(
        _env(path, ORAMA_GRANT_SERVING="enabled"),
        os_name="linux",
        policy_bytes=POLICY_FIXTURE,
        installed_digest=INSTALLED_A,
    )
    assert run.grant_flag_present is True
    assert run.serving_permitted is False
    assert run.decision.serving == "inert"
    assert "ORAMA_GRANT_SERVING" not in __import__("os").environ
    assert run.public["consumption"]["serving"] == "inert"


def test_malformed_policy_bytes_are_refused_status() -> None:
    """Secret-bearing or malformed policy does not become a digest of the secret."""
    raw = b'{"password": "secret-token-c7"}'
    capture = capture_policy_bytes(raw)
    assert capture.status == "refused"
    assert capture.content_digest is None
    assert capture_policy_bytes(None).status == "absent"


def test_policy_digest_failure_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    """A digest error produces a refused capture without a partial digest."""
    from orama.compat.policy import GraphPolicy

    def fail_digest(_policy: GraphPolicy) -> str:
        """Model a policy whose validated fields cannot be serialized."""
        raise ValueError("serialization failed")

    monkeypatch.setattr(GraphPolicy, "policy_id", property(fail_digest))
    capture = capture_policy_bytes(POLICY_FIXTURE)
    assert capture.status == "refused"
    assert capture.content_digest is None


def test_private_effective_change_requires_rebinding(tmp_path: Path) -> None:
    """The public projection can stay constant while the consumed fixture changes."""
    path = _write_profile(tmp_path, _profile_text())
    run = run_inert(_env(path), os_name="linux")
    effective = run.loaded.effective
    assert effective is not None
    effective.state_root = "synthetic-alternate"
    assert consume_mutated_effective(run, effective).refusal == "projection-mismatch"
    with path.open("a", encoding="utf-8") as stream:
        stream.write("\n# A distinct fixture load with the same projection.\n")
    current = load_with_identity(_env(path), os_name="linux")
    assert current.projection == run.loaded.projection
    assert consume_bound(run.binding, offered_load=current).refusal == "unobserved-replacement"


def test_refused_fixture_or_missing_offer_cannot_bind(tmp_path: Path) -> None:
    """Explicit absence stays distinct from invalid captures and omitted offers."""
    path = _write_profile(tmp_path, _profile_text())
    good = run_inert(_env(path), os_name="linux")
    assert good.decision.outcome == "bound-inert"
    assert consume_bound(good.binding).refusal == "missing-binding"
    assert run_inert(_env(path), os_name="linux", policy_bytes=b"{").decision.refusal == "policy-mismatch"
    assert run_inert(_env(path), os_name="linux", installed_digest="invalid").decision.refusal == "provenance-mismatch"


def test_fixture_os_does_not_replace_runtime_detector(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Pass the fixture OS without modifying the process-wide detector."""
    detector = prof.running_os
    path = _write_profile(tmp_path, _profile_text())
    original = Path.open

    def check_detector(self: Path, *args: Any, **kwargs: Any) -> IO[Any]:
        """Verify the real detector stays installed during fixture loading."""
        assert prof.running_os is detector
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", check_detector)
    run = run_inert(_env(path), os_name="windows")
    assert run.decision.refusal == "load-refused"
    assert prof.running_os is detector
