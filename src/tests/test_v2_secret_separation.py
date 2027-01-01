"""v2 keys, grants and state are its own: nothing of v1's is read or accepted.

v1 (orama-system, Perpetua-Tools) runs in parallel with v2. These tests hold the
line from the v2 side; v1's names appear here only as things v2 must ignore.
"""
from __future__ import annotations

import hashlib
import hmac
import importlib.util
import logging
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from orama.api.authz import (
    LanBindError,
    assert_host_allowed,
    get_control_plane_token,
    resolve_bind_host,
)
from orama.api.server import create_app

OLD_TOKEN_VAR = "ORAMA_CONTROL_PLANE_TOKEN"
NEW_TOKEN_VAR = "ORAMASYS_CONTROL_PLANE_TOKEN"
V1_TOKEN = "fixture-v1-control-plane-token-32b"
V2_TOKEN = "fixture-v2-control-plane-token-32b"
GRANT_LIB = Path(__file__).resolve().parents[2] / "scripts" / "reporting" / "grant_lib.py"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in (
        OLD_TOKEN_VAR,
        NEW_TOKEN_VAR,
        "ORAMA_BIND_LAN",
        "ORAMA_BIND_HOST",
        "ORAMA_LISTEN_HOST",
        "UVICORN_HOST",
        "ORAMA_INSECURE_DEV",
        "PR_BODY_GRANT_HMAC_SECRET",
        "ORAMASYS_PR_BODY_GRANT_HMAC_SECRET",
    ):
        monkeypatch.delenv(name, raising=False)


async def _post_run(token: str) -> int:
    transport = ASGITransport(app=create_app())
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post(
            "/run", json={}, headers={"Authorization": f"Bearer {token}"}
        )
    return response.status_code


def test_v1_token_variable_is_never_read(monkeypatch):
    monkeypatch.setenv(OLD_TOKEN_VAR, V1_TOKEN)
    assert get_control_plane_token() is None


async def test_old_variable_alone_fails_closed_and_logs_the_upgrade(monkeypatch, caplog):
    monkeypatch.setenv(OLD_TOKEN_VAR, V1_TOKEN)
    with caplog.at_level(logging.WARNING, logger="orama.authz"):
        assert await _post_run(V1_TOKEN) == 503
    assert NEW_TOKEN_VAR in caplog.text
    assert f"{OLD_TOKEN_VAR} is set, but v2 does not read it" in caplog.text
    assert "secrets.token_hex(32)" in caplog.text
    assert V1_TOKEN not in caplog.text


async def test_v1_token_is_refused_when_v2_token_is_set(monkeypatch):
    monkeypatch.setenv(OLD_TOKEN_VAR, V1_TOKEN)
    monkeypatch.setenv(NEW_TOKEN_VAR, V2_TOKEN)
    assert await _post_run(V1_TOKEN) == 401


@pytest.mark.parametrize("old_set", [True, False])
@pytest.mark.parametrize("lan", ["1", "0"])
def test_bind_refusal_names_the_new_variable(monkeypatch, old_set, lan):
    monkeypatch.setenv("ORAMA_BIND_LAN", lan)
    if old_set:
        monkeypatch.setenv(OLD_TOKEN_VAR, V1_TOKEN)
    lan_host = ".".join(["0"] * 4)
    with pytest.raises(LanBindError) as refused:
        resolve_bind_host() if lan == "1" else assert_host_allowed(lan_host)
    message = str(refused.value)
    assert NEW_TOKEN_VAR in message
    assert "secrets.token_hex(32)" in message
    assert (f"{OLD_TOKEN_VAR} is set, but v2 does not read it" in message) is old_set
    assert V1_TOKEN not in message


# --- PR-body operator grant -------------------------------------------------


@pytest.fixture()
def grant_lib(monkeypatch, tmp_path: Path):
    """A fresh grant_lib whose home-relative paths live under tmp_path."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    spec = importlib.util.spec_from_file_location("v2_grant_lib", GRANT_LIB)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Never touch the developer's real Keychain.
    monkeypatch.setattr(module, "_read_secret_from_keychain", lambda: None)
    return module


def _v1_signature(key: str, fields: dict[str, str]) -> str:
    """v1's signed bytes (orama-system scripts/cursor/pr-body-grant-lib.py)."""
    payload = "|".join(
        (
            "grant-v2",
            fields["repo"],
            fields["pr-number"],
            fields["grant-nonce"],
            fields["issued-at"],
            fields["action"],
            fields["content-digest"],
        )
    )
    return hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def test_grant_storage_is_v2_only(grant_lib, tmp_path: Path):
    for path in (
        grant_lib.ACK_PATH,
        grant_lib.NONCE_STATE_PATH,
        grant_lib.FALLBACK_SECRET_PATH,
    ):
        assert path.relative_to(tmp_path).parts[0] == ".oramasys"
    assert grant_lib.SECRET_SERVICE == "oramasys.pr_body_grant.hmac"
    assert grant_lib.SECRET_ACCOUNT == "oramasys"
    assert grant_lib.ENV_SECRET == "ORAMASYS_PR_BODY_GRANT_HMAC_SECRET"


@pytest.mark.parametrize("old_set", [True, False])
def test_grant_key_from_v1_is_never_used(grant_lib, monkeypatch, tmp_path, old_set):
    if old_set:
        monkeypatch.setenv("PR_BODY_GRANT_HMAC_SECRET", "fixture-v1-grant-key")
        old_file = tmp_path / ".openclaw" / "secrets" / "pr_body_grant_hmac"
        old_file.parent.mkdir(parents=True)
        old_file.write_text("fixture-v1-file-key\n", encoding="utf-8")
    with pytest.raises(grant_lib.GrantError) as refused:
        grant_lib.resolve_hmac_secret()
    message = str(refused.value)
    assert "ORAMASYS_PR_BODY_GRANT_HMAC_SECRET" in message
    assert "grant_lib.py mint" in message
    assert ("PR_BODY_GRANT_HMAC_SECRET is set, but v2 does not read it" in message) is old_set
    assert ("v1 key file exists, but v2 does not read it" in message) is old_set
    assert "fixture-v1" not in message


def test_same_key_value_does_not_cross_regimes(grant_lib, monkeypatch):
    """An operator who reuses one key value is still refused, both ways."""
    key = "fixture-reused-grant-key"
    monkeypatch.setenv(grant_lib.ENV_SECRET, key)
    ack = grant_lib.mint_grant("owner/repo", "7", None, "note")
    fields = grant_lib.parse_ack_text(ack.read_text(encoding="utf-8"))
    ok, err = grant_lib.verify_grant_for_append("owner/repo", "7", None, "note")
    assert ok, err

    v1_token = _v1_signature(key, fields)
    assert fields["token"] != v1_token  # v1's verifier refuses the v2 grant
    ok, err = grant_lib.verify_grant_fields(
        {**fields, "token": v1_token}, "owner/repo", "7", fields["content-digest"]
    )
    assert (ok, err) == (False, "grant HMAC verification failed")
