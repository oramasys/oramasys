"""Native Windows adversarial fail-open cases for the private-store gate.

Every case builds a real store with ``prepare_private_store``, applies one
hostile change with real NTFS tooling, and asserts the gate refuses (fails
closed) and does not repair the object. Isolation follows
``test_private_store_native.py``: each case runs under ``tmp_path``, is skipped
off Windows, and skips instead of failing where the runner's token default
owner is not TokenUser (elevated runners) and the case depends on an
unprivileged owner precondition.

These tests change only objects they created. They do not touch serving, pins,
or any shared state.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess

import pytest

from orama.graph.private_store import _check_windows_ownership, prepare_private_store
from orama.graph.windows_private import WindowsSecurity

pytestmark = pytest.mark.skipif(os.name != "nt", reason="requires actual Win32 ctypes and NTFS ACLs")

AUTHENTICATED_USERS = "*S-1-5-11"
BUILTIN_USERS = "*S-1-5-32-545"
EVERYONE = "*S-1-1-0"


def _icacls(*arguments: str) -> str:
    """Run icacls and return its text; a failed hostile setup is a test error."""
    done = subprocess.run(["icacls", *arguments], check=True, capture_output=True, text=True)
    return done.stdout


def _acl_snapshot(path: Path) -> str:
    """Return the object's ACL text with its own path removed, for no-repair checks."""
    return _icacls(str(path)).replace(str(path), "<object>").strip()


def _new_store(tmp_path: Path) -> Path:
    """Create a valid private store whose sidecars may be added by the case."""
    return prepare_private_store(tmp_path / "private" / "ledger.sqlite3")


def _refuses_without_repair(store: Path, hostile: Path, match: str = "DACL") -> None:
    """Assert the gate raises PermissionError and leaves ``hostile`` unchanged."""
    before = _acl_snapshot(hostile) if hostile.exists() else None
    with pytest.raises(PermissionError, match=match):
        prepare_private_store(store)
    if before is not None:
        assert _acl_snapshot(hostile) == before, "refusal must not repair the object"


def _select(store: Path, target: str) -> Path:
    """Map a case target name to the object that the hostile change hits."""
    selected = {"parent": store.parent, "store": store,
                "wal": Path(f"{store}-wal"), "shm": Path(f"{store}-shm")}[target]
    if target in ("wal", "shm"):
        WindowsSecurity().create_file(selected)  # valid owner and DACL first
        assert prepare_private_store(store) == store
    return selected


@pytest.mark.parametrize("sid", [AUTHENTICATED_USERS, BUILTIN_USERS])
@pytest.mark.parametrize("right", ["(R)", "(M)", "(F)"])
@pytest.mark.parametrize("target", ["parent", "store", "wal", "shm"])
def test_widened_acl_for_foreign_principal_is_refused(
    tmp_path: Path, target: str, right: str, sid: str
) -> None:
    """Read, modify or full grants to unrelated groups refuse on every object."""
    store = _new_store(tmp_path)
    selected = _select(store, target)
    _icacls(str(selected), "/grant", f"{sid}:{right}")
    _refuses_without_repair(store, selected)


def test_inheritable_foreign_grant_on_parent_is_refused(tmp_path: Path) -> None:
    """An inherit-only foreign grant would expose later SQLite sidecars."""
    store = _new_store(tmp_path)
    _icacls(str(store.parent), "/grant", f"{EVERYONE}:(OI)(CI)(IO)(R)")
    _refuses_without_repair(store, store.parent)


def test_null_dacl_is_refused(tmp_path: Path) -> None:
    """A NULL DACL grants everyone; it must never be read as private."""
    store = _new_store(tmp_path)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    function = advapi.SetNamedSecurityInfoW
    function.restype = wintypes.DWORD
    function.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    dacl_protected = 0x00000004 | 0x80000000  # DACL_SECURITY_INFORMATION | PROTECTED
    assert function(str(store), 1, dacl_protected, None, None, None, None) == 0
    assert WindowsSecurity().private_acl(store) is False
    with pytest.raises(PermissionError, match="DACL"):
        prepare_private_store(store)


def _set_owner(path: Path, sid: str) -> int:
    """Set the owner through Win32 and return its error code, which no locale changes."""
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    convert = advapi.ConvertStringSidToSidW
    convert.restype = wintypes.BOOL
    convert.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    function = advapi.SetNamedSecurityInfoW
    function.restype = wintypes.DWORD
    function.argtypes = [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                         ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    free = ctypes.WinDLL("kernel32").LocalFree
    free.restype, free.argtypes = ctypes.c_void_p, [ctypes.c_void_p]
    owner = ctypes.c_void_p()
    if not convert(sid, ctypes.byref(owner)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return function(str(path), 1, 0x00000001, owner, None, None, None)  # OWNER_SECURITY_INFORMATION
    finally:
        free(owner)


def test_owner_not_current_user_is_refused_when_supported(tmp_path: Path) -> None:
    """Hand the store to another owner; skip only if this token may not assign that owner."""
    store = _new_store(tmp_path)
    error = _set_owner(store, "S-1-5-32-544")
    if error in (1307, 1314):  # ERROR_INVALID_OWNER, ERROR_PRIVILEGE_NOT_HELD
        pytest.skip("token cannot assign another owner (needs SeRestorePrivilege)")
    assert error == 0, f"setting the owner failed with Win32 error {error}"
    assert not _check_windows_ownership(store)
    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)


@pytest.mark.parametrize("target", ["parent", "store"])
def test_ownership_mismatch_is_refused_before_acl_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    """With a real private DACL but a failing owner check the gate still refuses.

    This isolates the owner gate on every runner, including those where the
    token cannot assign foreign ownership. It simulates only the owner result.
    """
    store = _new_store(tmp_path)
    monkeypatch.setattr("orama.graph.private_store._check_windows_ownership",
                        lambda path: Path(path) != (store.parent if target == "parent" else store))
    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)


def test_reenabled_inheritance_alone_adds_no_foreign_grant(tmp_path: Path) -> None:
    """Re-enabling inheritance under a private parent must not widen access."""
    store = _new_store(tmp_path)
    _icacls(str(store), "/inheritance:e")
    assert WindowsSecurity().private_acl(store) is True
    assert prepare_private_store(store) == store


def test_inherited_foreign_grant_is_refused_on_the_store_itself(tmp_path: Path) -> None:
    """Inheritance turned on under a widened parent exposes the store: refuse both."""
    store = _new_store(tmp_path)
    _icacls(str(store.parent), "/grant", f"{AUTHENTICATED_USERS}:(OI)(CI)(R)")
    _icacls(str(store), "/inheritance:e")
    security = WindowsSecurity()
    assert security.private_acl(store) is False
    assert security.private_acl(store.parent) is False
    with pytest.raises(PermissionError, match="DACL"):
        prepare_private_store(store)


def test_missing_store_is_created_private_not_adopted(tmp_path: Path) -> None:
    """A missing store is created with the explicit owner and a private DACL."""
    parent = tmp_path / "private"
    store = prepare_private_store(parent / "ledger.sqlite3")
    security = WindowsSecurity()
    assert security.private_acl(parent) and security.private_acl(store)
    store.unlink()
    assert prepare_private_store(store) == store
    assert security.private_acl(store)


def test_missing_store_beside_widened_sidecar_creates_nothing(tmp_path: Path) -> None:
    """A foreign-readable orphan sidecar refuses before any store is created."""
    store = _new_store(tmp_path)
    sidecar = _select(store, "wal")
    store.unlink()
    _icacls(str(sidecar), "/grant", f"{EVERYONE}:(R)")
    with pytest.raises(PermissionError, match="DACL"):
        prepare_private_store(store)
    assert not store.exists(), "refusal must not create the store"


def test_missing_store_under_widened_parent_creates_nothing(tmp_path: Path) -> None:
    """A widened parent refuses before a missing store is created."""
    store = _new_store(tmp_path)
    store.unlink()
    _icacls(str(store.parent), "/grant", f"{AUTHENTICATED_USERS}:(R)")
    with pytest.raises(PermissionError, match="DACL"):
        prepare_private_store(store)
    assert not store.exists()


def test_store_swapped_for_directory_is_refused(tmp_path: Path) -> None:
    """A directory in place of the store file is not a regular file."""
    store = _new_store(tmp_path)
    store.unlink()
    store.mkdir()
    with pytest.raises(PermissionError, match="regular file"):
        prepare_private_store(store)


def test_store_swapped_for_widened_replacement_is_refused(tmp_path: Path) -> None:
    """A same-named replacement file that carries a foreign grant is refused."""
    store = _new_store(tmp_path)
    store.unlink()
    WindowsSecurity().create_file(store)
    _icacls(str(store), "/grant", f"{BUILTIN_USERS}:(M)")
    _refuses_without_repair(store, store)


def _junction(link: Path, target: Path) -> None:
    """Create a directory junction, which needs no privilege."""
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                   check=True, capture_output=True)


def _unlink_junction(link: Path) -> None:
    """Remove a junction without touching its target."""
    os.rmdir(link)


def test_parent_swapped_for_junction_is_refused(tmp_path: Path) -> None:
    """A junction in place of the private parent never validates its target."""
    store = _new_store(tmp_path)
    decoy = tmp_path / "decoy"
    decoy.mkdir()
    moved = tmp_path / "private-real"
    store.parent.rename(moved)
    _junction(store.parent, moved)
    try:
        with pytest.raises(PermissionError, match="symlink"):
            prepare_private_store(store)
    finally:
        _unlink_junction(store.parent)


def test_store_swapped_for_junction_is_refused(tmp_path: Path) -> None:
    """A junction named like the store is a reparse point, not a store file."""
    store = _new_store(tmp_path)
    target = tmp_path / "elsewhere"
    target.mkdir()
    store.unlink()
    _junction(store, target)
    try:
        with pytest.raises(PermissionError, match="symlink"):
            prepare_private_store(store)
    finally:
        _unlink_junction(store)


def test_sidecar_swapped_for_junction_is_refused(tmp_path: Path) -> None:
    """A reparse point in a sidecar slot refuses and is left in place."""
    store = _new_store(tmp_path)
    target = tmp_path / "elsewhere"
    target.mkdir()
    sidecar = Path(f"{store}-shm")
    _junction(sidecar, target)
    try:
        with pytest.raises(PermissionError, match="symlink"):
            prepare_private_store(store)
        assert sidecar.exists()
    finally:
        _unlink_junction(sidecar)
