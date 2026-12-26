"""Native Windows evidence is separate from simulated filesystem-flow tests."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
from typing import Any

import pytest

from orama.graph.private_store import _check_windows_ownership, prepare_private_store, safe_replace
from orama.graph.windows_private import WindowsSecurity


@pytest.mark.skipif(os.name != "nt", reason="requires actual Win32 ctypes and NTFS ACLs")
def test_native_windows_created_store_is_current_user_owned(tmp_path: Path) -> None:
    """Real token/SID conversion recognizes newly created files, including elevated runs."""
    store = prepare_private_store(tmp_path / "private" / "ledger.sqlite3")
    assert _check_windows_ownership(store)
    security = WindowsSecurity()
    assert security.private_acl(store.parent)
    assert security.private_acl(store)
    assert prepare_private_store(store) == store


@pytest.mark.skipif(os.name != "nt", reason="requires actual Windows access rules")
@pytest.mark.parametrize("target", ["parent", "store", "wal", "shm"])
def test_native_windows_refuses_everyone_acl(tmp_path: Path, target: str) -> None:
    """A caller-owned object must refuse if Everyone receives read access."""
    store = prepare_private_store(tmp_path / "private" / "ledger.sqlite3")
    selected = {"parent": store.parent, "store": store,
                "wal": Path(f"{store}-wal"), "shm": Path(f"{store}-shm")}[target]
    if target in ("wal", "shm"):
        # Elevated runners may default to Administrators ownership. Establish
        # the valid owner first so this case specifically tests ACL refusal.
        WindowsSecurity().create_file(selected)
    assert prepare_private_store(store) == store
    subprocess.run(["icacls", str(selected), "/grant", "*S-1-1-0:(R)"],
                   check=True, capture_output=True)
    with pytest.raises(PermissionError, match="DACL"):
        prepare_private_store(store)


@pytest.mark.skipif(os.name != "nt", reason="requires actual Win32 lookups of a deleted file")
@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
@pytest.mark.parametrize("check", ["_check_windows_ownership", "_check_windows_acl"])
def test_native_windows_sidecar_deleted_during_validation_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: str, suffix: str
) -> None:
    """The real lookups fail for a file a closing SQLite peer has just deleted."""
    import orama.graph.private_store as module

    store = prepare_private_store(tmp_path / "private" / "ledger.sqlite3")
    sidecar = Path(f"{store}{suffix}")
    WindowsSecurity().create_file(sidecar)
    native = getattr(module, check)

    def delete_then_look_up(path: Path) -> bool:
        """Delete the sidecar at the worst moment, then run the real lookup."""
        if Path(path) == sidecar:
            sidecar.unlink()
        return native(path)

    monkeypatch.setattr(module, check, delete_then_look_up)
    assert prepare_private_store(store) == store
    assert not sidecar.exists()


@pytest.mark.skipif(os.name != "nt", reason="requires real NTFS junctions and access rules")
@pytest.mark.parametrize("fault,message", [("everyone", "DACL"), ("junction", "symlink")])
def test_native_windows_unsafe_sidecar_that_comes_back_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str, message: str
) -> None:
    """A real unsafe object that replaces a deleted sidecar is refused by the native checks."""
    import orama.graph.private_store as module

    store = prepare_private_store(tmp_path / "private" / "ledger.sqlite3")
    sidecar = Path(f"{store}-wal")
    WindowsSecurity().create_file(sidecar)
    replaced: list[bool] = []

    def replace_then_look_up(path: Path) -> bool:
        """Swap in the unsafe object during the first lookup, then run the real lookup."""
        if Path(path) != sidecar or replaced:
            return _check_windows_ownership(path)
        # Keep the old file under another name so the new one cannot reuse its identity.
        sidecar.rename(tmp_path / "old-sidecar")
        if fault == "junction":
            target = tmp_path / "target"
            target.mkdir()
            subprocess.run(["cmd", "/c", "mklink", "/J", str(sidecar), str(target)],
                           check=True, capture_output=True)
        else:
            WindowsSecurity().create_file(sidecar)
            subprocess.run(["icacls", str(sidecar), "/grant", "*S-1-1-0:(R)"],
                           check=True, capture_output=True)
        replaced.append(True)
        return False

    monkeypatch.setattr(module, "_check_windows_ownership", replace_then_look_up)
    with pytest.raises(PermissionError, match=message):
        prepare_private_store(store)
    assert replaced


@pytest.mark.skipif(os.name != "nt", reason="requires real NTFS hard links")
@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
def test_native_windows_hard_linked_sidecar_is_refused(tmp_path: Path, suffix: str) -> None:
    """A private, caller-owned sidecar with a second name is still refused."""
    store = prepare_private_store(tmp_path / "private" / "ledger.sqlite3")
    sidecar = Path(f"{store}{suffix}")
    WindowsSecurity().create_file(sidecar)
    assert prepare_private_store(store) == store
    os.link(sidecar, tmp_path / "other-name")
    with pytest.raises(PermissionError, match="hard link"):
        prepare_private_store(store)


@pytest.mark.skipif(os.name != "nt", reason="requires real NTFS junctions and access rules")
@pytest.mark.parametrize("fault,message", [("everyone", "DACL"), ("junction", "symlink")])
def test_native_windows_sidecar_swapped_after_passing_checks_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str, message: str
) -> None:
    """Real checks pass the old file; an unsafe one that has taken its path is still refused."""
    import orama.graph.private_store as module

    store = prepare_private_store(tmp_path / "private" / "ledger.sqlite3")
    sidecar = Path(f"{store}-wal")
    WindowsSecurity().create_file(sidecar)
    native = module._check_windows_acl
    swapped: list[bool] = []

    def look_up_then_swap(path: Path) -> bool:
        """Run the real last lookup, then swap in the unsafe object before it returns."""
        passed = native(path)
        if Path(path) != sidecar or swapped:
            return passed
        assert passed
        # Keep the old file under another name so the new one cannot reuse its identity.
        sidecar.rename(tmp_path / "old-sidecar")
        if fault == "junction":
            target = tmp_path / "target"
            target.mkdir()
            subprocess.run(["cmd", "/c", "mklink", "/J", str(sidecar), str(target)],
                           check=True, capture_output=True)
        else:
            WindowsSecurity().create_file(sidecar)
            subprocess.run(["icacls", str(sidecar), "/grant", "*S-1-1-0:(R)"],
                           check=True, capture_output=True)
        swapped.append(True)
        return passed

    monkeypatch.setattr(module, "_check_windows_acl", look_up_then_swap)
    with pytest.raises(PermissionError, match=message):
        prepare_private_store(store)
    assert swapped


@pytest.mark.skipif(os.name != "nt", reason="requires native token default-owner semantics")
def test_native_windows_refuses_different_default_owner(tmp_path: Path) -> None:
    """Existing default-Administrators-owned sidecars are not silently repaired."""
    store = prepare_private_store(tmp_path / "private" / "ledger.sqlite3")
    sidecar = Path(f"{store}-wal")
    sidecar.touch()
    if _check_windows_ownership(sidecar):
        pytest.skip("token default owner already equals TokenUser")
    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)


@pytest.mark.skipif(os.name != "nt", reason="requires a separately provisioned Windows principal")
def test_native_windows_foreign_owner_fixture() -> None:
    """Read-only check of an operator-provisioned foreign-owned disposable file."""
    fixture = os.environ.get("ORAMA_TEST_FOREIGN_OWNER_FILE")
    if not fixture:
        pytest.skip("operator-provisioned foreign-owner fixture not supplied")
    assert Path(fixture).is_file(), "foreign-owner fixture must exist as a regular file"
    assert not _check_windows_ownership(Path(fixture))


@pytest.mark.skipif(os.name != "nt", reason="requires actual Win32 ctypes and NTFS ACLs")
def test_default_dacl_root_passes_private_acl(tmp_path: Path) -> None:
    """A tempfile-style run root must pass the private-DACL gate on Windows.

    Regression for the native Windows C6 Tier 3 blocker: ``tempfile.mkdtemp``
    creates the root with ``mode=0o700``, for which CPython 3.13+ applies a
    protected DACL granting SYSTEM, Administrators and OWNER RIGHTS (S-1-3-4).
    (Corrected 2026-11-16: NULL security attributes inherit the parent's
    inheritable ACEs and use the token default DACL only when none are
    inherited.) OWNER RIGHTS is
    the object owner itself at access-check time, and ownership is already
    pinned to the current user, so such a grant cannot widen access to any
    other principal.
    """
    import shutil
    import tempfile

    from orama.graph.private_store import _check_windows_ownership
    from orama.graph.windows_private import WindowsSecurity

    default_root = Path(tempfile.mkdtemp(prefix="orama-private-acl-"))
    # Elevated runners (e.g. GitHub windows-latest) default object ownership
    # to Administrators, not TokenUser, so a default-DACL child is not
    # current-user owned and private_acl must refuse it. That is a different
    # precondition, not this invariant: skip exactly that environment, as the
    # elevated-ownership isolation in the existing native tests does.
    probe = default_root / "owner-probe.txt"
    probe.write_text("")
    if not _check_windows_ownership(probe):
        shutil.rmtree(default_root, ignore_errors=True)
        pytest.skip("token default owner is not TokenUser (elevated runner): "
                    "default-DACL children are Administrators-owned")
    try:
        assert WindowsSecurity().private_acl(default_root) is True
    finally:
        shutil.rmtree(default_root, ignore_errors=True)


@pytest.mark.skipif(os.name != "nt", reason="needs the native Windows rename")
def test_durable_safe_replace_on_windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A durable replace is the native write-through move: it replaces, retries and reports errors."""
    def plain_replace(src: Any, dst: Any) -> None:
        """Fail if the call falls back to a rename without write-through."""
        raise AssertionError("plain os.replace used")

    monkeypatch.setattr(os, "replace", plain_replace)
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.write_text("new", encoding="utf-8")
    dst.write_text("old", encoding="utf-8")
    slept: list[float] = []
    with dst.open(encoding="utf-8") as held:  # an open target denies the replacement

        def release(delay: float) -> None:
            """Close the target during the first wait, as a passing scanner would."""
            slept.append(delay)
            held.close()

        safe_replace(src, dst, durable=True, _sleep=release)
    assert len(slept) == 1
    assert dst.read_text(encoding="utf-8") == "new" and not src.exists()
    with pytest.raises(FileNotFoundError):
        safe_replace(src, dst, durable=True, _sleep=slept.append)
    assert len(slept) == 1 and dst.read_text(encoding="utf-8") == "new"


@pytest.mark.skipif(os.name != "nt", reason="needs the native Windows rename")
def test_durable_safe_replace_passes_the_write_through_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The native call gets WRITE_THROUGH, and REPLACE_EXISTING only when it may overwrite."""
    from orama.graph import windows_private

    flags: list[int] = []

    class Kernel:
        """Record the flags in place of kernel32."""

        @staticmethod
        def MoveFileExW(src: str, dst: str, flag: int) -> int:
            """Report success without moving anything."""
            flags.append(flag)
            return 1

    monkeypatch.setattr(windows_private.ctypes, "WinDLL", lambda *args, **options: Kernel)
    safe_replace(tmp_path / "src", tmp_path / "dst", durable=True)
    safe_replace(tmp_path / "src", tmp_path / "dst", durable=True, overwrite=False)
    assert flags == [0x1 | 0x8, 0x8]
