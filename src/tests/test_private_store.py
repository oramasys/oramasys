"""Private-store validation, replacement and advisory-lock regressions."""
from __future__ import annotations

import os
import stat
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any
import errno

import pytest

from orama.graph.private_store import (
    prepare_private_store,
    safe_replace,
)

_posix_only = pytest.mark.skipif(
    sys.platform == "win32",
    reason="POSIX mode bits, UID, and umask not enforced on Windows NTFS DACLs",
)


@pytest.fixture(autouse=True)
def simulated_windows_security(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stub native APIs only for existing Linux-hosted Windows flow simulations."""
    if os.name == "nt" or not request.node.name.startswith("test_windows_"):
        return
    if "ownership" in request.node.name or "native" in request.node.name:
        return
    import orama.graph.private_store as module

    monkeypatch.setattr(module, "_check_windows_ownership", lambda path: True)
    monkeypatch.setattr(module, "_check_windows_acl", lambda path: True)
    monkeypatch.setattr(module, "_create_windows_directory", lambda path: os.mkdir(path, 0o700))

    def create_file(path: Path) -> None:
        """Simulate exclusive creation, not the native security guarantee."""
        with path.open("xb"):
            pass

    monkeypatch.setattr(module, "_create_windows_file", create_file)


def _mode(path: Path) -> int:
    """Read POSIX permission bits without following symlinks."""
    return stat.S_IMODE(path.lstat().st_mode)


@pytest.mark.parametrize("aces,expected", [
    ([(0, 0x1F01FF, "user"), (0, 0x1F01FF, "S-1-5-18")], True),
    ([(0, 0x1F01FF, "S-1-5-32-544")], True),
    ([(0, 0x1F01FF, "S-1-3-4")], True),
    ([
        (0, 0x1F01FF, "S-1-5-18"),
        (0, 0x1F01FF, "S-1-5-32-544"),
        (0, 0x1F01FF, "S-1-3-4"),
    ], True),
    ([(0, 1, "S-1-1-0")], False),
    ([(0, 0x10000000, "other-user")], False),
    ([(1, 0x1F01FF, "S-1-1-0")], True),
    ([(5, 1, "user")], False),
    # Adversarial fail-open rows (C6 follow-up, 2026-11-16): OWNER RIGHTS must not
    # carry a foreign grant through, and SID text must match exactly.
    ([(0, 0x1F01FF, "S-1-3-4"), (0, 1, "S-1-1-0")], False),          # + Everyone
    ([(0, 0x1F01FF, "S-1-3-4"), (0, 0x1F01FF, "S-1-5-11")], False),  # + Authenticated Users
    ([(0, 0x1F01FF, "S-1-3-4"), (0, 0x1F01FF, "S-1-5-32-545")], False),  # + Users
    ([(0, 0x1F01FF, "S-1-3-4"), (0, 0x1F01FF, "S-1-3-0")], False),   # + CREATOR OWNER
    ([(0, 0x1F01FF, "S-1-3-4"), (0, 0x1F01FF, "S-1-5-21-1-2-3-1001")], False),  # + other user
    ([(0, 0x1F01FF, "S-1-3-4"), (1, 0x1F01FF, "S-1-1-0")], True),    # + Everyone deny only
    ([(0, 0, "S-1-1-0")], True),                                     # zero-mask allow grants nothing
    ([(2, 0x1F01FF, "S-1-3-4")], False),                             # unknown ACE kind
    ([(5, 0x1F01FF, "S-1-1-0")], False),                             # unknown kind, foreign SID
    ([(0, 0x1F01FF, "s-1-3-4")], False),                             # lowercase SID text
    ([(0, 0x1F01FF, "S-1-3-4 ")], False),                            # trailing space
    ([], True),  # empty DACL denies everyone; a NULL DACL never reaches this (private_acl)
])
def test_acl_policy_rejects_foreign_or_unknown_grants(
    aces: list[tuple[int, int, str]], expected: bool
) -> None:
    """Foreign read/write grants and unknown ACE forms must refuse validation."""
    from orama.graph.windows_private import acl_is_private

    assert acl_is_private(aces, "user") is expected


def test_acl_is_private_is_only_reached_after_the_owner_check() -> None:
    """OWNER RIGHTS is safe only behind the owner check; pin the single production caller.

    ``acl_is_private`` allows S-1-3-4 because ``private_acl`` has already required the
    object owner to be the current user. A new caller that used the table check alone
    would turn OWNER RIGHTS into a grant to whoever owns the object.
    """
    root = Path(__file__).resolve().parents[1] / "orama"
    callers = sorted(path.relative_to(root).as_posix() for path in root.rglob("*.py")
                     if "acl_is_private(" in path.read_text(encoding="utf-8"))
    assert callers == ["graph/windows_private.py"]
    source = (root / "graph" / "windows_private.py").read_text(encoding="utf-8")
    body = source[source.index("def private_acl("):]
    assert body.index("self._sid_text(owner) != self.user") < body.index("acl_is_private(aces")
    assert source.count("acl_is_private(") == 2  # the definition and that one call
    assert "not dacl.value" in body  # a NULL DACL fails before the table check


@_posix_only
def test_creates_private_parent_and_database_without_changing_ancestor(tmp_path: Path) -> None:
    """Verify creates private parent and database without changing ancestor."""
    ancestor_mode = _mode(tmp_path)
    store = tmp_path / "private" / "ledger.sqlite3"

    assert prepare_private_store(store) == store

    assert _mode(tmp_path) == ancestor_mode
    assert _mode(store.parent) == 0o700
    assert _mode(store) == 0o600
    assert store.is_file()


@_posix_only
@pytest.mark.parametrize("mode", [0o400, 0o640, 0o666])
def test_refuses_existing_database_with_non_private_mode_without_chmod(
    tmp_path: Path, mode: int
) -> None:
    """Verify refuses existing database with non private mode without chmod."""
    store = tmp_path / "ledger.sqlite3"
    store.touch(mode=0o600)
    store.chmod(mode)

    with pytest.raises(PermissionError, match="0600"):
        prepare_private_store(store)

    assert _mode(store) == mode


@_posix_only
def test_refuses_existing_parent_with_non_private_mode_without_chmod(tmp_path: Path) -> None:
    """Verify refuses existing parent with non private mode without chmod."""
    parent = tmp_path / "shared"
    parent.mkdir(mode=0o700)
    parent.chmod(0o755)

    with pytest.raises(PermissionError, match="0700"):
        prepare_private_store(parent / "ledger.sqlite3")

    assert _mode(parent) == 0o755


@_posix_only
def test_accepts_existing_private_database(tmp_path: Path) -> None:
    """Verify accepts existing private database."""
    store = tmp_path / "ledger.sqlite3"
    store.touch(mode=0o600)

    assert prepare_private_store(str(store)) == store
    assert _mode(store) == 0o600


@_posix_only
def test_accepts_existing_private_wal_and_shm(tmp_path: Path) -> None:
    """Verify accepts existing private wal and shm."""
    store = tmp_path / "ledger.sqlite3"
    store.touch(mode=0o600)
    wal = Path(f"{store}-wal")
    shm = Path(f"{store}-shm")
    wal.touch(mode=0o600)
    shm.touch(mode=0o600)

    assert prepare_private_store(store) == store
    assert _mode(wal) == 0o600
    assert _mode(shm) == 0o600


@_posix_only
def test_refuses_parent_not_owned_by_current_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify refuses parent not owned by current user."""
    monkeypatch.setattr(os, "geteuid", lambda: tmp_path.stat().st_uid + 1)

    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(tmp_path / "ledger.sqlite3")


@_posix_only
def test_refuses_database_not_owned_by_current_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify refuses database not owned by current user."""
    store = tmp_path / "ledger.sqlite3"
    store.touch(mode=0o600)
    real_uid = store.stat().st_uid
    calls = iter((tmp_path.stat().st_uid, real_uid + 1))
    monkeypatch.setattr(os, "geteuid", lambda: next(calls))

    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)


@_posix_only
def test_refuses_symlink_database_path(tmp_path: Path) -> None:
    """Verify refuses symlink database path."""
    target = tmp_path / "target.sqlite3"
    target.touch(mode=0o600)
    link = tmp_path / "ledger.sqlite3"
    link.symlink_to(target)

    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(link)


@_posix_only
def test_refuses_symlink_parent(tmp_path: Path) -> None:
    """Verify refuses symlink parent."""
    actual = tmp_path / "actual"
    actual.mkdir(mode=0o700)
    parent = tmp_path / "linked"
    parent.symlink_to(actual, target_is_directory=True)

    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(parent / "ledger.sqlite3")

    assert not (actual / "ledger.sqlite3").exists()


@_posix_only
@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
def test_refuses_non_private_sidecar_without_chmod(tmp_path: Path, suffix: str) -> None:
    """Verify refuses non private sidecar without chmod."""
    store = tmp_path / "ledger.sqlite3"
    store.touch(mode=0o600)
    sidecar = Path(f"{store}{suffix}")
    sidecar.touch(mode=0o600)
    sidecar.chmod(0o644)

    with pytest.raises(PermissionError, match="0600"):
        prepare_private_store(store)

    assert _mode(sidecar) == 0o644


def test_refuses_non_regular_database_and_sidecar(tmp_path: Path) -> None:
    """Verify refuses non regular database and sidecar."""
    database_directory = tmp_path / "ledger.sqlite3"
    database_directory.mkdir(mode=0o700)
    with pytest.raises(PermissionError, match="regular file"):
        prepare_private_store(database_directory)

    database_directory.rmdir()
    store = tmp_path / "ledger.sqlite3"
    store.touch(mode=0o600)
    sidecar_directory = Path(f"{store}-wal")
    sidecar_directory.mkdir(mode=0o700)
    with pytest.raises(PermissionError, match="regular file"):
        prepare_private_store(store)


@_posix_only
def test_refuses_symlink_sidecar(tmp_path: Path) -> None:
    """Verify refuses symlink sidecar."""
    store = tmp_path / "ledger.sqlite3"
    store.touch(mode=0o600)
    target = tmp_path / "sidecar-target"
    target.touch(mode=0o600)
    Path(f"{store}-shm").symlink_to(target)

    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(store)


def test_does_not_create_missing_broad_ancestors(tmp_path: Path) -> None:
    """Verify does not create missing broad ancestors."""
    store = tmp_path / "missing" / "private" / "ledger.sqlite3"

    with pytest.raises(FileNotFoundError):
        prepare_private_store(store)

    assert not (tmp_path / "missing").exists()


@_posix_only
def test_created_database_is_not_affected_by_process_umask(tmp_path: Path) -> None:
    """Verify created database is not affected by process umask."""
    original_umask = os.umask(0o777)
    try:
        store = tmp_path / "ledger.sqlite3"
        prepare_private_store(store)
    finally:
        os.umask(original_umask)

    assert _mode(store) == 0o600


@_posix_only
def test_first_open_race_validates_the_winning_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A concurrent creator is validated, not turned into a FileExistsError."""
    real_mkdir = os.mkdir

    def racing_mkdir(path: Any, mode: int = 0o777, **kwargs: Any) -> None:
        """Perform racing mkdir."""
        real_mkdir(path, 0o700)  # the other process wins first
        raise FileExistsError(path)

    monkeypatch.setattr(os, "mkdir", racing_mkdir)
    store = prepare_private_store(tmp_path / "fresh" / "ledger.sqlite3")

    assert store.parent.is_dir()
    assert oct(store.parent.stat().st_mode & 0o777) == "0o700"


def test_windows_creates_private_parent_and_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows creates private parent and database."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    store = tmp_path / "win_private" / "ledger.sqlite3"
    assert prepare_private_store(store) == store
    assert store.parent.is_dir()
    assert store.is_file()


def test_windows_accepts_existing_database_and_parent_regardless_of_posix_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows accepts existing database and parent regardless of posix mode."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    parent = tmp_path / "win_shared"
    parent.mkdir(mode=0o777)
    parent.chmod(0o755)

    store = parent / "ledger.sqlite3"
    store.touch(mode=0o666)
    store.chmod(0o644)

    wal = Path(f"{store}-wal")
    shm = Path(f"{store}-shm")
    wal.touch(mode=0o666)
    wal.chmod(0o644)
    shm.touch(mode=0o666)
    shm.chmod(0o666)

    assert prepare_private_store(store) == store
    assert store.is_file()


def _symlink_or_skip(link: Path, target: Path, target_is_directory: bool = False) -> None:
    """Perform symlink or skip."""
    try:
        link.symlink_to(target, target_is_directory=target_is_directory)
    except OSError as e:
        if getattr(e, "winerror", None) == 1314:
            pytest.skip("Symlink creation requires elevation or Developer Mode on Windows")
        raise


def test_windows_refuses_symlink_parent_and_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows refuses symlink parent and database."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    actual = tmp_path / "actual"
    actual.mkdir()
    link_parent = tmp_path / "link_parent"
    _symlink_or_skip(link_parent, actual, target_is_directory=True)

    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(link_parent / "ledger.sqlite3")

    target_db = actual / "target.sqlite3"
    target_db.touch()
    link_db = actual / "ledger.sqlite3"
    _symlink_or_skip(link_db, target_db)

    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(link_db)


def test_windows_refuses_junction_parent_and_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows refuses junction parent and database."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    parent = tmp_path / "junction_parent"
    parent.mkdir()
    store = parent / "ledger.sqlite3"
    store.touch()

    monkeypatch.setattr(os.path, "isjunction", lambda p: Path(p) == parent, raising=False)
    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(store)

    monkeypatch.setattr(os.path, "isjunction", lambda p: Path(p) == store, raising=False)
    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(store)


def test_windows_refuses_reparse_point_attribute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows refuses reparse point attribute."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    parent = tmp_path / "reparse_dir"
    parent.mkdir()
    store = parent / "ledger.sqlite3"
    store.touch()

    real_lstat = os.lstat

    class FakeStatResult:
        """Perform FakeStatResult."""
        def __init__(self, orig: os.stat_result, attrs: int) -> None:
            """Retain the configured fields for this narrow test double."""
            self._orig = orig
            self.st_file_attributes = attrs
            self.st_mode = orig.st_mode
            self.st_uid = orig.st_uid
            self.st_dev = orig.st_dev
            self.st_ino = orig.st_ino

        def __getattr__(self, name: str) -> Any:
            """Forward unmodified stat attributes to the real result."""
            return getattr(self._orig, name)

    def fake_lstat_parent(p: Any, **kwargs: Any) -> Any:
        """Perform fake lstat parent."""
        st = real_lstat(p, **kwargs)
        if Path(p) == parent:
            return FakeStatResult(st, 0x400)
        return st

    monkeypatch.setattr(os, "lstat", fake_lstat_parent)
    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(store)

    def fake_lstat_store(p: Any, **kwargs: Any) -> Any:
        """Perform fake lstat store."""
        st = real_lstat(p, **kwargs)
        if Path(p) == store:
            return FakeStatResult(st, 0x400)
        return st

    monkeypatch.setattr(os, "lstat", fake_lstat_store)
    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(store)


def test_windows_refuses_symlink_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows refuses symlink sidecars."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    store = tmp_path / "ledger.sqlite3"
    store.touch()
    target = tmp_path / "sidecar-target"
    target.touch()
    wal = Path(f"{store}-wal")
    _symlink_or_skip(wal, target)

    with pytest.raises(PermissionError, match="symlink"):
        prepare_private_store(store)


def test_windows_refuses_non_regular_database_and_non_directory_parent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows refuses non regular database and non directory parent."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    parent_file = tmp_path / "not_a_dir"
    parent_file.touch()
    with pytest.raises(PermissionError, match="directory"):
        prepare_private_store(parent_file / "ledger.sqlite3")

    dir_store = tmp_path / "dir_store.sqlite3"
    dir_store.mkdir()
    with pytest.raises(PermissionError, match="regular file"):
        prepare_private_store(dir_store)


def test_windows_refuses_unowned_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows refuses unowned paths."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lambda p: False)

    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(tmp_path / "unowned" / "ledger.sqlite3")


def test_windows_refuses_unowned_database(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows refuses unowned database."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.delattr(os, "geteuid", raising=False)

    parent = tmp_path / "valid_parent"
    parent.mkdir()
    store = parent / "ledger.sqlite3"
    store.touch()

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lambda p: Path(p) != store)

    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)


def _store_with_sidecar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> tuple[Path, Path]:
    """Return a store and one sidecar on the Windows flow, with every security check passing."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lambda path: True)
    monkeypatch.setattr(ps_mod, "_check_windows_acl", lambda path: True)
    store = tmp_path / "ledger.sqlite3"
    store.touch()
    sidecar = Path(f"{store}{suffix}")
    sidecar.touch()
    return store, sidecar


@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
@pytest.mark.parametrize("check", ["_check_windows_ownership", "_check_windows_acl"])
def test_windows_sidecar_deleted_by_a_closing_peer_is_absent_not_unsafe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: str, suffix: str
) -> None:
    """SQLite deletes both sidecars on last close, possibly between our lstat and a lookup."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, suffix)

    def lookup(path: Path) -> bool:
        """Fail like the native lookup does when the file has just been deleted."""
        if Path(path) == sidecar:
            sidecar.unlink()
            return False
        return True

    monkeypatch.setattr(ps_mod, check, lookup)
    assert prepare_private_store(store) == store
    assert not sidecar.exists()


@pytest.mark.parametrize("safe", [True, False])
def test_windows_sidecar_replaced_during_the_check_is_validated_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, safe: bool
) -> None:
    """A replacement gets its own verdict: a safe one is accepted, an unsafe one refused."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    replacement = tmp_path / "replacement"
    replacement.touch()

    def lookup(path: Path) -> bool:
        """Swap the file during its first lookup, then judge the replacement."""
        if Path(path) != sidecar:
            return True
        if replacement.exists():
            os.replace(replacement, sidecar)
            return False
        return safe

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lookup)
    if safe:
        assert prepare_private_store(store) == store
    else:
        with pytest.raises(PermissionError, match="owned by the current user"):
            prepare_private_store(store)
    assert not replacement.exists()


@pytest.mark.parametrize("settles", [True, False])
def test_windows_sidecar_pending_deletion_is_waited_for_then_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settles: bool
) -> None:
    """A delete-pending file denies lookups and has no identity until its last handle closes."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    real_lstat = os.lstat
    waits: list[float] = []
    lookups: list[Path] = []

    def pending_lstat(path: Any, **kwargs: Any) -> Any:
        """Report the sidecar the way Windows does while its deletion is pending."""
        status = real_lstat(path, **kwargs)
        if Path(path) != sidecar:
            return status
        fields = {name: getattr(status, name) for name in dir(status) if name.startswith("st_")}
        return SimpleNamespace(**{**fields, "st_ino": 0, "st_nlink": 0})

    def wait(seconds: float) -> None:
        """Record the wait and let the deletion finish during the third one."""
        waits.append(seconds)
        if settles and len(waits) == 3:
            sidecar.unlink()

    def ownership(path: Path) -> bool:
        """Deny, and count, every lookup of the delete-pending sidecar."""
        if Path(path) != sidecar:
            return True
        lookups.append(path)
        return False

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", ownership)
    monkeypatch.setattr(ps_mod.os, "lstat", pending_lstat)
    monkeypatch.setattr(ps_mod.time, "sleep", wait)
    if settles:
        assert prepare_private_store(store) == store
        assert len(lookups) == len(waits) == 3
    else:
        with pytest.raises(PermissionError, match="owned by the current user"):
            prepare_private_store(store)
        assert len(lookups) == ps_mod._SIDECAR_TRIES
        assert waits == [ps_mod._SIDECAR_WAIT_SECONDS] * (ps_mod._SIDECAR_TRIES - 1)


@pytest.mark.parametrize(
    "fault,message",
    [
        ("owner", "owned by the current user"),
        ("acl", "private Windows DACL"),
        ("directory", "regular file"),
        ("junction", "symlink"),
    ],
)
def test_windows_unsafe_sidecar_that_comes_back_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str, message: str
) -> None:
    """A file that replaces a deleted sidecar gets every check, with the usual refusal."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    replacement = tmp_path / "replacement"
    replacement.mkdir() if fault in ("directory", "junction") else replacement.touch()
    came_back: list[bool] = []

    def ownership(path: Path) -> bool:
        """Swap the sidecar during the first lookup; judge the replacement afterwards."""
        if Path(path) != sidecar:
            return True
        if not came_back:
            sidecar.rename(tmp_path / "old-sidecar")
            replacement.rename(sidecar)
            came_back.append(True)
            return False
        return fault != "owner"

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", ownership)
    monkeypatch.setattr(
        ps_mod, "_check_windows_acl", lambda path: Path(path) != sidecar or fault != "acl"
    )
    monkeypatch.setattr(
        os.path, "isjunction",
        lambda path: fault == "junction" and bool(came_back) and Path(path) == sidecar,
        raising=False,
    )
    with pytest.raises(PermissionError, match=message):
        prepare_private_store(store)
    assert came_back


@pytest.mark.parametrize("error", [PermissionError, OSError])
def test_windows_sidecar_unreadable_status_is_never_taken_as_deleted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: type[OSError]
) -> None:
    """Only a proven absence counts: access denied and unknown errors still refuse the open."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    real_lstat = os.lstat
    looked_up: list[Path] = []

    def ownership(path: Path) -> bool:
        """Fail the sidecar lookup, after which its status becomes unreadable."""
        if Path(path) != sidecar:
            return True
        looked_up.append(path)
        return False

    def lstat(path: Any, **kwargs: Any) -> os.stat_result:
        """Refuse to describe the sidecar once its lookup has failed."""
        if looked_up and Path(path) == sidecar:
            raise error("status unavailable")
        return real_lstat(path, **kwargs)

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", ownership)
    monkeypatch.setattr(ps_mod.os, "lstat", lstat)
    with pytest.raises(error, match="status unavailable"):
        prepare_private_store(store)
    assert looked_up


def test_windows_unsafe_sidecar_that_stays_is_refused_without_a_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same file is never given a second chance to pass."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    lookups: list[Path] = []

    def lookup(path: Path) -> bool:
        """Refuse the sidecar once; a second lookup would wrongly pass."""
        if Path(path) != sidecar:
            return True
        lookups.append(path)
        return len(lookups) > 1

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lookup)
    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)
    assert len(lookups) == 1


def test_windows_sidecar_that_never_settles_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Endless replacement cannot hang the open or wear the check down: it fails closed."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    lookups: list[Path] = []
    # All exist beforehand: a file created later could be given the number of a replaced one.
    replacements = [tmp_path / f"replacement-{number}" for number in range(ps_mod._SIDECAR_TRIES)]
    for replacement in replacements:
        replacement.touch()

    def lookup(path: Path) -> bool:
        """Replace the sidecar with another unsafe file on every lookup."""
        if Path(path) != sidecar:
            return True
        os.replace(replacements[len(lookups)], sidecar)
        lookups.append(path)
        return False

    waits: list[float] = []
    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lookup)
    monkeypatch.setattr(ps_mod.time, "sleep", waits.append)
    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)
    assert len(lookups) == ps_mod._SIDECAR_TRIES
    assert waits == [ps_mod._SIDECAR_WAIT_SECONDS] * (ps_mod._SIDECAR_TRIES - 1)


def test_windows_sidecar_retry_limit_is_ten() -> None:
    """Raising the bound is a deliberate change, not a side effect."""
    import orama.graph.private_store as ps_mod

    assert ps_mod._SIDECAR_TRIES == 10


@pytest.mark.parametrize("check", ["_check_windows_ownership", "_check_windows_acl"])
@pytest.mark.parametrize(
    "fault,message",
    [
        ("none", None),
        ("owner", "owned by the current user"),
        ("acl", "private Windows DACL"),
        ("directory", "regular file"),
        ("junction", "symlink"),
    ],
)
def test_windows_sidecar_swapped_during_a_passing_check_is_checked_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: str, fault: str, message: str | None
) -> None:
    """Passing answers about a path do not vouch for the file that has since taken it."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    replacement = tmp_path / "replacement"
    replacement.mkdir() if fault in ("directory", "junction") else replacement.touch()
    swapped: list[bool] = []
    lookups: list[Path] = []

    def passing_lookup(name: str, path: Path) -> bool:
        """Pass the original and swap it away; judge the replacement by its fault."""
        if Path(path) != sidecar:
            return True
        if name == "_check_windows_ownership":
            lookups.append(path)
        if swapped:
            return not (
                (fault == "owner" and name == "_check_windows_ownership")
                or (fault == "acl" and name == "_check_windows_acl")
            )
        if name == check:
            sidecar.rename(tmp_path / "old-sidecar")
            replacement.rename(sidecar)
            swapped.append(True)
        return True

    for name in ("_check_windows_ownership", "_check_windows_acl"):
        monkeypatch.setattr(ps_mod, name, lambda path, name=name: passing_lookup(name, path))
    monkeypatch.setattr(
        os.path, "isjunction",
        lambda path: fault == "junction" and bool(swapped) and Path(path) == sidecar,
        raising=False,
    )
    if message is None:
        assert prepare_private_store(store) == store
        assert len(lookups) == 2
    else:
        with pytest.raises(PermissionError, match=message):
            prepare_private_store(store)
    assert swapped


def test_windows_sidecar_deleted_after_a_passing_check_is_absent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sidecar that is gone at confirmation needs no verdict and no wait."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-shm")
    waits: list[float] = []

    def acl(path: Path) -> bool:
        """Pass the sidecar, then delete it as a closing peer would."""
        if Path(path) == sidecar:
            sidecar.unlink()
        return True

    monkeypatch.setattr(ps_mod, "_check_windows_acl", acl)
    monkeypatch.setattr(ps_mod.time, "sleep", waits.append)
    assert prepare_private_store(store) == store
    assert not waits


@pytest.mark.parametrize(
    "changed",
    [
        {"st_ino": 0},
        {"st_file_attributes": 0x400},
        {"st_mode": stat.S_IFDIR},
        {"st_nlink": 2},
    ],
    ids=["no-identity", "reparse-point", "not-regular", "second-link"],
)
def test_windows_sidecar_that_cannot_be_confirmed_is_refused_after_the_tries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, changed: dict[str, int]
) -> None:
    """Passing checks count only if the same plain file is still there afterwards."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    real_lstat = os.lstat
    passed: list[Path] = []
    confirmed: list[Path] = []
    waits: list[float] = []

    def acl(path: Path) -> bool:
        """Pass every check, noting that the sidecar's last lookup has been made."""
        if Path(path) == sidecar:
            passed.append(path)
        return True

    def lstat(path: Any, **kwargs: Any) -> Any:
        """Alter the first description of the sidecar after each pass: the confirming one."""
        status = real_lstat(path, **kwargs)
        if Path(path) != sidecar or len(confirmed) == len(passed):
            return status
        confirmed.append(path)
        fields = {name: getattr(status, name) for name in dir(status) if name.startswith("st_")}
        return SimpleNamespace(**{**fields, **changed})

    monkeypatch.setattr(ps_mod, "_check_windows_acl", acl)
    monkeypatch.setattr(ps_mod.os, "lstat", lstat)
    monkeypatch.setattr(ps_mod.time, "sleep", waits.append)
    message = "no file identity" if changed.get("st_ino") == 0 else "changed during validation"
    with pytest.raises(PermissionError, match=message):
        prepare_private_store(store)
    assert len(passed) == len(confirmed) == ps_mod._SIDECAR_TRIES
    assert waits == [ps_mod._SIDECAR_WAIT_SECONDS] * (ps_mod._SIDECAR_TRIES - 1)


@pytest.mark.parametrize("suffix", ["-wal", "-shm"])
def test_windows_unsafe_sidecar_with_a_second_hard_link_is_refused_without_a_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> None:
    """Another name for the same file lets it be changed from outside the store."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, suffix)
    os.link(sidecar, tmp_path / "other-name")
    waits: list[float] = []
    monkeypatch.setattr(ps_mod.time, "sleep", waits.append)
    with pytest.raises(PermissionError, match="hard link"):
        prepare_private_store(store)
    assert not waits


def test_windows_unsafe_sidecar_linked_during_a_passing_check_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A second name added after the first lstat is caught by the confirmation."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")

    def acl(path: Path) -> bool:
        """Pass the sidecar, adding a second name to it the first time."""
        if Path(path) == sidecar and not (tmp_path / "other-name").exists():
            os.link(sidecar, tmp_path / "other-name")
        return True

    monkeypatch.setattr(ps_mod, "_check_windows_acl", acl)
    with pytest.raises(PermissionError, match="hard link"):
        prepare_private_store(store)


def _denial(winerror: int | None, kind: type[OSError] = PermissionError) -> OSError:
    """Build an ``lstat`` failure carrying a Win32 code, also on hosts that have none."""
    error = kind(errno.EACCES if kind is PermissionError else errno.EIO, "status denied")
    if winerror is not None:
        error.winerror = winerror
    return error


def _stub_link_probes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stop the link probes from reading ``lstat``, which would disturb a test's count.

    ``islink`` reads it on POSIX, and ``isjunction`` does on Windows with Python 3.12.
    """
    monkeypatch.setattr(os.path, "islink", lambda path: False)
    monkeypatch.setattr(os.path, "isjunction", lambda path: False, raising=False)


def _script_sidecar_lstat(
    monkeypatch: pytest.MonkeyPatch, sidecar: Path, on_call: Any
) -> tuple[list[int], list[float]]:
    """Number each ``lstat`` of the sidecar by the validator, and record its waits."""
    import orama.graph.private_store as ps_mod

    real_lstat = os.lstat
    calls: list[int] = []
    waits: list[float] = []

    def lstat(path: Any, **kwargs: Any) -> Any:
        """Let ``on_call`` raise, alter or pass through one description of the sidecar."""
        if Path(path) != sidecar:
            return real_lstat(path, **kwargs)
        calls.append(len(calls) + 1)
        on_call(calls[-1])
        return real_lstat(path, **kwargs)

    _stub_link_probes(monkeypatch)
    monkeypatch.setattr(ps_mod.os, "lstat", lstat)
    monkeypatch.setattr(ps_mod.time, "sleep", waits.append)
    return calls, waits


def _refuse_sidecar_owner(
    monkeypatch: pytest.MonkeyPatch, sidecar: Path, refusals: int
) -> list[Path]:
    """Fail the sidecar's owner lookup ``refusals`` times, then pass it."""
    import orama.graph.private_store as ps_mod

    lookups: list[Path] = []

    def lookup(path: Path) -> bool:
        """Count the sidecar's lookups and refuse the first ``refusals`` of them."""
        if Path(path) != sidecar:
            return True
        lookups.append(path)
        return len(lookups) > refusals

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lookup)
    return lookups


def _describe_sidecar(
    monkeypatch: pytest.MonkeyPatch, sidecar: Path, script: dict[int, Any], always: dict[str, int]
) -> list[int]:
    """Alter or deny the validator's numbered ``lstat`` reads of the sidecar; return their count."""
    import orama.graph.private_store as ps_mod

    real_lstat = os.lstat
    calls: list[int] = []

    def lstat(path: Any, **kwargs: Any) -> Any:
        """Apply ``always`` and this read's entry, which may be an error to raise."""
        status = real_lstat(path, **kwargs)
        if Path(path) != sidecar:
            return status
        calls.append(len(calls) + 1)
        change = script.get(calls[-1], {})
        if isinstance(change, OSError):
            raise change
        fields = {name: getattr(status, name) for name in dir(status) if name.startswith("st_")}
        return SimpleNamespace(**{**fields, **always, **change})

    _stub_link_probes(monkeypatch)
    monkeypatch.setattr(ps_mod.os, "lstat", lstat)
    monkeypatch.setattr(ps_mod.time, "sleep", lambda seconds: None)
    return calls


@pytest.mark.parametrize("path", ["confirmation", "denial-then-first-read", "other-file"])
def test_windows_unsafe_sidecar_stays_refused_across_an_unclear_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    """Only the file's absence ends a refusal; every later lookup here would wrongly pass."""
    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    other = {"st_ino": os.lstat(sidecar).st_ino + 1}
    script: dict[int, Any] = {
        "confirmation": {2: {"st_ino": 0}},
        "denial-then-first-read": {2: _denial(5), 3: {"st_ino": 0}},
        "other-file": {2: other, 3: other},
    }[path]
    _refuse_sidecar_owner(monkeypatch, sidecar, 1)
    calls = _describe_sidecar(monkeypatch, sidecar, script, {})
    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)
    assert len(calls) == (4 if path == "confirmation" else 6)


def test_windows_sidecar_with_no_hard_link_count_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stable identity with zero links is not a file with exactly one name."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    calls = _describe_sidecar(monkeypatch, sidecar, {}, {"st_nlink": 0})
    with pytest.raises(PermissionError, match="exactly one hard link"):
        prepare_private_store(store)
    assert len(calls) == 2 * ps_mod._SIDECAR_TRIES


def test_windows_sidecar_absence_is_read_from_its_status_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A lookup that reports a missing path does not prove that the sidecar is gone."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")

    def lookup(path: Path) -> bool:
        """Fail the sidecar's lookup with the error that an absent file would give."""
        if Path(path) == sidecar:
            raise FileNotFoundError("lookup failed")
        return True

    monkeypatch.setattr(ps_mod, "_check_windows_ownership", lookup)
    with pytest.raises(FileNotFoundError, match="lookup failed"):
        prepare_private_store(store)


def test_windows_sidecar_without_any_identity_is_refused_as_unconfirmable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A filesystem that reports no identity is refused, without claiming a change."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    real_lstat = os.lstat
    calls: list[Path] = []
    waits: list[float] = []

    def lstat(path: Any, **kwargs: Any) -> Any:
        """Describe the sidecar with inode 0 every time."""
        status = real_lstat(path, **kwargs)
        if Path(path) != sidecar:
            return status
        calls.append(path)
        fields = {name: getattr(status, name) for name in dir(status) if name.startswith("st_")}
        return SimpleNamespace(**{**fields, "st_ino": 0})

    _stub_link_probes(monkeypatch)
    monkeypatch.setattr(ps_mod.os, "lstat", lstat)
    monkeypatch.setattr(ps_mod.time, "sleep", waits.append)
    with pytest.raises(PermissionError, match="has no file identity to confirm"):
        prepare_private_store(store)
    assert len(calls) == 2 * ps_mod._SIDECAR_TRIES
    assert waits == [ps_mod._SIDECAR_WAIT_SECONDS] * (ps_mod._SIDECAR_TRIES - 1)


@pytest.mark.parametrize("winerror", [5, 32])
@pytest.mark.parametrize("then", ["absent", "healthy"])
@pytest.mark.parametrize("position", ["first", "after-pass", "after-refusal"])
def test_windows_sidecar_status_briefly_denied_is_retried(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: str, then: str, winerror: int
) -> None:
    """A peer's deletion can deny ``lstat`` itself for a moment, at any of the three reads."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    replacement = tmp_path / "replacement"
    replacement.touch(mode=0o600)
    denied_call = 1 if position == "first" else 2

    def on_call(number: int) -> None:
        """Deny one read, leaving the path either empty or holding another safe file."""
        if number != denied_call:
            return
        if then == "absent":
            sidecar.unlink()
        elif position == "after-refusal":
            os.replace(replacement, sidecar)
        raise _denial(winerror)

    _refuse_sidecar_owner(monkeypatch, sidecar, 1 if position == "after-refusal" else 0)
    calls, waits = _script_sidecar_lstat(monkeypatch, sidecar, on_call)
    assert prepare_private_store(store) == store
    assert waits == [ps_mod._SIDECAR_WAIT_SECONDS]
    assert len(calls) == denied_call + (1 if then == "absent" else 2)


@pytest.mark.parametrize("position", ["first", "after-pass"])
def test_windows_sidecar_status_denied_on_every_try_is_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, position: str
) -> None:
    """A denial that never lifts is never read as absence."""
    import orama.graph.private_store as ps_mod

    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    error = _denial(5)

    def on_call(number: int) -> None:
        """Deny every first read, or every confirming one."""
        if position == "first" or number % 2 == 0:
            raise error

    calls, waits = _script_sidecar_lstat(monkeypatch, sidecar, on_call)
    with pytest.raises(PermissionError) as raised:
        prepare_private_store(store)
    assert raised.value is error
    reads_per_try = 1 if position == "first" else 2
    assert len(calls) == reads_per_try * ps_mod._SIDECAR_TRIES
    assert waits == [ps_mod._SIDECAR_WAIT_SECONDS] * (ps_mod._SIDECAR_TRIES - 1)


@pytest.mark.parametrize("denied", ["once", "every-confirmation", "ever-after"])
def test_windows_unsafe_sidecar_stays_refused_when_confirmation_is_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, denied: str
) -> None:
    """A denied confirmation neither gives the same file a second verdict nor loses the first."""
    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")

    def on_call(number: int) -> None:
        """Deny the first confirmation, every confirmation, or every read from then on."""
        if (
            (denied == "once" and number == 2)
            or (denied == "every-confirmation" and number % 2 == 0)
            or (denied == "ever-after" and number >= 2)
        ):
            raise _denial(5)

    lookups = _refuse_sidecar_owner(monkeypatch, sidecar, 1)
    _script_sidecar_lstat(monkeypatch, sidecar, on_call)
    with pytest.raises(PermissionError, match="owned by the current user"):
        prepare_private_store(store)
    assert len(lookups) == 1


@pytest.mark.parametrize(
    "winerror,kind",
    [(None, PermissionError), (1314, PermissionError), (32, OSError), (303, OSError)],
)
@pytest.mark.parametrize("position", ["first", "after-pass", "after-refusal"])
def test_windows_sidecar_other_status_errors_propagate_at_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
    position: str, winerror: int | None, kind: type[OSError],
) -> None:
    """Only the two transient Win32 denials are worth a retry."""
    store, sidecar = _store_with_sidecar(tmp_path, monkeypatch, "-wal")
    error = _denial(winerror, kind)

    def on_call(number: int) -> None:
        """Fail the chosen read."""
        if number == (1 if position == "first" else 2):
            raise error

    _refuse_sidecar_owner(monkeypatch, sidecar, 1 if position == "after-refusal" else 0)
    _, waits = _script_sidecar_lstat(monkeypatch, sidecar, on_call)
    with pytest.raises(kind) as raised:
        prepare_private_store(store)
    assert raised.value is error
    assert not waits


def test_windows_ownership_win32_api_mock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify windows ownership win32 api mock."""
    import ctypes
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)

    class FakeAdvapi32:
        """Perform FakeAdvapi32."""
        def __init__(self, equal_sid: int) -> None:
            """Retain the configured fields for this narrow test double."""
            self._equal = equal_sid

        def OpenProcessToken(self, proc: Any, query: int, handle_ref: Any) -> int:
            """Perform OpenProcessToken."""
            return 1

        def GetTokenInformation(
            self, handle: Any, info_class: int, buf: Any, length: int, return_len: Any
        ) -> int:
            """Expose a nonzero full-width SID pointer in the token buffer."""
            return_len._obj.value = 64
            if buf is not None:
                ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents.value = 0x1234567887654321
            return 1

        def GetNamedSecurityInfoW(
            self,
            path: str,
            obj_type: int,
            sec_info: int,
            owner: Any,
            group: Any,
            dacl: Any,
            sacl: Any,
            sd: Any,
        ) -> int:
            """Perform GetNamedSecurityInfoW."""
            return 0

        def EqualSid(self, sid1: Any, sid2: Any) -> int:
            """Require a full-width SID pointer before returning the configured match."""
            assert isinstance(sid1, ctypes.c_void_p)
            assert sid1.value == 0x1234567887654321
            return self._equal

    class FakeKernel32:
        """Perform FakeKernel32."""
        def GetCurrentProcess(self) -> int:
            """Perform GetCurrentProcess."""
            return 42

        def CloseHandle(self, handle: Any) -> int:
            """Perform CloseHandle."""
            return 1

        def LocalFree(self, mem: Any) -> None:
            """Perform LocalFree."""
            pass

    class FakeWindll:
        """Perform FakeWindll."""
        advapi32 = FakeAdvapi32(equal_sid=1)
        kernel32 = FakeKernel32()

    monkeypatch.setattr(ctypes, "windll", FakeWindll(), raising=False)
    p = tmp_path / "owned_check.txt"
    p.touch()

    assert ps_mod._check_windows_ownership(p) is True

    FakeWindll.advapi32 = FakeAdvapi32(equal_sid=0)
    assert ps_mod._check_windows_ownership(p) is False


@pytest.mark.skipif(os.name == "nt", reason="exercises a missing native API, not Windows itself")
def test_windows_security_missing_native_api_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unavailable native security API must never become an ownership bypass."""
    import ctypes
    import orama.graph.private_store as module

    monkeypatch.setattr(module, "_is_windows", lambda: True)
    monkeypatch.delattr(ctypes, "windll", raising=False)
    assert not module._check_windows_ownership(tmp_path)
    assert not module._check_windows_acl(tmp_path)


def test_safe_replace_succeeds_on_first_try(tmp_path: Path) -> None:
    """Verify safe replace succeeds on first try."""
    src = tmp_path / "src.txt"
    dst = tmp_path / "dst.txt"
    src.write_text("updated", encoding="utf-8")
    dst.write_text("old", encoding="utf-8")

    safe_replace(src, dst)
    assert dst.read_text(encoding="utf-8") == "updated"
    assert not src.exists()


@pytest.mark.parametrize("durable", [False, True])
def test_safe_replace_without_overwrite_keeps_an_existing_file(tmp_path: Path, durable: bool) -> None:
    """The name is taken only if it is free; otherwise both files stay as they were."""
    src, dst = tmp_path / "src.txt", tmp_path / "dst.txt"
    src.write_text("mine", encoding="utf-8")
    dst.write_text("theirs", encoding="utf-8")
    with pytest.raises(FileExistsError):
        safe_replace(src, dst, durable=durable, overwrite=False)
    assert (src.read_text(encoding="utf-8"), dst.read_text(encoding="utf-8")) == ("mine", "theirs")
    dst.unlink()
    safe_replace(src, dst, durable=durable, overwrite=False)
    assert dst.read_text(encoding="utf-8") == "mine" and not src.exists()


@pytest.mark.parametrize("windows,error", [
    (True, FileNotFoundError(errno.ENOENT, "missing source")),
    (True, OSError(errno.EXDEV, "cross-device")),
    (False, PermissionError(errno.EACCES, "denied")),
])
def test_safe_replace_permanent_error_never_sleeps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows: bool, error: OSError
) -> None:
    """Permanent failures retain their exception and never enter the retry budget."""
    import orama.graph.private_store as ps_mod

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: windows)
    sleeps: list[float] = []

    def fail_replace(src: Any, dst: Any) -> None:
        """Represent a permanent operating-system replacement failure."""
        raise error

    monkeypatch.setattr(os, "replace", fail_replace)
    with pytest.raises(OSError) as caught:
        safe_replace(tmp_path / "source", tmp_path / "destination", _sleep=sleeps.append)
    assert caught.value is error
    assert sleeps == []


@pytest.mark.parametrize("acquired", [False, True])
def test_nonce_lock_failure_always_closes_handle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, acquired: bool
) -> None:
    """Acquisition failures never unlock; unlock failures still close the handle."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "grant_cleanup_test", Path(__file__).resolve().parents[2] / "scripts/reporting/grant_lib.py"
    )
    assert spec and spec.loader
    grant = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(grant)
    monkeypatch.setattr(grant, "NONCE_STATE_PATH", tmp_path / "nonce.json")
    handles: list[Any] = []
    unlocks: list[Any] = []

    def acquire(handle: Any) -> None:
        """Retain the actual file handle and optionally refuse acquisition."""
        handles.append(handle)
        if not acquired:
            raise OSError("acquisition refused")

    def unlock(handle: Any) -> None:
        """Exercise cleanup failure after a successfully acquired lock."""
        unlocks.append(handle)
        raise OSError("unlock refused")

    monkeypatch.setattr(grant, "lock_file_exclusive", acquire)
    monkeypatch.setattr(grant, "unlock_file", unlock)
    with pytest.raises(OSError, match="unlock refused" if acquired else "acquisition refused"):
        with grant._locked_nonce_state():
            pass
    assert handles[0].closed
    assert len(unlocks) == int(acquired)


def test_safe_replace_retries_on_oserror_contention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify safe replace retries on oserror contention."""
    import orama.graph.private_store as ps_mod

    src = tmp_path / "src_os.txt"
    dst = tmp_path / "dst_os.txt"
    src.write_text("updated", encoding="utf-8")
    dst.write_text("old", encoding="utf-8")

    real_replace = os.replace
    attempts = 0
    slept: list[float] = []

    def mock_replace(s: Any, d: Any) -> None:
        """Inject bounded contention before applying the real replacement."""
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            err = OSError("Sharing violation")
            err.winerror = 32
            raise err
        real_replace(s, d)

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(os, "replace", mock_replace)

    safe_replace(
        src,
        dst,
        max_retries=4,
        initial_delay=0.001,
        backoff_factor=2.0,
        _sleep=slept.append,
    )

    assert attempts == 3
    assert len(slept) == 2
    assert dst.read_text(encoding="utf-8") == "updated"


def test_safe_replace_retries_on_windows_contention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify safe replace retries on windows contention."""
    import orama.graph.private_store as ps_mod

    src = tmp_path / "src.txt"
    dst = tmp_path / "dst.txt"
    src.write_text("updated", encoding="utf-8")
    dst.write_text("old", encoding="utf-8")

    real_replace = os.replace
    attempts = 0
    slept: list[float] = []

    def mock_replace(s: Any, d: Any) -> None:
        """Inject bounded contention before applying the real replacement."""
        nonlocal attempts
        attempts += 1
        if attempts < 4:
            err = PermissionError("The process cannot access the file because it is being used by another process.")
            err.winerror = 32
            raise err
        real_replace(s, d)

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(os, "replace", mock_replace)

    safe_replace(
        src,
        dst,
        max_retries=5,
        initial_delay=0.001,
        backoff_factor=2.0,
        _sleep=slept.append,
    )

    assert attempts == 4
    assert len(slept) == 3
    assert slept[0] == 0.001
    assert slept[1] == 0.002
    assert slept[2] == 0.004
    assert dst.read_text(encoding="utf-8") == "updated"


def test_safe_replace_fails_after_exceeding_max_retries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify safe replace fails after exceeding max retries."""
    import orama.graph.private_store as ps_mod

    src = tmp_path / "src.txt"
    dst = tmp_path / "dst.txt"
    src.write_text("updated", encoding="utf-8")
    dst.write_text("old", encoding="utf-8")

    attempts = 0
    slept: list[float] = []

    def mock_replace(s: Any, d: Any) -> None:
        """Inject bounded contention before applying the real replacement."""
        nonlocal attempts
        attempts += 1
        err = PermissionError("Access denied.")
        err.winerror = 5
        raise err

    monkeypatch.setattr(ps_mod, "_is_windows", lambda: True)
    monkeypatch.setattr(os, "replace", mock_replace)

    with pytest.raises(PermissionError, match="Access denied"):
        safe_replace(
            src,
            dst,
            max_retries=5,
            initial_delay=0.002,
            backoff_factor=2.0,
            _sleep=slept.append,
        )

    assert attempts == 6
    assert len(slept) == 5
    assert sum(slept) == pytest.approx(0.062, abs=1e-4)


def test_grant_lib_cross_platform_locking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify grant lib cross platform locking."""
    root = Path(__file__).resolve().parents[2]
    import sys
    sys.path.insert(0, str(root / "scripts" / "reporting"))
    import grant_lib

    lock_file = tmp_path / "test.lock"
    lock_file.touch()

    with open(lock_file, "r+", encoding="utf-8") as handle:
        grant_lib.lock_file_exclusive(handle)
        grant_lib.unlock_file(handle)

    locked_calls: list[tuple[int, int, int]] = []

    class FakeMsvcrt:
        """Perform FakeMsvcrt."""
        LK_LOCK = 1
        LK_UNLCK = 2

        def locking(self, fileno: int, mode: int, nbytes: int) -> None:
            """Perform locking."""
            locked_calls.append((fileno, mode, nbytes))

    fake_msvcrt = FakeMsvcrt()
    monkeypatch.setattr(os, "name", "nt")
    monkeypatch.setattr(grant_lib, "os", os)
    monkeypatch.setattr(grant_lib, "msvcrt", fake_msvcrt)

    with open(lock_file, "r+", encoding="utf-8") as handle:
        grant_lib.lock_file_exclusive(handle)
        grant_lib.unlock_file(handle)

    assert len(locked_calls) == 2
    assert locked_calls[0][1] == FakeMsvcrt.LK_LOCK
    assert locked_calls[0][2] == 1
    assert locked_calls[1][1] == FakeMsvcrt.LK_UNLCK
    assert locked_calls[1][2] == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX callers flush the directory instead")
def test_durable_safe_replace_is_a_plain_replace_on_posix(tmp_path: Path) -> None:
    """The durable option changes only the Windows call."""
    src, dst = tmp_path / "src", tmp_path / "dst"
    src.write_text("new", encoding="utf-8")
    safe_replace(src, dst, durable=True)
    assert dst.read_text(encoding="utf-8") == "new" and not src.exists()
