"""Run bash scripts and shell-script fakes from tests on POSIX and on native Windows."""
from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest


def find_bash() -> str | None:
    """Return the bash to test with: ``bash`` on POSIX, Git for Windows' bash on Windows.

    A bare ``bash`` on Windows can be the System32 or WindowsApps WSL launcher, so only
    one found inside a Git installation is accepted.
    """
    if os.name != "nt":
        return "bash"
    git = shutil.which("git")
    roots = list(Path(git).parents[:3]) if git else []
    roots += [Path(os.environ[key]) / "Git" for key in ("ProgramW6432", "ProgramFiles") if key in os.environ]
    for root in roots:
        if (root / "bin" / "bash.exe").is_file() and (root / "usr" / "bin" / "bash.exe").is_file():
            return str(root / "bin" / "bash.exe")
    return None


BASH = find_bash()
needs_bash = pytest.mark.skipif(BASH is None, reason="no Git for Windows bash found (WSL launchers are not used)")


def launchable(fake: Path) -> Path:
    """Return what the product can execute for a shell-script fake ``gh``.

    Windows cannot start a shebang script, so a ``.cmd`` shim hands it to Git's bash.
    ``cmd.exe`` cuts an argument at a newline; keep multi-line text in files.
    """
    if os.name != "nt":
        return fake
    shim = fake.with_suffix(".cmd")
    shim.write_text(f'@"{BASH}" "{fake.as_posix()}" %*\n', encoding="oem")
    return shim
