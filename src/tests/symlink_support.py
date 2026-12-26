"""Create test symlinks, skipping only where Windows refuses this account the privilege."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

_ERROR_PRIVILEGE_NOT_HELD = 1314


def symlink_or_skip(link: Path, target: Path) -> None:
    """Create ``link`` to ``target``; any failure other than the missing privilege is raised."""
    try:
        link.symlink_to(target)
    except OSError as error:
        if os.name == "nt" and error.winerror == _ERROR_PRIVILEGE_NOT_HELD:
            pytest.skip("this Windows account may not create symlinks (WinError 1314)")
        raise
