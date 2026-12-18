"""Delete retained FinShield data while the provider holds the scope serializer."""

from __future__ import annotations

import os
import shutil
import stat
from pathlib import Path
from typing import TYPE_CHECKING

from deerflow.config.paths import get_paths
from deerflow.utils.host_paths import windows_incompatible_segment

if TYPE_CHECKING:
    from .provider import FinShieldSandbox


def validate_root(root: Path) -> bool:
    """A missing scope needs no cleanup. Never descend into a redirected directory."""
    try:
        info = root.lstat()
    except FileNotFoundError:
        return False
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError("Expected a real FinShield workspace directory")
    return True


def _validate_filename(filename: str) -> None:
    if not filename or filename in (".", "..") or any(c in filename for c in "/\\:\0"):
        raise ValueError("Invalid upload filename")
    if os.name == "nt" and windows_incompatible_segment(filename):
        raise ValueError("Invalid Windows upload filename")


def cleanup_workspace(root: Path, action: str, filename: str | None = None) -> None:
    """Run inside the native worker. Leave its working directory for the launcher."""
    if not validate_root(root):
        return
    if action == "delete_upload" and filename is not None:
        _validate_filename(filename)
        uploads = root / "uploads"
        if validate_root(uploads):
            (uploads / filename).unlink(missing_ok=True)
    elif action == "delete_storage":
        for child in root.iterdir():
            if child.is_junction():
                child.rmdir()
            elif child.is_symlink() or not child.is_dir():
                child.unlink()
            else:
                shutil.rmtree(child)
    else:
        raise ValueError("Invalid FinShield cleanup request")


def delete_storage(sandbox: FinShieldSandbox) -> None:
    if validate_root(sandbox.root):
        sandbox._invoke("delete_storage")
        # FinShield runs with cwd=root. Windows requires that process to exit first.
        sandbox.root.rmdir()


def _deletions(thread_id: str, user_id: str) -> Path:
    return get_paths().thread_dir(thread_id, user_id=user_id) / "finshield-upload-deletions"


def delete_upload(sandbox: FinShieldSandbox, filename: str, *, thread_id: str, user_id: str) -> None:
    _validate_filename(filename)
    if not validate_root(sandbox.root):
        return
    # The Gateway already removed its copy. Retain a retry record outside the
    # workspace until the worker confirms removal, including across restarts.
    marker = _deletions(thread_id, user_id) / filename
    if not validate_root(marker.parent):
        marker.parent.mkdir(parents=True, exist_ok=True)
    try:
        marker.touch(exist_ok=False)
    except FileExistsError:
        if not stat.S_ISREG(marker.lstat().st_mode):
            raise PermissionError("Invalid FinShield upload deletion record") from None
    sandbox._invoke("delete_upload", filename=filename)
    marker.unlink(missing_ok=True)


def retry_upload_deletions(sandbox: FinShieldSandbox, *, thread_id: str, user_id: str) -> None:
    deletions = _deletions(thread_id, user_id)
    if not validate_root(deletions):
        return
    uploads = get_paths().sandbox_uploads_dir(thread_id, user_id=user_id)
    for marker in deletions.iterdir():
        # A new upload may already have claimed the deleted name.
        if not (uploads / marker.name).exists():
            sandbox._invoke("delete_upload", filename=marker.name)
        marker.unlink(missing_ok=True)
