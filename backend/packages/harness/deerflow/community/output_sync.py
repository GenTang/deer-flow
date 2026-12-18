"""Bounded publication of remote sandbox outputs to the Gateway."""

import logging
import os
import stat
import tempfile
import time
import unicodedata
from collections.abc import Callable
from pathlib import Path, PurePosixPath

from deerflow.utils.host_paths import windows_incompatible_segment

logger = logging.getLogger(__name__)


class OutputSynchronizer:
    """Apply the same path checks and transfer limits for each provider."""

    _MAX_SYNC_FILES = 2000
    _MAX_SYNC_TOTAL_BYTES = 512 * 1024 * 1024
    _MAX_SYNC_LISTING_BYTES = 512 * 1024
    _SYNC_DEADLINE_SECONDS = 120.0

    @staticmethod
    def _output_parts(remote_path: str) -> tuple[str, ...]:
        prefix = "/mnt/user-data/outputs/"
        if not remote_path.startswith(prefix) or "\\" in remote_path:
            raise ValueError("Output path is outside the outputs directory")
        parts = remote_path[len(prefix) :].split("/")
        if any(part in {"", ".", ".."} or ":" in part or windows_incompatible_segment(part) for part in parts):
            raise ValueError("Unsafe output path")
        return tuple(parts)

    @staticmethod
    def _output_name_key(name: str) -> str:
        return unicodedata.normalize("NFC", name.casefold())

    @classmethod
    def _ambiguous_output_paths(cls, remote_paths: list[str | None]) -> set[str]:
        # Component IDs keep this preflight linear in the bounded listing size,
        # even for deeply nested names. A directory alias rejects all children.
        components: dict[tuple[int, str], tuple[str, int]] = {}
        ambiguous: set[int] = set()
        path_nodes: dict[str, list[int]] = {}
        for remote_path in remote_paths:
            if remote_path is None:
                continue
            try:
                parts = cls._output_parts(remote_path)
            except ValueError:
                continue
            parent = 0
            nodes = path_nodes.setdefault(remote_path, [])
            for part in parts:
                key = (parent, cls._output_name_key(part))
                spelling, node = components.setdefault(key, (part, len(components) + 1))
                if spelling != part:
                    ambiguous.add(node)
                nodes.append(node)
                parent = node
        return {path for path, nodes in path_nodes.items() if ambiguous.intersection(nodes)}

    @classmethod
    def _output_destination(cls, root: Path, remote_path: str) -> Path:
        parts = cls._output_parts(remote_path)
        target = root.joinpath(*PurePosixPath(*parts).parts)
        # Reject links/junctions in existing parents, including the owner/thread
        # bucket. Resolving the root first would trust an escaped linked root.
        for component in reversed((target, *target.parents)):
            if component.is_symlink() or component.is_junction():
                raise ValueError("Symlinked output destination")
        parent = root
        for part in parts:
            if parent.is_dir():
                key = cls._output_name_key(part)
                with os.scandir(parent) as entries:
                    if any(entry.name != part and cls._output_name_key(entry.name) == key for entry in entries):
                        raise ValueError("Output destination aliases an existing path")
            parent = parent / part
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and not stat.S_ISREG(target.stat().st_mode):
            raise ValueError("Output destination is not a regular file")
        return target

    def _publish_outputs(
        self,
        root: Path,
        remote_paths: list[str | None],
        *,
        download: Callable[..., bytes],
        provider: str,
        max_file_bytes: int,
        deadline: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # Include records beyond the transfer cap: publishing the first of two
        # aliases would otherwise expose its bytes through both artifact URLs.
        ambiguous_paths = self._ambiguous_output_paths(remote_paths)
        total = 0
        for index, remote_path in enumerate(remote_paths):
            if index >= self._MAX_SYNC_FILES or total >= self._MAX_SYNC_TOTAL_BYTES or clock() >= deadline:
                logger.warning("%s output synchronization stopped at its file, byte or time limit", provider)
                break
            if remote_path is None:
                continue
            if remote_path in ambiguous_paths:
                logger.warning("Skipping ambiguous %s output %r", provider, remote_path)
                continue
            staged: Path | None = None
            transferring = False
            try:
                target = self._output_destination(root, remote_path)
                transferring = True
                data = download(remote_path, max_bytes=min(max_file_bytes, self._MAX_SYNC_TOTAL_BYTES - total), deadline=deadline)
                transferring = False
                total += len(data)
                with tempfile.NamedTemporaryFile(prefix=f".{provider.lower()}-sync-", dir=target.parent, delete=False) as output:
                    staged = Path(output.name)
                    output.write(data)
                # Recheck confinement after the network operation before
                # publishing, preserving any previous complete version on error.
                self._output_destination(root, remote_path)
                staged.replace(target)
            except (OSError, ValueError):
                logger.warning("Could not synchronize %s output %r", provider, remote_path, exc_info=True)
                # A failed stream may already have consumed bytes that the
                # caller cannot account for. Stop rather than reset its budget.
                if transferring:
                    break
            finally:
                if staged is not None:
                    staged.unlink(missing_ok=True)
