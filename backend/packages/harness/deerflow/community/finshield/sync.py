"""Mirror completed FinShield outputs through the native worker transport."""

import base64
import time

from deerflow.community.output_sync import OutputSynchronizer
from deerflow.config.paths import get_paths
from deerflow.sandbox.download import DEFAULT_DOWNLOAD_LIMIT


def sync_outputs_to_host(sandbox, *, thread_id: str, user_id: str) -> None:
    sync = OutputSynchronizer()
    root = get_paths().sandbox_outputs_dir(thread_id, user_id=user_id)
    deadline = time.monotonic() + sync._SYNC_DEADLINE_SECONDS
    paths = sandbox._invoke("list_outputs", deadline=deadline, max_bytes=sync._MAX_SYNC_LISTING_BYTES)["result"]

    def download(path: str, *, max_bytes: int, deadline: float) -> bytes:
        response = sandbox._invoke("download_output", deadline=deadline, path=path, max_bytes=max_bytes, revision=sandbox._read_revision(path))
        data = base64.b64decode(response["result"], validate=True)
        if len(data) > max_bytes:
            raise ValueError("FinShield output exceeds transfer limit")
        return data

    sync._publish_outputs(root, paths, download=download, provider="FinShield", max_file_bytes=DEFAULT_DOWNLOAD_LIMIT, deadline=deadline)
