"""File and command dispatch shared by confined native workers."""

import base64
import dataclasses
import os
import stat
from pathlib import Path, PurePosixPath


def _revision(target: Path) -> str:
    info = target.stat()
    return f"{info.st_dev}:{info.st_ino}:{info.st_size}:{info.st_mtime_ns}:{info.st_ctime_ns}"


def _list_outputs(root: Path, max_bytes: int) -> list[str]:
    """Collect a complete bounded listing before publishing any files."""
    outputs = root / "outputs"
    pending = [outputs]
    paths = []
    while pending:
        directory = pending.pop()
        if directory.is_symlink() or directory.is_junction():
            continue
        with os.scandir(directory) as entries:
            for entry in entries:
                target = Path(entry.path)
                if entry.is_symlink() or target.is_junction():
                    continue
                # Charge directories as well to bound the traversal stack even
                # when a large tree contains no files.
                path = "/mnt/user-data/" + target.relative_to(root).as_posix()
                try:
                    max_bytes -= len(path.encode("utf-8")) + 1
                except UnicodeEncodeError:
                    continue
                if max_bytes < 0:
                    raise ValueError("FinShield output listing exceeded its budget")
                if entry.is_dir(follow_symlinks=False):
                    pending.append(target)
                elif entry.is_file(follow_symlinks=False):
                    paths.append(path)
    return sorted(paths)


def _download_output(sandbox, root: Path, target: Path, path: str, max_bytes: int, translated: bool) -> bytes:
    if not target.is_relative_to(root / "outputs"):
        raise ValueError("Expected an output file")
    current = root
    for part in target.relative_to(root).parts:
        current = current / part
        if current.is_symlink() or current.is_junction():
            raise ValueError("Linked output")
    info = target.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("Expected a regular, unlinked output")
    data = sandbox.download_file(path, max_bytes=max_bytes)
    if translated:
        data = sandbox._reverse_resolve_paths_in_output(data.decode("utf-8")).encode("utf-8")
    return data


def dispatch(request):
    from deerflow.sandbox.local.local_sandbox import LocalSandbox, PathMapping

    root = Path(request["root"])
    action = request["action"]
    if action == "bootstrap":
        for directory in ("workspace", "uploads", "outputs"):
            (root / directory).mkdir(exist_ok=True)
        return None, None

    if action == "list_outputs":
        return _list_outputs(root, request["max_bytes"]), None

    if action in {"delete_upload", "delete_storage"}:
        from .cleanup import cleanup_workspace

        cleanup_workspace(root, action, request["filename"] if action == "delete_upload" else None)
        return None, None

    class NativePayload(LocalSandbox):
        translated_script = False

        def _resolve_paths_in_content(self, content):
            self.translated_script = True
            return super()._resolve_paths_in_content(content)

        @staticmethod
        def _get_shell():
            return request["shell"]

    sandbox = NativePayload("finshield-worker", [PathMapping("/mnt/user-data", str(root))])
    arguments = {key: value for key, value in request.items() if key not in ("action", "root", "shell")}
    if "path" in arguments:
        path = arguments["path"]
        virtual = PurePosixPath(path)
        if not virtual.is_relative_to("/mnt/user-data") or ".." in virtual.parts or "\\" in path or ":" in path or "\0" in path:
            raise PermissionError("File tools require a path under /mnt/user-data")
        target = root.joinpath(*virtual.relative_to("/mnt/user-data").parts)
        if not target.resolve().is_relative_to(root.resolve()):
            raise PermissionError("File path leaves the thread workspace")
    if action in {"read_file", "download_output"}:
        revision = arguments.pop("revision", None)
        try:
            translated = revision is not None and revision == _revision(target)
        except FileNotFoundError:
            translated = False
        if action == "download_output":
            data = _download_output(sandbox, root, target, path, arguments["max_bytes"], translated)
            return base64.b64encode(data).decode("ascii"), None
        if translated:
            sandbox._agent_written_paths.add(sandbox._resolve_path(path))
    elif action == "execute_command":
        for name in arguments.pop("unset_env", []):
            if name not in {"DEERFLOW_USER_ID", "DEERFLOW_CHANNEL_USER_ID"}:
                raise ValueError("Unsupported identity environment variable")
            os.environ.pop(name, None)
        if os.name == "nt":
            arguments["cwd"] = str(root / "workspace")
        else:
            os.chdir(root / "workspace")
    elif action == "update_file":
        arguments["content"] = base64.b64decode(arguments["content"], validate=True)
    allowed = {"execute_command", "read_file", "write_file", "update_file", "download_file", "list_dir", "glob", "grep"}
    if action not in allowed:
        raise ValueError("Unsupported FinShield worker operation")
    result = getattr(sandbox, action)(**arguments)
    exit_code = getattr(result, "exit_code", None)
    if action == "write_file" and sandbox.translated_script:
        result = _revision(target)
    elif action == "download_file":
        result = base64.b64encode(result).decode("ascii")
    elif action == "grep":
        result = [[dataclasses.asdict(match) for match in result[0]], result[1]]
    return result, exit_code
