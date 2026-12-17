"""Runs only inside FinShield; reuse DeerFlow's file and native-shell owners."""

import base64
import ctypes
import dataclasses
import json
import os
import sys
from ctypes import wintypes
from pathlib import Path, PurePosixPath


def appcontainer_token():
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        value, length = wintypes.DWORD(), wintypes.DWORD()
        if not advapi.GetTokenInformation(token, 29, ctypes.byref(value), ctypes.sizeof(value), ctypes.byref(length)):
            raise ctypes.WinError(ctypes.get_last_error())
        return bool(value.value)
    finally:
        kernel.CloseHandle(token)


def dispatch(request):
    from deerflow.sandbox.local.local_sandbox import LocalSandbox, PathMapping

    root = Path(request["root"])
    action = request["action"]
    if action == "bootstrap":
        for directory in ("workspace", "uploads", "outputs"):
            (root / directory).mkdir(exist_ok=True)
        return None, None

    class WindowsPayload(LocalSandbox):
        @staticmethod
        def _get_shell():
            return request["shell"]

    sandbox = WindowsPayload("finshield-worker", [PathMapping("/mnt/user-data", str(root))])
    arguments = {key: value for key, value in request.items() if key not in ("action", "root", "shell")}
    if "path" in arguments:
        path = arguments["path"]
        virtual = PurePosixPath(path)
        if not virtual.is_relative_to("/mnt/user-data") or ".." in virtual.parts or "\\" in path or ":" in path or "\0" in path:
            raise PermissionError("File tools require a path under /mnt/user-data")
        target = root.joinpath(*virtual.relative_to("/mnt/user-data").parts)
        if not target.resolve().is_relative_to(root.resolve()):
            raise PermissionError("File path leaves the thread workspace")
    if action == "execute_command":
        for name in arguments.pop("unset_env", []):
            if name not in {"DEERFLOW_USER_ID", "DEERFLOW_CHANNEL_USER_ID"}:
                raise ValueError("Unsupported identity environment variable")
            os.environ.pop(name, None)
        arguments["cwd"] = str(root / "workspace")
    elif action == "update_file":
        arguments["content"] = base64.b64decode(arguments["content"], validate=True)
    allowed = {"execute_command", "read_file", "write_file", "update_file", "download_file", "list_dir", "glob", "grep"}
    if action not in allowed:
        raise ValueError("Unsupported FinShield worker operation")
    result = getattr(sandbox, action)(**arguments)
    exit_code = getattr(result, "exit_code", None)
    if action == "download_file":
        result = base64.b64encode(result).decode("ascii")
    elif action == "grep":
        result = [[dataclasses.asdict(match) for match in result[0]], result[1]]
    return result, exit_code


def main():
    protected = appcontainer_token()
    if not protected:
        raise RuntimeError("FinShield worker requires an AppContainer token")
    try:
        result, exit_code = dispatch(json.loads(sys.stdin.buffer.read()))
        response = dict(appcontainer=True, result=result, exit_code=exit_code)
    except Exception as error:
        response = dict(appcontainer=True, error_type=type(error).__name__, error=str(error), errno=getattr(error, "errno", None))
    print(json.dumps(response, ensure_ascii=True))


if __name__ == "__main__":
    main()
