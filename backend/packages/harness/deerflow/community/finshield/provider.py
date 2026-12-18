"""Bridge DeerFlow's provider contract to the existing native run owners.

Every tool operation, including file access, runs under native confinement. This module
does not install FinShield, prepare permissions, or change Effective YAML.
"""

import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

from deerflow.config import get_app_config
from deerflow.sandbox.env_policy import build_sandbox_env
from deerflow.sandbox.identity import derive_sandbox_scope_token
from deerflow.sandbox.sandbox import CommandOutput, Sandbox, _validate_extra_env
from deerflow.sandbox.sandbox_provider import SandboxProvider
from deerflow.sandbox.search import GrepMatch

_LINUX_WORKER = Path(__file__).with_name("linux_worker.py").read_text(encoding="utf-8")
_MACOS_WORKER = Path(__file__).with_name("macos_worker.py").read_text(encoding="utf-8")
_WORKER = Path(__file__).with_name("windows_worker.py").read_text(encoding="utf-8")
_IDENTITY_PREFIX = re.compile(
    r"^(?:export (?P<name>DEERFLOW_(?:CHANNEL_)?USER_ID)="
    r"(?P<value>(?:[^;'\"\s]+|'[^']*'|\"[^\"]*\")+)"
    r"|unset (?P<unset>DEERFLOW_(?:CHANNEL_)?USER_ID));\s*"
)


class FinShieldSandbox(Sandbox):
    artifact_root = "/mnt/user-data"
    persistent_shell_sessions = False
    marks_read_failures = True

    def __init__(self, id, root, *, executable, effective, python, shell, environment=None):
        super().__init__(id)
        self.root = Path(root)
        self.executable = str(Path(executable))
        self.effective = str(Path(effective))
        self.python = str(Path(python))
        self.shell = str(Path(shell))
        self._environment = dict(environment or {})
        self.last_attestation = None
        self._platform = sys.platform
        if self._platform not in {"win32", "darwin", "linux"}:
            raise RuntimeError("FinShield provider supports native Windows, macOS and Linux only")

    def _invoke(self, action, **arguments):
        request = {"action": action, "root": str(self.root), "shell": self.shell, **arguments}
        if self._platform == "linux":
            request["parent_mount_namespace"] = os.readlink("/proc/self/ns/mnt")
        payload = json.dumps(request, ensure_ascii=False).encode("utf-8")
        request_path = None
        try:
            if self._platform != "win32":
                # POSIX capture stdio closes stdin. Authenticate a short-lived
                # request file instead; content and secrets never enter argv.
                with tempfile.NamedTemporaryFile(dir=self.root, prefix=".finshield-", delete=False) as stream:
                    request_path = Path(stream.name)
                    stream.write(payload)
                argv = [self.executable, "--json", "--policy", self.effective, "run", "--", self.python, "-I", "-c", _MACOS_WORKER if self._platform == "darwin" else _LINUX_WORKER, str(request_path), hashlib.sha256(payload).hexdigest()]
            else:
                argv = [self.executable, "--json", "--work-dir", str(self.root), "run", "--yaml-path", self.effective, "--", self.python, "-I", "-c", _WORKER]
            completed = subprocess.run(
                argv,
                input=payload if self._platform == "win32" else None,
                capture_output=True,
                cwd=self.root,
                env=build_sandbox_env({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}),
            )
        finally:
            if request_path is not None:
                request_path.unlink(missing_ok=True)
        try:
            envelope = json.loads(completed.stdout)
        except (ValueError, UnicodeError) as error:
            raise RuntimeError(completed.stderr.decode("utf-8", errors="replace") or "FinShield returned no execution envelope") from error
        inner = envelope.get("envelope", {}).get("inner", {})
        attestation = inner.get("attestation", {})
        if self._platform == "darwin":
            valid = (
                attestation.get("backend") == "macos_seatbelt_sandbox_exec"
                and attestation.get("seatbelt_mode") == "enforce"
                and attestation.get("sandbox_status") == "sandbox_exec_launched"
                and envelope.get("envelope", {}).get("fallback_used") is False
                and envelope.get("envelope", {}).get("resolved_host_profile") == "mac-seatbelt"
                and attestation.get("degraded_execution", False) is False
                and re.fullmatch(r"sha256:[0-9a-f]{64}", attestation.get("seatbelt_profile_digest", ""))
            )
            if not valid:
                raise RuntimeError("FinShield did not attest enforced macOS Seatbelt")
        elif self._platform == "linux":
            valid = (
                attestation.get("backend") == "linux_bubblewrap"
                and attestation.get("boundary_class") == "namespace_kernel"
                and attestation.get("seccomp_mode") == "enforce"
                and attestation.get("userns_mode") in {"on", "map"}
                and attestation.get("degraded_execution") is False
                and envelope.get("envelope", {}).get("fallback_used") is False
                and envelope.get("envelope", {}).get("resolved_host_profile") == "linux-desktop-isolated"
            )
            if not valid:
                raise RuntimeError("FinShield did not attest undegraded Linux bubblewrap")
        elif attestation.get("backend") != "windows_appcontainer" or attestation.get("degraded_execution") is not False:
            raise RuntimeError("FinShield did not attest an undegraded Windows AppContainer")
        self.last_attestation = attestation
        if inner.get("exit_code") != 0:
            raise RuntimeError(inner.get("stderr") or "FinShield worker failed")
        result = json.loads(inner["stdout"])
        if self._platform == "darwin" and result.get("seatbelt") is not True:
            raise RuntimeError("Worker is not confined by Seatbelt")
        if self._platform == "linux" and result.get("linux") is not True:
            raise RuntimeError("Worker is not confined by Linux bubblewrap")
        if self._platform == "win32" and result.get("appcontainer") is not True:
            raise RuntimeError("Worker token is not an AppContainer")
        if "error" in result:
            error_type = {"FileNotFoundError": FileNotFoundError, "PermissionError": PermissionError, "ValueError": ValueError}.get(result.get("error_type"), OSError)
            raise error_type(result.get("errno") or 0, result["error"])
        return result

    def execute_command(self, command, env=None, timeout=None):
        _validate_extra_env(env)
        env = {**self._environment, **(env or {})}
        unset_env = []
        # DeerFlow's builtin bash tool prefixes these informational identities
        # with POSIX export/unset. Translate only that exact prefix, never the
        # model's general shell syntax. Native commands remain native commands.
        while match := _IDENTITY_PREFIX.match(command):
            if match["unset"]:
                env.pop(match["unset"], None)
                unset_env.append(match["unset"])
            else:
                env[match["name"]] = shlex.split(match["value"])[0]
            command = command[match.end() :]
        workspace_prefix = "cd /mnt/user-data/workspace; "
        if command.startswith(workspace_prefix):
            command = command[len(workspace_prefix) :]
        result = self._invoke("execute_command", command=command, env=env, timeout=timeout, unset_env=unset_env)
        return CommandOutput(result["result"], result["exit_code"])

    def read_file(self, path, start_line=None, end_line=None):
        return self._invoke("read_file", path=path, start_line=start_line, end_line=end_line)["result"]

    def write_file(self, path, content, append=False):
        self._invoke("write_file", path=path, content=content, append=append)

    def update_file(self, path, content):
        self._invoke("update_file", path=path, content=base64.b64encode(content).decode("ascii"))

    def download_file(self, path, *, max_bytes=None):
        result = self._invoke("download_file", path=path, max_bytes=max_bytes)
        # The worker enforces the limit during reading, before encoding.
        return base64.b64decode(result["result"])

    def list_dir(self, path, max_depth=2):
        return self._invoke("list_dir", path=path, max_depth=max_depth)["result"]

    def glob(self, path, pattern, *, include_dirs=False, max_results=200):
        result = self._invoke("glob", path=path, pattern=pattern, include_dirs=include_dirs, max_results=max_results)["result"]
        return result[0], result[1]

    def grep(self, path, pattern, *, glob=None, literal=False, case_sensitive=False, max_results=100):
        result = self._invoke("grep", path=path, pattern=pattern, glob=glob, literal=literal, case_sensitive=case_sensitive, max_results=max_results)["result"]
        return [GrepMatch(**match) for match in result[0]], result[1]


class FinShieldSandboxProvider(SandboxProvider):
    """Single-process prototype, using the user's existing prepared policy.

    Native shell semantics are explicit in `shell`; no Bash emulation or
    automatic switch to WSL is performed. Skills and artifact mirroring remain
    outside this first provider-level validation.
    """

    needs_upload_permission_adjustment = False

    def __init__(self, *, executable=None, effective=None, python=None, shell=None, workspace_root=None, environment=None):
        values = dict(executable=executable, effective=effective, python=python, shell=shell, workspace_root=workspace_root)
        if any(value is None for value in values.values()):
            settings = get_app_config().sandbox
            values = {key: value if value is not None else getattr(settings, key, None) for key, value in values.items()}
            if environment is None:
                environment = settings.environment
        if any(value is None for value in values.values()):
            raise ValueError("FinShield needs executable, effective, python, shell and workspace_root")
        self._root = Path(values.pop("workspace_root")).absolute()
        _validate_extra_env(environment)
        self._settings = {**values, "environment": dict(environment or {})}
        self._sandboxes = {}
        self._owners = {}

    def acquire(self, thread_id=None, *, user_id=None):
        if not thread_id or not user_id:
            raise ValueError("FinShield needs an explicit user_id and thread_id")
        owner = (user_id, thread_id)
        id = derive_sandbox_scope_token(user_id=user_id, thread_id=thread_id)
        if id not in self._sandboxes:
            root = self._root / id
            root.mkdir(parents=True, exist_ok=True)
            sandbox = FinShieldSandbox(id, root, **self._settings)
            sandbox._invoke("bootstrap")
            self._sandboxes[id] = sandbox
            self._owners[id] = owner
        return id

    def get(self, sandbox_id):
        return self._sandboxes.get(sandbox_id)

    def get_scoped(self, sandbox_id, *, thread_id, user_id):
        if self._owners.get(sandbox_id) == (user_id, thread_id):
            return self.get(sandbox_id)
        return None

    def release(self, sandbox_id):
        # Every call's native execution is already finished. Keep workspace continuity.
        pass

    def shutdown(self):
        self._sandboxes.clear()
        self._owners.clear()
