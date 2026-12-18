"""Contract checks for the native provider; no installed changes."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from deerflow.community.finshield import windows_worker as worker
from deerflow.community.finshield.provider import FinShieldSandbox, FinShieldSandboxProvider


class ProviderTests(unittest.TestCase):
    def setUp(self):
        platform = patch("deerflow.community.finshield.provider.sys.platform", "win32")
        platform.start()
        self.addCleanup(platform.stop)

    def settings(self, root):
        return dict(executable="finsafe.exe", effective="effective.yaml", python=sys.executable, shell="cmd.exe", workspace_root=root)

    def test_framework_can_load_provider(self):
        from deerflow.reflection import resolve_class
        from deerflow.sandbox.sandbox_provider import SandboxProvider

        self.assertIs(resolve_class("deerflow.community.finshield:FinShieldSandboxProvider", SandboxProvider), FinShieldSandboxProvider)

    def test_scope_identity_uses_shared_deerflow_contract(self):
        from deerflow.sandbox.identity import derive_sandbox_scope_token

        with tempfile.TemporaryDirectory() as root:
            provider = FinShieldSandboxProvider(**self.settings(root))
            with patch.object(FinShieldSandbox, "_invoke", return_value=None):
                self.assertEqual(
                    provider.acquire("thread", user_id="alice"),
                    derive_sandbox_scope_token(user_id="alice", thread_id="thread"),
                )

    def test_thread_reuse_preserves_user_ownership(self):
        with tempfile.TemporaryDirectory() as root:
            provider = FinShieldSandboxProvider(**self.settings(root))
            with patch.object(FinShieldSandbox, "_invoke", return_value=None):
                first = provider.acquire("thread", user_id="alice")
                provider.release(first)
                self.assertEqual(first, provider.acquire("thread", user_id="alice"))
                self.assertIsNone(provider.get_scoped(first, thread_id="thread", user_id="bob"))
                self.assertNotEqual(first, provider.acquire("thread", user_id="bob"))

    def test_configured_environment_is_overlaid_by_request_environment(self):
        with tempfile.TemporaryDirectory() as root:
            settings = SimpleNamespace(**self.settings(root), environment={"BASE": "configured", "CONFIG_TOKEN": "owned-fixture"})
            with patch("deerflow.community.finshield.provider.get_app_config", return_value=SimpleNamespace(sandbox=settings)):
                provider = FinShieldSandboxProvider()
            with patch.object(FinShieldSandbox, "_invoke", return_value={"result": "ok", "exit_code": 0}) as invoke:
                sandbox = provider.get(provider.acquire("thread", user_id="alice"))
                sandbox.execute_command("echo ok", env={"BASE": "request"})
                self.assertEqual(invoke.call_args.kwargs["env"], {"BASE": "request", "CONFIG_TOKEN": "owned-fixture"})

    def test_unconfined_result_is_rejected(self):
        sandbox = FinShieldSandbox("test", Path("workspace"), **{k: v for k, v in self.settings("workspace").items() if k != "workspace_root"})
        unprotected = {"envelope": {"inner": {"exit_code": 0, "stdout": "{}", "attestation": {"backend": "host"}}}}
        with patch("deerflow.community.finshield.provider.subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(unprotected).encode(), b"")):
            with self.assertRaisesRegex(RuntimeError, "AppContainer"):
                sandbox.read_file("/mnt/user-data/workspace/input.txt")

    def test_request_secrets_use_stdin(self):
        sandbox = FinShieldSandbox("test", Path("workspace"), **{k: v for k, v in self.settings("workspace").items() if k != "workspace_root"})
        result = {"envelope": {"inner": {"exit_code": 0, "stdout": json.dumps({"appcontainer": True, "result": "ok", "exit_code": 0}), "attestation": {"backend": "windows_appcontainer", "degraded_execution": False}}}}
        with patch("deerflow.community.finshield.provider.subprocess.run", return_value=subprocess.CompletedProcess([], 0, json.dumps(result).encode(), b"")) as run:
            self.assertEqual(sandbox.execute_command("echo ok", env={"DEMO_TOKEN": "owned-secret"}), "ok")
            self.assertNotIn("owned-secret", " ".join(run.call_args.args[0]))
            self.assertIn(b"owned-secret", run.call_args.kwargs["input"])

    def test_download_limit_is_forwarded(self):
        sandbox = FinShieldSandbox("test", Path("workspace"), **{k: v for k, v in self.settings("workspace").items() if k != "workspace_root"})
        with patch.object(sandbox, "_invoke", return_value={"result": "YWJj"}) as invoke:
            self.assertEqual(sandbox.download_file("/mnt/user-data/outputs/a.bin", max_bytes=3), b"abc")
            self.assertEqual(invoke.call_args.kwargs["max_bytes"], 3)

    def test_framework_identity_prefix_becomes_environment(self):
        sandbox = FinShieldSandbox("test", Path("workspace"), **{k: v for k, v in self.settings("workspace").items() if k != "workspace_root"})
        with patch.object(sandbox, "_invoke", return_value={"result": "ok", "exit_code": 0}) as invoke:
            sandbox.execute_command("export DEERFLOW_USER_ID='alice; one'; unset DEERFLOW_CHANNEL_USER_ID; cd /mnt/user-data/workspace; echo ok")
            self.assertEqual(invoke.call_args.kwargs["command"], "echo ok")
            self.assertEqual(invoke.call_args.kwargs["env"], {"DEERFLOW_USER_ID": "alice; one"})
            self.assertEqual(invoke.call_args.kwargs["unset_env"], ["DEERFLOW_CHANNEL_USER_ID"])

    def test_unsupported_host_is_explicitly_rejected(self):
        with patch("deerflow.community.finshield.provider.sys.platform", "freebsd"):
            with self.assertRaisesRegex(RuntimeError, "Windows, macOS and Linux"):
                FinShieldSandbox("test", "workspace", **{k: v for k, v in self.settings("workspace").items() if k != "workspace_root"})

    def test_macos_transport_and_attestation(self):
        with tempfile.TemporaryDirectory() as root, patch("deerflow.community.finshield.provider.sys.platform", "darwin"):
            sandbox = FinShieldSandbox("test", root, **{k: v for k, v in self.settings(root).items() if k != "workspace_root"})
            attestation = dict(backend="macos_seatbelt_sandbox_exec", seatbelt_mode="enforce", sandbox_status="sandbox_exec_launched", degraded_execution=False, seatbelt_profile_digest="sha256:" + "a" * 64)

            def run(argv, **kwargs):
                import hashlib

                payload = Path(argv[-2]).read_bytes()
                self.assertEqual(hashlib.sha256(payload).hexdigest(), argv[-1])
                self.assertIn(b"owned-secret", payload)
                self.assertNotIn("owned-secret", " ".join(argv))
                self.assertIn("--policy", argv)
                self.assertNotIn("--yaml-path", argv)
                response = dict(seatbelt=True, result="ok", exit_code=0)
                envelope = {"fallback_used": False, "resolved_host_profile": "mac-seatbelt", "inner": dict(attestation=attestation, exit_code=0, stdout=json.dumps(response))}
                return subprocess.CompletedProcess(argv, 0, json.dumps({"envelope": envelope}).encode(), b"")

            with patch("deerflow.community.finshield.provider.subprocess.run", side_effect=run):
                self.assertEqual(sandbox.execute_command("echo ok", env={"TOKEN": "owned-secret"}), "ok")
                for key, value in (("backend", "host"), ("seatbelt_mode", "diagnostic"), ("degraded_execution", True), ("sandbox_status", None), ("seatbelt_profile_digest", "")):
                    original = attestation[key]
                    attestation[key] = value
                    with self.assertRaisesRegex(RuntimeError, "Seatbelt"):
                        sandbox.execute_command("echo ok", env={"TOKEN": "owned-secret"})
                    attestation[key] = original
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_linux_transport_and_attestation(self):
        with tempfile.TemporaryDirectory() as root, patch("deerflow.community.finshield.provider.sys.platform", "linux"), patch("deerflow.community.finshield.provider.os.readlink", return_value="mnt:[1]"):
            sandbox = FinShieldSandbox("test", root, **{k: v for k, v in self.settings(root).items() if k != "workspace_root"})
            attestation = dict(backend="linux_bubblewrap", boundary_class="namespace_kernel", degraded_execution=False, seccomp_mode="enforce", userns_mode="on")
            envelope = dict(fallback_used=False, resolved_host_profile="linux-desktop-isolated", inner=dict(attestation=attestation, exit_code=0, stdout=json.dumps(dict(linux=True, result="ok", exit_code=0))))

            def run(argv, **kwargs):
                payload = json.loads(Path(argv[-2]).read_bytes())
                self.assertEqual(payload["parent_mount_namespace"], "mnt:[1]")
                return subprocess.CompletedProcess(argv, 0, json.dumps({"envelope": envelope}).encode(), b"")

            with patch("deerflow.community.finshield.provider.subprocess.run", side_effect=run):
                self.assertEqual(sandbox.execute_command("echo ok"), "ok")
                for key, value in (("backend", "host"), ("degraded_execution", True), ("boundary_class", "policy_only"), ("seccomp_mode", "off"), ("userns_mode", "disabled")):
                    original = attestation[key]
                    attestation[key] = value
                    with self.assertRaisesRegex(RuntimeError, "bubblewrap"):
                        sandbox.execute_command("echo ok")
                    attestation[key] = original
            self.assertEqual(list(Path(root).iterdir()), [])

    def test_macos_worker_rejects_unconfined_execution(self):
        from deerflow.community.finshield import macos_worker

        with patch.object(macos_worker, "seatbelt_active", return_value=False):
            with self.assertRaisesRegex(RuntimeError, "Seatbelt"):
                macos_worker.main()

    def test_macos_worker_rejects_modified_request(self):
        from deerflow.community.finshield import macos_worker

        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "request.json"
            path.write_text("{}", encoding="utf-8")
            with patch.object(macos_worker, "seatbelt_active", return_value=True), patch("sys.argv", ["worker", str(path), "0" * 64]):
                with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
                    macos_worker.main()

    def test_worker_reads_utf8_independent_of_windows_codepage(self):
        payload = json.dumps({"content": "集成成功"}, ensure_ascii=False).encode("utf-8")
        stdin = io.TextIOWrapper(io.BytesIO(payload), encoding="cp1252")
        with patch.object(worker, "appcontainer_token", return_value=True), patch.object(worker, "dispatch", return_value=(None, None)) as dispatch, patch("sys.stdin", stdin), patch("sys.stdout", io.StringIO()):
            worker.main()
        self.assertEqual(dispatch.call_args.args[0]["content"], "集成成功")


if __name__ == "__main__":
    unittest.main()
