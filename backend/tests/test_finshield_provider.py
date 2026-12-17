"""Contract checks for the experimental Windows provider; no installed changes."""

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

    def test_worker_reads_utf8_independent_of_windows_codepage(self):
        payload = json.dumps({"content": "集成成功"}, ensure_ascii=False).encode("utf-8")
        stdin = io.TextIOWrapper(io.BytesIO(payload), encoding="cp1252")
        with patch.object(worker, "appcontainer_token", return_value=True), patch.object(worker, "dispatch", return_value=(None, None)) as dispatch, patch("sys.stdin", stdin), patch("sys.stdout", io.StringIO()):
            worker.main()
        self.assertEqual(dispatch.call_args.args[0]["content"], "集成成功")


if __name__ == "__main__":
    unittest.main()
