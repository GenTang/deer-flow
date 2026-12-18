"""Owned native fixture: existing FinShield + actual DeerFlow provider/tools.

No installation, Prepare, UAC, credential access, or user policy changes.
"""

import errno
import hashlib
import json
import os
import re
import shlex
import sys
import threading
import unittest
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from deerflow.sandbox.sandbox_provider import shutdown_sandbox_provider


class ClientProbe(unittest.TestCase):
    def test_client_loads_provider_and_runs_native_task(self):
        settings = {key.lower(): os.environ["FINSHIELD_DEERFLOW_" + key] for key in ("EXECUTABLE", "EFFECTIVE", "PYTHON", "SHELL", "WORKSPACE_ROOT")}
        root = Path(settings["workspace_root"]) / ("client-" + uuid.uuid4().hex)
        root.mkdir(parents=True)
        os.environ["DEER_FLOW_HOME"] = str(root / "deerflow-home")
        settings["workspace_root"] = str(root / "workspaces")
        thread_id = root.name

        # Set the owned runtime home before importing DeerFlow's composition
        # root, which can cache paths and checkpoint storage during import.
        import yaml

        from deerflow.client import DeerFlowClient
        from deerflow.community.finshield import FinShieldSandboxProvider
        from deerflow.sandbox.sandbox_provider import get_sandbox_provider

        policy = Path(settings["effective"])
        before = hashlib.sha256(policy.read_bytes()).hexdigest()
        marker = "DEERFLOW_CLIENT_FINSHIELD_OK"
        requests = []
        script = (
            "from pathlib import Path\n"
            + ("from deerflow.community.finshield.macos_worker import seatbelt_active as confined\n" if sys.platform == "darwin" else "from deerflow.community.finshield.linux_worker import linux_confinement_active as confined\n")
            + "assert confined(), 'requires native confinement'\n"
            f"Path('../outputs/client-proof.txt').write_text('{marker}', encoding='utf-8')\n"
            "print('CHILD_NATIVE_CONFINED_TRUE')\n"
        )
        denied = Path(settings["python"]).parent / ("owned-denied-" + uuid.uuid4().hex)
        self.assertFalse(denied.exists())
        denial_code = f"""from pathlib import Path
try:
    Path({str(denied)!r}).write_text('must fail')
except OSError as exc:
    print('DENIED_ERRNO', exc.errno)
    raise
"""
        calls = [
            ("write_file", {"path": "/mnt/user-data/workspace/client_probe.py", "content": script}),
            ("bash", {"command": shlex.join([str(Path(settings["python"])), "/mnt/user-data/workspace/client_probe.py"])}),
            ("read_file", {"path": "/mnt/user-data/outputs/client-proof.txt"}),
            ("bash", {"command": "echo FINSHIELD_TIMEOUT_PID=$$; sleep 30 & wait"}),
            ("bash", {"command": shlex.join([settings["python"], "-c", denial_code])}),
        ]

        class ModelEndpoint(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append(request)
                completed = [message for message in request["messages"] if message["role"] == "tool"]
                index = len(completed)
                message = {"role": "assistant", "content": None}
                if index < len(calls):
                    name, arguments = calls[index]
                    message["tool_calls"] = [{"id": f"probe-{index}", "type": "function", "function": {"name": name, "arguments": json.dumps(arguments)}}]
                    reason = "tool_calls"
                else:
                    message["content"] = completed[2]["content"]
                    reason = "stop"
                body = json.dumps(
                    {
                        "id": "owned-client-probe",
                        "object": "chat.completion",
                        "created": 0,
                        "model": "finshield-native-probe",
                        "choices": [{"index": 0, "message": message, "finish_reason": reason}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = HTTPServer(("127.0.0.1", 0), ModelEndpoint)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        config = {
            "sandbox": {"use": "deerflow.community.finshield:FinShieldSandboxProvider", "bash_command_timeout": 1, **settings},
            "database": {"backend": "sqlite", "sqlite_dir": str(root / "database")},
            "models": [
                {
                    "name": "finshield-native-probe",
                    "use": "langchain_openai:ChatOpenAI",
                    "model": "finshield-native-probe",
                    "api_key": "owned-local-fixture",
                    "base_url": f"http://127.0.0.1:{server.server_port}/v1",
                    "disable_streaming": True,
                    "max_retries": 0,
                    "timeout": 30,
                    "tiktoken_model_name": "gpt-4o",
                }
            ],
            "tools": [{"name": name, "group": "sandbox", "use": f"deerflow.sandbox.tools:{attribute}"} for name, attribute in (("bash", "bash_tool"), ("write_file", "write_file_tool"), ("read_file", "read_file_tool"))],
            "tool_groups": [{"name": "sandbox"}],
            "skills": {"path": str(root / "skills")},
            "memory": {"enabled": False},
            "title": {"enabled": False},
            "summarization": {"enabled": False},
        }
        config_path = root / "config.yaml"
        config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
        try:
            # Normal public entry: no provider injection, no pre-acquired sandbox,
            # no graph replacement and no directly invoked tool functions.
            client = DeerFlowClient(config_path=str(config_path), thinking_enabled=False)
            events = list(client.stream("Run the fixed native command, file, timeout and denial checks.", thread_id=thread_id, user_id="owned-user"))
            transcript = [{"type": event.type, "data": event.data} for event in events]
            (root / "events.json").write_text(json.dumps(transcript, ensure_ascii=False, default=str), encoding="utf-8")
            print("DeerFlow client transcript:", root / "events.json")
            tool_results = [event.data for event in events if event.type == "messages-tuple" and event.data.get("type") == "tool"]
            self.assertEqual([result["name"] for result in tool_results], [name for name, _ in calls])
            self.assertEqual(tool_results[0]["content"], "OK")
            self.assertIn("CHILD_NATIVE_CONFINED_TRUE", tool_results[1]["content"])
            self.assertIn(marker, tool_results[2]["content"])
            self.assertTrue(any(marker in str(event.data.get("content", "")) for event in events if event.type == "messages-tuple" and event.data.get("type") == "ai"))
            self.assertIn("timed out", tool_results[3]["content"])
            self.assertIn("124", tool_results[3]["content"])
            pid = int(re.search(r"FINSHIELD_TIMEOUT_PID=(\d+)", tool_results[3]["content"])[1])
            if sys.platform == "darwin":
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)
            # A read-only bubblewrap mount can reject the write before Landlock.
            denial = tool_results[4]["content"]
            denial_errno = re.search(r"DENIED_ERRNO (\d+)", denial)
            self.assertIsNotNone(denial_errno, denial)
            expected = {errno.EPERM, errno.EACCES}
            if sys.platform == "linux":
                expected.add(errno.EROFS)
            self.assertIn(int(denial_errno[1]), expected)
            self.assertIn("Exit Code: 1", denial)
            self.assertFalse(denied.exists())
            self.assertEqual(len(requests), len(calls) + 1)
            provider = get_sandbox_provider()
            self.assertIsInstance(provider, FinShieldSandboxProvider)
            sandbox = provider.get(provider.acquire(thread_id, user_id="owned-user"))
            self.assertEqual((sandbox.root / "outputs/client-proof.txt").read_text(encoding="utf-8"), marker)
            self.assertEqual(sandbox.last_attestation["backend"], "macos_seatbelt_sandbox_exec" if sys.platform == "darwin" else "linux_bubblewrap")
            if sys.platform == "darwin":
                self.assertEqual(sandbox.last_attestation["seatbelt_mode"], "enforce")
            else:
                self.assertIs(sandbox.last_attestation["degraded_execution"], False)
                self.assertIs(sandbox.last_attestation["cgroup_cleanup_succeeded"], True)
        finally:
            shutdown_sandbox_provider()
            server.shutdown()
            server.server_close()
            thread.join()
            self.assertEqual(hashlib.sha256(policy.read_bytes()).hexdigest(), before)


if __name__ == "__main__":
    unittest.main(verbosity=2)
