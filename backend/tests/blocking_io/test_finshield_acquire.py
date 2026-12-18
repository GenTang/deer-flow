"""FinShield's async lifecycle must keep filesystem/process IO off-loop."""

import asyncio
import json
import subprocess
import threading

import pytest
from blockbuster import BlockingError

from deerflow.community.finshield.provider import FinShieldSandboxProvider


def make_provider(root):
    return FinShieldSandboxProvider(executable="finsafe.exe", effective="effective.yaml", python="python.exe", shell="cmd.exe", workspace_root=root)


@pytest.mark.parametrize("platform", ["win32", "darwin", "linux"])
@pytest.mark.asyncio
async def test_finshield_acquire_async_runs_io_off_loop(tmp_path, monkeypatch, platform):
    monkeypatch.setenv("DEER_FLOW_HOME", str(tmp_path / "gateway"))
    monkeypatch.setattr("deerflow.community.finshield.provider.sys.platform", platform)
    if platform == "linux":
        monkeypatch.setattr("deerflow.community.finshield.provider.os.readlink", lambda _: "mnt:[1]")
    calls = []
    loop_thread = threading.get_ident()

    def run(command, **kwargs):
        calls.append(threading.get_ident())
        envelope = {
            "envelope": {
                "inner": {
                    "exit_code": 0,
                    "stdout": json.dumps({"appcontainer": True, "result": None}),
                    "attestation": {"backend": "windows_appcontainer", "degraded_execution": False},
                }
            }
        }
        if platform == "darwin":
            envelope["envelope"].update(fallback_used=False, resolved_host_profile="mac-seatbelt")
            envelope["envelope"]["inner"].update(
                stdout=json.dumps({"seatbelt": True, "result": None}),
                attestation={"backend": "macos_seatbelt_sandbox_exec", "seatbelt_mode": "enforce", "sandbox_status": "sandbox_exec_launched", "seatbelt_profile_digest": "sha256:" + "a" * 64},
            )
        if platform == "linux":
            envelope["envelope"].update(fallback_used=False, resolved_host_profile="linux-desktop-isolated")
            envelope["envelope"]["inner"].update(
                stdout=json.dumps({"linux": True, "result": None}), attestation=dict(backend="linux_bubblewrap", boundary_class="namespace_kernel", degraded_execution=False, seccomp_mode="enforce", userns_mode="on")
            )
        return subprocess.CompletedProcess(command, 0, json.dumps(envelope).encode(), b"")

    monkeypatch.setattr("deerflow.community.finshield.provider._run_cli", run)
    provider = make_provider(tmp_path)
    sandbox_id = await provider.acquire_async("thread", user_id="user")
    assert await asyncio.to_thread((tmp_path / sandbox_id).is_dir)
    assert calls and all(thread != loop_thread for thread in calls)
    assert provider.get_scoped(sandbox_id, thread_id="thread", user_id="user") is not None
    provider.shutdown()


@pytest.mark.asyncio
async def test_finshield_sync_acquire_on_loop_trips_gate(tmp_path):
    provider = make_provider(tmp_path)
    with pytest.raises(BlockingError):
        provider.acquire("thread", user_id="user")
    provider.shutdown()


@pytest.mark.asyncio
async def test_finshield_cold_load_on_event_loop(tmp_path, monkeypatch):
    import importlib
    import sys

    from deerflow.community import finshield

    # Reimport under the detector without mutating the module used by other tests.
    monkeypatch.delitem(sys.modules, "deerflow.community.finshield.provider")
    monkeypatch.delattr(finshield, "provider")
    module = importlib.import_module("deerflow.community.finshield.provider")
    provider = module.FinShieldSandboxProvider(executable="cli", effective="policy", python="python", shell="shell", workspace_root=tmp_path)
    provider.shutdown()
