"""Opt-in Linux acceptance against an installed FinShield CLI."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from deerflow.sandbox.env_policy import build_sandbox_env

pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(sys.platform != "linux", reason="Requires native Linux bubblewrap"),
    pytest.mark.skipif(
        os.environ.get("DEER_FLOW_RUN_LIVE_TESTS") != "1" or os.environ.get("FINSHIELD_DEERFLOW_READY") != "1",
        reason="Requires explicit installed FinShield fixture and live-test opt-in",
    ),
]


def test_finshield_linux_native_tools_and_client(tmp_path):
    # An isolated driver keeps the real client and its default middleware free
    # of conftest's executor mock, and its process-global registries out of other tests.
    completed = subprocess.run(
        [os.environ["FINSHIELD_DEERFLOW_PYTHON"], str(Path(__file__).parent / "support" / "finshield_posix_probe.py")],
        cwd=tmp_path,
        env=build_sandbox_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )
    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "Ran 1 test" in completed.stderr
    assert "OK" in completed.stderr
