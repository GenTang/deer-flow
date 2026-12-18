# Native FinShield sandbox

The community provider `deerflow.community.finshield:FinShieldSandboxProvider`
supports Windows AppContainer and macOS Seatbelt. Linux execution is rejected.
The provider uses the installed CLI and never installs software, changes licensing,
prepares permissions, or enables fallback execution.

## macOS configuration

Use an authorized native FinShield installation (validated with 0.12.7), a
protected Python environment with this harness installed, and an operator-owned
local-wrapper policy. Configure absolute paths in `config.yaml`:

```yaml
sandbox:
  use: deerflow.community.finshield:FinShieldSandboxProvider
  executable: /path/to/installed/finsafe
  effective: /path/to/deerflow-wrapper.yaml
  python: /path/to/protected-venv/bin/python
  shell: /bin/bash
  workspace_root: /path/to/deerflow-workspaces
  bash_command_timeout: 30
```

`effective` selects a Windows Effective YAML on Windows and a wrapper policy on
macOS. The policy must select `mac-seatbelt`, disable fallback, allow reads and
execution of the interpreter, its dependencies and harness, and allow writes
only to the intended workspace roots. Keep the policy and runtime code outside
payload-writable paths. Install Python dependencies on the host before running.
The provider keeps ordinary POSIX shell syntax on macOS and translates virtual
`/mnt/user-data` paths through DeerFlow's existing local sandbox implementation.

Every command and file operation runs in a fresh FinShield process. macOS
requires an enforce-mode Seatbelt launch attestation, profile digest, resolved
`mac-seatbelt` profile and `fallback_used: false`. The worker also queries its
actual sandbox state before dispatch. No ordinary host execution is accepted.

The macOS CLI closes stdin in capture mode. Requests therefore use unique mode
0600 files in the workspace, with SHA-256 digests passed separately in argv. The
worker verifies and removes the request before running the operation; the parent
also removes it on failure. File contents and per-call environment values stay
out of argv. Requests are ephemeral, not a persistent secret store. Windows
continues to use stdin and AppContainer token verification.

Command timeouts use DeerFlow's POSIX process-group termination and report exit
124. The wrapper policy's own timeout remains an independent upper limit; choose
it long enough for worker startup and command cleanup. Background execution and
cancellation across separate operations do not gain a persistent session owner.

## Native acceptance

Set `FINSHIELD_DEERFLOW_EXECUTABLE`, `FINSHIELD_DEERFLOW_EFFECTIVE`,
`FINSHIELD_DEERFLOW_PYTHON`, `FINSHIELD_DEERFLOW_SHELL`, and
`FINSHIELD_DEERFLOW_WORKSPACE_ROOT` to an existing installation and test paths.
The policy must allow workspace writes and deny writes alongside the protected
Python executable. It must allow at least one second of command execution plus
worker startup and cleanup. The suite creates only uniquely named owned files.

From the repository root:

```bash
uv run --no-sync --project backend python -m pytest backend/tests/test_finshield_provider.py -q
DEER_FLOW_RUN_LIVE_TESTS=1 FINSHIELD_DEERFLOW_READY=1 \
  uv run --no-sync --project backend python -m pytest backend/tests/test_finshield_macos_live.py -q -s
```

The isolated native driver loads the provider through YAML using the public
`DeerFlowClient`. Fixed loopback model responses request five real tools: write a
script, execute it while checking child Seatbelt state, read its generated output,
time out a process group, and attempt a denied write to the protected runtime.
It checks tool results, terminated process identity, retained output and unchanged
policy hash. Only the model boundary is simulated. Windows retains its separate
nine-check native acceptance suite.

## Scope

Policy permissions determine kernel isolation. Separate user/thread directories
provide path partitioning, not kernel isolation from other thread directories
covered by the same policy. Workspaces survive release and shutdown. Skills
projection, upload/output synchronization and cancellation integration remain
pending, as does Linux support. Windows native acceptance must run on Windows;
the portable contract suite verifies its protocol on other hosts.
