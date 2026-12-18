# FinShield sandbox provider

This development branch adds a native FinShield execution provider to DeerFlow.
The Windows implementation runs command and file operations through an installed
FinShield CLI in AppContainer. macOS uses native Seatbelt. The Linux bubblewrap path is implemented, but native
acceptance is blocked by the published CLI/bubblewrap compatibility issue.
See [native configuration and acceptance](../../../../../docs/FINSHIELD_SANDBOX.md).

The implementation lives in `deerflow-harness`; no separate adapter package or
sandbox server is required. Development continues while
[proposal #9420](https://github.com/bytedance/deer-flow/issues/9420) is open.
A PR is deferred until native implementation and validation are ready.

## Windows configuration

Install FinShield and complete its normal Windows authorization setup first.
Use a Python environment containing this branch's installed harness and matching
dependencies. The selected policy must allow that environment to execute and
the workspace to be written. Keep the worker environment protected from payload
writes. Install dependencies as ordinary host development operations, not from
inside the sandbox.

Configure explicit paths in DeerFlow's `config.yaml`:

```yaml
sandbox:
  use: deerflow.community.finshield:FinShieldSandboxProvider
  executable: C:/Program Files/FinSAFE/finsafe.exe
  effective: C:/ProgramData/FinSAFE/config/effective.yaml
  python: C:/path/to/protected-venv/Scripts/python.exe
  shell: C:/Windows/System32/cmd.exe
  workspace_root: C:/projects/deerflow-workspaces
  request_timeout: 30
  bash_command_timeout: 600
  # environment:
  #   PYTHONUNBUFFERED: "1"
```

These paths are examples. Select installed programs and prepared permissions on
the actual machine, then restart DeerFlow. The provider does not install
FinShield, change authorization, request UAC elevation or switch to WSL.

## Execution and files

Parent: one DeerFlow sandbox tool operation. Inputs are the tool request and
the configured Windows execution paths. Outputs are a command/file result or
the execution error. Every payload must use an undegraded AppContainer.

```mermaid
flowchart LR
    D[DeerFlow sandbox tools] --> P[FinShield provider]
    P --> F[Installed FinShield execution]
```

The provider sends its worker and request through `finsafe run`. Request content
and per-call environment values travel over stdin. It checks the execution
attestation, and the worker checks its actual AppContainer token. An ordinary
process or degraded execution is rejected.

The worker uses DeerFlow's existing file and native-shell implementation inside
AppContainer. File tools address `/mnt/user-data/{workspace,uploads,outputs}`.
The provider derives the workspace identity with DeerFlow's shared user/thread
scope helper. `get_scoped()` checks the owner; it never performs filesystem or
process operations.

The builtin `bash` tool's exact identity and working-directory prefixes are
translated for Windows. The remaining command uses `cmd.exe` syntax. General
Bash scripts are not translated.

Operator-configured `sandbox.environment` values apply to commands. Explicit
per-call values override them. Host credentials are scrubbed through DeerFlow's
shared subprocess environment policy.

Each operation's processes are owned by FinShield's existing execution Job.
Release mirrors outputs to the Gateway before dropping the in-memory client.
Working files survive release and shutdown. Gateway upload and thread
deletion also remove the corresponding sandbox data. See
[timeouts and retained files](../../../../../docs/FINSHIELD_SANDBOX.md#timeouts-and-retained-files)
for the CLI time allowance, output transfer limits and retry behavior.

The selected FinShield policy owns filesystem access. Separate thread
directories do not establish kernel-enforced isolation between users or
threads. Skills projection, skill isolation and command cancellation remain
pending.

## Tests

From the DeerFlow checkout root, run the offline contract suite with the
prepared backend environment:

```powershell
uv run --no-sync --project backend python -m pytest backend/tests/test_finshield_provider.py -q
```

Native acceptance is opt-in. Select an existing prepared installation and set
the five paths above as `FINSHIELD_DEERFLOW_EXECUTABLE`,
`FINSHIELD_DEERFLOW_EFFECTIVE`, `FINSHIELD_DEERFLOW_PYTHON`,
`FINSHIELD_DEERFLOW_SHELL` and `FINSHIELD_DEERFLOW_WORKSPACE_ROOT`.
The policy-denial fixture attempts a new owned file next to the protected
interpreter environment; it must be read/execute, not writable, to payloads.

```powershell
$env:DEER_FLOW_RUN_LIVE_TESTS = '1'
$env:FINSHIELD_DEERFLOW_READY = '1'
uv run --no-sync --project backend python -m pytest backend/tests/test_finshield_windows_live.py -q -s
```

The live suite runs nine checks in an isolated driver. It verifies native child
token identity, Unicode/binary files, search, bounded downloads, retained
workspaces, a read-only denial and actual DeerFlow tools. Its official
`DeerFlowClient` task loads the provider from YAML, writes a Python script,
executes it and reads its generated file. Only model responses use a fixed
loopback HTTP fixture; sandbox execution is real. The selected policy's hash
must remain unchanged.

## macOS

See [native configuration and acceptance](../../../../../docs/FINSHIELD_SANDBOX.md)
for the macOS runner, policy requirements, test command and remaining scope.

Finish native validation on this development branch before opening the PR.
