# Native FinShield sandbox

The community provider `deerflow.community.finshield:FinShieldSandboxProvider`
supports Windows AppContainer and macOS Seatbelt. Linux bubblewrap requires
a CLI containing the seccomp/Landlock fix and its matching profile, described below.
The provider uses the installed CLI and never installs software, changes licensing,
prepares permissions, or enables fallback execution.

## macOS configuration

Use an authorized native FinShield installation, a
protected Python environment with this harness installed, and an operator-owned
local-wrapper policy. Configure absolute paths in `config.yaml`:

```yaml
sandbox:
  use: deerflow.community.finshield:FinShieldSandboxProvider
  executable: /path/to/installed/finsafe
  effective: /path/to/deerflow-wrapper.yaml
  python: /path/to/protected-venv/bin/python
  shell: /bin/bash
  request_timeout: 30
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

The provider explicitly selects `--stdio capture` for its JSON result and
attestation protocol, overriding the policy's stdio default on every platform.
The macOS CLI closes stdin in capture mode. Requests therefore use unique mode
0600 files in the workspace, with SHA-256 digests passed separately in argv. The
worker verifies and removes the request before running the operation; the parent
also removes it on failure. File contents and per-call environment values stay
out of argv. Requests are ephemeral, not a persistent secret store. Windows
continues to use stdin and AppContainer token verification.

## Execution and storage ownership

Parent: one DeerFlow sandbox tool operation. Inputs are the request and configured
native execution paths. The output is a tool result or an execution error.
Confinement and the operator's policy apply to every model command and file operation.

```mermaid
flowchart LR
    Tools[DeerFlow tools] --> Provider[FinShield provider]
    Provider --> CLI[FinShield native execution]
    CLI --> Worker[DeerFlow LocalSandbox in confinement]
    Worker --> Data[DeerFlow thread user-data]
    Gateway[DeerFlow uploads and artifacts] --> Data
```

Like OpenSandbox, this provider implements the existing `SandboxProvider` and
`Sandbox` contracts and selects its backend through `sandbox.use`. FinShield runs
on the Gateway host, so its worker can use the existing thread directory directly:
`{DEER_FLOW_HOME}/users/{user_id}/threads/{thread_id}/user-data/`.
DeerFlow's path helpers own the actual directory spelling and owner validation.
There is no separate `workspace_root` setting or second copy of thread files.

The provider advertises `uses_thread_data_mounts`. Uploads, artifacts and thread
deletion use DeerFlow's normal shared-directory paths. Outputs are available before
release; release only drops the client. No output mirroring, upload deletion journal,
cleanup retries or provider-specific Gateway startup hook is needed. Existing
Gateway artifact path validation remains in force. The native worker reuses
`LocalSandbox` for file operations, path mapping, search and shell execution.

The only file state retained by the adapter is a revision hint for scripts whose
virtual paths LocalSandbox translated. It stays alongside thread data, outside
`user-data`, and preserves reads across short-lived workers. File contents and
filesystem permissions remain owned by LocalSandbox and FinShield respectively.

Artifact downloads return the stored file bytes, as in DeerFlow's local workspace.
For agent-written scripts, `read_file` presents virtual paths while the stored
script can contain native paths used for execution on this machine. Downloads
retain those native paths. Ordinary text and binary files retain their contents.

## Timeouts and retained files

`sandbox.request_timeout` sets the CLI transport deadline in seconds (default 30).
For commands, the provider adds the requested command timeout, which defaults to
`sandbox.bash_command_timeout` (600 seconds). Values must be positive and finite.
The existing LocalSandbox command deadline reports exit 124. A CLI transport
timeout remains an error. FinShield owns native confinement and process supervision;
the adapter does not substitute a weaker backend when native execution fails.

The operator must grant writes to the intended thread `user-data` directories.
Keep the policy, interpreter, harness and Gateway control files outside those
writable roots. Releasing a client or shutting down the provider retains thread
files. The Gateway owns explicit upload and thread deletion.

## Runtime limits under review

The CLI must drain both captured pipes while the worker runs and clean up owned
descendants when execution ends. Older macOS CLI implementations wait before
reading and kill only the direct child on timeout. They can block on large
responses or leave separate-session commands running. Use a build containing
FinSAFE #1355/#1356 corrections; the provider does not add a second supervisor.

Local source acceptance on 2026-12-18 used personal and managed FinSAFE builds
on macOS 26.6.1 Apple Silicon: direct provider calls returned about 2 MiB of text
and 1 MiB of binary data intact, with enforced Seatbelt attestation. The policy
default was inherit, which verified the provider's explicit capture override.
Native CLI regressions covered earlier policy deadlines, normal exit and handled
SIGINT/SIGTERM, including detached descendants in all four stdio modes. Cleanup
uses best-effort Seatbelt membership scans and private Darwin interfaces; it
cannot run after the supervisor receives SIGKILL. Older macOS versions and
installed releases still need native acceptance. These checks do not run a
DeerFlow application or model task.

Windows uses DeerFlow's existing PowerShell path escaping. Use PowerShell syntax
for model commands. If selecting `cmd.exe`, quote virtual path arguments too:
DeerFlow's cmd mapping does not add quotes when a host directory contains spaces.
The adapter does not implement another shell parser.

## Native acceptance

Set `FINSHIELD_DEERFLOW_EXECUTABLE`, `FINSHIELD_DEERFLOW_EFFECTIVE`,
`FINSHIELD_DEERFLOW_PYTHON`, `FINSHIELD_DEERFLOW_SHELL`, and
`FINSHIELD_DEERFLOW_WORKSPACE_ROOT` to an existing installation and an owned
test directory. The last variable is a test fixture root, not a provider setting.
The driver sets `DEER_FLOW_HOME` below it.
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
covered by the same policy. Skills projection and command cancellation remain
pending. Additional Linux distributions remain unverified. Run Windows native
acceptance on Windows. The portable suite checks its protocol on other hosts.

## Linux configuration and functional check

Linux uses the same four execution-path fields. Set `effective` to a Linux
local-wrapper policy resolving to `linux-desktop-isolated`, with fallback disabled,
user namespaces enabled and seccomp enforced. Select the shell and seccomp
profile together. Use a protected Python environment with the harness installed
from a wheel so the worker can run without access to a source checkout. The provider rejects
non-bubblewrap execution, policy-only boundaries and degraded attestations.
The Linux worker independently checks that its mount namespace differs from the
launcher's, effective capabilities are empty, `no_new_privs` is active and seccomp
filtering is enabled. File and command implementations are shared with macOS.

With the same opt-in environment variables, run:

```bash
DEER_FLOW_RUN_LIVE_TESTS=1 FINSHIELD_DEERFLOW_READY=1 \
  uv run --no-sync --project backend python -m pytest backend/tests/test_finshield_linux_live.py -q -s
```

The macOS and Linux live tests share a fixed-response DeerFlowClient driver.
Docker is a Linux test host, not a substitute for FinShield's internal isolation.
Nested bubblewrap requires the test container to permit namespace creation and
mount operations. The functional fixture uses `--cap-add SYS_ADMIN`,
`--security-opt seccomp=unconfined` and `--security-opt systempaths=unconfined` on
the outer test container, with only read-only source and CLI mounts. FinShield's
payload still must attest namespace isolation, enforced seccomp and no degraded
execution, and the worker requires an empty effective capability set. These
Docker options belong to the isolated test fixture, not DeerFlow configuration.

For CLI releases whose Linux hardening is configured through host environment,
start DeerFlow with `FINSAFE_BWRAP_USERNS=on`, `FINSAFE_BWRAP_HARDEN_ARGV=on`,
`FINSAFE_BWRAP_SECCOMP=enforce`, and `FINSAFE_BWRAP_SECCOMP_PROFILE` pointing to
an installed protected FinShield seccomp profile. These are launcher settings,
not per-command `sandbox.environment` values. The worker rejects missing
hardening even if an older CLI labels that launch undegraded. Linux also needs
a delegated writable cgroup v2 subtree and the installed helper/supervisor.
The Docker fixture delegates only its own private cgroup namespace to its test
user; no host authorization or license is changed.

### CLI and policy compatibility

The Linux x86_64 archive tested from release v0.12.7 reports 0.12.6.
It emits `--keep-fd N --seccomp N`, which Debian bubblewrap 0.12.0 rejects.
FinShield main commit `a9b8418b2` (PR #1353) fixes this argument construction
and the seccomp/Landlock path. Use a released CLI containing that fix, which
passes the inherited filter with `--seccomp N` alone. Install
its matching helper, supervisor, Landlock shim and updated profile. The
tested published archive still fails this check; do not patch the launcher in
the DeerFlow adapter.

The Debian 13 ARM64 fixture passed the live test with a locally corrected
CLI. Its wrapper disabled fallback, set `network: none`, allowed writes only
to the test thread user-data and allowed reads of the protected runtime and the
sandbox's private `/proc`. Enable argv hardening so bubblewrap mounts fresh
procfs inside the new PID namespace. The worker reads `/proc/self/status` and
checks its mount namespace before it processes a request.

Start with the corrected FinShield `bwrap-no-network.json`. The filter must
allow `landlock_create_ruleset`, `landlock_add_rule` and `landlock_restrict_self`
because the shim applies filesystem restrictions after the filter is installed.
Include `flistxattr` in the workload profile so atomic file replacements can
read metadata through an open descriptor. Keep socket creation and network I/O
outside the allowlist. The tested shell choices were:

- `/bin/dash` with `"mismatch_action": "kill_process"` for POSIX commands.
- `/bin/bash` with `"mismatch_action": {"errno": 1}` for Bash commands. Debian
  Bash attempts a local socket during startup. This profile denies every
  unlisted syscall with `EPERM` and lets the caller handle the error.

Keep the chosen profile outside writable paths and check its digest in the
launch attestation. Re-run the live test after changing the CLI or policy. The earlier ARM64 result
used the separate-workspace implementation. Re-run native Linux and macOS
acceptance for the shared-thread-directory implementation before submission.
