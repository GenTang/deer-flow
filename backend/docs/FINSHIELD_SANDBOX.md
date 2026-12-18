# Native FinShield sandbox

The community provider `deerflow.community.finshield:FinShieldSandboxProvider`
supports Windows AppContainer and macOS Seatbelt. Linux bubblewrap requires
the corrected CLI and matching seccomp profile described below.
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

The macOS CLI closes stdin in capture mode. Requests therefore use unique mode
0600 files in the workspace, with SHA-256 digests passed separately in argv. The
worker verifies and removes the request before running the operation; the parent
also removes it on failure. File contents and per-call environment values stay
out of argv. Requests are ephemeral, not a persistent secret store. Windows
continues to use stdin and AppContainer token verification.

## Timeouts and retained files

`sandbox.request_timeout` sets the CLI deadline in seconds for bootstrap and
each file operation, including deletion. The default is 30 seconds. For a
shell command the provider adds this allowance for startup and cleanup to
the command timeout, which defaults to `sandbox.bash_command_timeout` (600
seconds). Both values must be positive and finite. A worker command timeout
reports exit 124. If the CLI itself times out, the provider terminates the
launcher and raises a transport error. The wrapper policy can impose a
shorter deadline.

The provider serializes acquisition, release and deletion for each user and
thread. Release mirrors regular files in `/mnt/user-data/outputs` to the
owner's Gateway outputs directory before dropping the in-memory client.
The next acquisition reopens the same workspace. Shutdown closes the
provider and retains working files. Keep the Gateway data directory outside
the policy's writable roots.

Mirroring is best effort and uses the same publication limits as OpenSandbox.
Each release allows 120 seconds, a 512 KiB listing, 2,000 files and 512 MiB of
data, up to 100 MiB per file. Failed transfers preserve the previous complete
copy. A remote file's disappearance leaves any published copy in place.

Deleting an upload removes the sandbox copy. If the worker cannot remove
it, acquisition retries before returning a client, preserving any replacement
uploaded under that name. Deleting a thread removes its retained workspace
even after a Gateway restart. If cleanup fails, retry the thread deletion.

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
covered by the same policy. Skills projection and command cancellation remain
pending. Additional Linux distributions remain unverified. Run Windows native
acceptance on Windows. The portable suite checks its protocol on other hosts.

## Linux configuration and functional check

Linux uses the same five configuration fields. Set `effective` to a Linux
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
Use a CLI that passes the inherited filter with `--seccomp N` alone. Install
its matching helper, supervisor, Landlock shim and updated profile. The
published archive still fails this check.

The Debian 13 ARM64 fixture passed the live test with a locally corrected
CLI. Its wrapper disabled fallback, set `network: none`, allowed writes only
to the test workspace and allowed reads of the protected runtime and the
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
launch attestation. Re-run the live test after changing the CLI or policy.
