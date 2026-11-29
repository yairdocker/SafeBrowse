# Windows verification

The candidate targets native Windows 11 x64 with Docker Desktop’s WSL 2 backend
in Linux-container mode and native 64-bit CPython 3.12 or newer. Follow the
[Windows setup](README.md#windows) to use a private local NTFS checkout and a
non-elevated Windows session. This integration remains provisional pending
Docker Desktop verification of the combined revision.

## Previous test results

These runs used one Windows 11 Pro x64 machine with Docker Desktop 4.99.0
(Engine 29.9.3, Compose 5.7.0) and native CPython 3.13.17. They cover the
source bundle named in each row.

| Candidate | Evidence |
|---|---|
| r5 | Offline suite passed on 15 November 2026 (635 tests, 22 skipped). On 16 November the Docker Desktop smoke test, direct integration, launcher lifecycle and controlled-peer VPN suite passed once each (21, 67, 35 and 180 checks). Cleanup attribution had gaps. |
| r6 | Offline suite passed on 17 November 2026 Melbourne time (654 tests, 22 skipped). A targeted controlled-peer VPN run with capture export passed on 17 November (180 checks). The r6 live run covered only VPN mode. Its cleanup audit used a replacement network baseline after Docker Desktop woke. |

The r6 run recorded route loss and a successful retry after an interrupted
attempt. Only the deliberate-leak control was rejected by the capture check.
Capture verdicts apply to the saved packets. See
[VPN capture diagnostics](VPN_SECURITY.md#capture-diagnostics).

## Verify a candidate

Verify the same source revision on each platform. GitHub Actions runs native
Windows Server 2025 offline jobs on Python 3.12 and 3.14. Check their skip
reasons for native DACL, directory-handle and PowerShell cases. The hosted
Windows job has no Docker Desktop.

On Windows 11, use a private disposable checkout with Docker Desktop running
in Linux-container mode and a local endpoint. Use native Python 3.12 for the
full suite. Set `$Python` to its full executable path as in the
[setup instructions](README.md#private-checkout). Continue after each command
only when it exits successfully.

```powershell
& $Python scripts\windows_check.py
& $Python -m unittest discover -s tests -v
& $Python tests\windows_smoke.py
& $Python tests\integration.py
& $Python tests\cli_integration.py
& $Python tests\integration_vpn.py
```

The live tests need a working local Docker Desktop engine and Compose.
The fixture images provide OpenSSL and curl. For VPN capture export, set
`SAFEBROWSE_VPN_DIAGNOSTICS_DIR` to a fresh directory under a private
parent. [Capture diagnostics](VPN_SECURITY.md#capture-diagnostics)

Record the revision, Windows build, Python, Docker Engine and Compose versions,
backend, each suite’s exit code, and the fixture cleanup result. Check that the
tests left existing sessions and their state intact. Repeat the shared
container suites on Apple Silicon Docker Desktop and the
[stock Ubuntu configurations](LINUX_SECURITY.md#release-gate-for-native-linux)
for the same revision.

Use those results to update the support table before tagging a release
that includes Windows support. Track the live provider result independently
in the [Mullvad verification record](VPN_SECURITY.md#live-mullvad-verification).

## Scope and limits

- Windows 11 x64 with Docker Desktop’s WSL 2 backend is the target. Running
  Python inside WSL, Windows containers, the Hyper-V backend and ARM64 Windows
  are outside this verification.
- Windows credentials depend on the checkout’s access controls. The Windows
  helper rejects reparse points in private paths and holds directory handles
  against replacement during each operation. Only a local Docker named pipe is
  used by the launcher and Windows live tests.
- On the observed WSL 2 backend, even an unconfined container process carried
  a seccomp filter. The verifier also checks the deployed profile and probes
  blocked calls. [Linux security baseline](LINUX_SECURITY.md)
- Native tests can skip cases when a host lacks a trusted fixture location or
  a privilege, filesystem or tool needed by that case. Earlier live runs used
  Store-installed PowerShell. MSI PowerShell, alternate backends and real
  Mullvad operation remain unverified here.
