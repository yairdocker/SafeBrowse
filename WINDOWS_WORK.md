# Windows verification

Windows support is verified for the tested Windows 11 x64 configuration on
Box01 with Docker Desktop’s WSL 2 backend in Linux-container mode. Follow the
[Windows setup](README.md#windows) to use native 64-bit CPython, a private local
NTFS checkout, and a non-elevated Windows session.

## Box01 verification

On 1 December 2026 (Melbourne), Box01 passed the full suite on SafeBrowse
`main` at [`cd06a3c`](https://github.com/yairdocker/SafeBrowse/commit/cd06a3cfb787db7c6776b1a261f5685ce3ff0cfa).
Docker Desktop started in the signed-in, non-elevated Windows session without
an interactive prompt.

| Component | Tested configuration |
|---|---|
| Host | Windows 11 x64, build `26300` |
| Docker Desktop | 4.99.0, WSL 2 backend, Linux containers, `desktop-linux` context on a local named pipe |
| Docker Engine and Compose | 29.9.3 and 5.7.0 |
| WSL 2 kernel | `6.18.58.1-microsoft-standard-WSL2` |
| Python | Native x64 CPython 3.13.17 |

| Suite | Result |
|---|---|
| Windows readiness | 13 checks passed |
| Offline regression tests | 641 passed and 23 skipped out of 664 |
| Docker Desktop smoke | 20 checks passed, including the private-file mount |
| Direct browsing integration | 67 checks passed |
| Launcher lifecycle | 35 checks passed |
| Controlled WireGuard VPN | 180 checks passed |

The VPN suite passed route loss and recovery against a local WireGuard peer.
All 11 capture windows had the expected verdict, including rejection of the
deliberate-leak control. Verdicts apply to the recorded packets.
[Capture diagnostics](VPN_SECURITY.md#capture-diagnostics)

The before-and-after Docker inventories matched for containers, networks,
volumes and images. The tracked checkout stayed clean and the temporary
scheduled task was removed. Docker Desktop stayed running and a temp file
that was still changing was retained in the private run directory.

Live Mullvad verification remains pending.
[Live verification procedure](VPN_SECURITY.md#live-mullvad-verification)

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
in Linux-container mode and a local endpoint. Use native Python 3.12 when
verifying the minimum supported Python version. Set `$Python` to its full
executable path as in the [setup instructions](README.md#private-checkout).
Continue after each command only when it exits successfully.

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

## Scope and limits

- Verification covers the Box01 configuration recorded above. Running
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
