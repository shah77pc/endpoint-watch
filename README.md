# Endpoint Watch

[![PowerShell CLI tests](https://github.com/shah77pc/endpoint-watch/actions/workflows/tests.yml/badge.svg)](https://github.com/shah77pc/endpoint-watch/actions/workflows/tests.yml)

Endpoint Watch is a read-only Windows PowerShell prototype for endpoint
triage. It inventories accessible process images and, optionally, loaded
modules; checks Authenticode status for local files; reads selected hook
configuration from the registry; and samples a small set of `ntdll.dll`
entry bytes in other processes. It emits structured findings and coverage
records. Monitoring is read-only; optional reports are written locally.

Each scan is a point-in-time inventory for review. Coverage records describe
which checks ran and which targets were inaccessible.

## Source map

| File | Responsibility |
| --- | --- |
| `EndpointWatch.ps1` | CLI parameters, process and module inventory, local file trust checks, scan loop, record normalization, and optional JSON Lines output. |
| `HookConfig.ps1` | Read-only registry inspection for selected AppInit DLL, AppCert DLL, and IFEO Debugger values. |
| `InlineHooks.ps1` | Read-only memory sampling of selected `ntdll.dll` exports and comparison with the scanner process's loaded image. |
| `Tests.ps1` | CLI regression checks for parameter validation, scan counts, file-check budget, timestamps, and JSON Lines append behavior. |
| `Test-EndpointWatch.ps1` | Parser and live smoke test using a bounded scan with inline sampling disabled. |
| `PLAN.md` | Roadmap for event-based coverage and production hardening. |

## Scan flow

1. The main script enumerates running processes. For each accessible image
   path, it checks that the file is on a local fixed drive and rejects paths
   containing a reparse point before reading Authenticode status. Paths in
   common user-writable locations with a non-valid signature are marked for
   review; a hash mismatch is marked high severity. Signature status is one
   triage signal. The `-MaxFileChecks` budget limits unique file trust
   checks per snapshot.
2. `-IncludeModules` adds accessible loaded module paths. Unavailable paths,
   access denials, and exhausted budgets produce coverage records.
3. `HookConfig.ps1` reads HKLM registry views for AppInit DLLs, AppCert DLLs,
   and image-wide IFEO Debugger values. These records describe configured
   values; the check reads image-wide Debugger values rather than per-path
   IFEO filter subkeys.
4. Unless `-SkipInline` is set, `InlineHooks.ps1` compares 16 entry bytes at
   seven selected `ntdll.dll` exports against the scanner process's own
   loaded `ntdll.dll`. It uses read-only process access. Only targets with a
   matching module path and image size are compared. A difference is a review
   signal that can also reflect instrumentation or version skew.
5. Every record receives a UTC scan timestamp. Optional `-JsonLines` writes
   one compact JSON object per line to a local file and appends on later
   snapshots.

Records use `Kind`, `Severity`, `Path`, `Detail`, `ProcessId`, and `ScanUtc`
where applicable. Inline sampling also supplies comparison status, reason,
selected export counts, and findings. Coverage records explain skipped and
partial checks.

```mermaid
flowchart LR
    S[EndpointWatch.ps1] --> P[Process and optional module paths]
    P --> F[Local file and Authenticode checks]
    S --> R[HookConfig.ps1: registry values]
    S --> I[InlineHooks.ps1: selected ntdll entry bytes]
    F --> O[Findings and coverage records]
    R --> O
    I --> O
    O --> C[Console objects]
    O --> J[Optional local JSON Lines file]
```

## Requirements

- 64-bit Windows PowerShell 5.1 for normal use, under the machine's existing
  script policy. The code uses Windows process, registry, Authenticode, and
  memory-read APIs.
- Start without administrator privileges. Elevated access may expose more
  targets. Run the scanner where process and registry inspection is
  authorized.
- The scripts use built-in Windows and PowerShell APIs.

From this repository directory:

```powershell
.\EndpointWatch.ps1
.\EndpointWatch.ps1 -IncludeModules -IntervalSeconds 15 -Iterations 4 -MaxFileChecks 500 -JsonLines .\endpoint-scan.jsonl
.\EndpointWatch.ps1 -SkipInline -MaxFileChecks 10
```

`-IntervalSeconds` accepts 0–86400; `-Iterations` and `-MaxFileChecks` accept
1–10000. With the default interval of zero and one iteration, the script
returns one snapshot. The JSON Lines file can contain process IDs, local
paths, and registry values; keep it local and control access to it.

## Tests

```powershell
.\Tests.ps1
.\Test-EndpointWatch.ps1
```

`Tests.ps1` narrows the process inventory to the current PowerShell process,
disables inline sampling, and checks parameter rejection plus JSON Lines
consistency across repeated snapshots. `Test-EndpointWatch.ps1` parses every
PowerShell file and runs a bounded live smoke scan with module enumeration.
Both write temporary JSON Lines files and remove them at the end. Their
assertions cover the named CLI, serialization, parser, and scan behaviors.

## Signal interpretation

- The inventory captures a snapshot. Access restrictions, process lifetime,
  and the file-check budget are reflected in coverage records.
- Inline comparison uses the scanner's own loaded `ntdll.dll` as its reference.
  It samples selected export entry bytes and classifies several jump-like
  patterns. Review differences alongside image versions and instrumentation.
- Registry values describe configuration. Signature status and writable path
  location provide additional context for review.
- `PLAN.md` outlines proposed event telemetry, baselines, and hardening work.

## Repository contents

This repository contains only the six PowerShell/Markdown project files,
this README, and `.gitignore`. Scan output is written locally and ignored by
Git; the repository contains source and documentation rather than host
captures.
