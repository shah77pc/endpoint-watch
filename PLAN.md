# Endpoint Watch: Windows endpoint monitoring plan

## Phase 1: Read-only MVP

Inventory running process images and optionally their loaded modules. Examine Authenticode status and common user-profile or temporary paths as triage signals. Surface hook-related audit evidence separately from process reputation, and report skipped or inaccessible targets. Support repeated snapshots and local JSON Lines output. Do not kill processes, change security settings, or upload data.

## Phase 2: Event-based coverage

Add process starts, image loads, and correlated process-access signals through existing Windows telemetry. Keep snapshot reconciliation and add explicit dropped-event counters. Add local hash/publisher baselines, allowlists with expiry, and a UI that explains each finding. Test against clean systems with EDR, accessibility software, game overlays, and debugger tooling to measure false positives.

## Phase 3: Prevention and production hardening

Evaluate Windows Defender Application Control or AppLocker for policy enforcement rather than writing a kernel driver. Add signed releases, least-privilege service isolation, tamper-aware logging, protected local storage, alert deduplication, and retention limits. Add regression fixtures for supported Windows builds and both architectures. Keep blocking opt-in and separate from detection.

## Release gates

Measure process/architecture coverage, snapshot latency, live event loss, and false positives before claiming parity with another product. No single heuristic or clean scan can prove every process is safe. No public general-purpose API inventories every Windows hook. Protected targets, transient activity, and kernel hooks require different coverage.
