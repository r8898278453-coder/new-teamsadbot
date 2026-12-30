# TeamsADBot — mandatory integration recovery (0.1.0)

**Not a production release. No live AD operations are enabled.**

Authoritative requirements: [SOURCE_OF_TRUTH.md](SOURCE_OF_TRUTH.md), v2.1. Phase tracking and actual evidence: [PROJECT_STATUS.md](PROJECT_STATUS.md). P0–P3 development gates have passed with synthetic fixtures; P4 consolidated closure assessment is complete but the original functional exit is blocked. P5 available-environment evidence validation and P6 inactive development artifact handoff are complete; integrated acceptance and production release remain blocked. The source includes the single Windows x64 WPF/SCM entry, inactive loopback host, Kerberos LDAP candidates, SQLite ledger, Teams and browser reset fixture workflows, and installer/manager candidates. Actual production host wiring, approvals and lab tests remain pending; the development host remains inactive.

## Current verified Windows build

- [Run #118](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49660703291): 736 passing tests, zero compiler warnings/errors, locked restore and inactive smoke. Guarded installed unlock compiled; elevated administrator review UI awaits CI.
- [Run #118 EXE artifact](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49660703291/artifacts/16935582997) (CI retention applies); SHA-256 reported by CI: `95F6BE39A2B26218015146800C34BEE9839F58B79B3DCDE1323739D9F9931185`. Not independently downloaded; inactive development artifact only.

## Locked development build

On an approved Windows x64 development machine (not a production DC), install the SDK pinned in global.json, use NuGet connectivity and PowerShell. Review committed central package pins/locks and current vulnerabilities. From repository root, archive earlier output and run:

```powershell
powershell -NoProfile -File .\packaging\build-p0.ps1
powershell -NoProfile -File .\packaging\smoke-p0.ps1
```

Do not initialize new locks unless intentionally reviewing a dependency change. Do not run smoke on a host already using port 3978. The Windows workflow checks for the exact global.json SDK, uses a commit-pinned official setup-dotnet action if absent, and verifies the selected version before restore/build. The private GitHub Windows workflow supports manual dispatch and push of its own workflow file on main; it has no deployment job or corporate credentials. Check runner availability and quota. Exact build/test evidence and artifacts are linked in PROJECT_STATUS. Do not treat a successful CI run as clean Windows 11 installation, actual Teams authentication, AD permission or production approval.

## Closure and acceptance

- [P4 original checklist, closure decision and blockers](docs/P4_CLOSURE_ASSESSMENT.md)
- [P5 acceptance checklist](docs/P5_ACCEPTANCE_CHECKLIST.md), [verified TRX results](docs/P5_TEST_RESULTS.md), [all 79 acceptance IDs](docs/P5_ACCEPTANCE_STATUS.md)
- [P6 final development artifact handoff](docs/P6_DEVELOPMENT_HANDOFF.md)
- [Recovery runbook](docs/RECOVERY_RUNBOOK.md)
- [Closed-endpoint connectivity pilot](docs/TUNNEL_CONNECTIVITY_PILOT.md)
- [Installed read-only runtime candidate](docs/READ_ONLY_RUNTIME_PILOT.md)

## Safety and remaining work

Keep live status/unlock/reset disabled pending applicable gates. Do not commit corporate environment evidence or credentials. Do not weaken Kerberos, role, protected-account, audit or handover controls. No ngrok binary redistributed. Installer transaction, actual Windows service, protected SQLite storage, manager IPC and audit/backup/restore, real Teams/ngrok/AD acceptance and final release are outstanding.

See [CHANGELOG.md](CHANGELOG.md), [DECISION_LOG.md](DECISION_LOG.md) and [PROJECT_STATUS.md](PROJECT_STATUS.md).

Independent designated-account unlock pilot approval candidate: [scope and activation requirements](docs/UNLOCK_PILOT.md). Not registered in the installed host.

### Latest development validation / artifact quota
[CI #119](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49895201712) compiled, 737 tests and inactive smoke passed, but workflow failed at artifact storage quota (no artifact uploaded). [CI #118 EXE](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49660703291/artifacts/16935582997) remains the latest downloadable inactive artifact. Routine pushes now validate without uploading; explicit manual workflow input `publish_artifacts=true` requests publication only with available quota. No deletion/billing change. Browser boundary candidate pending CI; installed reset remains OFF.

### CI #121 and protected key-ring checkpoint
[CI #121](https://github.com/r8898278453-coder/new-teamsadbot/actions/runs/49899675368) passed 747 tests, zero compiler warnings/errors, locked restore and inactive smoke. Validation-only (no downloadable artifact); #118 remains the latest published inactive EXE. Optional G09 key-ring provisioning/DPAPI repository guard awaits CI. Reset remains OFF.

### CI pause (user instruction, 2026-12-19)
CI #122 previously completed successfully (759 tests; zero compiler warnings/errors; inactive smoke; no artifact upload). User requested no further Actions runs due to included storage exhaustion. Source-only development; no workflow changes or dispatch until explicit permission. Exact protected key-ring receipt/DPAPI probe candidate added, uncompiled and untested. Reset remains OFF; #118 remains last known published development EXE.

### Source-only checkpoint (2026-12-20)
CI remains paused by user; latest verified build #122 (759 tests). Independent reset-only policy candidate and paired Teams/browser policy composition added; 18 new cases authored, cumulative 34 unexecuted since #122. No installed reset activation, route registration or build claim. See docs/RESET_PILOT.md and PROJECT_STATUS.md. Workflow unchanged.

### Reset activation audit candidate — CI paused
Latest verified #122 remains 759 tests. Independent reset activation receipts and cross-feature monotonic revision fence authored; 14 additional cases (48 cumulative unexecuted). No native activation or browser registration. See docs/RESET_PILOT.md. No workflow changes or new Actions runs.

### Protected reset reader / transaction (source-only)
CI paused by user. Latest verified #122: 759 tests. Protected reset reader and rollback-aware activation transaction candidate added, 15 new unexecuted cases (63 cumulative). No registered native reset caller, no live marker release or browser routes; workflow unchanged.

### Reset service state candidate (CI paused)
Fresh instance, same-admin challenge/acknowledgement and sticky reset revocation added without installed registration. 12 new cases, 75 cumulative unexecuted; last verified #122 (759). No new CI or workflow changes.

### Reset IPC candidate (CI paused)
Separate bounded reset issue/ack methods and response validation authored; 11 new cases (86 cumulative unexecuted). Default installed manager still rejects reset; no native client/pipe registration. #122 remains last verified (759). No workflow changes.

## 2026-12-20 — Reset activation client candidate (CI paused)
Added unregistered LocalResetActivationClient with bounded reset-only exchange, independently observed administrator SID/emergency fence, exact challenge and expiry checks, single apply/ack, independent STOP recovery on any uncertain post-apply result. Nine synthetic orchestration cases authored, not executed; cumulative 95 unexecuted, expected 854 subject to compilation/discovery. Last verified #122: 759. Native pipe/SCM client, parser-specific tests, G09 and browser integration remain pending; no live operations. CI paused, no workflow changes or artifact/billing actions. Original five-hour deadline elapsed; 79 acceptance cases remain blocked.

## 2026-12-21 — Native reset client candidate (CI paused)
Added unregistered Windows reset administrator transaction adapter and named-pipe client candidate, reusing existing SCM process pinning, exact pipe ACL, elevated role, installer mutex, protected marker and independent STOP recovery. Reset challenge binds exact admin, emergency fence, policy and deadline. Caller must supply independent current reset/G09 scope; no host/UI registration or live activation. No new tests authored this checkpoint; 95 unexecuted, expected 854, last verified #122 759. Native compile and effective-access verification pending, 79 acceptance cases blocked, five-hour deadline elapsed. CI paused; no workflow changes, artifact or billing actions.

## 2026-12-21 — Independent G09 reader candidate (CI paused)
Added independent fixed-path G09 protected evidence reader and strict bounded parser, binding installation/service/artifact/runtime/tunnel/origin, short expiry, distinct provider/identity/CSRF/expiry/revocation/no-leak references and exact file SHA256 to key-ring binding. New record format is a candidate design, not actual external approval or test proof. No writer, provisioning, registration or live operation. Dedicated parser tests and native integration pending; 95 unexecuted, expected 854, last verified #122 759; 79 acceptance cases blocked. Original five-hour deadline elapsed. CI paused, no workflow changes or artifact/billing actions.

## 2026-12-21 — G09 parser regression candidate (CI paused)
Resolved prior 404: UnlockPilotScope lives in Core/Teams/UnlockPilotPolicy.cs. G09 parser now requires assigned tunnel origin, positive validity interval and expiry no later than tunnel approval. 21 synthetic parser cases authored (exact digest, missing references, mismatched scope, duplicate reference/property, expiry, size, origin). Not executed: cumulative 116, expected 875 subject to discovery. Last verified #122 759. Actual G09 evidence, native integration, compilation and 79 acceptance cases remain blocked. No CI, workflow edits, artifacts or live operations. Original five-hour deadline elapsed.

## 2026-12-22 — Native reset IPC plumbing candidate (CI paused)
Threaded optional reset-only manager command handler through native Windows named pipe, protected local role approval and manager runtime. Existing host callers supply no reset handler, so reset remains denied by default. No activation or browser registration. Next: independently verified G09/runtime scope and single-mode service gate composition, parser/client regression and native integration verification. No new tests this checkpoint; 116 previously authored unexecuted, expected 875 subject to discovery, last verified #122 759. 79 acceptance cases blocked; original five-hour deadline elapsed. CI paused; no workflow edits, artifact or billing actions.

## 2026-12-31 — Reset service composition candidate (CI paused)
Added unregistered Windows reset service composition adapter: independent current runtime/tunnel and G09 file digest, protected reset approval, browser authentication callback and service-token/key-ring receipt checks feed sticky reset gate and optional IPC commands. No host registration or activation. Exclusive process mode remains a caller prerequisite, not yet enforced by host; actual browser DPAPI startup proof and exact origin binding at policy composition need verification. No new tests; 116 unexecuted, expected 875 subject to discovery, last verified #122 759. 79 acceptance cases blocked; five-hour deadline elapsed. CI paused, no workflow edits, artifacts or billing actions.

## 2026-12-31 — Exclusive service write-mode construction fence (CI paused)
Added process-lifetime atomic write-mode construction fence, shared by native unlock and reset adapters. A second construction (same or different mode) fails closed; no release or in-process switch, even following failed construction. This is a conservative pilot design, not a requirement that final product permanently support only one action. Existing host still selects unlock; reset remains unregistered. 8 synthetic tests authored (both orders, duplicate mode, invalid mode, concurrent claims), not executed. Cumulative 124 unexecuted, expected 883 subject to discovery; last verified #122 759. Native lifecycle compatibility (including repeated construction in one process), explicit startup selection, actual browser/G09 proof and 79 acceptance cases pending. Five-hour deadline elapsed. No CI, workflow edits, artifacts, billing changes or live writes.
