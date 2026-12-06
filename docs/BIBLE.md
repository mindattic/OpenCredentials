---
codex: 1
project: OpenCredentials
code: OC
layer: bible
status: living
updated: 2026-12-06
---

# OpenCredentials — Project Bible

> Single source of truth for what OpenCredentials IS, is NOT, and the rules that keep it coherent.
> [overview.md](overview.md) says how to build/run; this says how to think about the system.

## 1. The one sentence {#OC-§1}

OpenCredentials is a public-service credential-leak pipeline: it watches public GitHub for exposed credentials, fingerprints each match (SHA-256) **without ever retaining the secret**, optionally discloses it to the leaker's own repo (a private vulnerability report, else a courtesy issue), and tracks whether the leak gets remediated — a CLI scanner and a Blazor Server review UI sharing one SQL Server database (`OpenCredentials` on mindattic-01).

## 2. The product promise {#OC-§2}

- **Detection + disclosure + measurement — never exploitation.** The system records metadata only. It detects leaks, optionally discloses them to the leaker — privately via GitHub private vulnerability reporting when the repo supports it, otherwise via a public courtesy issue — and measures remediation over time.
- **Non-retention at the code level.** A raw regex match lives in one local variable, is hashed to SHA-256 + a short scheme prefix, and goes out of scope. It is never written to disk, logged, serialized, or returned from a function. See [`§5 LAW-1`](#OC-LAW-1).
- **Review precedes disclosure.** Every exposure type defaults to `auto_inform = false`. The auto-notify pass does nothing until a human flips a category on in the Web UI. See [`§5 LAW-2`](#OC-LAW-2).
- **The research artifact and the operator are the same binary.** Aggregate measurements (leak rate per provider, time-to-remediate, notice-to-remediation conversion) fall out of the pipeline for free.
- **One database, two front doors, race-safe.** The CLI scanner (`opencreds`) and the Blazor UI read/write the same `OpenCredentials` database on mindattic-01 via EF Core; multiple scanners can run while a human reviews. Pause/resume is coordinated through a single `ScannerControl` row. See [`§5 LAW-5`](#OC-LAW-5).
- **Loops forever, never crashes on a 403.** Default mode scans on a 60s cadence, paces itself against GitHub's 30 req/min Code Search limit, and absorbs rate-limit headers. See [`§5 LAW-3`](#OC-LAW-3).

## 3. What it is NOT {#OC-§3}

- **NOT a credential store.** It does not retrieve, retain, transmit, log, or return any raw credential — only the SHA-256 fingerprint, the provider's fixed public prefix (never any secret characters), and the public repo/file pointers.
- **NOT a validator.** It never calls a provider API with a detected credential. Liveness is inferred from the recheck pass (does the hash still appear in the file?), never from authenticated probes.
- **NOT an offensive-security tool.** No exploitation, no pentest, no use of any found secret.
- **NOT a private-repo scanner.** Scope is public repositories indexed by GitHub Code Search only — no auth-walled endpoints, no cloning, no execution of repo code, no GitHub Enterprise.
- **NOT a rate-limit evader.** It does not rotate multiple PATs to multiply the budget (a GitHub AUP violation). For higher legitimate throughput, apply for GitHub Research Access.
- **NOT the `v1/` Python scraper.** `v1/` is reference only (see [`v1/DEPRECATED.md`](../v1/DEPRECATED.md)); do not run or extend it.

## 4. Architecture canon {#OC-§4}

```
                  ┌────────────────────────────────────────────────────┐
                  │                                                    │
   GitHub  ─►   1. Scan  ─►  2. Notify (gated)  ─►  3. Recheck  ───────┘
   Code Search                                       (every run)
   + Contents      └─ writes Findings           └─ writes
                                                   RemediationChecks
   leaker repo  ◄─── private advisory, else issue (only when auto_inform=true)

   ┌─────────────┐        ┌──────────────────────────────┐        ┌──────────────┐
   │ Cli         │        │ Shared (library)             │        │ Blazor       │
   │ `opencreds` │──uses──│ Db · Scraper-DTOs · Patterns │──uses──│ Server UI    │
   │ scan/notify │        │ NoticeService · GitHubClient │        │ Findings/Viz │
   │ /recheck    │        │ OpenCredentialsContext (EF)  │        │ /Settings    │
   └──────┬──────┘        └───────────────┬──────────────┘        └──────┬───────┘
          │                               │                              │
          └───────► SQL Server `OpenCredentials` on mindattic-01 ◄───────┘
                    (ScannerControl row coordinates pause/resume)
```

### 4.1 Projects
- **`OpenCredentials.Shared`** ([`v2/Shared/`](../v2/Shared/)) — library: EF Core entities, DbContext, the `Db` persistence facade, detection patterns, notice service, GitHub client, settings. Consumed by both front doors.
- **`OpenCredentials.Cli`** ([`v2/Cli/`](../v2/Cli/)) — the `opencreds` executable: arg parsing, interactive + headless modes, the 3-phase pipeline, interactive TUI menu, heartbeat, HTML report.
- **`OpenCredentials.Blazor`** ([`v2/Blazor/`](../v2/Blazor/)) — Blazor Server review UI: Findings table, Visualizations (KPIs + charts), Settings (pause/resume + per-type auto-inform).

### 4.2 Domain model (NOUNS)
EF entities are defined in [`v2/Shared/Entities.cs`](../v2/Shared/Entities.cs); mapping in [`v2/Shared/OpenCredentialsContext.cs`](../v2/Shared/OpenCredentialsContext.cs).
- **Finding** — one detected leak, keyed by `(KeySha256, RepoFullName, FilePath)`. Carries provider, exposure type, model hint, repo/file pointers, key prefix + length, first/last-seen. Never the secret.
- **ScannedFile** — a `(repo, path)` claim row; the atomic unit of concurrency-safe work distribution between scanners.
- **Notice** — a disclosure record keyed by `(KeySha256, RepoFullName, FilePath, Channel)` with status `sent`/`failed`. `Channel` is `github_issue` (public courtesy issue) or `github_advisory` (private security advisory).
- **RemediationCheck** — a time-stamped recheck result per finding (`present`/`removed`/`repo_gone`/`file_gone`/`fetch_failed`/`blocked` — `blocked` is a non-rate-limit 403 and is not rechecked again).
- **ExposureType** — the broad category lookup (`ApiKey`, `ConnectionString`, `PrivateKey`, `PlainTextPassword`), each with an `AutoInform` gate. Canon-as-data: see [`docs/data/exposure_types.json`](data/exposure_types.json).
- **ScannerControl** — single-row cross-process control surface: `RequestedState`, heartbeat, current label.
- **ProviderPattern** — one detection rule (provider, exposure type, regex, search needle, model hints) in [`v2/Shared/Patterns.cs`](../v2/Shared/Patterns.cs). Code-owned (regexes), keyed by `Provider`.

### 4.3 Key services (VERBS)
- **`Scraper.RunAsync`** ([`v2/Cli/Scraper.cs`](../v2/Cli/Scraper.cs)) — the 3-phase pipeline: scan (search → claim → fetch → `ScanContent` → upsert), `SendPendingNoticesAsync` (gated by auto-inform), `RecheckRemediationsAsync`. Writes the HTML report each pass.
- **`Db`** ([`v2/Shared/Db.cs`](../v2/Shared/Db.cs)) — persistence facade over `IDbContextFactory<OpenCredentialsContext>`; atomic `ClaimScan`/`ReleaseScan`, `UpsertFinding`, notice/recheck reads & writes, exposure-type auto-inform get/set, scanner control + heartbeat.
- **`NoticeService.SendVulnerabilityReportAsync`** ([`v2/Shared/NoticeService.cs`](../v2/Shared/NoticeService.cs)) — the disclosure path both front doors use (the CLI notify pass and the Findings page Send/Retry button). Advisory-first: skips if either channel already has a `sent` notice; otherwise calls `GitHubClient.TryOpenSecurityAdvisoryAsync` (`POST /repos/{owner}/{repo}/security-advisories/reports`, private vulnerability reporting) and records channel `github_advisory`. Only a 404/403/422 (feature unavailable; a 403 carrying rate-limit headers does not count) falls back to `SendAsync`. Any other advisory failure is recorded as a `failed` advisory and is retried privately — it never falls back to a public issue.
- **`NoticeService.SendAsync`** — the public-issue fallback: idempotent issue-open + notice persistence (channel `github_issue`); renders the courtesy template and calls `GitHubClient.OpenIssueAsync`.
- **`GitHubClient`** ([`v2/Shared/GitHubClient.cs`](../v2/Shared/GitHubClient.cs)) — `SearchCodeAsync`, `FetchFileAsync`, `RefetchAsync`, `OpenIssueAsync`, `TryOpenSecurityAdvisoryAsync`; all rate-limit handling funnels through `HandleRateLimitAsync`. An internal constructor taking an `HttpMessageHandler` is the test seam for a fake GitHub API.
- **`GitHubTokenProvider`** ([`v2/Shared/GitHubTokenProvider.cs`](../v2/Shared/GitHubTokenProvider.cs)) — resolves the PAT via `MindAttic.Vault` → User Secrets → `GITHUB_TOKEN` → legacy settings.json.

### 4.4 Persistence
One SQL Server database, `OpenCredentials` on mindattic-01, opened by both front doors through `OpenCredentialsSettings.ResolveConnection` ([`v2/Shared/OpenCredentialsSettings.cs`](../v2/Shared/OpenCredentialsSettings.cs)). The first source that names a connection wins: the CLI's `--connection`, the `OPENCREDS_DB` env var, the Vault Database setting (blank, or a seeded LocalDB/Azure SQL value, counts as unset), MindAttic Vault's Databases entry `OpenCredentials` (`app_opencredentials`, password from a DPAPI-sealed passwordFile), then `ConnectionStrings:OpenCredentials` from host configuration. There is no code default; when nothing names a database the tools stop with one line naming the Vault entry. No connection string is ever written to the plain-text settings file. Tests never touch it (in-memory EF).

## 5. The Laws {#OC-§5}

> This project **inherits** the org-wide [MindAttic House Rules](../../MindAttic.HouseRules.md). Where a house law applies it is cited inline (`[see HOUSE-LAW-n]`) and NOT restated. The laws below are OpenCredentials-specific.

### {#OC-LAW-1} OC-LAW-1 — Non-retention is enforced in code, not policy
The raw credential match exists in exactly one local variable, is reduced to `(SHA-256, public prefix, length)` by `Scraper.Fingerprint` — the public prefix is only the provider's fixed, documented token prefix (`ghp_`, `npm_`, `AKIA`, `sk-`, `key-`; nothing from the secret part), the URI scheme for a connection string, and empty for a plaintext password (`Patterns.PublicPrefix`), and is dropped (`rawKey = null!`) before scope exit. It is never written to disk, logged, serialized, returned from a function, or persisted. This is the project's prime directive and an IRB-defensible property. (Extends org-wide secret hygiene — [see HOUSE-LAW-3](../../MindAttic.HouseRules.md#HOUSE-LAW-3).)

### {#OC-LAW-2} OC-LAW-2 — Disclosure is opt-in per exposure type; review precedes action
Every `ExposureType.AutoInform` defaults to `false`. The auto-notify pass (`Scraper.SendPendingNoticesAsync`) discloses ONLY for types a human has flipped on in the Web UI. Filing a public issue against an innocent repo is reputational harm, so review-then-act is the safe default. This is a project-specific specialization of [HOUSE-LAW-2 (soft-disable / reversible by default)](../../MindAttic.HouseRules.md#HOUSE-LAW-2).

### {#OC-LAW-3} OC-LAW-3 — The scanner never crashes on a rate limit
All GitHub rate-limit handling funnels through `GitHubClient.HandleRateLimitAsync` (honors `Retry-After`, `X-RateLimit-Remaining=0`/`Reset`, falls back to a 60s secondary back-off). The `--loop` mode rides this out indefinitely; an unexpected pass failure is logged and the loop continues. Indefinite, self-pacing operation is the contract.

### {#OC-LAW-4} OC-LAW-4 — No credential validation, ever
The tool never calls a provider API with a detected credential. Remediation liveness is inferred solely by re-fetching the public file and re-hashing (`RecheckRemediationsAsync`), never by an authenticated probe. Do not rotate multiple PATs to evade rate limits (GitHub AUP).

### {#OC-LAW-5} OC-LAW-5 — One engine, many front doors, one race-safe database
The CLI and Blazor app register the identical `Shared` engine and read/write the same SQL Server database (`OpenCredentials` on mindattic-01, resolved once by `OpenCredentialsSettings.ResolveConnection`). Concurrent scanners coordinate through atomic `ClaimScan` (PK-uniqueness) and the single `ScannerControl` row; pause/resume works from either surface. (Project realization of [HOUSE-LAW-6](../../MindAttic.HouseRules.md#HOUSE-LAW-6).)

### {#OC-LAW-6} OC-LAW-6 — Credentials resolve through MindAttic.Vault
The GitHub PAT is resolved by `GitHubTokenProvider` via the `MindAttic.Vault` configuration source (then User Secrets, then `GITHUB_TOKEN`, then a deprecated legacy file). No token is committed; the repo `.gitignore` defends against a stray `settings.json`. (Direct application of [HOUSE-LAW-3](../../MindAttic.HouseRules.md#HOUSE-LAW-3).)

## 6. Verified state {#OC-§6}

Build/test evidence recorded 2026-10-03 (dotnet SDK 10.0.400, TFM net9.0, Windows PowerShell 5.1):

- **Build: GREEN.** `dotnet build OpenCredentials.sln -c Release` → **Build succeeded, 0 Warning(s), 0 Error(s)** (all four projects: `Shared` → `net9.0/OpenCredentials.Shared.dll`, `Cli` → `net9.0/opencreds.dll`, `Blazor` → `net9.0/OpenCredentials.Blazor.dll`, `Tests` → `net9.0/OpenCredentials.Tests.dll`).
- **Tests (1.0 coverage):** `dotnet test OpenCredentials.sln` runs [`v2/Tests/OpenCredentials.Tests.csproj`](../v2/Tests/OpenCredentials.Tests.csproj) (NUnit + bUnit) against a fake GitHub API (in-process `HttpMessageHandler`) and an in-memory EF Core database — no network, no database server. Coverage by area: detection (`PatternsTests`: every provider pattern with synthetic positives and near-miss negatives, `WithPasswords` composition), non-retention (`ScraperScanContentTests`: fingerprint fields, and no finding field ever holds the raw key), the scan pass (`ScraperRunPassTests`: needle grouping, provider filter, claim/release retry, per-needle cap, commit sha), the `Db` facade (`DbFacadeTests`: upserts, `ClaimScan`/`ReleaseScan`, scanner control, remediation reads, auto-inform), notify and remediation recheck (`ScraperNotifyRecheckTests`), `NoticeService` rendering and disclosure (`NoticeServiceRenderingTests`, `NoticeServiceDisclosureTests`, `NotifyPassTests`, `FindingsPageTests`), `GitHubClient` HTTP status mapping (`GitHubClientHttpTests`) and the Vault settings and database resolution (`LampSettingsTests`). That moves OC-US-A1, A2, A3, C1, C2 and E3 to ✅ ([USER_STORIES.md](USER_STORIES.md)); not test-proven: the Review UI pages other than the Findings Send button, the Visualizations math (OC-T9 was closed wont-do), the scanner loop's 403 handling and the headless exit code, so OC-US-D1, D2, D3, E1 and E2 stay 🟡. The 14-pass count recorded 2026-10-03 predates this suite; the orchestrator's full-suite run on main is the current result.
- **Runtime evidence:** the `--headless` one-shot CLI mode is runnable and CI-shaped (exits non-zero on a failed pass). Persistence is SQL Server: the `OpenCredentials` database on mindattic-01 (since OC-T52/OC-T101; the decommissioned Azure SQL server and its code default are gone); the root files `findings.db*` (legacy SQLite, untracked and gitignored since OC-T33) and `findings.htm` are not read by v2.
- **Deployed end-to-end run (OC-T62, 2026-12-06):** `release-app.ps1 -Repo OpenCredentials` published the Release build flat to `R:\Apps\OpenCredentials` (`opencreds.exe` + `OpenCredentials.Blazor.exe`; `.publish.json` commit `ca00b9f`). From there, `opencreds.exe --headless --no-notify --max-per-provider 5 --max-rechecks 5 --verbose` resolved Vault's Databases entry `OpenCredentials` (`app_opencredentials` on mindattic-01), ran `Migrate()` (start: 0 findings, 0 scanned files), searched every needle, rechecked 5 findings and **exited 0** after 374 s: **66 findings, 180 scanned files** stored, `findings.htm` written (52 KB). `--no-notify` kept the notify pass off, so nothing was sent to any repo. `OpenCredentials.Blazor.exe --urls http://localhost:50677` then logged "No migrations were applied. The database is already up to date." and served Findings (`/`, 200), Visualizations (`/visualizations`, 200: KPIs, by-provider table, remediation mix) and Settings (`/settings`, 200: "66 findings, 180 scanned files", scanner liveness) with no `fail:` log line. Caveat: a user-level `OPENCREDS_DB` environment variable on the dev box still names `(localdb)\MSSQLLocalDB` and wins over Vault (the first attempt failed on LocalDB); the run cleared it for its own processes only.

> `tools/codex.ps1 doctor` checks that every file path cited in this bible exists on disk.

## 7. Active frontier {#OC-§7}

- **Testing gap (closed for the 1.0 pipeline):** non-retention ([LAW-1](#OC-LAW-1)), detection, the scan pass, remediation rechecks and the scan claim ([LAW-5](#OC-LAW-5), claimed in sequence over in-memory EF; the race itself rests on the SQL Server primary key) are now test-proven, and [RFC 0001](rfc/0001-verification-harness.md) is done. Remaining unproven: the Review UI pages beyond the Findings Send button, Visualizations, the scanner loop's 403 handling and the headless exit code (OC-US-D1, D2, D3, E1, E2 stay 🟡).
- **Open epics:** see Epics in [USER_STORIES.md](USER_STORIES.md) — Detection, Disclosure, Remediation tracking, Review UI, Operations.

## 8. Quality bar {#OC-§8}

A feature is **done** (`✅`) only when:
1. `dotnet build OpenCredentials.sln -c Release` is clean (no new warnings in changed files).
2. A test or a reproducible run proves the behavior — and the story in [USER_STORIES.md](USER_STORIES.md) names that evidence. (Org-wide: [HOUSE-LAW-8](../../MindAttic.HouseRules.md#HOUSE-LAW-8).)
3. The non-retention invariant ([LAW-1](#OC-LAW-1)) is preserved — no new code path persists, logs, or returns a raw match.
4. Anything touching disclosure respects the auto-inform gate ([LAW-2](#OC-LAW-2)).
5. Versioning, when bumped, follows whole-number rules ([HOUSE-LAW-1](../../MindAttic.HouseRules.md#HOUSE-LAW-1)).

## 9. Glossary {#OC-§9}

- **Exposure type** — broad category of a leak: `ApiKey`, `ConnectionString`, `PrivateKey`, `PlainTextPassword`. Carries the `auto_inform` gate. Canon: [`docs/data/exposure_types.json`](data/exposure_types.json).
- **Provider** — the specific source of a credential (`anthropic`, `aws-access-key`, `postgres-uri`, …); maps to one `ProviderPattern`.
- **Finding** — a detected leak, identified by SHA-256 fingerprint + repo + file path. Never contains the secret.
- **Fingerprint** — `(SHA-256 hex, public prefix, length)` computed from a raw match; the only thing persisted. The public prefix is the provider's fixed token prefix, the URI scheme, or empty — never a character of the secret.
- **Notice** — a disclosure sent to the leaker's repo: a courtesy GitHub issue (`github_issue`) or a private security advisory (`github_advisory`).
- **Remediation check** — a re-fetch + re-hash that determines whether a previously-found leak is still present.
- **auto_inform** — per-exposure-type boolean gate; when `false` (default) the CLI never auto-discloses findings of that type.
- **ScannerControl** — the single DB row that lets the Web UI pause/resume any running scanner.
- **Heartbeat** — periodic `LastHeartbeatUtc` + `CurrentLabel` write so the UI can show scanner liveness.
- **Headless / one-shot** — `--headless` with no `--loop`: a single CI-friendly pass that exits non-zero on failure.
- **MindAttic.Vault** — shared configuration source resolving secrets from `%APPDATA%\MindAttic\...`.
