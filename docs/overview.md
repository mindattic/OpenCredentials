# OpenCredentials

Public-service credential-leak detection for GitHub: find exposed API keys and connection strings, file a courtesy notice with the repo owner, and measure whether the leak gets fixed, without ever storing the secret.

[![.NET 9](https://img.shields.io/badge/.NET-9-512BD4)](https://dotnet.microsoft.com/) [![Blazor Server](https://img.shields.io/badge/UI-Blazor%20Server-5C2D91)](#web-ui) [![SQL Server](https://img.shields.io/badge/storage-SQL%20Server%20(mindattic--01)-CC2927)](#database) [![Status active](https://img.shields.io/badge/status-active-2ea44f)](BIBLE.md) [![License none](https://img.shields.io/badge/license-none-lightgrey)](#license)

```text
                ┌──────────────────────────────────────────────────┐
                │                                                  │
   GitHub  ─►   1. Scan  ─►  2. Notify (gated)  ─►  3. Recheck  ───┘
   Code Search                                       (every run)
   + Contents      └─ writes findings           └─ writes
                                                   remediation_checks
   leaker repo  ◄─── private advisory, else courtesy issue (only when auto-inform is on)

   raw match ─► SHA-256 + scheme prefix ─► discarded inside one function
```

OpenCredentials runs on your own machine against public GitHub; there is no hosted instance. Build it and open the review UI with `.\run.bat`.

## Scope

The complete product, every epic, feature and story built or still to build, is in [SPEC.md](SPEC.md). The finish
line, milestone MS-24 "OpenCredentials 1.0 verified local scanner", is in [RELEASE.md](RELEASE.md); it is also the
finished product.

## Why

- Close the gap between provider secret scanning and nobody at all: a third party that sees the leak, tells the owner politely, and checks back.
- Tell owners without making things worse: the notice carries only a SHA-256 fingerprint and scheme prefix, never the secret.
- Stay out of trouble with false positives: no notice goes out for a category until a human turns auto-inform on.
- Get research numbers for free: leak rate per provider, time to remediate and notice-to-fix conversion fall out of normal runs.
- Run it unattended: a headless loop rides out GitHub rate limits and can be paused from the web UI.

## Features

### Scan

- Searches GitHub Code Search for regex-matched credential patterns across four exposure types: API keys, connection strings, private keys and (opt-in) plaintext passwords.
- Covers LLM and cloud API keys, GitHub PATs, payment, messaging and package-registry tokens, database URIs with inline credentials, and PEM private keys (`v2/Shared/Patterns.cs`).
- Hashes each raw match with SHA-256 and drops it in the same function; nothing is validated against a provider API.

### Notify

- Disclosure is advisory-first. `NoticeService.SendVulnerabilityReportAsync`, which both the CLI notify pass and the web UI's Send/Retry button call, first files a private vulnerability report (`POST /repos/{owner}/{repo}/security-advisories/reports`) and records a `github_advisory` notice.
- Only when GitHub says private vulnerability reporting is unavailable for the repo (404, 403 or 422) does it fall back to `NoticeService.SendAsync`, which opens a public courtesy issue and records a `github_issue` notice. Any other advisory failure (server error, rate limit, network) is recorded as a failed advisory and retried privately on the next pass or Retry; it never falls back to a public issue.
- A finding is disclosed once: if either channel already has a `sent` notice, sending again is a no-op.
- Fires automatically only for exposure types switched to auto-inform; any finding can also be sent by hand from the web UI.

### Recheck

- Every pass re-fetches previously found files to see whether the hash is still there, recording each check so time-to-remediate and check-backs-until-fixed can be measured.

### Review UI

- Findings: a paginated, live-updating table of every finding with notice and remediation status and a per-row Send button.
- Visualizations: KPIs plus cumulative, time-to-remediate, check-back, per-provider and remediation-status charts.
- Settings: scanner pause and resume, scanner heartbeat age, and per-type auto-inform toggles.

## Quick start

Prerequisites: the .NET 9 SDK, the MindAttic Vault Databases entry `OpenCredentials` on this machine (it opens the `OpenCredentials` database on mindattic-01 as `app_opencredentials`; see [Database](#database)), and a fine-grained GitHub PAT with public-repo read (plus `Issues: write` if you want notices filed).

```powershell
git clone https://github.com/mindattic/OpenCredentials.git
cd OpenCredentials
dotnet build OpenCredentials.sln -c Release

$env:GITHUB_TOKEN = "github_pat_..."

# One scan / notify / recheck pass, then exit
dotnet run --project v2/Cli -- --headless

# Review what it found
.\run.bat
```

The CLI writes findings to the `OpenCredentials` database on mindattic-01 and regenerates `findings.htm`. `run.bat` opens the run menu; `3` (Run Release) starts the deployed web UI at `http://localhost:50677/`. Nothing is sent to anyone until you turn on auto-inform for a category or press Send on a finding.

## How it works

Each invocation runs three phases in order and stores everything in the `OpenCredentials` SQL Server database on mindattic-01 (see [Database](#database) for how it is found and overridden):

1. Scan. Query GitHub Code Search for each pattern's needle, fetch matching files, run the regexes, and store metadata plus the SHA-256 of each match.
2. Notify. For exposure types with auto-inform on, disclose unnotified findings (private advisory first, courtesy issue as fallback), up to `--max-notices` per run.
3. Recheck. Re-fetch earlier findings and record whether the hash is still present, up to `--max-rechecks` per run.

The default mode loops every 60 seconds with an interactive menu; `--headless` drops the menu and pairs with `--loop` for daemon or sidecar use.

```text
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

Three projects, one solution (`OpenCredentials.sln`):

- `OpenCredentials.Shared` (`v2/Shared/`): EF Core entities, `OpenCredentialsContext`, the `Db` persistence facade, detection patterns (`Patterns.cs`), `NoticeService`, `GitHubClient`, `GitHubTokenProvider`, settings. Used by both front doors.
- `OpenCredentials.Cli` (`v2/Cli/`): the `opencreds` executable. Argument parsing, interactive and headless modes, the three-phase pipeline (`Scraper.cs`), the interactive menu (`Menu.cs`), the heartbeat writer, and the HTML report renderer (`Report.cs`).
- `OpenCredentials.Blazor` (`v2/Blazor/`): the Blazor Server review UI with Findings, Visualizations and Settings tabs.

The CLI and the web app read and write the same database. EF Core and SQL Server's MVCC make concurrent access from several CLI instances (for example an interactive session plus a `--headless --loop` sidecar) race-safe. Pause and resume coordinate through the single `ScannerControl` row.

The full domain model and the project Laws are canon in [docs/BIBLE.md](BIBLE.md) section 4.

## Exposure types

Findings fall into four types via the `ExposureTypes` lookup table, joined to `Findings.ExposureType`. The catalog itself is canon-as-data at [`docs/data/exposure_types.json`](docs/data/exposure_types.json), validated against `docs/data/_schema/exposure_type.schema.json`. Summary:

| Type | What it covers | Auto-inform default |
| --- | --- | --- |
| `ApiKey` | Provider tokens: Anthropic, OpenAI (including legacy), Google Gemini, AWS access keys, GitHub PATs (classic, fine-grained, OAuth and app variants), Stripe live secret and restricted, Slack bot, user and webhook, Discord webhooks, Twilio, SendGrid, Mailgun, npm, PyPI, DigitalOcean PAT and OAuth, Shopify private and access, Square access and secret, JWT | `false` |
| `ConnectionString` | Postgres, MySQL, MongoDB and Redis URIs containing inline `user:pass@host` | `false` |
| `PrivateKey` | PEM-encoded private key blocks: RSA, OpenSSH, EC, PGP | `false` |
| `PlainTextPassword` | Contextual `password = "..."` literals plus opt-in shape patterns. Enabled only with `--include-passwords` because of the false-positive rate | `false` |

Every type defaults to auto-inform off, so the CLI's auto-notify pass does nothing until you switch a category on in the web UI. This is deliberate: a false positive that auto-files a public issue against an innocent repo does real reputational harm. You review, then approve. The web UI can switch a whole category to auto-inform, send notices per finding, or both.

## Research ethics and non-retention

- Scope. Public repositories indexed by GitHub Code Search only. No private data, no auth-walled endpoints, no cloning, no execution of repo code.
- Non-retention is enforced in code. The raw regex match is bound to a local variable, used to compute SHA-256 and a short scheme prefix, then dropped. It is never written to disk, logged, serialized or returned from a function. See `ScanContent` in [v2/Cli/Scraper.cs](../v2/Cli/Scraper.cs).
- No validation. The tool never calls provider APIs with detected credentials. Liveness is inferred from the recheck pass (does the hash still appear in the file?), not from authenticated probes.
- Disclosure. The Notify pass and the web UI's Send button file a private vulnerability report on the leaker's repo when it has private vulnerability reporting enabled, and otherwise open a public courtesy issue. The body is Markdown, links to the offending file, and includes only the SHA-256 fingerprint and scheme prefix. The issue fallback mentions the repo owner so GitHub emails them.
- IRB note. Opening an issue or advisory on someone's repo is a third-party disclosure act; for a thesis committee, document it in your IRB submission. The `Notices` and `RemediationChecks` tables keep the audit trail of what was sent, when, to whom, and what happened next.

The project began as a Masters-thesis dataset on LLM API key prevalence and now covers the broader credential surface.

### Methodology precedent

The hash-and-discard method follows Meli, M., McNiece, M. R., and Reaves, B. (2019), How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories, NDSS: [ndss-symposium.org](https://www.ndss-symposium.org/ndss-paper/how-bad-can-it-git-characterizing-secret-leakage-in-public-github-repositories/).

## Usage

### Scanner CLI

```powershell
dotnet build v2/Cli
# Token resolution is automatic (see GitHub PAT below). GITHUB_TOKEN is the simplest override:
$env:GITHUB_TOKEN = "github_pat_..."

# Interactive (default): scans every 60s in the background; the menu accepts
# [p]ause, [r]esume, [s]tatus, [q]uit. Pause/resume use the same ScannerControl
# row the Blazor Settings tab uses.
dotnet run --project v2/Cli

# Headless sidecar: no menu, loops indefinitely, obeys ScannerControl
dotnet run --project v2/Cli -- --headless --loop 5m

# Headless one-shot: single pass and exit (CI-friendly)
dotnet run --project v2/Cli -- --headless

# Override the database (defaults to Vault's Databases entry OpenCredentials, on mindattic-01)
dotnet run --project v2/Cli -- --connection "Server=...;Database=..."

# Opt into PlainTextPassword patterns (high false-positive rate)
dotnet run --project v2/Cli -- --include-passwords --loop 1h
```

The project's `/scan` agent skill ([.claude/skills/scan/SKILL.md](../.claude/skills/scan/SKILL.md)) launches `--headless --loop 60` in the background and tails `scan-run.log`.

| Flag | Meaning |
| --- | --- |
| `--headless` | No interactive menu. Loops with `--loop`, otherwise runs one pass and exits. Obeys `ScannerControl.RequestedState`, so the web UI can still pause it. |
| `--loop INTERVAL` | Sleep `INTERVAL` between passes: `60`, `30s`, `5m`, `1h`, `1d`. Rate limits are absorbed internally (Retry-After, then primary reset, then a 60s secondary back-off); the loop never crashes on a 403. Defaults to 60s in long-lived modes. |
| `--connection "conn-string"` | Override the SQL Server connection for this run. Without it the CLI uses `OPENCREDS_DB`, then the Vault Database setting, then Vault's Databases entry `OpenCredentials` (see [Database](#database)). |
| `--report PATH` | Output `.htm` report path (default `findings.htm`, regenerated each pass from the full database). |
| `--max-per-provider N` | Cap per-needle file fetches per pass (default 50). |
| `--max-rechecks N` | Cap remediation rechecks per run (default 100). |
| `--no-recheck` | Skip the recheck phase. |
| `--max-notices N` | Cap auto-notices per run (default 25). Only fires for types with auto-inform on. |
| `--no-notify` | Skip the notify phase. |
| `--include-passwords` | Opt into the contextual and shape-based PlainTextPassword patterns. |
| `--provider X` | Narrow to one or more providers (repeatable). |
| `-v`, `--verbose` | Extra configuration logging. |

### Web UI

```powershell
dotnet run --project v2/Blazor
```

Default URLs are `https://localhost:50676` and `http://localhost:50677` (see `v2/Blazor/Properties/launchSettings.json`).

- Findings. Paginated table of every finding: exposure type, provider, repo, file, first-seen date, notice status, remediation status and check-back count. The per-row Send button files a notice by hand. Live-updates every 3 seconds while open.
- Visualizations. KPI strip (exposed LLM credentials, filed issues, remediated, percent remediated, average time to remediate, average check-backs until remediated) plus charts: cumulative findings vs notices vs remediations, time-to-remediate distribution, check-backs histogram, by-provider breakdown and remediation-status donut. Same live polling.
- Settings. Scanner pause and resume (the same `ScannerControl` row the CLI menu uses) plus auto-inform toggles per exposure type. The scanner heartbeat age shows whether the sidecar is alive.

The web app opens the same database the CLI does, found the same way (see [Database](#database)); `appsettings.json` names no connection string. The notice template is the Notice title and Notice body settings on the OpenCredentials tab of MindAttic.Vault.Desktop (`OpenCredentials:NoticeChannel`, `NoticeTitle` and `NoticeBody` from an old `appsettings.json` are imported into them once); their defaults are in [v2/Shared/NoticeService.cs](../v2/Shared/NoticeService.cs).

### run.bat

The MindAttic run menu (`run.bat` on a double-click, or `run.ps1`): `1` Redeploy builds Release and deploys the web UI and the `opencreds` CLI to `<Release folder>\OpenCredentials` (`R:\Apps\OpenCredentials` here; what `/release` does), `2` Run Debug builds Debug and starts the UI from the repo's `bin` in this console (Development environment; Debug is never deployed), `3` Run Release starts the deployed UI on its own. Both listen on `https://localhost:50676` and `http://localhost:50677`; open that in a browser. `13` redeploys, then runs Release. It does not start the CLI scanner; run `opencreds.exe` from the deployed folder for that.

```powershell
.\run.bat
.\run.ps1 -Redeploy -RunRelease
```

## Configuration

### Database

The CLI and the web app open one SQL Server database, `OpenCredentials` on mindattic-01, the MindAttic SQL Server reached over the tailnet. There is no code default and no local SQL Server or LocalDB. The connection is the first of these that names one (`OpenCredentialsSettings.ResolveConnection` in [v2/Shared/OpenCredentialsSettings.cs](../v2/Shared/OpenCredentialsSettings.cs)):

1. `--connection "conn-string"` (CLI only).
2. The `OPENCREDS_DB` env var.
3. The Database setting on the OpenCredentials tab of MindAttic.Vault.Desktop. Leave it blank to use the entry below; an old LocalDB or Azure SQL value the earlier code seeded counts as blank.
4. MindAttic Vault's Databases entry `OpenCredentials`: server mindattic-01, database `OpenCredentials`, user `app_opencredentials`, its password read from a passwordFile sealed with DPAPI for your Windows user, so it is never in a settings file or in the repo.
5. `ConnectionStrings:OpenCredentials` from the host's configuration (a deployed host's environment).

If none names a database, the CLI exits with code 2 and one line saying to add the Databases entry `OpenCredentials` in MindAttic Vault or to set `OPENCREDS_DB` or `--connection`; the web app fails to start with the same line. A connection string is never copied into the plain-text settings file.

### GitHub PAT

Token resolution is centralised in `GitHubTokenProvider`. The CLI and the web app try these sources in order:

1. `IConfiguration["MindAttic:Vault:Tokens:github"]`: App Service Application Settings or Azure Key Vault.
2. The `MindAttic.Vault` token store, `%APPDATA%\MindAttic\Tokens\tokens.json` (`{ "github": "github_pat_..." }`), the canonical local source.
3. The `GITHUB_TOKEN` env var.
4. Legacy `%APPDATA%\MindAttic\OpenCredentials\settings.json` with a `github_token` key. Deprecated; migrate to one of the above.

Scanning needs only public-repo read. The Notify pass additionally needs a token that may file private vulnerability reports and open issues on public repositories.

### Rate limits

GitHub authenticated rate limits:

- Primary REST: 5,000 requests per hour per token.
- Code Search: 30 requests per minute per token, the binding constraint.
- Issue and advisory-report creation: a stricter content-creation secondary limit.

The rate-limit handler respects `Retry-After`, `X-RateLimit-Remaining` and `X-RateLimit-Reset`, and falls back to a 60-second back-off for secondary limits with no hint. `--loop` mode rides this out indefinitely. Do not rotate several PATs to multiply the budget: that violates GitHub's Acceptable Use Policy. For more legitimate throughput, apply for GitHub Research Access.

## Version history

| Aspect | v1 (`v1/`) | v2 (`v2/`) |
| --- | --- | --- |
| Language | Python | C# on .NET 9 |
| Status | Reference only; do not run | Current |
| Storage | SQLite | SQL Server (`OpenCredentials` on mindattic-01) |
| Coverage | LLM keys only | LLM and cloud API keys, GitHub PATs, payment tokens, DB connection strings, PEM private keys, contextual passwords |
| Disclosure | `disclosure.py` | `NoticeService`: private vulnerability report first, public courtesy issue as fallback |
| Reporting | `report.py` (static HTML) | Live Blazor Server UI plus `Report.cs` HTML export |
| Front doors | One scraper process | CLI (`opencreds`) and Blazor UI sharing one engine (`OpenCredentials.Shared`) |

`v1/` dates from when the project ran two parallel scrapers (Python and an early C# version) against one SQLite database. It never gained the exposure-type coverage, and notify, recheck and the Blazor UI were C# only from the start. Do not run `v1/` code; it predates the current schema. [v1/DEPRECATED.md](../v1/DEPRECATED.md) maps every old file to its replacement.

### findings.db and findings.htm

Two artifacts at the repo root are not part of the current v2 persistence path:

- `findings.db`, `findings.db-shm`, `findings.db-wal`: a legacy, essentially empty SQLite database from the SQLite era. Current persistence is SQL Server only (`OpenCredentials` on mindattic-01), resolved in [v2/Shared/OpenCredentialsSettings.cs](../v2/Shared/OpenCredentialsSettings.cs) (see [Database](#database)). They are no longer tracked in git (`.gitignore` excludes `*.db`, `*.db-wal`, `*.db-shm`); a local copy may still exist. Do not treat them as live data.
- `findings.htm`: a committed historical snapshot of the report that [v2/Cli/Report.cs](../v2/Cli/Report.cs) regenerates on every pass (path set by `--report`). Regenerate it locally by running the CLI; `.gitignore` keeps future regenerations out of git.

## Project layout

```text
OpenCredentials/
├── v2/                           Current implementation (C# / .NET 9)
│   ├── Shared/                   OpenCredentials.Shared (library)
│   │   ├── Entities.cs           EF Core entity types
│   │   ├── OpenCredentialsContext.cs  DbContext + model config
│   │   ├── Db.cs                 Query/command facade used by both apps
│   │   ├── Finding.cs
│   │   ├── Notice.cs             Notice + RemediationCheck records
│   │   ├── NoticeService.cs      Advisory-first disclosure, issue fallback, notice persistence
│   │   ├── GitHubClient.cs       Search, fetch, refetch, open issue, file private vulnerability report
│   │   ├── GitHubTokenProvider.cs  MindAttic.Vault + env + legacy resolver
│   │   ├── Patterns.cs           ProviderPattern[] + ExposureTypes
│   │   ├── Settings.cs           Connection resolver entry + config paths
│   │   ├── OpenCredentialsSettings.cs  Vault settings + database resolution
│   │   └── Migrations/           EF Core migrations
│   ├── Cli/                      OpenCredentials.Cli (exe: opencreds)
│   │   ├── Program.cs            Arg parsing, interactive + headless modes
│   │   ├── Scraper.cs            3-phase pipeline (scan/notify/recheck)
│   │   ├── Menu.cs               Interactive menu: p/r/s/q keys
│   │   ├── Heartbeat.cs          Writes the ScannerControl heartbeat each pass
│   │   └── Report.cs             Renders findings.htm
│   ├── Blazor/                   OpenCredentials.Blazor (Blazor Server)
│   │   ├── Program.cs            DI + render pipeline
│   │   ├── VizData.cs            Visualizations data plumbing
│   │   ├── Components/
│   │   │   ├── Pages/            Findings.razor, Visualizations.razor, Settings.razor
│   │   │   └── CumulativeChart, HistogramChart, ProviderBarChart, DonutChart (.razor)
│   │   ├── wwwroot/app.css
│   │   └── appsettings.json
│   └── Tests/                    OpenCredentials.Tests (NUnit + bUnit; fake GitHub, in-memory EF)
├── v1/                           Python reference only; do not extend or run
├── docs/                         Codex canonical documentation (BIBLE, AMENDMENTS,
│                                 USER_STORIES, digest, data/, rfc/)
├── tools/                        codex.ps1 (digest + doctor), build-readme.ps1
├── screenshots/                  internal UI reference captures (not published here)
├── findings.db / .db-shm / .db-wal   legacy SQLite artifact (untracked, local only)
├── findings.htm                  last committed HTML report snapshot
├── run.ps1, run.bat              the run menu: redeploy, run Debug, run Release
└── OpenCredentials.sln           Shared + Cli + Blazor
```

## Building

```powershell
dotnet build OpenCredentials.sln -c Release
```

## Testing

```powershell
dotnet test OpenCredentials.sln
```

`v2/Tests/OpenCredentials.Tests` (NUnit + bUnit) runs against a fake GitHub API (an in-process `HttpMessageHandler`) and an in-memory EF Core database, so no test touches GitHub or a database server. Coverage by area: detection (`PatternsTests`: every provider pattern with synthetic positives and near-miss negatives, `WithPasswords` composition), non-retention (`ScraperScanContentTests`: fingerprint fields, and no finding field ever holds the raw key), the scan pass (`ScraperRunPassTests`: needle grouping, provider filter, claim/release retry, per-needle cap, commit sha), the `Db` facade (`DbFacadeTests`: upserts, `ClaimScan`/`ReleaseScan`, scanner control, remediation reads, auto-inform), notify and remediation recheck (`ScraperNotifyRecheckTests`), `NoticeService` rendering and disclosure (`NoticeServiceRenderingTests`, `NoticeServiceDisclosureTests`, `NotifyPassTests`, `FindingsPageTests`), `GitHubClient` HTTP status mapping (`GitHubClientHttpTests`) and the Vault settings and database resolution (`LampSettingsTests`). Not yet test-proven: the Review UI pages other than the Findings Send button, the Visualizations math (OC-T9 was closed wont-do), the scanner loop's 403 handling and the headless exit code, so OC-US-D1, D2, D3, E1 and E2 stay 🟡. See [docs/BIBLE.md](BIBLE.md) section 7 and [docs/rfc/0001-verification-harness.md](rfc/0001-verification-harness.md) (done).

## Limitations

- It does not retrieve, retain or transmit any credential.
- It does not validate credentials against provider APIs.
- It does not scan private repos, commits behind auth, or GitHub Enterprise.
- It does not rotate or cycle PATs to evade rate limits.
- It is not a pentest or offensive-security tool: it does detection, disclosure and measurement only.
- Its automated tests cover detection, non-retention, disclosure, remediation and the scan claim; the Review UI pages (beyond the Findings Send button), Visualizations, the scanner loop's 403 handling and the headless exit code are not yet test-proven (see [Testing](#testing)).

## Documentation

This repo follows the MindAttic Codex documentation standard: each fact lives in exactly one place.

| Layer | File | Purpose |
| --- | --- | --- |
| L0 | [docs/BIBLE.md](BIBLE.md) | What OpenCredentials is and is not, architecture canon, project Laws (`OC-LAW-*`), verified build and test state, glossary |
| L1 | [docs/AMENDMENTS.md](AMENDMENTS.md) | Pending decisions not yet folded into the bible (normally empty) |
| L2 | [`docs/USER_STORIES.md`](docs/USER_STORIES.md) | Test-cited stories (`OC-US-*`) |
| rfc | [docs/rfc](rfc) | Design notes, for example [0001-verification-harness.md](rfc/0001-verification-harness.md) |
| L5 | [`docs/data/exposure_types.json`](docs/data/exposure_types.json) | Canon-as-data for the `ExposureTypes` catalog |
| generated | [docs/BIBLE.digest.md](BIBLE.digest.md) | Produced by `tools/codex.ps1 digest`; never hand-edit |

Org-wide laws live in `MindAttic.HouseRules.md` in the workspace root and are inherited by reference from BIBLE section 5. Agents and contributors: start with [AGENTS.md](../AGENTS.md). Run `powershell -NoProfile -File tools/codex.ps1 doctor` after editing anything under `docs/`.

## License

This repository has no LICENSE file; all rights are reserved.

Part of [MindAttic](https://mindattic.com) — see more projects at [github.com/mindattic](https://github.com/mindattic). Related: [MindAttic.Vault](https://github.com/mindattic/MindAttic.Vault) (token resolution).
