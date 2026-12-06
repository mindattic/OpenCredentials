---
layer: release
status: living
---
# OpenCredentials — Release charter

> The one finish line this repo is working toward. Every open ticket in this repo sits under one of the epics
> below, and every epic is part of the milestone. Work that does not fit is out of scope until this milestone is
> reached (owner, 2026-11-27, MAT-T319).

## 1. What this is
A local, public-service credential-leak pipeline: the `opencreds` CLI scans public GitHub for exposed credentials,
keeps only a SHA-256 fingerprint, optionally discloses to the leaker (private advisory first, courtesy issue as
fallback) and rechecks remediation; a Blazor Server review UI shares the same database. For the owner, run locally.

## 2. The milestone: OpenCredentials 1.0 — verified local scanner {#milestone}
- **Milestone:** MS-24, "OpenCredentials 1.0 verified local scanner"
- **Published means:** internal tool on `<Release folder>\OpenCredentials` (CLI + review UI on
  `http://localhost:50677/`), started from `run.bat`. Not hosted anywhere.
- **The natural stopping point:** the deployed app runs against the local SQL Server `OpenCredentials` database
  (Azure is gone), and the laws that make it safe to run — non-retention (OC-LAW-1), review before disclosure
  (OC-LAW-2), race-safe claims (OC-LAW-5) and correct remediation states — are proven by NUnit tests rather than
  by code structure alone. That closes RFC 0001 and leaves a tool the owner can leave scanning without worrying
  about it leaking or mis-disclosing.

## 3. Done when (acceptance checks)
1. build — `OpenCredentials.sln` builds clean on main.
2. exists — `<Release folder>\OpenCredentials` holds the deployed CLI and review UI.
3. (tracked by epic OC-T56, not a milestone check) — the NUnit suite in `v2/Tests` covers fingerprinting, the scan pass, Db claims, notify/recheck,
   NoticeService rendering and GitHubClient status mapping, and passes.
4. signoff — the owner runs a scan pass and opens the review UI against the local SQL database end to end.

## 4. Epics, in priority order
| Priority | Epic (ticket) | What it delivers | Features |
|---|---|---|---|
| 900 | OC-T55 Local SQL database | The app runs on local SQL Server, docs say so, deployed build verified, no third-party leak data in the repo | OC-T57 Local database default (990), OC-T58 Deployed end-to-end run (980), OC-T66 No third-party leak data in the repo (970) |
| 800 | OC-T56 Scanner promises proven | RFC 0001 finished: every law proven by tests; 1.0 polished and signed off | OC-T59 Non-retention and scan pass (890), OC-T60 Persistence and concurrency (880), OC-T61 Disclosure and remediation (870), OC-T67 Polish and release 1.0 (860) |

This milestone is the finished product; the whole product, built and unbuilt, is in [SPEC.md](SPEC.md).

## 5. Out of scope (not before this milestone)
- Nothing is deferred. The former out-of-scope items (hosting, MindAttic.Log adoption, tests for plumbing no law
  depends on, generic sweeps, new providers, Research Access, private or non-GitHub sources, credential validation,
  the `v1/` scraper) are permanent and listed on SPEC §2.2 "Never in the product".

## 6. Current verified state
- Run menu over the shared deploy-lib; Debug and Release deployed to `R:\MindAttic\Apps\OpenCredentials`
  (7f4253f, 2026-11-26).
- NUnit suite exists (OC-T16): disclosure routing, notify pass, auto-inform gate, LAMP settings, and every
  detection pattern (OC-T2, `PatternsTests.cs`).
- Two bughunts landed (65b779c, 7bda6f2): KeyPrefix keeps only the public prefix, claims released on failures,
  403 handling, loop limit guard. Live-refresh loops survive DB exceptions (OC-T51); invariant report CSS (OC-T50).
- The database is Vault's Databases entry `OpenCredentials` on mindattic-01 (OC-T52, OC-T101); no code default.
  Known gap: README and BIBLE still say Azure SQL (OC-T20 fixes this).

## 7. Decision record
- 2026-11-27 — charter drafted from README/BIBLE/RFC 0001/tickets; Legion vote: Approve, 9/9 voters, plurality quorum reached, consensus 1.0; no dissent.
- Triage: 24 open → done 1 (OC-T53), duplicate 0, wont-do 15, kept 8 (OC-T52 and OC-T20 reworded), +1 new task (OC-T62).
- 2026-11-30 — MAT-T360 consolidation: 18 open → done 0, superseded 0, wont-do 0, kept 18; spec: built 17,
  active 13 tasks, next milestones 0 stories (MS-24 is the finished product). OC-T64 joined MS-24 under OC-T66.
