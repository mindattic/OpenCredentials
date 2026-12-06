---
codex: 1
project: OpenCredentials
code: OC
layer: rfc
status: done
updated: 2026-12-06
---

# RFC 0001 — A verification harness for the non-retention and disclosure invariants

> **Status: done** (2026-12-06). The seam and harness are built and run against in-memory EF only, never a database server (the real store is `OpenCredentials` on mindattic-01, [BIBLE §4.4](../BIBLE.md#OC-§4)). Proven: disclosure, auto-inform gate, idempotency, detection patterns (OC-T2), `ScanContent`/`Fingerprint` non-retention (OC-T3), the `RunAsync` scan pass (OC-T4), notify-pass selection and remediation recheck (OC-T5), `GitHubClient` HTTP handling (OC-T6), the `Db` facade including the scan claim (OC-T7), `NoticeService` rendering (OC-T8), Vault settings and database resolution (OC-T52). Closed with OC-T56 and OC-T68.

## Problem

OpenCredentials's most important properties — **non-retention of secrets** ([OC-LAW-1](../BIBLE.md#OC-LAW-1)), **review-before-disclosure** ([OC-LAW-2](../BIBLE.md#OC-LAW-2)), and **race-safe concurrency** ([OC-LAW-5](../BIBLE.md#OC-LAW-5)) — were guaranteed only by code structure and reviewer discipline. `OpenCredentials.Tests` now proves the disclosure stories (auto-inform gate, idempotency, advisory-first routing); non-retention, pattern matching, remediation and concurrency are still unproven, so a refactor could silently regress those guarantees.

## Options compared

1. **No tests, rely on review.** Status quo. Cheap, but the prime directive is unprotected and "done" can never be honestly claimed.
2. **Full end-to-end tests hitting GitHub.** Highest fidelity, but slow, rate-limited, non-deterministic, and would require a live PAT in CI — at odds with the project's own ethics.
3. **Unit/integration tests against a faked `GitHubClient` + in-memory EF context.** Deterministic, fast, no network, isolates each invariant. Requires making `GitHubClient` substitutable (interface or virtual seam) — a source change, so out of scope for the docs migration but the recommended next step.

## Decision

Pursue **Option 3**. Add a `OpenCredentials.Tests` project that fakes the GitHub boundary and exercises the `Shared` engine + `Scraper` directly. Prioritize, in order: non-retention, pattern matching, auto-inform gate, notice idempotency, remediation transitions, concurrency claim.

## What NOT to do

- Do **not** put a real credential (even an expired one) in a fixture. Use synthetic strings shaped to match the regexes.
- Do **not** call any provider API or open real GitHub issues from tests.
- Do **not** weaken `Scraper.Fingerprint`'s drop-after-hash structure to make it more testable; test the observable output (only fingerprints are emitted), not internals that would invite retention.

## Phased plan (with risk)

1. **Seam — done:** `GitHubClient` has an internal constructor taking an `HttpMessageHandler`; tests inject a fake GitHub API.
2. **Harness — done:** [`v2/Tests/OpenCredentials.Tests.csproj`](../../v2/Tests/OpenCredentials.Tests.csproj) (NUnit + bUnit, in-memory EF).
3. **Invariant tests (medium) — done:** auto-inform gate; non-retention (`ScraperScanContentTests`, OC-T3).
4. **Coverage (medium) — done:** idempotency and patterns (`PatternsTests`, OC-T2); the scan pass (`ScraperRunPassTests`, OC-T4); remediation transitions (`ScraperNotifyRecheckTests`, OC-T5); the claim (`DbFacadeTests`, OC-T7).

## Graduates into

- [BIBLE §6 — Verified state](../BIBLE.md#OC-§6) (flip evidence from "build only" to test-cited).
- [USER_STORIES.md](../USER_STORIES.md) — promoted OC-US-A1, A2, A3, C1, C2 and E3 from 🟡 to ✅ as each test landed (B1/B3 were already ✅).
