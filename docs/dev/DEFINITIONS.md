# Operational Definitions

Canonical definitions for work classification, defect severity, verification states, and release-track gating across the RTP monorepo (`LeafRTP`, standalone `api/*` SDKs, `platforms/*` carriers, `resource/*` products, and repository tooling; Linear team `RTP`).

Domain terminology and informal symbol aliases belong in [`GLOSSARY.md`](../../resource/LeafRTP/docs/dev/GLOSSARY.md). Code and documentation prohibitions live in [`RULES.md`](RULES.md). PR-level diff audit blocker codes (`B1`-`B7`) are defined in [`PR_AUDIT_PROTOCOL.md`](PR_AUDIT_PROTOCOL.md).

---

## 1. Work-Class Definitions

Classify every finding, checklist item, and open task into exactly one work class. Never reuse the word "blocker" for routine release chores, unexecuted checks, or deferred backlog work.

| Work Class | Definition | Stops merge or release? | Examples |
|---|---|---|---|
| **PR Blocker (`B1`-`B7`)** | A verified defect on *changed lines* matching classes `B1`-`B7` in [`PR_AUDIT_PROTOCOL.md`](PR_AUDIT_PROTOCOL.md), backed by `path:line` evidence and a binary clearing condition. | Stops **PR merge** only. | Sync chunk load introduced in diff (`B1`), failing test (`B2`), silently swallowed exception (`B4`). |
| **Release Blocker** | A verified defect or failing mandatory gate that violates the target release track's ship criteria (Section 4) and has no maintainer-approved waiver. | Stops **cutting the target release** unless waived by the maintainer. | Server freeze/crash, `S-001`-`S-006` breach, unintended public `rtp-api` binary break, failing required platform test gate. |
| **Release Task (Chore)** | Predictable, bounded, non-defect work required to build, document, package, sign, or announce a release. | Part of the release checklist; **never** a blocker. | Version bump, `CHANGELOG.md` update, `build_front_pages.py`, CI bundle/signing tag run, storefront or runbook polish. |
| **Pending Verification** | A mandatory check, test suite, or acceptance run that has **not been executed yet** on the candidate build (distinct from a check that ran and failed). | Must be executed before tagging; becomes a **Release Blocker** only if it **fails**. | Unrun devstack acceptance sweep, pending final `agent-gate.py --finalize`, unrun live-server smoke test on the candidate JAR. |
| **Tracked Debt / Deferred** | A real bug, limitation, or missing capability whose impact is bounded, non-critical, or scheduled to a later release track. | **No.** Track in Linear (`RTP-<n>`) or document as an operator caveat. | `v3.3.1`/`3.3.2`/`rtp backlog` items, internal refactors (`Rule D-008`), fuzz-harness expansion, non-default edge cases with workarounds. |
| **Advisory / Nit** | Style, naming, speculative risk without a reproducer, or optional cleanup. | **Never** blocks a PR or a release. | "Could be simplified", speculative edge case with no reachable code path, phrasing preference. |

---

## 2. Verification & Defect State Definitions

| Term | Definition |
|---|---|
| **Verified** | Confirmed by fresh, reproducible command/test/benchmark receipts whose artifact timestamps are newer than the latest source edit ([`RULES.md` D-005.4](RULES.md), [`VERIFICATION_GATES.md`](VERIFICATION_GATES.md)). Prior receipts are invalidated by any subsequent code edit. |
| **Hypothesis (Unconfirmed)** | A candidate explanation for a failure, stall, leak, or bottleneck inferred from static code reading (`path:line`) or unexecuted reasoning. Shall be explicitly labeled as a hypothesis—never reported as `"confirmed"` and never used to justify speculative production edits ([`RULES.md` D-012](RULES.md)). |
| **Confirmed Root Cause** | A defect or bottleneck cause proven by fresh, provenance-verified runtime evidence—a reproducing failing test, benchmark run, JFR/profiler capture, stack trace, heap report, sanitizer trace, or live log—directly linking the observed failure mode to the code path ([`RULES.md` D-005.4, D-012](RULES.md), [`VERIFICATION_GATES.md`](VERIFICATION_GATES.md) Gate 1 & Gate 8). |
| **Regression** | A verified loss of previously working correctness, safety, API compatibility, or measured performance introduced relative to the prior release tag or baseline. |
| **Flake** | A non-deterministic test or harness failure that passes and fails on the same commit without code changes. Track as a defect with reproduction logs; never silence with `@Disabled`, weakened assertions, or skip flags. |
| **Waiver** | An explicit, maintainer-recorded decision to ship a specific release despite an open Release Blocker, stating the scope, mitigation/caveat, and follow-up Linear issue (`RTP-<n>`). Agents shall not self-issue waivers. |

---

## 3. Severity Definitions (Linear `RTP` Priority Alignment)

Severity measures impact independent of whether an item blocks a specific release track. Severity maps 1:1 to Linear priority in team `RTP` (`.junie/skills/linear-tracker/SKILL.md`):

| Severity | Linear Priority | Criteria (`LeafRTP`, `api/*` SDKs, `platforms/*`, repo tooling) |
|---|---|---|
| **Critical** | `Urgent` (1) | Security or permission/auth bypass; claim-protection bypass (`S-003`); unsafe placement causing player death or void fall (`S-001`); server freeze, watchdog crash, or deadlock; silent data or config loss; corrupted or unverified release artifact. |
| **High** | `High` (2) | Core `/rtp`, queue, scan, proxy, or supported-loader failure in common configurations; repeatable chunk-ticket or memory leak (`S-002`); paying Pro customer SLA regression ([`leafrtp-ADR-087`](../../resource/LeafRTP/docs/adr/leafrtp-ADR-087-release-cadence-contractual-pro-discretionary-lite.md)); unintended public `rtp-api` or `api/*` binary break ([`SEMVER.md`](SEMVER.md)). |
| **Medium** | `Medium` (3) | Defect limited to non-default configuration, secondary addon/GUI/action edge case, degraded performance without server stall, or single-platform quirk with a documented workaround. |
| **Low** | `Low` (4) | Minor UX or log roughness, rare corner case, test/harness hygiene or flake, internal refactor, or package tangle without user-visible failure. |
| **Cosmetic** | `No priority` (0) | Typos, formatting, documentation polish, or non-functional log wording. |

---

## 4. Release-Track Gating Matrix

Only verified defects or failing mandatory checks listed in the middle column qualify as **Release Blockers** for that track.

| Release Track | What blocks cutting the release | Explicitly NOT a Release Blocker |
|---|---|---|
| **`LeafRTP` Patch (`v3.3.x` / Pro SLA)** | Open **Critical** bugs; open **High** regressions introduced since the prior tag; the specific customer issue triggering the patch; failing build, checksum, or signing verification. | Pre-existing **Medium**/**Low** backlog (`v3.3.1`, `3.3.2`, `rtp backlog`), internal refactors, fuzz-harness expansion, **Release Tasks**. |
| **`LeafRTP` Minor (`v3.x.0`)** | Open **Critical** or in-scope **High** bugs; unintended `rtp-api` SemVer break ([`SEMVER.md`](SEMVER.md)); missing locale or operator-doc parity on *newly added* keys (`Rule D-009`); failing unit or devstack acceptance gates for supported loaders. | Unrelated backlog items, future roadmap epics, optional addon polish, **Release Tasks**. |
| **Standalone SDK (`api/*`) Release** | Open **Critical** bugs; unintended SemVer break on public SDK contracts ([`ADR-126`](../adr/ADR-126-multi-product-monorepo-release-architecture.md), [`SEMVER.md`](SEMVER.md)); leaked platform/`rtp-api`/`rtp-core` imports violating ArchUnit module boundaries; failing SDK `:check` suite. | Downstream product roadmap items, optional sample/demo updates, **Release Tasks**. |
| **Pre-1.0 / New Product (`resource/<Product>`)** | Open **Critical** bugs; `S-001`-`S-006` prohibition violations; failing build or product `:check` suite. | Unimplemented post-MVP features, **Medium**/**Low** backlog items, **Release Tasks**. |

---

## 5. Anti-Inflation Guardrails

1. **No chore inflation:** Version bumps, `CHANGELOG.md` edits, storefront rebuilds, runbook edits, tagging, and artifact packaging shall be labeled **Release Tasks**, never blockers.
2. **Three-part blocker test:** Before labeling any item a **Release Blocker**, state:
   - (a) the violated invariant, requirement, or verified failure mode (`path:line` or command receipt),
   - (b) the exact release track it gates (Section 4), and
   - (c) the binary clearing condition.
   If any of the three is missing, classify the item as **Release Task**, **Pending Verification**, **Tracked Debt**, or **Advisory**.
3. **Unrun != Broken:** A mandatory gate that has not yet been executed on the candidate build shall be reported as **Pending Verification**, not as a blocker or failure.
4. **Track isolation:** Issues assigned to a future Linear project or later release track (`3.3.2`, `rtp backlog`) shall not be cited as blockers for the current release unless explicitly promoted by the maintainer.
5. **Severity != Blocker:** A **Medium**, **Low**, or **Cosmetic** issue is not a Release Blocker unless the target release track's gating row (Section 4) explicitly includes it.
