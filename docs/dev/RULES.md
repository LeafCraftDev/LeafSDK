# Project Rules

This document defines critical engineering rules across the monorepo (`api/*` standalone SDKs, `platforms/*` carriers, `resource/*` Minecraft plugins and mods, and repository tooling).

- **Scope tiers used below:**
  - **`Repo-wide`** — applies to every module in the repository (Java, Python, scripts, web/media tooling, and documentation).
  - **`Minecraft Java`** — applies to Minecraft plugins, mods, platform carriers, and SDKs (`api/*`, `platforms/*`, `resource/*`, `helpers/*`) whenever the relevant capability (world/entity placement, chunk/region I/O, commands, Folia scheduling, or service registries) is present. Product-specific runtime bindings (for example, `LeafRTP`'s `MemoryTracker`, `TeleportPipelineTask`, or `RTP.scheduler`) apply only within that product's modules.

For operational guidelines and AI-specific instructions, see [`AGENTS.md`](../../.junie/AGENTS.md). The catalog of document types is appended at the end of this file.

## Quick Reference

Scan this table first. Read the detailed rule below only if you are touching code in that area.

| ID    | Family | Scope          | One-line rule                                                                 | Origin / Source                             |
|-------|--------|----------------|-------------------------------------------------------------------------------|---------------------------------------------|
| S-001 | Safety | Minecraft Java | No unsafe entity placement or teleport destinations                           | `REQ-RTP-S-001`                             |
| S-002 | Safety | Minecraft Java | No leaked chunk tickets, channel sessions, or runtime handles                 | `REQ-RTP-S-002`                             |
| S-003 | Safety | Minecraft Java | Respect land-claim and region protection hooks                                | `REQ-RTP-S-003`                             |
| S-004 | Safety | Repo-wide      | Report all failures; never swallow exceptions or faults silently              | `REQ-RTP-S-004`                             |
| S-005 | Safety | Minecraft Java | No blocking chunk, disk, database, or network I/O on main/region tick threads | `REQ-RTP-S-005`                             |
| S-006 | Safety | Minecraft Java | Fail closed (`IllegalStateException`) on premature startup API access         | `REQ-RTP-S-006`                             |
| S-007 | Safety | Minecraft Java | Use configurable message templates for command and busy failure states        | `REQ-RTP-S-007`, `REQ-RTP-F-013`            |
| F-001 | Folia  | Minecraft Java | Verify region thread ownership before scheduling regional work                | `REQ-FOLIA-ARCH-001`, `REQ-FOLIA-ARCH-002`  |
| F-002 | Folia  | Minecraft Java | Use count-bound (not wall-clock time-bound) regional iteration                | `REQ-FOLIA-ARCH-005`, `REQ-FOLIA-ARCH-006`  |
| F-003 | Folia  | Minecraft Java | Isolate global third-party and economy hooks off Folia region threads         | `REQ-FOLIA-ARCH-007`, `REQ-FOLIA-ARCH-008`  |
| D-001 | Doc    | Repo-wide      | Maintain traceability (requirement ↔ code ↔ test)                             | self-contained                              |
| D-002 | Doc    | Repo-wide      | Be specific and unambiguous; define domain terms                              | self-contained                              |
| D-003 | Doc    | Repo-wide      | Single Source of Truth — reference, don't duplicate                           | self-contained                              |
| D-004 | Doc    | Repo-wide      | Write for the audience                                                        | self-contained                              |
| D-005 | Doc    | Repo-wide      | Propose architecture before implementation; treat questions as read-only      | self-contained                              |
| D-006 | Doc    | Repo-wide      | Mirror prose voice and shallow-AST salience for external user copy            | `ADR-130`                                   |
| D-007 | Doc    | Repo-wide      | New subsystem updates owning product scope (`REQUIREMENTS.md` section 0)      | `ADR-057`, product `REQUIREMENTS.md`        |
| D-008 | Code   | Repo-wide      | Large deduplicated classes delegate to package-private helpers                | self-contained                              |
| D-009 | Doc    | Repo-wide      | Operator docs and `CHANGELOG.md` travel with operator-visible changes         | self-contained                              |
| D-010 | Doc    | Minecraft Java | Maintain AST & corpus searchability (`@governedBy`, capability Javadoc)       | `ADR-115`                                   |
| D-011 | Code   | Repo-wide      | No LRU/bounded caches on random or low-revisitation access patterns           | self-contained                              |
| D-012 | Code   | Repo-wide      | Confirm root causes with runtime evidence, never static code reading alone    | self-contained                              |
| D-013 | Doc    | Repo-wide      | Match prose register to document purpose; avoid promotional and LLM templates | self-contained                              |

## Core Safety & Reliability Rules

The **S-series** originated in `LeafRTP`'s prohibition requirements (`REQ-RTP-S-001..S-007`) and generalizes across all Minecraft plugins, mods, platform carriers, and SDKs in the monorepo (`S-004` applies repo-wide).

- **Rule S-001: No Unsafe Entity Placement or Teleport Destinations** (`Minecraft Java`)
  - **Description**: Modules that teleport, spawn, or reposition players or entities shall verify destination safety rather than placing entities into lava, fire, void, or suffocation hazards.
  - **Origin**: `REQ-RTP-S-001`

- **Rule S-002: No Leaked Chunk Tickets or Runtime Handles** (`Minecraft Java`)
  - **Description**: Every acquired chunk force-load ticket, network/channel session, pooled slab buffer, or scheduled task handle shall be deterministically released on all exit paths to prevent memory leaks and stuck chunks.
  - **Origin**: `REQ-RTP-S-002`

- **Rule S-003: Respect Land Protection** (`Minecraft Java`)
  - **Description**: Modules that move players into world coordinates or mutate blocks on behalf of players shall honor third-party claim and region-protection integrations rather than bypassing protected land.
  - **Origin**: `REQ-RTP-S-003`

- **Rule S-004: Report All Failures** (`Repo-wide`)
  - **Description**: Never silently discard exceptions, I/O faults, return-status errors, or command/pipeline failures. Log unexpected faults with context and report actionable failure feedback to the caller or user.
  - **Origin**: `REQ-RTP-S-004`

- **Rule S-005: No Main-Thread Blocking I/O** (`Minecraft Java`)
  - **Description**: Never perform synchronous chunk loading, region/disk file reads, or blocking database/network waits on main or regional server tick threads. Dispatch blocking work via asynchronous schedulers or dedicated I/O pools.
  - **Origin**: `REQ-RTP-S-005`

- **Rule S-006: Handle Early API Access** (`Minecraft Java`)
  - **Description**: Public APIs and extension registries invoked before runtime initialization completes shall fail closed by throwing `IllegalStateException` rather than throwing `NullPointerException` or silently no-oping.
  - **Origin**: `REQ-RTP-S-006`

- **Rule S-007: Configurable Command and Busy Failure Feedback** (`Minecraft Java`)
  - **Description**: User-facing command failure states (`busy`, `invalid-command`, `bad-parameter`, `no-permission`) shall resolve from configurable message templates (`messages.yml` / `commands.yml`) rather than hardcoded string literals.
  - **Origin**: `REQ-RTP-S-007`, `REQ-RTP-F-013`

## Folia & Regional Threading Rules

These rules apply across all Folia-compatible Minecraft plugins, platform carriers, and SDKs (`Minecraft Java`).

- **Rule F-001: Verify Thread Ownership**
  - **Description**: Before dispatching work to a regional or entity scheduler, verify whether the current thread already owns the target region/entity and execute immediately when safe to avoid unnecessary 1-tick handoff latency.
  - **Origin**: `REQ-FOLIA-ARCH-001`, `REQ-FOLIA-ARCH-002`

- **Rule F-002: Use Count-Bound Execution**
  - **Description**: In regional threads, iterative tasks shall be bounded by a deterministic item or step count rather than wall-clock time. Wall-clock slicing is non-deterministic across independent Folia region threads.
  - **Origin**: `REQ-FOLIA-ARCH-005`, `REQ-FOLIA-ARCH-006`

- **Rule F-003: Isolate Global Third-Party and Economy Interactions**
  - **Description**: Never invoke non-region-safe third-party hooks (for example, Vault economy APIs or global plugin registries) directly on a Folia region thread. Delegate those interactions to a global or async scheduler to prevent `ThreadAccessException` faults.
  - **Origin**: `REQ-FOLIA-ARCH-007`, `REQ-FOLIA-ARCH-008`

## Documentation and Specification Rules

These rules govern how project documentation, requirements, and design specifications are written and maintained.

- **Rule D-001: Maintain Traceability**
  - **Description**: All requirements, design decisions, and rules must be linked to a source or justification. High-level concepts must trace down to specific implementations, and code changes must trace back to a requirement or decision.

- **Rule D-002: Be Specific and Unambiguous**
  - **Description**: Use clear, precise, and unambiguous language. Define new or specialized terms in `GLOSSARY.md`. For requirements, use "shall" for mandatory items and "should" for recommendations.

- **Rule D-003: Single Source of Truth (SSoT)**
  - **Description**: Every piece of project information (a requirement, a rule, a definition) must have exactly one authoritative location. Documents shall reference this single source rather than duplicating information.

- **Rule D-004: Write for the Audience**
  - **Description**: Tailor the language, detail, and format to the intended audience. `README.md` is for users (high-level), `docs/dev/` is for developers (technical), and `.junie/` is for AI agents (operational).

- **Rule D-005: Propose Architecture Before Implementation & Scope Discipline**
  - **Description**:
    1. **Questions & concerns are read-only:** When the user asks a question, challenges an action, or expresses concern (`"why?"`, `"didn't we just solve that?"`, `"wait, you changed X?"`, `"i hope Y is still valid"`), treat it strictly as a request for evaluation and explanation—never as an implicit instruction to edit, revert, build, or deploy. Perform only read-only verification (`repo_ast_context` with `@source`), answer with exact evidence (`answer(is_terminal=False)` or `ask_user`), and wait for an explicit instruction before mutating or reverting.
    2. **Propose before implementation:** For any refactor or feature that touches more than one class, crosses a module boundary, alters method parameters/bounds, or introduces a new command architecture, present a written proposal (1. Affected classes/modules, 2. Intended before/after structure, 3. Relevant `REQ-*`/ADRs, 4. Risks and trade-offs) and wait for explicit approval before writing code.
    3. **Zero speculative production edits on test failure:** If a test or benchmark fails, inspect the test fixture and verbatim `@source` implementation first (never infer parameter bounds, offsets, or call contracts from elided `Jminor IR`). Never modify unrequested production classes or call sites without empirical evidence (`Rule D-012`) and explicit approval.
    4. **Artifact & log provenance:** Before diagnosing any local or remote log or benchmark summary, verify its timestamp is newer than the compiled `.jar` and the working-tree edits under test.
- **Rule D-006: Mirror Prose Voice for External User Copy**
  - **Description**: When authoring external listings, README, marketing copy, or release notes, mirror the maintainer's established voice (`ADR-130`): first person, conversational, low ceremony, honest about limits and trade-offs. Prefer concrete evidence over adjectives (benchmark numbers, reproducibility notes; no AI hype buzzwords). Avoid formulaic `"Why X is Y"`, `"Why this exists"`, `"Why this matters"`, or `"Why it breaks"` headings and bold lead-ins across docs, ADRs, and Javadocs — state the constraint, mechanism, or rationale directly (the first-person `## Why I made it` storefront section is exempt). State technical specifics plainly (for example, spiral math, `.mca`/`.lca` pre-filtering, or async caching when applicable), but keep internal math out of Zone 1 (above the fold), marketplace taglines, and the Zone 2 operator on-ramp (`Common setups`, `Install`, `Features`), and structure storefront pages for shallow-AST heading-vector scoping (`## Testing and quality gates`, `## Commands, configuration, and FAQ`), contract-first lead sentences, and >=70% usability/safety/reference salience (`ADR-130`). Whenever a `LeafRTP` storefront or overview section mentions `space-filling` or `spiral` math, state in the same section that the math is internal and operators only configure standard shapes (`CIRCLE`, `SQUARE`) and a block radius. Keep reference tables in Section 6 concise (at most 10 data rows per table, linking to `docs/admin/` for the full catalog). Use ASCII punctuation only (hyphens/colons, no em/en dashes; see `resource/<Product>/docs/publishing/FRONT_PAGE.md`). Storefront pages (BuiltByBit, Modrinth, Hangar) are generated from each product's `FRONT_PAGE.md` source by `scripts/release/build_front_pages.py`; paid-support copy goes in `kind: promo` blocks so it never reaches Hangar or Modrinth.

- **Rule D-007: Scope Travels With the Subsystem**
  - **Description**: A change that introduces a new subsystem (a new command family, module, bundled addon, network surface, or operator-facing engine) shall update the In Scope / Out of Scope lists in the owning product's `REQUIREMENTS.md` section 0 (for example, `resource/LeafRTP/docs/dev/REQUIREMENTS.md`) in the same change set, and the D-005 proposal shall state the scope impact. Within `LeafRTP`, features outside selection, the teleport pipeline, and the platform adapters should ship as addons against `rtp-api` (`ADR-057`) unless the proposal records why core is required.

- **Rule D-008: Deduplicate Behind a Facade, Not Into One File**
  - **Description**: When deduplication concentrates shared behaviour in one class (e.g. `MemoryShape`, `MenuRedeemSubcommand`, `ScanTask`, `ConfigParser`), keep that class as the single public entry point and move cohesive concerns (codec, table, persistence, rendering) into package-private helpers in the same package. Apply this opportunistically when a change already touches the concern; do not open refactor-only changes without a D-005 proposal. Public API and persisted formats shall not change as part of such a split.

- **Rule D-009: Operator Docs Travel With the Change**
  - **Description**: A change that adds, renames or removes an operator-visible config key, command, permission or message key, or changes its default, shall update the operator documentation (`docs/admin/`) and `CHANGELOG.md` in the same change set. Message keys also follow *Locale Parity Maintenance* in `AGENTS.md`. This is the contributor-side form of a release invariant (every shipped key is documented); that invariant becomes a requirement once a mechanical check compares the shipped `.yml` keys, commands and permissions with `docs/admin/`.

- **Rule D-010: Maintain AST and Corpus Searchability**
  - **Description**: Because the repository's SQLite FTS5 and AST knowledge graph (`corpus-atlas/`, `scripts/repo_ast.py`) is both the search engine and the corpus, every new or modified `TIER_1_SPI_PURE` (`api/*`, `rtp-api`) or `TIER_2_CORE_DOMAIN` (`rtp-core`, `<product>-common` core domain modules) interface and class shall include a concise class-level Javadoc capability summary (stating its domain purpose in standard terminology) and `@governedBy` / `@trace` tags naming its active `ADR-*`, `REQ-*`, and `S-00x` invariants (`ADR-115`). ADRs (`docs/adr/`, `<subproject>/docs/adr/`) and `TRACEABILITY.md` rows shall wrap exact Java class and JUnit test identifiers in backticks (`` `ClassName` ``, `` `ClassNameTest` ``) so the AST baker links them deterministically. When introducing or refactoring a shared SPI or utility, run `python3 scripts/repo_ast.py search "<capability>"` and `python3 scripts/repo_ast.py audit` to verify the symbol ranks in the top 3 for its capability and carries non-empty `Gov(c)` links.

- **Rule D-011: No LRU or Fixed-Size Caches Without Proven Revisitation Locality**
  - **Description**: Contributors and agents shall not introduce LRU, MRU, or fixed-size bounded caches unless the access pattern has a high, bounded revisitation probability over a small contiguous or hot working set (for example, repeated loop lookups or hot configuration/metadata entries that stay resident within the bound).
  - **Prohibited patterns**: Do not add LRU or fixed-size caches in front of random, uniform, or high-cardinality scattered lookups — such as `LeafRTP` random chunk/coordinate selection probes (where randomness implies near-zero revisitation probability) or unsorted multi-chunk entity loops where cache capacity triggers a recurring thrash -> enlarge -> RAM-bloat -> shrink cycle.
  - **Required alternatives**: Prefer structural designs that eliminate the lookup altogether: direct ownership/liveness pointers on the referencing object, tick-stamped fields on existing domain objects, spatial indices sized to the active region, or zero-copy streaming reads. Any proposed LRU or bounded cache in a `Rule D-005` proposal shall state the expected working-set cardinality, measured revisitation rate, and worst-case miss overhead.

- **Rule D-012: Empirical Root-Cause Diagnosis (No Static-Reading Speculation)**
  - **Description**: Contributors and agents shall not declare a `"confirmed"` root cause or make speculative fixes for a bug, stall, leak, or performance regression based solely on static source reading. Reading code yields an **unconfirmed hypothesis**, never a confirmed root cause (see [`DEFINITIONS.md`](DEFINITIONS.md) Section 2).
  - **Red-flag anti-pattern**: Answering *"why is X not working?"* with `"line 400 of the code says ..."` (presenting a static-reading guess as settled fact to sound confident), making speculative edits not grounded in tests, or cycling through repeated `"confirmed"` root causes without runtime proof.
  - **Required standard**: Anchor root-cause claims to fresh, provenance-verified runtime evidence (`Rule D-005.4`): a reproducing failing test (`Gate 1`), benchmark run, JFR / profiler capture, stack trace, heap dump or memory report, sanitizer trace, or live server/harness log (for example, *"running benchmark Y for 20 minutes, the JFR profiler / stack trace / heap report shows ..."*). When runtime evidence has not yet been collected, explicitly label the static code explanation as an **unconfirmed hypothesis** and state the exact reproducer, profiler run, or measurement required to confirm or falsify it before editing production code.

- **Rule D-013: Purpose-Aligned Linguistic Register (Declarative Knowledge Over Promotional or LLM-Template Prose)**
  - **Description**: Technical documentation exists to add verifiable facts and accurate mental models to the reader's mind rather than to advertise, persuade, reassure, or sort readers. Prose register, headings, and rhetorical structure shall match the document's purpose across five registers instead of defaulting to promotional web copy or committee-RFC templates.
  - **Positive drafting principle (Mechanism over Reassurance)**: Every capability sentence in declarative documentation shall state *what component runs*, *under what condition or trigger*, and *what observable behavior or configuration surface applies* (for example, *"Plugins declaring `folia-supported: true` bypass intake; standard Paper plugins load through GoldLeaf's region-routing layer, active by default with no `goldleaf.yml` keys"*). Do not evade banned phrases by substituting synonymous effort-erasure paraphrases (for example, replacing *"works out of the box"* with *"runs without config changes"*).
  - **Five-register speech-act matrix**:
    1. **Declarative Knowledge** (`README.md`, `OVERVIEW.md`, `DESIGN.md`, `DEFINITIONS.md`, `COMPATIBILITY.md`, Javadocs): *Assertive* mood (`X does Y`, `X targets Z`, `X requires W`). State architecture, constraints, and compatibility bounds positively and let the reader decide fit.
    2. **Normative Specification** (`REQUIREMENTS.md`, `RULES.md`, `SECURITY.md`, `INVARIANT_CONTRACTS.json`): *Deontic* mood (`shall` / `shall not` / `should` per `Rule D-002`). Record scope exclusions in flat `Out of Scope` lists (`Rule D-007`) or testable `shall not` clauses.
    3. **Architectural Rationale** (`docs/adr/ADR-NNN-*.md`): *Causal / Analytical* mood (`Because A, B was chosen over C; trade-off D`). Record rejected options in `Alternatives Considered` and scope bounds inside `Decision`.
    4. **Procedural Operations** (`OPERATORS_GUIDE.md`, `BUILDING.md`, runbooks, `.junie/AGENTS.md`): *Conditional Imperative* mood (`To X, run Y. Expect Z.`). Link conceptual explanations to `OVERVIEW.md` or `DESIGN.md` rather than lecturing inline.
    5. **Evaluative / Storefront & Narrative** (`FRONT_PAGE.md`, `CHANGELOG.md`, `AI_USAGE.md`): *First-Person Observational* mood (maintainer voice plus measured evidence per `Rule D-006` and `ADR-130`). Only the personal `## Why I made it` storefront section is exempt from the `"Why <X>"` heading ban; genuine user-question headings ending in `?` inside `FAQ.md` are also exempt.
  - **Prohibited structural and rhetorical patterns** (enforce by speech act and syntactic shape, not only single taboo words):
    - *Promotional, mythic, manifesto, conversational, and reader-sorting headings in technical docs*: `"Why <Product>"`, `"What <X> Is ... and Why It Exists"`, `"The Problem <X> Solves"`, `"Who <X> Is For"`, `"The <N> Pillars of <X>"`, `"Key Benefits"`, PM manifesto titles (`"North Star"`, `"Beyond Assumed Limits"`, `"Overarching Goals"`, `"Earn General Availability"`), wizard/conversational headings (`"Where do I start?"`, `"Check Your Plugins First"`, `"<Product> Bug or Plugin Issue?"`, `"The short version"`, `"TL;DR"`), and unnamed comparison headings (`"Compared to conventional tools"`). Use neutral mechanism, baseline, subsystem, summary, or environment-requirement headings.
    - *Negative-charter headings and negation bleed*: `"What <X> Will Not Do"`, `"Non-Goals"`, `"Explicit Non-Goals (Scope Discipline)"`, `"Permanent Rejection Boundary"`. Define scope positively (`Scope and Compatibility Boundaries`, `Out of Scope`, or `Alternatives Considered`) so search and RAG embeddings do not absorb negated competitor or feature terms (`ADR-130`).
    - *Parenthetical meta-rubrics in headings*: `(Scope Discipline)`, `(Permanent ... Guardrails)`, `(Built-in)`, `(Architecture)` appended to section titles.
    - *Performed-candor labels, literary adverbs/verbs, and moralized engineering adjectives*: `"Honest maintenance footprint"`, `"Honest hardware envelope"`, `"Honest startup advisor"`, `"Honest Status"`, `"Honest, Timestamp-Verified"`, `"with equal candor"`, `"Worth stating plainly:"`, `"rejects them cleanly"`, `"aborts cleanly"`, `"blocked on purpose"`, `"fragile per-plugin hacks"`, `"stays uncluttered"`, `"curated, concise"`, `"Plain-English"`, `"Clean uninstall"`, `"Safe & reversible"`, and literary padding (`"seamlessly"`, `"candidly"`, `"transparently"`, `"effortlessly"`, `"masquerade as"`, `"casts X into Y"`, `"exhibit distinct"`, `"let the diff ... speak"`). Avoid repeating identical `"Canonical <noun>"` lead openers across sibling documents or using contrastive bolding (`**X** ... **Y**`) to dramatize a simple rule. State the observable count, error code, plain verb, or rollback step directly.
    - *Effort-erasure framing and zero-inflation*: `"zero config"` / `"zero-config"`, `"without config changes"`, `"work(s) without changes"`, `"out of the box"`, `"no extra config"`, `"handled/works automatically"`, `"drop-in"`, `"at any time"`, `"with one command"`, and marketing `"zero-X"` stacks (`"zero-friction"`, `"zero-wait"`, `"zero-compiler"`, `"zero-hydration"`, `"zero-hardcoded-path"`, `"zero server boot, zero plugin classloading, and zero world writes"`). Reserve `zero-` for established systems terms (`zero-copy`, `zero-allocation`); state defaults and offline execution directly.
    - *Intensifier stacking*: Repeating `"strictly"`, `"deterministically"`, or `"explicitly"` throughout a specification that already uses RFC-style `shall` / `shall not` rules or exact bounds (`strictly read-only`, `strictly newer`, `strictly quiescent`, `strictly before OOM`). Keep an adverb only when it carries a concrete mathematical or behavioral distinction (for example, `strictly monotonic` or `explicitly tagged`).
    - *Virtuous-contrast clauses, adjective stacking, and metaphorical feature names*: fear-avoidance paraphrases of antithesis (`"rather than risking ..."`, `"instead of writing fragile ..."`, `"instead of silently ..."`), 3-5 pre-nominal modifier stacks (`"zero-config lock-free Paper plugin compatibility"`), consulting metaphors (`"Floor / Mid-Range / Ceiling"`), repeated `"built-in"` badges, and `"self-healing"` standing in for the concrete mechanism (`Hamming (72,64) SEC-DED 1-bit recovery`).
    - *Manufactured-insight formulas and cross-section repetition (review checklist)*: negative-positive antithesis (`"Not just X, but Y"`, `"Never by X, always by Y"`, `"While X does A, Y..."`), superficial `-ing` participial significance trailers (`", ensuring..."`, `", enabling..."`, `", eliminating..."`), staccato verdict fragments after bold leads, pitch openers, compulsive summary kickers, uniform bold-lead bullet walls (excluding functional schema-backed layouts such as `DEFINITIONS.md` `- **Kind:** ... | **Definition:** ...` checked by `check_goldleaf_definitions.py` or short, concrete capability summaries in a top-level `README.md`), dressed-up copulas (`serves as`, `boasts`, `leverages`, `unlocks`), unnamed comparisons (`"Most servers..."`, `"Many forks..."`), and repeating the same scope disclaimer or plugin list across multiple sections instead of stating it once in its canonical section (`Rule D-003`).
    - *Throat-clearing and heading-echo list preambles*: Redundant one-line colon lead-ins before bullet lists or collapsed blocks that merely reassure or echo the heading above (`"Included in the default jar:"`, `"Included by default on ...:"`, `"Active by default from ...:"`, `"These work without extra plugins:"`, `"Operational/Everyday commands, permissions, configuration keys, common operator questions, and support channels:"`, `"I handle support directly through Discord and GitHub:"`). Delete the preamble and let the heading and bullets stand directly.
    - *Punctuation*: Use plain ASCII punctuation (commas, colons, parentheses, hyphens, or a second sentence) in technical docs and storefront copy; avoid Unicode em-dashes (`U+2014`).
  - **Verification**: Run `python3 scripts/lint_doc_register.py <paths>` (or `--changed` / `--check-prose`) to catch objective heading templates, parenthetical heading meta-rubrics, performed-candor labels, em-dashes (`REG-001`..`REG-005`), and advisory prose patterns (`REG-101`..`REG-111`: antithesis, `-ing` trailers, prestige/literary buzzwords, meta-discourse filler, effort-erasure, zero-inflation, virtuous-contrast, moralized adjectives, conversational headings, intensifier stacking, and throat-clearing/heading-echo preambles); mark intentional rule examples or verbatim quotes with `<!-- register-ok -->`. Apply the structural review checklist during human and `critique_diff` review.

## Maintenance Protocol

- Any new ADR that introduces a prohibition or a new safety/architectural invariant MUST add a corresponding rule to this file (and its quick-reference row, including its `Scope` tier) in the same change set.
- Any new ADR that introduces a subsystem MUST update the owning product's `REQUIREMENTS.md` section 0 in the same change set (Rule D-007).
- When a rule's underlying requirement is renamed or renumbered, update both the detailed bullet and the quick-reference table row; stale requirement IDs silently break `Rule D-001`.

---

## Appendix: Document Type Catalog

Project documents follow one of two structures:

- **Centralized ("Living")** — a single project-wide document in `docs/dev/` covering a concern that spans modules.
- **Recurring** — a high-level summary in `docs/dev/` plus a module-specific copy in each submodule. Recurring docs MUST use the identical filename and top-level heading in every module so that a filename search yields the complete set.

| # | Type | Structure | Location | Primary audience |
|---|------|-----------|----------|------------------|
| 1 | Requirements (`what`) | Recurring | `docs/dev/REQUIREMENTS.md`, module `REQUIREMENTS.md` | PMs, devs, QA |
| 2 | Design (`how`) | Recurring | `docs/dev/DESIGN.md`, module `DESIGN.md` | Devs, architects |
| 3 | ADRs (`why`, immutable) | Centralized | `docs/adr/ADR-NNN-*.md` | Devs, architects |
| 4 | Plans | Centralized | `docs/dev/*_PLAN.md` | Devs, PMs |
| 5 | Traceability / Coverage | Centralized | `docs/dev/TRACEABILITY.md`, `COVERAGE_PLAN.md` | Devs, PMs, QA |
| 6 | Rules (this file) | Centralized | `docs/dev/RULES.md` | Devs, AI agents |
| 7 | Glossary | Centralized | `docs/dev/GLOSSARY.md` | All contributors |

IDs use `REQ-<module>-<family>-NNN` (requirements) and ADR-NNN (decisions). Requirements use `shall` / `shall not`; see Rule D-002.
