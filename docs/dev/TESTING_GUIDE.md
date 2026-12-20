# Testing Guide

Practical router and operational guide for running tests across RTP. Explains which test tier to run depending on what components or subsystems were changed.

---

## 1. Quick Decision Matrix (What to test when)

| Change Type | Primary Test Command | Secondary / Acceptance Verification |
|---|---|---|
| **Core logic / algorithm math** (`rtp-core`, shapes, spiral, caches) | `.\gradlew.bat :rtp-core:test --tests "<ClassOrPattern>"` | `.\gradlew.bat :rtp-core:test` + JaCoCo coverage verification (`-Pcoverage`) |
| **Command tree / arguments** (`commands-api`, `rtp-core/commands`) | `.\gradlew.bat :commands-api:test` | `.\gradlew.bat :rtp-core:test --tests "*Command*"` |
| **Configuration / Locales** (`config.yml`, `messages.yml`, `lang/`) | `.\gradlew.bat :rtp-plugin:test --tests "*LocaleParityTest*"` | `.\gradlew.bat :rtp-core:test --tests "*Config*"` |
| **Platform Adapters** (`rtp-bukkit`, `rtp-paper`, `rtp-folia`, `rtp-fabric`, `rtp-neoforge`) | `.\gradlew.bat :platforms:<platform>:test` (or module test) | Platform compile tasks + ArchUnit architecture tests (`:rtp-core:test --tests "*ArchitectureTest*"`) |
| **Database / SQL Accessors** (`rtp-core/.../database/options`) | `.\gradlew.bat :rtp-core:test --tests "*DatabaseAccessorTest*"` | Docker-gated container tests (`RealMySQLDatabaseAccessorTest`, `RealPostgreSQLDatabaseAccessorTest`) |
| **Safety packages / Critical predicates** | `.\gradlew.bat :rtp-core:test --tests "*Safety*"` | PIT mutation testing (`.\gradlew.bat :rtp-core:pitest -Pmutation`) |
| **Cross-Module API / Core SPI Changes** (`rtp-api`, `commands-api`, `effects-api`) | Scoped affected module builds (e.g. `.\gradlew.bat :rtp-api:build :rtp-core:build`) | Full multi-module build (`.\gradlew.bat build`) before merge |
| **Documentation / Markdown** (`docs/`, `*.md`) | Link & formatting review | Exempt from build and test runs |
| **Pre-Release / Enterprise Audit Baseline** | `.\gradlew.bat build` | Full multi-module build + devstack acceptance (`run-acceptance.ps1 -Scenario all`) |

---

## 2. Testing Tiers & How to Run Them

### Tier 1: Unit & Targeted JVM Tests (Fast, Per-Task)
Always run targeted unit tests during implementation to verify bugfixes or new behaviors locally before expanding scope:

```powershell
# Single test class
.\gradlew.bat :rtp-core:test --tests "io.github.dailystruggle.rtp.common.selection.region.RegionQueueManagerTest"

# Pattern match across modules
.\gradlew.bat :rtp-core:test --tests "*Spiral*"
.\gradlew.bat :rtp-plugin:test --tests "*LocaleParityTest*"
```

#### Build Tiers: Scoped vs. Full Multi-Module Build
- **Targeted module build/test (`.\gradlew.bat :<module>:build` or `:test`):**
  - **Sufficient for:** Localized changes confined to a single module or leaf adapter (e.g. `commands-api`, `rtp-core` math/cache adjustments, `rtp-plugin` locale updates, single platform adapter bugfix).
  - Also sufficient for rapid inner-loop iterative feedback while working.
- **Full multi-module build (`.\gradlew.bat build` / `./gradlew build`):**
  - **Required for:**
    1. Cross-module structural changes (e.g. public interfaces in `rtp-api`, SPI refactoring in `commands-api`/`effects-api`, core model signatures).
    2. Shared build scripts, dependencies, or root Gradle configuration changes (`build.gradle`, `settings.gradle`, `gradle/`).
    3. Final pre-release verification or when explicitly requested by the user.
- **Exemptions:** Pure documentation or markdown changes (no compiled source or resource files touched) require no Gradle build or test execution.

#### CI-Parity Gate & 3-Speed Verification Loop (hand-off check)
Verification follows a 3-speed loop proportional to blast radius, scoped to the change set including **uncommitted and untracked** files:

1. **Per-edit check (`< 50 ms`, zero JVM startup):** `repo_ast_project` static + `Gov(c)` check (`action="edit"` or `action="check"`).
2. **Mid-task checkpoint (`< 2 s`, no Gradle spawn):**
   ```bash
   python3 scripts/agent-gate.py --fast --scoped :<module>
   ```
   Runs traceability, mojibake, front-page drift, `repo_ast.py audit --check`, and anti-reinvention diff checks without starting Gradle.
3. **Final hand-off gate (1 Gradle invocation):**
   ```bash
   python3 scripts/agent-gate.py --finalize --scoped :<module>  # localized module edit
   python3 scripts/agent-gate.py --finalize                     # cross-module / SPI / release gate
   python3 scripts/agent-gate.py --dry-run                      # preview scope and commands only
   ```
   `--finalize` (`--pre-submit`) runs `pre_commit.py --check --no-llm --skip-build-check`, deterministic `local_llm_queue.py audit-diff`, `spotlessApply`, and the affected module's `check` tasks (`-Pcoverage -PstaticAnalysis`: tests, PMD, JaCoCo floors, SpotBugs, plus `checkBinaryCompatibility` and PBIT in `full` scope). When deep LLM diff critique is needed before hand-off, run `repo_ast_offload(action="critique_diff", target="HEAD -- <touched_files>")` (see `.junie/skills/gpu-offload-and-audit/SKILL.md`).
#### Headless Built-In Test (ADR-121)
Run RTP's shared PBIT checks against a plugin configuration directory or an action-definition directory without starting a server. The task uses the `tier:pbit` selector; `-Pstrict` makes structural action findings errors, `-Pjson` emits the versioned `BitReport` JSON as a single RTP log message, and any `ERROR` finding makes the task fail.

```bash
./gradlew :rtp-core:bit -Pconfig=rtp-plugin/src/main/resources
./gradlew :rtp-core:bit -Pconfig=addons/LeafRTPActionAddon/src/main/resources/definitions/actions -Pstrict -Pjson
```

Pass `-Pconfig=<directory>` for every invocation. The task can also be run through `python3 scripts/agent-gate.py`; the CI-parity gate includes both shipped inputs when core, plugin, addons, or the full project scope is affected.

### Tier 2: Coverage & Mutation Verification
When modifying core safety or high-assurance logic:
* **Coverage Verification:** Enforces module and package JaCoCo minimums.
  ```powershell
  .\gradlew.bat :rtp-core:jacocoTestCoverageVerification -Pcoverage
  ```
* **PIT Mutation Testing:** Verifies opt-in mutation floors (`>= 60%` on `:rtp-core` safety packages, `>= 75%` on `:predict-api`, and `>= 60%` across `GoldLeaf` pure-Java domain groups):
  ```bash
  # RTP core safety packages & predict-api SDK
  ./gradlew :rtp-core:pitest -Pmutation
  ./gradlew :predict-api:pitest -Pmutation

  # GoldLeaf curated pure-Java domain profiles (control | storage | sharding | compat | network-lod | all)
  cd GoldLeaf
  ./gradlew :folia-server:pitest -Pmutation -PmutationGroup=control
  ```
* **GoldLeaf `@Tag("Canary")` Stress, Soak & Fuzz Suites:** High-cardinality deterministic property/fuzz canaries isolated from fast `tasks.test` and freshness receipts:
  ```bash
  cd GoldLeaf
  ./gradlew :folia-server:canaryTest
  ```

### Tier 3: Multi-Server & Platform Acceptance (Devstack)
The `devstack/` environment provides end-to-end integration testing for proxies, lobbies, and heterogeneous backends.

* **Conditional Trigger (When to run devstack):**
  - **Required:**
    - Changes to proxy dispatch, network protocol, packet framing, or cross-server handoffs.
    - Multi-server token reservation, heartbeat gossip, or killswitch handling.
    - Multi-platform backend parity (Paper + Folia + Fabric behind Velocity).
    - Runtime-attested JaCoCo coverage collection (`-Coverage`).
  - **Skip (NOT required):**
    - Single-module algorithm, cache, or math updates.
    - Command tree or permission updates verified via unit tests.
    - Configuration, locale, and documentation changes.
    - Local adapter tweaks verifiable via compile and unit tests.

#### Acceptance Commands:
```powershell
# Standard Pro acceptance (Redis + 2 Velocity + 2 Paper lobbies + Paper/Folia backends)

# Specific scenario smoke check

# Lite tier (DB-free plugin-message transport)

# Heterogeneous multi-platform cluster (Fabric on backend-c)

# Runtime-attested JaCoCo coverage dump
```

On Linux/POSIX runners or CI:
```bash
```

---

## 3. Interpreting Results & Failure Triage

1. **Unit Test Failures:**
   - Review stack traces. Check if behavior change violated a documented REQ-* in `docs/dev/TRACEABILITY.md`.
2. **Devstack Acceptance Failures:**
   - Check `devstack/acceptance-evidence.log` or console output for structured JSON report:
     `{"status":"FAIL","reason":"..."}`
   - Inspect target container logs:
     `docker compose logs proxy-a` or `docker compose logs backend-b`
3. **Locale Parity Failures:**
   - Ensure any added baseline keys in `rtp-plugin/src/main/resources/` are mirrored in `lang/<file>.lang.yml` and all `lang/<locale>/<file>.yml`.
