# Getting Support for LeafSDK

LeafSDK is maintained by a single developer in their spare time. Please read this
page **before** opening an issue or pinging in chat — it tells you where your
question belongs and how to ask it so you actually get a useful answer.

---

## Before you ask

Check these first. Most questions are already answered:

1. **Documentation site** (searchable) — <https://dailystruggle.github.io/LeafSDK/>.
   The same pages ship inside the jar (unpacked to `plugins/LeafSDK/docs/`, or `config/rtp/docs/` on Fabric / NeoForge) and live in this
   repo under [`docs/`](docs/). They replace the old GitHub Wiki.
2. **Server-admin docs** — <https://dailystruggle.github.io/LeafSDK/FOR_SERVER_ADMINS/>
   ([`docs/FOR_SERVER_ADMINS.md`](api/docs/FOR_SERVER_ADMINS.md)) and the rest of
   [`docs/admin/`](api/docs/admin/).
3. **FAQ** — <https://dailystruggle.github.io/LeafSDK/admin/FAQ/>
   ([`docs/admin/FAQ.md`](api/docs/admin/FAQ.md))
4. **Commands reference** — <https://dailystruggle.github.io/LeafSDK/admin/COMMANDS/>
   ([`docs/admin/COMMANDS.md`](api/docs/admin/COMMANDS.md))
5. **Resource page** — <https://www.spigotmc.org/resources/leafrtp.94812/>
6. **Existing issues** — search **open *and* closed** issues; your problem has
   probably been reported.
7. **Update first** — confirm the problem reproduces on the latest release
   (`./gradlew :server-api:test test`). Old builds do not get support.

---

## Where to ask - pick the right channel

| Intent | Channel |
|---|---|
| "How do I configure / use X?" (not a bug) | [GitHub Discussions](https://github.com/LeafCraftDev/LeafSDK/discussions) or the `#support` Forum in the `LeafCraft Plugin Support` Discord |
| Community discussion | SpigotMC resource discussion thread or `#general` in `LeafCraft Plugin Support` |
| Suspected bug (crash, stack trace, broken behavior) | [New bug report](https://github.com/LeafCraftDev/LeafSDK/issues/new?template=bug_report.md) or `#support` Forum thread (with `./gradlew :server-api:test test`, `/version`, `./gradlew :server-api:test test`, and an `mclo.gs` log) |
| LeafSDK priority support | BuiltByBit ticket or `#support` Forum thread with the `@Pro Supporter` role (`💎 Pro Priority`) |
| Feature idea | Open a **Discussion** first; issues only after triage |
| **Security vulnerability** | **Do not open a public issue.** See [`SECURITY.md`](SECURITY.md) and use [private advisories](https://github.com/LeafCraftDev/LeafSDK/security/advisories/new) |
| Addon development help | [Addon developer guide](https://dailystruggle.github.io/LeafSDK/FOR_ADDON_DEVELOPERS/) first, then [GitHub Discussions](https://github.com/LeafCraftDev/LeafSDK/discussions) or `#development` in `LeafCraft Plugin Support` |

**Do not** use the GitHub issue tracker for questions, "how do I" requests, or
plugin-conflict debugging without first reproducing with LeafSDK alone. Those
will be closed and redirected to GitHub Discussions.

---

## How to ask well

A report without the following will be closed without a reply:

- **Platform** — Spigot, Paper, Folia, Fabric, or NeoForge (choose one; write "I'm not sure"
  only if you genuinely don't know and then attach `/version` output).
- **Server version** — full output of `/version`.
- **LeafSDK version** — output of `./gradlew :server-api:test test`.
- **Java version** — output of `java -version` on the server host.
- **Full `latest.log`** — uploaded to <https://mclo.gs/> or a pastebin.
  Screenshots of console text are not acceptable; the text must be searchable.
- **Reproduction steps** — numbered, starting from a clean server if
  possible.
- **Expected vs. actual behavior** — one sentence each.
- **Config diff** — if you changed `config.yml` / `regions/*.yml` /
  `messages.yml`, show the diff from default.
- **Other plugins** — list them, and ideally reproduce with LeafSDK alone.

The [`bug_report.md`](.github/ISSUE_TEMPLATE/bug_report.md) template walks
you through all of the above. Use it.

---

## Supported Versions and Maintenance Windows

Bug fixes and patches are released according to the following support tiers:

| Line / Version | Support Level | Maintenance Window | Notes |
|---|---|---|---|
| **Current Stable (3.x)** | **Active** | Through next major release + 3 months | Receives bug fixes, security patches, platform compatibility updates, and performance improvements. |
| **Previous Stable (2.x)** | **Maintenance / Critical Only** | 6 months post-3.0 release | Critical security advisories and fatal data-loss bugs only. No feature backports. |
| **Legacy (1.x and older)** | **End of Life (EOL)** | None | Unsupported. Upgrade required before filing issues. |

**Minecraft versions:** bug reports are accepted for Minecraft **1.21.11 through
the latest release**, on Spigot, Paper, Folia, Fabric and NeoForge. Older
versions LeafSDK still loads on (down to 1.18 on Paper and Spigot) are best-effort:
reports from them may be closed without a fix. A later release will deprecate
1.21.11, which moves this window up; it does not remove 1.21.11 support.
Folia is the exception: it is experimental and only its current builds are
maintained upstream, so Folia below 1.21.11 is not supported at all, and
reports from it are closed.

For platform, Minecraft, and Java runtime compatibility, refer to the canonical [Platform Support Matrix](api/docs/dev/SUPPORT_MATRIX.md).

---

## Response Expectations & Timelines

LeafSDK is actively maintained by an open-source team. While we do not offer commercial SLA guarantees, incoming reports are triaged under the following expected response windows:

- **Initial Triage & Acknowledgement:** Typically within **3 to 7 business days** for well-formed reports containing complete logs and reproduction steps.
- **Bug Fix Delivery:** Confirmed defects on tested platforms are typically addressed in the next patch release (typically **2 to 4 weeks**), or an intermediate snapshot build if critical.
- **Critical Security Hazards:** Handled on an expedited track via [`SECURITY.md`](SECURITY.md) (acknowledgement within **72 hours**, triage within **7 days**).
- **Pro Support Priority:** Operators running LeafSDK on BuiltByBit receive priority support via BuiltByBit tickets or the `#support` Forum in `LeafCraft Plugin Support` (where the `@Pro Supporter` role attaches the `💎 Pro Priority` tag), routing confirmed issues to the front of the queue (24-72 h weekday target).
- **Incomplete Reports:** Reports missing required reproduction steps, configuration diffs, or `latest.log` links may be flagged or closed until the required context is provided.
- Pinging the maintainer in DMs, other repositories, or unrelated threads will not speed anything up and is covered by the [Code of Conduct](CODE_OF_CONDUCT.md).

---

## What will not get a reply

- "It doesn't work." / "Please fix." / "Urgent!!" with no logs or context.
- Reports against **cracked / pirated / unofficial** server builds.
- Requests for compatibility with abandoned forks or unsupported Minecraft
  versions — see the README for the current support matrix.
- Demands, threats, or entitled messaging — see the
  [Code of Conduct](CODE_OF_CONDUCT.md).
- Duplicate reports of an already-open issue (comment on the existing one
  instead).

---

## If you want to help

Contributions are welcome. Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before
opening a pull request, and by submitting you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md).
