# Monorepo Roadmap Router

Forward-looking work across the monorepo is routed by product:

- **`LeafRTP` (plugin & proxy network mode):** Tracked in the Linear workspace, team **LeafRTP** (issue IDs `RTP-<n>`, projects `v3.3.1`, `3.3.2`, `rtp backlog`).
  - Shipped work: [`CHANGELOG.md`](../../resource/LeafRTP/CHANGELOG.md) and ADRs in [`docs/adr/`](../adr/README.md).
  - Multi-server / multi-proxy `LeafRTP` network mode plan: [`MULTI_SERVER_PLAN.md`](../../resource/LeafRTP/docs/dev/MULTI_SERVER_PLAN.md).
- **`GoldLeaf` & `Quicksilver` (Folia `26.3+` engine & multi-machine single-world sharding):** Issue tracking lives in the Linear workspace, team **GoldLeaf** (issue IDs `GLF-<n>`, projects `Alpha`, `Beta`, `Backlog`: [`linear.app/leaf26/team/GLF/overview`](https://linear.app/leaf26/team/GLF/overview)); canonical architecture roadmap & verified metrics live in [`GoldLeaf/docs/ROADMAP.md`](../../GoldLeaf/docs/ROADMAP.md) (including Post-GA Track A: `GLF-7` upfront `Entity#teleportAsync` cross-shard handoff, `GLF-8` `goldleaf-ADR-043` host storage daemon, `GLF-13` `goldleaf-ADR-042` elastic hibernation, `GLF-14` `COMPAT-09` multi-machine plugin packet parity, and `GLF-9` `M >= 2` active-active `Quicksilver` scale-out) alongside [`Quicksilver/docs/adr/quicksilver-ADR-001-seamless-in-play-velocity-fork.md`](../../Quicksilver/docs/adr/quicksilver-ADR-001-seamless-in-play-velocity-fork.md) and [`GoldLeaf/docs/testing/SCORECARD.md`](../../GoldLeaf/docs/testing/SCORECARD.md).
- **Intake for incidental findings:** [`POTENTIAL_BUGS.md`](POTENTIAL_BUGS.md); filing and Linear parity rules live in `.junie/skills/linear-tracker/SKILL.md`.

New caveats and operator-requested features are filed in the owning product's tracker/roadmap. Caveats that affect `LeafRTP` users are mirrored in `resource/LeafRTP/docs/publishing/FRONT_PAGE.md` (rebuild with `scripts/release/build_front_pages.py`) as a plain, non-technical summary with no REQ-* or ADR identifiers.
