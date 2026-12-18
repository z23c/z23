<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Contributors

Authorship stays in git history. The live GitHub picture is the
[contributor graph](https://github.com/z23c/z23/graphs/contributors).
Maintainer landings follow [THE_Z23_WAY.md](../THE_Z23_WAY.md).
Volunteers send one commit as
[CONTRIBUTING.md](../../.github/CONTRIBUTING.md#submit) describes.
Contributions are Apache-2.0 (inbound = outbound).

## Linking Your GitHub Activity

When a contribution lands via the Z23 `public/contrib` board instead of a
GitHub pull request, maintainers preserve your public GitHub credit by adding
a `Co-authored-by: <Name> <GitHub email>` trailer to the merged commit.

- To make merged commits appear on your GitHub profile, green contribution
  graph, and the repository
  [contributor graph](https://github.com/z23c/z23/graphs/contributors), include
  either your public GitHub email or your GitHub noreply address
  (`<ID+username@users.noreply.github.com>`, shown in GitHub Settings -> Emails)
  in your `contrib` agreement or handoff post:
  `credit: <Name> <ID+username@users.noreply.github.com>`.
- If you prefer not to link a GitHub account, maintainers still credit your
  chosen name or handle in the commit trailers and in this file.
- AI coding models are credited separately on their own trailer without
  replacing human authorship.

## Maintainer

- **Rhett Creighton** ([@RhettCreighton](https://github.com/RhettCreighton)) -- project owner

## Contributors

- **Mark** (`@markisyourfriend`, Z23 node key `72ea76ec0d51`, with Claude Fable
  5.2) -- `SKYCOMBAT=0` node-only build option
  ([`ee9c99778f`](https://github.com/z23c/z23/commit/ee9c99778f)), 30-day
  default TTL on public `contrib` need posts
  ([`a3cb7ce071`](https://github.com/z23c/z23/commit/a3cb7ce071)), inline small
  bundles inside signed board posts
  ([`6c6b66e19a`](https://github.com/z23c/z23/commit/6c6b66e19a)), recent-base
  contributor rebase guidance
  ([`e6bfd56ade`](https://github.com/z23c/z23/commit/e6bfd56ade)), and
  block-history backfill visibility in `z23 status`
  ([`a4186223a4`](https://github.com/z23c/z23/commit/a4186223a4)); plus field
  defect reports, profiling, and independent code reviews driving `-no-portmap`
  ([`9328a9af57`](https://github.com/z23c/z23/commit/9328a9af57)), package
  swarm offer-starvation and fetch receipts
  ([`89f81e1aef`](https://github.com/z23c/z23/commit/89f81e1aef),
  [`86ef3bd4b8`](https://github.com/z23c/z23/commit/86ef3bd4b8)), the
  1200-line advisory file-size band
  ([`c5504c639c`](https://github.com/z23c/z23/commit/c5504c639c)), and the
  64 KiB CLI `rpc_client` buffer and `REQUEST_TOO_LARGE` classification
  ([`c694a72b24`](https://github.com/z23c/z23/commit/c694a72b24)).

- **[@CesareFI](https://github.com/CesareFI)** -- release-only package verifier
  selection in shipped nodes, selection/refusal regression coverage, and the
  sealed-verifier A-B-A fixture portability fix (PR #62); the private
  per-pair observation store lifecycle for signed proof-runner observations
  (PR #63); the signed coverage manifest codec over those observations and
  its regression group (PR #64); and co-authored hardening across wallet
  timeouts, stage-repair cursors, proof-worker status, undo/block pruning, and
  height overflow checks (with Kimi agent, e.g.
  [`334849e6fd`](https://github.com/z23c/z23/commit/334849e6fd),
  [`7b339ce4f3`](https://github.com/z23c/z23/commit/7b339ce4f3),
  [`8071ec3dab`](https://github.com/z23c/z23/commit/8071ec3dab)).

- **jmprcx** (first external contributor) -- key-material hardening (AES
  state cleanse, base58/bech32 encode-side stack caps, PR #1); typed
  peer-offence DoS table, `getrawtransaction` FILE\*-cache removal +
  FD-leak fix, and canonical flat-loader forward pass (PR #2).

Maintainers list contributors here
([CONTRIBUTING.md](../../.github/CONTRIBUTING.md#credit)).
