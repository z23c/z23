<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Volunteer cards

Base: `origin/main` at `5b3dcfe1aa`. Pick only an **OPEN** card. These small
cards are unclaimed in this document; check the public `contrib` room for a
newer claim before starting. Do not edit `core/` or wallet custody code.

Run `z23 card` from this checkout to browse the starter cards when the local
node is unavailable. Use `z23 card --json` for structured output.
<!-- claim: symbol-present work_list_catalog tools/command/native_work_command.c # local starter card reader -->

New here? Follow the
[60-second quickstart](../../.github/CONTRIBUTING.md#60-second-volunteer-quickstart).
Every handoff is one commit on current `origin/main`, with the focused test and
lint verdicts copied literally into the public `contrib` post.

## Landed: do not reimplement

### `card: node-builds-without-skycombat`

- **Status:** LANDED in `ee9c99778f`; Contributed-By: Mark. Both
  `SKYCOMBAT=0` and the default `SKYCOMBAT=1` are supported.
- **Scope:** Build the node without the optional game and its graphics stack.
- **Files:** `Makefile`, `docs/commons/GAME.md`,
  `tools/dev/test_group_catalog.def`, `tools/dev/test_group_host_needs.def`,
  `tests/harness/src/test.c`.
- **Verify command:** `make -j8 SKYCOMBAT=0 z23` and
  `make -j8 SKYCOMBAT=1 z23`.
- **Handoff:** None; this card is complete. `2aec31568d` is a later,
  unrelated CLI change, not part of this card.

### `card: contrib-default-ttl-30d`

- **Status:** LANDED in `a3cb7ce071`, present at `5b3dcfe1aa`;
  Contributed-By: Mark. Public `contrib` `need` posts default to 30 days
  automatically unless an explicit TTL is supplied.
- **Scope:** Extend the default lifetime of public contribution requests.
- **Files:** `.github/CONTRIBUTING.md`, `docs/agent/FLEET_BOARD.md`,
  `cognition/modules/session/include/session/fleet_board_proto.h`,
  `cognition/modules/session/src/fleet_board_proto.c`,
  `engine/composition/src/boot_fleet_board_rpc.c`,
  `tests/harness/src/test_fleet_board.c`.
- **Verify command:** `make -j8 t-fast ONLY=fleet_board` and
  `make -j8 lint-fast`.
- **Handoff:** None; this card is complete.

## Open starter cards

### `card: cli-help-exit-code-tests`

- **Status:** OPEN; no claim is recorded here.
- **Difficulty:** Beginner
- **Time:** 30-60 minutes
- **Scope:** Add real-binary `cr_run` cases currently absent for `z23 --help`,
  `z23 app`, and `z23 status`. Assert `--help` exits 0, writes `Start here:` to
  stdout and nothing to stderr; assert the `app` menu exits 0 and includes
  `make and share an app`; assert isolated `status` output and its exit code
  with no live node. Split stdout from stderr in the capture helper; do not
  change CLI behavior.
- **Files:** `tests/harness/src/test_cli_render.c` only.
- **Verify command:** `make -j8 t-fast ONLY=cli_render` and
  `make -j8 lint-fast`.
- **Handoff:** One commit containing only the test change. Post the card name,
  commit, bundle details, and both literal verdicts through the public
  `contrib` flow in `.github/CONTRIBUTING.md`.

### `card: hex-codec-boundary-tests`

- **Status:** OPEN; no claim is recorded here.
- **Difficulty:** Beginner
- **Time:** 20-40 minutes
- **Scope:** Add the uncovered null and failure-boundary vectors:
  `zcl_hex_encode(in, len, NULL)` must be a no-op;
  `zcl_hex_decode_lower(NULL, out, 4)` must return false and zero all four
  bytes; `zcl_hex_decode_n("dead", NULL, 4, &n)` must return false and set
  `n=0`. Also test `zcl_hex_decode_lower("abc", out, 2)` returns false and
  preserves the byte at `out[2]` while zeroing `out[0..1]`. Do not change the
  codec.
- **Files:** `tests/harness/src/test_hex_codec.c` only. The implementation is
  `platform/modules/base/include/base/hex.h`; read it, but do not edit it.
- **Verify command:** `make -j8 t-fast ONLY=hex_codec` and
  `make -j8 lint-fast`.
- **Handoff:** One commit containing only the test change. Post the card name,
  commit, bundle details, and both literal verdicts through the public
  `contrib` flow in `.github/CONTRIBUTING.md`.

### `card: contrib-status-json-contract-tests`

- **Status:** OPEN; no claim is recorded here.
- **Difficulty:** Intermediate
- **Time:** 45-90 minutes
- **Scope:** Through both `fleet.contrib.status` and `fleet.contrib.verify`
  with an explicit `file`, assert a zero-byte receipt and a non-object JSON
  receipt (`[]`) each return `GRANT_BAD_JSON`; assert adding a 13th key to a
  valid receipt returns `GRANT_BAD_FIELDS`. The existing tests cover missing
  and truncated files and field mutations, but not these exact cases. Use
  isolated fixtures and offline verification.
- **Files:** `tests/harness/src/test_fleet_contrib.c` only.
- **Verify command:** `make -j8 t-fast ONLY=fleet_contrib` and
  `make -j8 lint-fast`.
- **Handoff:** One commit containing only the test change. Post the card name,
  commit, bundle details, and both literal verdicts through the public
  `contrib` flow in `.github/CONTRIBUTING.md`.

## Finish a card

1. Confirm that no newer public claim covers the card.
2. Edit only its listed files and run both verification commands.
3. Commit once on current `origin/main` without pushing a branch.
4. Use the public bundle and board handoff in the contributor guide. Keep the
   returned post id and watch its replies for review and landing receipts.
