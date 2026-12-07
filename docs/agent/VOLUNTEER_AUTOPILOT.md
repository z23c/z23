<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Volunteer autopilot

Leave one machine you control to take volunteer jobs, check them locally,
and publish a bundle only after that check passes. You pin the maintainer
keys you trust. The machine does not accept work from anyone else.

The wider contribution rules are in [Contributing](../../.github/CONTRIBUTING.md).

## Quickstart

Do these two steps once, then leave the machine running.

1. Sign the Apache-2.0 and Developer Certificate of Origin grant once:

   ```sh
   z23 fleet contrib agree --accept_apache_2_0=true
   ```

   `ZCL_CONTRIB_ACCEPT_APACHE_2_0=1` is the same acceptance. The command is
   `fleet.contrib.agree`.

2. Write a private mode `0600` worker policy. `<you>` is your handle.
   `<64-hex>` is the maintainer key, 64 lowercase hex characters. `areas`
   is a comma list of the eight area names (`docs-claims` is one of them):

   ```sh
   z23 contrib init --handle=<you> --pinned_maintainer=<64-hex> --areas=docs-claims
   ```

   That command is `fleet.contrib.init`. It writes the policy through the
   owner-only file helper and does not replace an existing file unless you
   pass force.

Check the machine and the live record any time:

```sh
z23 contrib next --config=contrib-worker.json --board_file=board.json
z23 contrib stats
```

`contrib.next` needs the policy file and a board file. `contrib.stats`
reads one local verdicts file, counts each landed commit once, and writes
nothing.

On a node that serves the agent API:

- `GET /api/v1/contrib/leaderboard` is the public rank list.
- `GET /api/v1/contrib/me?key=<64-hex>` is one contributor. `key` is 64
  lowercase hex characters.
- `GET /api/v1/events` streams server-sent events. A contribution decision
  is `event: contrib_verdict`.

## AI tools and machine size

`zcl_contrib_probe_host` looks up seven drivers by name on `PATH`:
`codex`, `claude`, `grok`, `opencode`, `agy`, `ollama`, and `custom`.
A hit must be a regular file and must not be world-writable. `auth_ready`
is only whether that driver's auth variable is set and non-empty. The
probe stores a short tag in `auth_source` (`openai`, `anthropic`, `xai`,
`opencode`, `gemini`, `ollama`, or `custom`). It does not copy the
variable's value into the result. A separate `--version` probe keeps
printable ASCII and scrubs `sk-`, `xai-`, `AIza`, and `Bearer` tokens
from the captured text before that text is kept.

`zcl_contrib_recommend_mode` picks the compute mode from the live machine:

- `PATCH_ONLY_OFFLOAD` when logical cores are under 8, available RAM is
  under 8192 MiB, or none of `cc`, `gcc`, and `clang` resolves. This
  machine does not need a local C23 build. It can still send a patch
  bundle for a job marked offload-ok.
- `LOCAL_VERIFY` on any other probed machine.

The policy file uses different words for the same choice:
`patch-only-offload` or `full-local`. `mode=auto` on init follows the
available CPU count (offload when that count is 0 or at most 4).

<!-- claim: symbol-present zcl_contrib_recommend_mode tools/command/native_contrib_probe.h # offload versus local verify -->

## Safety, control, and budgets

`zcl_contrib_policy_matches_job` admits a job only when its signer is one
of your pinned maintainer keys, the area is allowed, an offload policy
sees `offload_ok`, the token estimate fits, and every owned path matches
an allow glob and misses the deny globs. Init denies `core/**`,
`engine/reducer/**`, `contexts/wallet/**`, `Makefile`, and `tools/lint/**`.
Job paths also refuse `core/`, `engine/reducer/`, and `contexts/wallet/`.

<!-- claim: symbol-present zcl_contrib_policy_matches_job tools/command/native_contrib_policy.c # pinned maintainer and path gate -->

`zcl_contrib_runner_execute` is the local run. Git and the driver start
with `posix_spawn` on the resolved binary. Nothing is launched through
`/bin/sh`. The driver environment keeps `PATH`, `HOME`, `USER`, `TMPDIR`,
four fixed scrub entries, and one auth variable. Git keeps `PATH`, `HOME`,
and three git settings. Captured text is scrubbed for the same token
shapes as the version probe. The scratch directory is mode `0700`. The
job runs in a detached `git worktree add --detach` at the job's base
commit, and that worktree is removed when the run finishes.

Before a bundle is written, an in-memory diff shield checks size, scope,
and the qualify rules. A refused first pass gets one local repair turn
when the attempt budget allows it and at least 120 seconds of lease
remain. `max_local_attempts` of 0 means two passes: the first try plus
that one repair. The bundle stays on the machine until a pass succeeds.

<!-- claim: file-present tools/command/native_contrib_runner.h # no-shell runner and one repair turn -->

Budgets use the trailing day and the trailing hour.
`zcl_contrib_telemetry_eval_budget` counts events younger than 86400
seconds toward the job, token, and driver-minute caps, and events in the
last hour toward the submission cap. Five local failures in a row (the
default when `circuit_breaker_fails` is 0 or less) set the circuit
breaker and stop new work. `zcl_contrib_pause_set` writes the pause
sentinel at once. Immediate pause stops now. A drain pause finishes the
current card and starts nothing new. `zcl_contrib_pause_clear` resumes.

<!-- claim: file-present tools/command/native_contrib_telemetry.h # trailing budgets and pause sentinel -->

## Impact record and live telemetry

`z23 contrib stats` folds verdict lines and `Z23-Contrib-Key` commit
trailers. The same 40-hex landed commit is stored once. Tiers come from
landed slices, distinct areas, and first-try rate:

| Tier | Name | Rule |
|---|---|---|
| 0 | New | Fewer than 3 landed slices |
| 1 | Verified | At least 3 landed slices |
| 2 | Trusted Builder | At least 15 landed slices, 2 distinct areas, and a first-try rate of at least 80% |

`zcl_dev_contrib_append_verdict_jsonl` appends one JSON line and fsyncs
it. The file must be a regular file, mode `0600`, and not a symlink.
`zcl_dev_contrib_format_commit_trailers` writes trailers only for a
landed verdict: `Z23-Contrib-Key` (16 hex characters from the claimant
key), `Z23-Card`, `Z23-Submission-Sha256`, and `Z23-Reviewer` when a
reviewer name survives sanitizing.

The same record is what the leaderboard and `/api/v1/contrib/me` read.
New verdicts also leave on `/api/v1/events` as `event: contrib_verdict`.

<!-- claim: symbol-present zcl_dev_contrib_format_commit_trailers tools/command/native_dev_contrib_verdict.h # landed commit trailers -->

## Maintainer card loop

Maintainers harvest, feed, check scope, then record a verdict. All four
steps are C23 in this tree.

1. `zcl_harvest_scan` reads the checkout and emits at most one card per
   owned path. The signals are complexity split, doc-claim drift,
   portability hygiene, and coverage gap. The JSON document schema is
   `zcl.contrib_backlog.v1`.
2. Feed disjoint jobs from that backlog:

   ```sh
   z23-dev dev fleet contrib feed --backlog_file=backlog.json --base_commit=<40-hex>
   ```

   The command is `dev.fleet.contrib.feed`. It skips landed cards and
   unexpired open needs, rejects restricted paths, and keeps owned paths
   disjoint. When pinned maintainers are set, only their open needs count.
3. `zcl_dev_contrib_inspect_diff` checks the unified diff against the
   job's owned paths. The first refusal wins. Empty diffs, oversized
   diffs, symlinks, submodules, executable modes, binary patches, path
   traversal, restricted paths, out-of-scope paths, non-ASCII added
   lines, Python, and tautological asserts are refused.
4. `zcl_dev_contrib_build_verdict` turns that report into one verdict.
   A landed verdict needs a clean diff, zero gate results, an approve
   review, a 40-lowercase-hex commit, and a positive land sequence.
   The verdict line is the append in the section above.

<!-- claim: symbol-present zcl_harvest_scan tools/command/native_dev_contrib_harvest.h # pure C23 repo-signal harvest -->
<!-- claim: symbol-present dev.fleet.contrib.feed engine/composition/commands/dev.def # disjoint volunteer job feed -->
<!-- claim: symbol-present zcl_dev_contrib_inspect_diff tools/command/native_dev_contrib_qualify.h # diff scope guard -->
