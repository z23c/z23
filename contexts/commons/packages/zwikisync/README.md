# zwikisync

A pure ISO C23, caller-owned line-anchored wiki card synthesizer and claim/risk index.
Include `zwikisync/zwikisync.h` and compile `src/*.c` with `-Iinclude` and the pinned
`zcontract` dependency. No allocation or hidden global state is used.

## Model and validity

`zws_index_init` binds fixed-capacity chapter, file, and claim arrays. The arrays, the
index, input records, edit lists, and output buffers must not overlap. Add chapters
before their files and files before their claims. Identifiers are nonzero and unique,
`target_loc` is positive, strings are NUL-terminated within their fixed arrays, and
probabilities are finite and in `[0,1]`. Churn and fixup density are finite and
nonnegative. Claim lines are one-based with `line_start <= line_end`.

Every checked insertion validates the complete index and the candidate. Duplicate
identifiers, full capacities, malformed records, bad counts, and aliases return
`false` without changing any caller byte. `zws_index_validate` checks the same
invariants after direct caller access.

## Reconciliation

`zws_reconcile_file` accepts disjoint edit ranges in any order. Coordinates refer to
the original file. A claim overlapping an edit becomes `STALE`; a claim strictly
after an edit shifts both anchors by `line_delta`. Multiple applicable deltas compose.
An anchor outside the 32-bit one-based range, or a final `line_end` beyond the new
line count, makes the claim `BROKEN`. Arithmetic failure preserves its original
anchors. Existing nonfresh states never silently become fresh.

The file's live line count and content digest change in the same commit as its claims.
All edit ranges and aliases are validated before that commit, so rejection leaves the
whole index byte-identical. Other telemetry remains caller-maintained.

## Rollup and attention

Chapter fill is `min(1, current_loc / target_loc)`. Survival and market risk are
weighted by live lines. The health score is 40% fill, 30% weighted survival, 20%
non-risk, and 10% nonstale/nonbroken claims. Grades use thresholds 0.90, 0.75, 0.60,
and 0.40 for A, B, C, and D; lower scores are F.

File attention is `0.45 * market_risk_prob + 0.30 * (1-survival_30d) +
0.15 * min(1, fixup_density*4) + 0.10 * stale_claim_ratio`. Ranking is descending,
with equal scores ordered by smaller file identifier. The destination must hold every
file identifier.

## Cards and digest

Markdown and JSON cards include path, chapter progress, survival percentage, churn,
market fragility probability and odds, and every anchored claim with its status badge.
Odds are `p/(1-p)`; certainty is rendered as `certain` in Markdown and `null` in JSON.
JSON quotes, backslashes, and control bytes are escaped. Renderers use a sizing pass
and leave the output buffer and `*out_len` untouched on every failure.

`zws_index_digest` returns FNV-1a-64 over an explicit little-endian canonical encoding
of active records in array order, including counts, strings, floating-point bits, and
claim statuses. Padding, pointers, unused capacity, and bytes after string terminators
are excluded. Invalid indices return zero. This digest is a reproducibility checksum,
not an authentication mechanism.

## Local test

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
  -I../zcontract/include src/*.c ../zcontract/src/*.c tests/test_zwikisync.c \
  -o test_zwikisync
./test_zwikisync
```
