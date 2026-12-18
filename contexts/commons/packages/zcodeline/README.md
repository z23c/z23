# zcodeline

Caller-owned ISO C23 ledger for line ancestry, churn, and survival.
Include `zcodeline/zcodeline.h`, compile `src/*.c` with `-Iinclude`, and
add the include directory of `zcontract` 1.1.0.

Lines are identified by a 64-bit FNV-1a digest. The domain is
`zcodeline.line.v1`, followed by the birth commit, file id, ordinal, and
trimmed text length as little-endian integers, then the trimmed bytes.
Leading and trailing spaces, tabs, CR, and LF are removed before the digest.
A null text pointer with a positive length yields 0.

The caller owns the ledger storage. Rejected calls leave that storage and
every output buffer byte-identical. Counts saturate at the type maximum.
Author classes are `ZCL_AUTHOR_HUMAN` (0), `ZCL_AUTHOR_AGENT_1` through
`ZCL_AUTHOR_AGENT_4`, and `ZCL_AUTHOR_UNKNOWN` (5).

`zcl_kaplan_meier` is the product-limit estimator. A negative author filter
keeps every class. Ages are `death_tick - birth_tick` for deaths at or
before `now_tick`. Lines still alive at `now_tick` are right-censored.
Lines born after `now_tick` are ignored.

Fragility of one line is

```
0.40 * churn/(churn+4) + 0.30 * clamp(fixup/churn) + 0.20 * weight/(weight+8) + 0.10 * untested
```

`untested` is 1 when `test_hits` is 0. The file scorecard reports the mean.
Hotspots list alive lines from highest fragility to lowest, then by smaller
`line_id`.

The wire header is 20 little-endian bytes: magic `ZCLN`, version 1, a zero
reserved field, the record count, and an FNV-1a-64 checksum of the 12-byte
prefix plus the records. Each record is 56 bytes and ends with a zero
reserved field. `zcl_known_digest` hashes one fixed ledger with that codec.
The pinned digest of that ledger is `3c18033da149deee`.

```sh
cc -std=c23 -Wall -Wextra -Werror -pedantic \
  -Iinclude -I../zcontract/include \
  src/*.c ../zcontract/src/*.c tests/test_zcodeline.c \
  -o /tmp/test_zcodeline
/tmp/test_zcodeline
```
