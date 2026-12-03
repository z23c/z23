<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->

# Mail max-sequence block scan

On 2026-12-03, compare the unmodified and block-scan implementations at base
`985f0876e114e1d6b88cafbdc1835d208e5bc4a8` using the same private, frozen
JSONL workload. Each process ran `fleet steer brief --limit=1 --json` with an
isolated state root and no operator keys. Both binaries were built with
Clang 23.1.6. The measurement host ran Linux 6.8 on an AMD Ryzen 9 7950X3D.

Five alternating trials measured external wall times of 380, 300, 260, 340,
and 280 ms for the baseline and 150, 160, 150, 160, and 150 ms for the
candidate. Their medians were 300 ms and 150 ms. Input inventory SHA-256 was
`aec34e3fcc9f83f9d815ecccbbef98d43b961530f139ff4f034308158c5a901f`
before and after. All ten runs returned the same cursor and selected counts, including 4,543
mail rows, 64 scanned directives and 60 sender-closed directives. The timings
cover the local CLI. The authenticated gateway requires a separate measurement.

The cold `devagent_mail` group passed with no skips, including a complete
maximum-length row, an oversized row spanning blocks, an embedded NUL and an
unfinished final row. Non-regular streams retain the existing reader.
