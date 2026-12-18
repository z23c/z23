<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->
# Sky Combat steering replay

On 2026-12-02, seed 1 on Linux x86-64 and macOS arm64 produced identical
poses for five aircraft through tick 9. At tick 10, aircraft 1's roll
differed by one binary32 unit in the last place. Both builds supplied
the same normalized direction to atan2f. Linux returned 0x1.5f34c4p-1
and the Mac returned 0x1.5f34c6p-1. Evaluating atan2 in double and rounding
once to float gave the second value on both hosts. A 256-bit MPFR interval
independently gave the same binary32 rounding on this input.

After that yaw change, ten ticks still differed, starting at 154. Only
aircraft 4's pitch differed in the captured poses. The hosts converged by
tick 164, so comparing only the final digest missed the mismatch.
The pitch change evaluates the clamped vertical direction with asin in
double and rounds to float before the existing degree conversion.

Reproduce the three checkpoints with the game built by the repository game
target. On headless Linux, prefix the command with xvfb-run -a.

```sh
for frame in 10 154 180; do
    build/bin/z23-skycombat --seed=1 --qa-frames="$frame"
done
```

| Tick | Expected QA state digest for the measured replay |
| ---: | --- |
| 10 | 4187b092c7c28fc9 |
| 154 | 033d9ed8c66b6ae4 |
| 180 | 742c34a8ea3c023f |

The Linux trace of 900 aircraft poses and 180 tick digests has SHA-256
6e46c6560b2b0d147eb1509784b0308c78e78026d84a13c46671158df31cee17.
The trace experiment used dc6692a0549bf2e791dbe7dc52480872a9c2b9b6.
The uninstrumented Linux game built on 3db5393fd1bcac0df0da88a97759f5404d7e99a8
with the two call-site changes had SHA-256
7f6711e171c0bd35e8a80cd541f32bcbd61ecb245d11823a4c9b63cfa4542db9.
These checkpoints cover this seed, duration and pair of architectures.

The macOS build with both call-site changes independently reproduced all
92,762 bytes of the trace. The comparison covered every recorded field
and intermediate tick.
