<!-- Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 -->
# CPU world epoch publication

2026-12-02T17:41:40Z. AMD Ryzen 9 7950X3D, Linux 6.8.0-139-generic,
Clang 23.1.6, `-std=c23 -O3`, R1 `devbuild` light class (4 GiB). The
production benchmark executable SHA-256 was
`ca6b5561618aa4076d26cda60df974ae7e32c554b0e45f8486e7e184b0ac942a`.
The module and benchmark sources had SHA-256 values `f790e118c7d929e88f955b018284b3bce0cfd467c7b5fabc55846b6270c8289e`
and `e042e28e8d1112e14b53c0a84db3fdbf9c5514e1d7ccef8442fa65cddb16cb0c`.
The graph parent was `c8dc0bd02f0193ead438b239cfa245fefd0f1466`.

The CPU fixture uses 64 pages of 256 pairs of 64-bit SoA values. A page
commitment is SHA3-256 over tag 0 and both columns encoded as little-endian
64-bit values. State commitment is SHA3-256 over tag 1 and the 64 ordered page
commitments. The tuple commitment is SHA3-256 over tag 2, the S15 graph root,
and the state root. The graph binds code, asset and schema roots; the
publication number is metadata and is excluded from the tuple. These are
fixture conventions, not a production asset format or Bao proof.

A single writer prepares a private page and graph; publication claims it and
uses compare-exchange against its pinned base. Readers use leases, and the
rollback snapshot remains retained across ordinary page updates. Five snapshot
slots and 320 pages bound retention. Exhaustion refuses preparation or health
publication; fault handling must be retried after capacity becomes available.
The atomics used by publication reported lock-free on this target. Reader
acquisition, preparation bookkeeping, health and reclamation use a mutex.
The benchmark does not measure GPU work or a complete game runtime.

The run used 601 absolute monotonic 120 Hz tick deadlines. Each tick measured
page preparation and publication separately. It also created an independent
world, admitted a signed module, and timed health rollback: 301 samples used a
fault and 300 exceeded the slot frame budget. A held reader survived each
transition. Outside each rollback timing section, the fixture independently
recomputed both state roots and compared all restored page bytes and tuple
roots. Another reader repeatedly recomputed a live snapshot root. Faults,
budget triggers, source interleaving, stale publication, paused preparation,
publication while bookkeeping was held, bounded-capacity refusal and retry,
and successive successful signed generations were also exercised by the
`VCS_WORLD_EPOCH_TESTING` build.

| External monotonic measurement | p50 | p99 |
| --- | ---: | ---: |
| Page preparation | 37.009 us | 48.540 us |
| Atomic publication | 40 ns | 201 ns |
| Page preparation plus publication | 37.049 us | 48.600 us |
| Fault/budget rollback | 11.802 us | 16.221 us |

The production build observed 3,753 reader validations and zero torn reads.
The complete paced workload overran 23 of 601 deadlines. It includes fresh
world initialization, signing verification, rollback, two full recomputations
and byte comparisons on every tick; these results do not establish a 120 Hz
runtime. One transition preparation plus publication took 155.209 us; this
is one observation, not a percentile. S15 receipt timing fields were not
emitted: zero arguments to its private commit are placeholders, not observed
timings or budget evidence.

Build from the repository root with the admitted host scheduler:

```sh
out_dir="$(mktemp -d "${TMPDIR:-/tmp}/z23-epoch.XXXXXX")"
DEVBUILD_CLASS=light devbuild --wait clang -std=c23 -O3 -Wall -Wextra -Werror -pedantic \
  -D_POSIX_C_SOURCE=200809L -ffunction-sections -fdata-sections \
  -Icontexts/commons/modules/vcs/include -Icore/modules/crypto/include \
  -Iplatform/modules/sha3/include -Iplatform/modules/platform/include \
  -Iplatform/modules/base/include -Iplatform/modules/util/include \
  -Iplatform/modules/codec/include -Iplatform/modules/support/include \
  -Icore/modules/support/include tools/zcode_world_epoch_bench.c \
  contexts/commons/modules/vcs/src/zcode_world_epoch.c \
  contexts/commons/modules/vcs/src/zcode_hotswap_graph.c \
  core/modules/crypto/src/ed25519.c core/modules/crypto/src/sha512.c \
  platform/modules/sha3/src/sha3.c platform/modules/platform/src/clock.c \
  platform/modules/codec/src/cursor.c platform/modules/base/src/cleanse.c \
  platform/modules/base/src/log_level.c platform/modules/base/src/safe_alloc.c \
  platform/modules/util/src/thread_registry.c -Wl,--gc-sections -pthread \
  -o "$out_dir/world-epoch-bench"
DEVBUILD_CLASS=light devbuild --wait "$out_dir/world-epoch-bench"
```

Add `-DVCS_WORLD_EPOCH_TESTING` to run the contention and controlled
interleaving checks. Timing depends on host load and scheduler admission.

After adding `vcs_world_epoch_publish_expected`, the module source SHA-256 was
`70e434eb341c6d68c37f6114547bf2eb27117092a2e151c5d8ae535a9b1012f8`.
The benchmark was rebuilt byte-identically to the executable above: it calls
unbound publication and the link discards the unused expected-root entry point.
A second run at 2026-12-02T19:03:05Z measured publication p50/p99 of 40/150 ns
and rollback p50/p99 of 11.041/16.461 us, with zero torn reads and 512 of 601
full-workload deadlines missed under the observed load. These figures do not
measure the expected-root comparison.
