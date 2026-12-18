# zchunkrepro

This allocation-free ISO C23 library compares signed build observations.
It does not run compilers or independently reconstruct chunks.

Populate a caller-owned zcr_policy with unique builder IDs, trusted host
classes, required source and recipe digests, and positive thresholds. IDs
and hashes are opaque 32-byte strings. Host classes are byte labels.
Keep inputs immutable and output objects separate for the entire call.

The required authenticate callback owns key lookup and signature verification.
Verify under the pinned builder ID over the following bytes in order, with
no padding or terminator.

* ASCII `zchunkrepro/v1`
* builder ID and one target byte (0 RV64, 1 linux-x86_64, 2 darwin-arm64,
  3 windows-x86_64)
* source root, recipe hash, binary chunk root
* one host class byte

Reject unknown keys, malformed signatures and verification errors. The
example and tests use local markers solely to simulate authentication.
Never use those callbacks for external claims.

Pass 1–32 claims total to zcr_verify_quorum for one target or
zcr_check_matrix for a release. Every supplied target must meet both
thresholds independently. RV64 is mandatory for a release. Bit i of
certified_mask corresponds to target i. Identical votes count once per
builder per target. All claims are checked even after reaching quorum.

The first error stops evaluation. A conflicting repeat of an earlier
builder is equivocation. Otherwise disagreement reports the first builder
for that target and the dissenting builder in input order. Certification
outputs are cleared on every failure. The optional separate dissent record
is cleared except on these two conflicts, where it identifies both IDs
and the target. Work is quadratic in the bounded input size.

Compile src/zchunkrepro.c with -std=c23 -Iinclude and either app/main.c
or tests/test_zchunkrepro.c. The demo hashes the mask followed by each
target's builder count, class count and root in target order using FNV-1a-64.
This digest is a portability check only.
