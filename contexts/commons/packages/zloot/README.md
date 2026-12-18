# zloot

A deterministic C23 loot table and shuffle bag with caller-owned storage.
Include `zloot/zloot.h` and compile `src/zloot.c` with your program.
The package has no external dependencies.

## Weighted rolls

Pass an array of entries, its length, an initialized 64-bit seed, an optional
pity state and a drop output to `zlt_roll_table`. Each item ID is nonzero.
The base weight sum must be positive. Quantities are uniform on the inclusive
range, including the full 32-bit range. Each roll samples a weight ticket
then a quantity, even for fixed quantities. SplitMix64 skips the incomplete
residue interval before taking a remainder. Seed zero works.

After `soft_pity_start` consecutive misses, each rare entry gets the flat
`soft_bonus_weight`, including entries with zero base weight. Start zero
applies the bonus immediately. Hard threshold zero disables forcing.
Threshold N restricts the Nth roll since the last rare to rare entries,
using their adjusted weights. This sets `pity_triggered`. Any rare resets
the counter. Misses saturate at UINT32_MAX.

A bad table, overflowing adjusted sum or forced pool with no positive weight
produces false without changing the RNG, counter or drop. With 32-bit counts
and weights, even the largest base sum fits in 64 bits.

## Shuffle bag

Initialize with a writable array and its capacity. Refill copies a nonempty
source into the array (overlap is supported), then shuffles it in place with
Fisher–Yates. Each source position is dealt once, so duplicate IDs remain
duplicates. Draw reports false at exhaustion. Refill explicitly to begin
another cycle using the continuing RNG stream.

## Reproduce

From the repository root run `make pkg-verify PKG=zloot`. The demo and tests
use seed 276 for 10,000 rolls at weights 5:3:2. The FNV-1a-64 input is two
bytes per roll, item ID then quantity, both small in this fixture. Expected
digest: `c850ca87b6439dd4`. The tests check relative error below 2% for
each count, pity boundaries and 20 complete bag cycles.

Apache-2.0. See LICENSE.
