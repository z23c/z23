# zrestir

Scalar direct and one-bounce indirect illumination with caller-owned storage.
Compile from this directory with a C23 compiler and the math library.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zrestir.c -lm -o test_zrestir
./test_zrestir
```

## Sampling contract

Zero-initialize reservoirs and visibility caches. Supply one explicit 64-bit
random state per stream. Uniform draws are in [0,1). Use finite, representable
scene values and representable intermediate weights, unit normals and reflection axes, positive linear depth and
nonnegative radiance and BRDF coefficients. The BRDF is diffuse plus a
reflection lobe raised to power 16. Include normalization in the coefficients.
The digest compares binary64 fields in a fixed order and ignores padding.
It is a deterministic regression checksum with no cryptographic role.

Stream target divided by proposal density into zrs_reservoir_update, counting
zero weights. Call zrs_finish with the selected target. The result estimates
the integral of f by W times f(y), since selection is proportional to weight
and W is the mean candidate weight divided by the selected target. The simple
merge takes finished reservoirs with common support and uses up to 20
represented source samples. Its single target must apply to both samples
in the new domain. Use pairwise reuse for distinct target values.
Keep the destination count intact. Start each frame with a fresh initial pass.

## Direct illumination

Use stable array indices for up to 16384 isotropic point emitters. Supply
immutable frame snapshots including their own light arrays. Pass previous
pixel coordinates after motion reprojection, with integer pixel centers.
Spatial reuse draws five disk offsets with replacement, skipping offscreen
or incompatible taps. Write to a separate pixel. Both passes require normal
agreement of at least 0.9 and depth within 10 percent of the receiver.

For each pair, the receiver share at a light is its count times its target
divided by the sum of both count-weighted targets. The source uses the
complement at its own light. This partition works even for newly lit or
removed indices. Resampling these contributions preserves their sum in
expectation. The ID mapping has unit determinant. Evaluate visibility after
selection with zrs_di_shade. Change the epoch when occluders change. The
cache also checks both segment endpoints. A null trace assumes visibility
and bypasses the cache.

## Indirect illumination

Supply one traced hit and its solid-angle PDF per pixel. Use zero radiance
for a miss. Sampling must cover all contributing directions. Reconnect
compatible history or spatial neighbors with zrs_gi_reuse. Supply a visibility
callback for both cross connections, or a null callback for clear segments.
Reuse assumes unchanged geometry and view-independent secondary radiance.
Multiply the resulting target by W. Glossy response is at the primary point.

The forward determinant is receiver projected solid angle per area divided
by source projected solid angle per area. It scales the imported contribution
and converts the receiver target to source measure in the balance denominator.
The reverse shift supplies the other balance term. Degenerate and grazing
connections receive zero reuse weight. Positive finite determinants are
clamped to [1e-6, 1e6], which can introduce bias for extreme shifts.

The tests compare 16 proposals with one uniform draw, then add temporal and
spatial samples. This measures variance per output, without equalizing cost.
The indirect check enumerates a two-element area quadrature exactly.
