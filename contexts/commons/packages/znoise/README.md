# znoise

Deterministic C23 noise fields with caller-owned outputs, no dynamic storage
and no mutable library state. Link with the C math library.

```sh
cc -std=c23 -ffp-contract=off -Iinclude src/znoise.c app/main.c -lm -o demo
cc -std=c23 -ffp-contract=off -Iinclude src/znoise.c tests/test_znoise.c -lm -o test_znoise
./demo
./test_znoise
```

SplitMix64 hashes signed lattice coordinates. Perlin uses diagonal gradients
with two components of magnitude 0.5 and quintic interpolation in double
precision. Worley places one point per square using the low and high 32 bits
of its hash. It reports the nearest two Euclidean distances within the 3×3
neighborhood and the nearest point's 32-bit ID. Ties favor the first point
in row-major order. IDs can collide.

Use 1–12 octaves, positive finite frequency and lacunarity, and gain in
[0, 1]. Each octave increments the seed and scales coordinates by lacunarity
and amplitude by gain. The weighted mean uses signed noise for fBm, absolute
noise for billow and one minus absolute noise for ridged. Domain warping
offsets each axis by a separate signed fBm field times a finite amplitude
in input units. Zero amplitude reproduces the unwarped field.

Input, warped and octave coordinates have magnitude below 2^52 to keep
lattice indices representable. Grids use positive steps below 2^52 and
store sample (i, j) at j*w+i, starting at (ox, oz). Supply distinct config
and output storage. Errors yield false and zero the scalar, Worley record
or entire grid. Null outputs and dimensions outside 1–65536 total samples
are rejected without writing. Use ordinary IEEE binary32/binary64 arithmetic
without fast math and with contraction disabled (`-ffp-contract=off`)
for reproducible results across targets with different FMA support.
