# zsample

Allocation-free C23 sampling for rendering. Include `<zsample/zsample.h>`,
compile the four translation units in `src` and link the system math library.
The package uses caller storage and has no mutable global state. HASH_PQ_ONLY.
The sequence permutations and regression checksum have no cryptographic role.

## Sequences

Keep the seed fixed across a point set and use the same zero-based index for
all coordinates of a point. The base-two net uses binary index order and
four dimensions. A keyed prefix permutation scrambles each coordinate.
The first two dimensions stratify dyadic rectangles of area 1/N at power-of-two
prefixes. The prime-base alternative uses bases 2, 3, 5 and 7. R2 starts at
(0.5, 0.5) and steps by the inverse plastic constant and its square, rounded
to 64 fractional bits. All outputs lie in [0,1).

## Sampling conventions

Supply two uniform coordinates in [0,1). The disk map preserves area up to
the factor pi. The cosine sampler lifts the disk onto the positive hemisphere.
For visible GGX normals use positive finite slope scales along the local X
and Y axes and an outward view with positive Z. Normalize the view before
reflection. For unit view v and sampled normal h, form l = 2 dot(v,h) h - v.
Divide the normal density by 4 dot(v,h) to obtain the light direction density.
Count l.z <= 0 as zero contribution. Resampling would bias the estimate.
Unrepresentable densities fail. Ignore outputs after failure.

For MIS pass the sample count times the PDF in a common measure for each
strategy. For discrete draws supply n bins and n scratch indices. Build in
linear time using finite nonnegative weights with positive total, then keep
only the bins for constant-time draws. Check for SIZE_MAX on failure.

## Qualification

From this directory run

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zsample.c -lm -o test_zsample
./test_zsample
```

The test compares a fixed 1024-point quadrature with a fixed xorshift stream
on a sine product. Its error ratio is specific to this experiment. The
low-discrepancy error bound assumes bounded variation and does not guarantee
a speedup for arbitrary light paths. The energy test uses unit Fresnel and
separable masking and shadowing. Independent slope quadrature supplies both
the normalizing integral and single-scattering reflectance.
