# zoptics

ISO C23 physical exposure, multiscale bloom, color grading and signed defocus.
The library has no heap, mutable global state or dependencies beyond standard
C and math. All image arrays are tightly packed row-major linear RGB.
Supply valid disjoint storage for the stated lengths. Boolean calls return
false for invalid inputs. The package follows HASH_PQ_ONLY and supplies no
cryptographic primitives.

## Meter a frame

Use `zopt_ev100` for manual settings and `zopt_multiplier` for the linear
gain 1 / (1.2 × 2^EV100). For automatic exposure, pass the previous frame's
EV100 and elapsed seconds to `zopt_adapt`. The meter takes finite nonnegative
RGB with luminance in cd/m². It bins log2 luminance in half stops starting at
−16, flooring black and collecting highlights in the top bin. Each bin keeps
its actual log sum. Percentiles are ranks from 0 through 100. For example,
{1, 99, 3, 1} retains the middle 98% and moves toward higher EV at 3/s and
lower EV at 1/s. Partial bins use their bin mean. The target is the retained
mean log2 luminance plus three stops. Each tick closes a fraction
1 − exp(−rate × seconds) of the EV gap.

## Filter highlights

Ask `zopt_workspace` for the scratch pixel count. Each reduction halves both
dimensions, rounding up, until 1 × 1. Supply at least one reduction and a
separate full-resolution output. The 13-tap filter weights samples by
1 / (1 + luminance) before normalization. Each 9-tap tent expansion adds
the corresponding finer bloom level with equal weights, normalizing the
sum to preserve constant fields. The final expansion returns bloom alone.
The output energy per channel is capped at the input sum, allowing isolated
highlights to lose energy. For a conservative composite mix the original
and bloom with weights 1 − strength and strength in [0, 1].

## Grade and focus

Index the cube as `r + n*(g + n*b)` with 2 ≤ n ≤ 33. The input must already
be mapped to [0, 1]. The four sampled vertices must be finite. Output may
be signed. Sorting fractional coordinates selects one of six tetrahedra.

For `zopt_coc`, provide positive focal length and sensor width in millimeters,
focus distance and scene depth in meters, and viewport width in pixels.
Focus must exceed the focal length. The returned diameter is negative in
front of focus, zero at focus and positive behind it.

## Run from the package directory

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zoptics.c -lm -o test_zoptics
./test_zoptics
```

Use `app/main.c` in place of the test file for the demo. Both run the same
reference vector. Its checksum is `0bf81cf98ecbec16` over binary32 RGB words,
least significant byte first. It detects regressions only.
