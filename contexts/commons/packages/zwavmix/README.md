# zwavmix

Caller-owned spatial mixer, biquad equalizer, soft-knee compressor, and
cubic-Hermite Doppler resampler. The core math is double precision. Every
state object and every sample buffer belongs to the caller.

## Pan and bus

`zwavmix_equal_power` maps pan in [-1, 1] through a quarter-turn sine and
cosine, so the left and right weights satisfy left^2 + right^2 = 1.
`zwavmix_rolloff` is inverse-distance attenuation: inside the reference
distance the gain is 1, and farther out

    gain = ref / (ref + rolloff * (distance - ref))

with rolloff 1 reducing to ref / distance. `zwavmix_bus_add` sums a
multichannel frame onto a caller-owned bus. `zwavmix_bus_add_spatial` places
one mono sample on that bus with both laws.

## Biquad

`zwavmix_biquad_design` builds a second-order transposed direct-form II
section: low-pass, high-pass, band-pass, peaking, low shelf, or high shelf.
Coefficients follow the audio EQ cookbook. Q is the width parameter for
every kind. `zwavmix_biquad_response_db` evaluates the magnitude curve.
State whose magnitude falls below 1e-18 is flushed to zero.

## Compressor

`zwavmix_comp_init` sets threshold dB, ratio, knee width, attack and release
coefficients, and makeup gain. The output ceiling starts at 1. Below the
knee a signal is unchanged when makeup is 0. Above the knee the level moves
by the ratio. Inside the knee the gain follows a quadratic blend. The
ceiling holds every sample inside [-ceiling, ceiling].

## Doppler

`zwavmix_hermite` is a 4-point cubic Hermite read. A fraction of 0 copies
the second tap exactly. `zwavmix_doppler_process` steps through a source at
`ratio` samples per output sample. Ratio 1 reproduces the source bit for
bit. Ratio 2 doubles the frequency of a periodic buffer. A slew in (0, 1]
walks the active ratio toward a new target one sample at a time.

Rejected calls include a NULL pointer, a length above the fixed cap, a
source step that would walk off the buffer, a non-finite sample, and
overlapping source and destination ranges.

## Build

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zwavmix.c src/zwavmix_biquad.c src/zwavmix_comp.c \
  src/zwavmix_doppler.c tests/test_zwavmix.c -lm -o test_zwavmix
./test_zwavmix
```

The test prints one FNV-1a-64 digest.

## License

Apache-2.0. See LICENSE.
