# zspataudio

Caller-owned C23 spatializer for mono sources and a stereo float buffer.
Link every file in `src` with the math library. No heap is required.
The digest is an FNV-1a-64 regression fingerprint of finite sample bits.

## Space and time

Positions are metres and velocities are metres per second. The listener
right axis is the cross product of up and forward. Both basis vectors are
unit length and perpendicular. Azimuth is zero along forward and positive
toward the right.

Inverse distance gain is `ref / (ref + rolloff * (clamped_distance - ref))`.
With rolloff 1 this is `ref / distance` between the reference and the far
clamp, so doubling distance halves amplitude, about -6.02 dB. Linear rolloff
falls across the reference-to-max span. Exponential rolloff is
`exp(-rolloff * (distance - ref) / ref)`.

A cone uses the angle between the source aim and the direction toward the
listener. Gain stays full inside the inner angle, reaches `outer_gain` at
the outer angle, and is interpolated between them.

Air absorption is a one-pole lowpass whose cutoff is
`air_hz / (1 + air_per_m * distance)`.

## Pitch and ears

The pitch ratio is `(c + v_listener_proj) / (c - v_source_proj)`.
`v_source_proj` is positive when the source moves toward the listener.
`v_listener_proj` is positive when the listener moves toward the source.
Speed at or above the speed of sound is clamped to 0.99 c, so the ratio
stays finite and positive.

Woodworth-Schlosberg delay is `(head_radius / c) * (azimuth + sin(azimuth))`
in seconds, converted to samples. The near ear is not delayed. The far ear
reads a delay line with linear interpolation between adjacent samples.
Equal-power gains use `sqrt(0.5 * (1 ∓ pan))`. The far ear is shaded a
little further. A centered source keeps identical gains and zero delay.

## Rooms, footsteps, and the mix

`zspa_mix` sums active sources into an interleaved stereo buffer and then
applies a soft peak map `x / (1 + |x|)`, which stays inside [-1, 1].
Each source row in the mono buffer holds `in_frames` samples.
Voices are caller-owned and start at zero. A null digest pointer skips
the fingerprint; otherwise the digest covers the stereo block.

Room occlusion crossfades the dry sample with a one-pole lowpass at
`occ_hz`. A room pair crossfades two material lowpasses. Carpet, wood,
stone, and tile each have a gain and a cutoff. `zspa_footstep` writes a
short decaying burst already passed through that material lowpass.
`bandwidth_hz * pitch` must stay under the Nyquist rate. Delay samples must
fit the 256-sample ear line. The mixer caps filter cutoffs at 45% of the
sample rate. Voices, stereo output and the optional digest must be disjoint
from each other and from all inputs. Sample rate, head radius, and the speed of
sound must be positive. Failed calls leave caller outputs unchanged.

## Build

From this package directory:

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zspataudio.c -lm -o test_zspataudio
./test_zspataudio
```

The demo uses the same flags with `app/main.c` as the entry point.
