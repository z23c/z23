# zsynth

A 16-voice C23 synthesizer for stereo float audio. The caller owns all
state. Rendering uses bounded work per frame, no locks and no allocation.

## Play a note

```c
#include "zsynth/zsynth.h"

bool play(zsynth_engine *engine, float stereo[512])
{
    zsynth_patch patch = zsynth_default_patch();
    patch.wave = ZSYNTH_PULSE;
    patch.filter = ZSYNTH_LOWPASS;
    patch.cutoff = 1800;
    return zsynth_init(engine, 48000)
        && zsynth_note_on(engine, 69, 0.7, &patch)
        && zsynth_render_block(engine, stereo, 256);
}
```

Initialize once, then render successive blocks into an array of two floats
per frame, left first. Keep the engine separate from the output buffer.
Serialize calls on each engine. Split a block at an event to schedule a
note, release or pulse-width change at a specific sample. Call
`zsynth_note_off(engine, 69)` and keep rendering through the release.

Each note copies its patch. MIDI note 69 is 440 Hz. Repeating a note resets
its phase, filter and envelope. A new note uses the first idle slot or
steals the oldest active one, including release tails. Hard retriggers and
abrupt parameter changes can click. Linear ADSR times round to the nearest
frame. Zero-length stages are instantaneous. Release starts at the current
level. Pan uses equal power. Each channel passes through x / sqrt(1 + x²).

## Sound and limits

Sine and deterministic white noise complement a polyBLEP saw and pulse.
Width 0.5 produces a square. Vary `zsynth_set_width` for PWM. The triangle
uses integrated polynomial corrections at both corners. A sine modulator
varies the carrier frequency by `fm_depth` times its base frequency at
`fm_ratio` times that frequency. Noise is independent of oscillator phase.
The two-pole state-variable filter has lowpass, bandpass, highpass and
bypass modes. The header lists the numeric ranges, including filter Q.

Invalid arguments return false without advancing synthesis. The active
modulator frequency and peak carrier frequency must stay below half the
sample rate. Polynomial corrections reduce aliasing. Extreme modulation
can still produce out-of-band sidebands. Identical initialization and
events reproduce the same samples across block sizes in the same build.

## Build and run

```sh
cc -std=c23 -O2 -Iinclude src/zsynth.c tests/test_zsynth.c -lm -o test_zsynth
./test_zsynth
cc -std=c23 -O2 -Iinclude src/zsynth.c app/main.c -lm -o zsynth
./zsynth > chord.txt
```

The demo writes one second at 48 kHz with one stereo pair per line.
The library uses only the C standard library and its math functions.

## License

Apache-2.0. See LICENSE.
