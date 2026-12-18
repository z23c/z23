# zvehicleaudio

Caller-owned procedural vehicle audio for a four-wheel vehicle. The
synthesizer renders deterministic interleaved stereo float frames and
reports engine, transmission, tire, and wind energy. Storage stays with
the caller. The package does not allocate.

`zvehicleaudio_init` tunes cabin and exterior reverberation for one
integer sample rate in 8000..192000 hertz. `zvehicleaudio_render` then
fills 1..1024 frames. A rejected call leaves the synthesizer, the buffer,
and the meters unchanged.

The engine is a phase-continuous four-stroke sum. Crank frequency is
`rpm / 60` and the firing order is `cylinders / 2`. Throttle increases
selected harmonics and the half-order exhaust tone at `rpm / 120`.
Engine load increases the overall engine level. At or above redline,
a 14 hertz limiter pulse modulates the engine. A gear change ducks
the engine and adds a short pop without resetting oscillator phase.

Transmission whine runs at eight times wheel rotation frequency
multiplied by the caller's gear ratio, using the chassis wheel radius
to convert road speed to wheel rotation. Whine scales with load and
is strongest in reverse and first gear. Neutral has no sustained whine.

The tire and chassis contact models estimate longitudinal and lateral
demand at each wheel. Asphalt above the slip threshold produces a
1680 hertz squeal. Gravel, dirt, and snow emphasize broadband crunch.
Low-pass-filtered rolling rumble rises with speed, varies by surface,
and is present even at zero slip.

Wind is silent at or below 15 m/s and then rises with speed squared.
Cabin listening low-passes the body and uses a short reverberation.
An exterior pass-by uses distance attenuation, stereo pan, and Doppler
from the spatial audio package, plus a longer exterior reverberation.
Every sample is soft-limited into [-1, 1].

Apache-2.0. See [LICENSE](LICENSE).
