# zfoley

Procedural foley for impacts and continuous rolling. Six calibrated modal
banks feed a fixed pool of 16 voices. A separate roll path adds
speed-dependent board rumble. The caller owns every byte of state. The
library does not allocate.

## Materials

- `ZFL_MAT_WOOD_LANE` — lane bed, fundamental near 95 Hz, short board overtones.
- `ZFL_MAT_BOWLING_PIN` — hard maple pin with a polymer cover. Bright modes at 520 Hz, 1180 Hz and 2450 Hz.
- `ZFL_MAT_STONE` — high-Q stone footstep.
- `ZFL_MAT_METAL` — long-decay bell resonance.
- `ZFL_MAT_GLASS` — high crystalline modes.
- `ZFL_MAT_WATER_SPLASH` — short band-limited bubble burst.

## Ranges

Sample rate is an integer in `[8000, 96000]`. `ZFL_SAMPLE_RATE_DEFAULT` is 48000.
`impulse_ns` is in `(0, 1000]`. `strike_pos_01`, roughness and oil are in
`[0, 1]`. Roll speed is in `[0, 100]` metres per second. `0` is silent.
A failed call leaves its outputs unchanged, including a buffer that aliases
the synth, the metrics struct, or the digest word.

`zfl_render_mono` writes mono float samples in `[-1, 1]` through a smooth
limiter and flushes non-finite and subnormal values. `zfl_pcm_digest` is
FNV-1a-64 over little-endian int16 quantization at 1/32768, with `+0` and
`-0` collapsed to integer zero.

## Build

From the repository root:

```sh
./build/bin/z23-capsule check zfoley --root=.
```

The dependency is `zcontract/zcontract` 1.1.0. Apache-2.0. See [LICENSE](LICENSE).
