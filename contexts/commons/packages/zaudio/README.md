# zaudio — spatial audio and deterministic input

`zaudio` is a standalone ISO C23 package with three fixed-capacity engines:

- 64 generational audio voices and 32 caller-owned mono or stereo clips,
  linear interpolation resampling, one-shot and looping playback,
  inverse-distance attenuation, equal-power stereo panning, and bounded
  output. Procedural sine, square, and seeded-noise generators need no asset
  files.
- 32 digital or analog input actions, 256 keys, 16 axes, edge queries,
  deadzones, clamping, and snapshot recording with exact-tick replay and an
  FNV-1a 64-bit checksum.
- A 3D acoustics engine (`zaud_*`): a 32-voice stereo bus with
  spherical-head interaural delay, far-ear level difference and low-pass
  shadow, inverse-clamped distance rolloff, acoustic Doppler with cubic
  resampling, a damped comb/all-pass room reverb (living room, bowling hall,
  hangar, open sky), a `tanh` limiter and a PCM replay digest.

Coordinates are right-handed with +Y up, in metres. The caller owns the PCM,
the delay lines (`32 * zaud_itd_ring_size(rate)` floats) and the reverb
storage (`zaud_reverb_size(room, rate)` floats). `zaud_digest` compares
replays of one build; other compilers or math libraries may differ.


All objects and buffers belong to the caller. The package performs no heap
allocation and has no dependencies beyond the ISO C library and math library.

```c
zaudio_mixer mixer;
zaudio_mixer_init(&mixer, 48000);
float samples[480];
zaudio_gen_sine(samples, 480, 48000, 440.0f, 0.25f);
zaudio_clip_t clip = zaudio_add_clip(&mixer, samples, 480, 1, 48000);
zaudio_voice_t voice = zaudio_play(&mixer, clip, 1.0f, 1.0f, false);
float output[960];
zaudio_mix_stereo(&mixer, output, 480);

zinput_state input;
zinput_init(&input);
zinput_bind_key(&input, 0, 32);
zinput_begin_frame(&input);
zinput_feed_key(&input, 32, true);
bool jump_pressed = zinput_pressed(&input, 0);
```

## Tests and CLI

From this directory:

```sh
clang -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/*.c tests/test_zaudio.c \
  -lm -o test_zaudio
./test_zaudio
clang -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -Iinclude src/*.c app/main.c \
  -lm -o zaudio
./zaudio selftest
```

The test binary includes a 64-voice, 48,000-frame spatial stereo benchmark.
The CLI accepts `selftest` and returns nonzero on any failed invariant.

## License

Apache-2.0. See `LICENSE`.
