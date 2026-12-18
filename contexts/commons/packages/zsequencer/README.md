# zsequencer

A cutscene timeline in C23: keyframe curves, camera cuts, performance and
speech-bubble events, deterministic playback and blending between sequences.
It allocates nothing; keys, events and player state are yours.

## Use it

1. Put keys in arrays and bind them with `zseq_curve_init` / `zseq_xform_init`.
2. List events in ascending start order in a `zseq_sequence`.
3. `zseq_player_init`, `zseq_play`, then call `zseq_update` each frame.

`app/main.c` is a complete four-second scene. The header documents every call.

## Rules worth knowing

- **Delivery.** Each event start crossed is reported once per traversal:
  `(previous, current]` forwards, `[current, previous)` backwards. An event at
  `t = 0` is included when forward play begins there, and on every loop.
  Ping-pong reports each event once on the way out and once on the way back.
- **Scrubbing.** `zseq_seek` fires nothing. `zseq_events_active` and
  `zseq_camera_at` answer what is on screen at any time.
- **Intervals** are half open, `[start, start + duration)`, so one that ends at
  the sequence duration is over when playback reaches the end.
- **Keys** hold doubles; times may repeat (a jump) but never decrease.
- **Failure** changes neither outputs nor the player.
- **Digest.** `zseq_digest` covers track data and player state. It detects
  change; it is not a cryptographic commitment. Evaluated rotations use the
  platform math library and may differ in the last bits across platforms.

## Limits

4096 keys per track, 64 tracks of each type, 1024 events, 8 blend layers, speed
magnitude 1000, and 8 loop edges reached per update. `zseq_update` stages up to
1024 events on the stack (about 16 KiB). Scrub queries revalidate the event list
and scan it, so their cost grows with the number of events; curve lookup is
logarithmic.

## Version

0.2.0 replaces the 0.1.0 `zsequencer_*` interface; it is not source compatible.
