# zdevsdk — creator SDK primitives

Standalone ISO C23 helpers for an AI-native app toolchain. No heap, no
locale, no function-like macros. Every output buffer is caller-owned.
A short buffer fails closed: the length out-parameter and the destination
bytes stay as the caller left them.

## Capture

`zcapture_write_ppm` writes a binary P6 image (RGB, alpha dropped).
`zcapture_diff_rgba` compares two RGBA8 frames and reports changed pixel
count, max channel delta, an inclusive bounding box, and `changed_ppm`
in parts per million (`0..1000000`).

## Reload

`zreload_pack` / `zreload_unpack_verify` use a little-endian `ZRLD`
envelope: magic, `schema_ver`, `payload_len`, FNV-1a 64 over the schema,
length, and payload. `zreload_supervised_swap` copies the candidate only
after the verify callback accepts it. A rejection leaves the previous
state byte-exact.

## Scaffold and collab

`zscaffold_validate_spec` accepts a portable lowercase identifier
(`[a-z][a-z0-9_]{0,31}`), a template kind (`GAME_2D`, `GAME_3D`,
`DESKTOP_APP`, `SIMULATION`), and writes one compact ASCII JSON manifest.

`zcollab_merge_kv` is a deterministic 3-way key merge. Disjoint edits
combine, identical edits collapse to one row, and conflicting keys are
listed instead of overwritten. Rows come out sorted by key.

## Sandbox

`struct zsandbox_budget` tracks capability bits and memory, CPU, and op
ceilings. Charge and release calls that would overflow, underflow, or
pass a ceiling return denied and leave the counters unchanged.

## Build

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  tests/test_zdevsdk.c src/zdevsdk.c
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -I include \
  app/main.c src/zdevsdk.c
./a.out selftest
```

## License

Apache-2.0. See `LICENSE`.
