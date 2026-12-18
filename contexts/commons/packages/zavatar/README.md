# zavatar

Persistent, caller-owned character descriptors, bounded inventory, and canonical
snapshots in ISO C23. The package allocates no heap memory and has no dependency
beyond the C standard library.

## Character state

`zav_init` requires a nonzero 32-byte identity, a nonempty printable-ASCII name,
height in `[0.5, 2.8]` meters, a skeleton preset, and a finite nonnegative carry
limit. Names contain at most 47 characters plus their terminator. The identity
never changes after initialization.

`zav_set_name`, `zav_set_appearance`, and `zav_move` customize the descriptor.
Head, torso, and limb ratios are in `[0.5, 2.0]`. The three RGB palette entries
(primary, secondary, accent) use linear components in `[0, 1]`. Positions use
right-handed, Y-up SI meters; yaw is about +Y and is in `[-pi, pi]` radians.
Sectors use signed 32-bit coordinates. Postures are idle, walk, run, crouch,
swim, seated, and fly. Every accepted mutation increments `revision`; revision
overflow rejects the mutation. All numeric fields reject NaN, infinity, and
negative zero.

**Security boundary:** appearance, identity bytes, inventory, and carry limits
are cosmetic or self-asserted. They grant no capability or security authority.
`authority_verified` is always false in valid state, there is no API to assert
it, and a snapshot asserting it is rejected. A hash or snapshot checksum is not
authentication.

## Inventory

An avatar has at most 32 occupied item slots. Each stores a nonzero content
root, positive quantity, positive per-unit mass, and a 32-bit equipment mask.
`zav_inv_add` merges an existing root only when its per-unit mass is identical;
a different mass for that root is rejected. New roots use the next free slot.
Quantity addition, mass multiplication, and mass summation are overflow-checked.
The resulting total must not exceed `max_carry_mass_kg`.

`zav_inv_remove` removes part or all of one slot and compacts later slots.
`zav_inv_equip` replaces a slot's equipment mask; zero unequips it. Failed
inventory operations leave the avatar unchanged. `zav_total_mass_kg` returns
the carried mass and clears its output on failure.

## Canonical snapshot

`zav_encode_snapshot` emits exactly `ZAV_SNAPSHOT_BYTES` (1,808) bytes. The
format has magic `ZAVR`, version byte 1, fixed-width little-endian integers,
IEEE-754 binary64 fields, fixed inventory entries, zero reserved bytes, and an
FNV-1a-64 checksum over all preceding bytes. It never copies struct padding.
Unused names and item slots are zero-filled.

`zav_decode_snapshot` requires the exact length, valid checksum and header,
canonical values, unique occupied design roots, and a byte-exact re-encoding.
Corrupt, truncated, extended, noncanonical, and out-of-range inputs fail.
`zav_state_hash` is the snapshot's FNV-1a-64 checksum and is stable across a
round trip. Encoding failure clears the supplied output buffer; decoding
failure clears the output avatar. Initialization failure also clears its
output. Other failed mutations preserve the prior valid state.

## Portable avatar profile (`zavt_`)

A second descriptor that carries a personalized 3D avatar between worlds and
sessions. It is independent of `struct zav_avatar` and the `ZAVR` snapshot.
Coordinates are right-handed, Y-up SI meters; the avatar faces +Z and its left
side is +X.

- **Morph rig.** `zavt_solve_rig` takes a height in `[0.5, 3.0]` m and five
  ratios in `[0.5, 2.0]` (shoulder, torso, arm, leg, head) and returns a
  15-joint T-pose bind rig. Leg, torso and head are normalized to sum to the
  height: feet are at `y == 0` and `crown_y == height_m`. The leg, torso and
  head ratios are therefore relative to each other. `bone_scale` compares each
  segment with the same height at all ratios 1. The skull above the head joint
  has no entry; its length is `crown_y - joint[ZAVT_HEAD].y`.
- **Sockets.** `zavt_resolve_socket` composes avatar root, bind-pose parent
  joint and local offset for the head visor, right hand, left hand, back, chest
  badge and seat root. For posed skeletons, compose your own bone transform
  with `zavt_transform_compose`.
- **Clothing.** `zavt_occlusion_mask` reports hidden slots: a full-coverage
  helmet hides hair and face; a full-coverage outer torso hides the base torso.
- **Wire.** `zavt_encode` writes exactly `ZAVT_WIRE_BYTES` (1,096) bytes:
  magic `ZAV1`, version, identity, morph, GLB mesh and skin texture content
  hashes, voice and persona ids, socket attachments, clothing layers and an
  FNV-1a-64 checksum. Decode rejects every other length and any noncanonical
  byte. The checksum detects accidental damage only; it is not authentication,
  and no hash or id grants authority.
- **Digest.** `zavt_digest` hashes the envelope and the solved rig bits.

## Isolated build

From this package directory:

```sh
clang-23 -std=c23 -O1 -g -Wall -Wextra -Werror -pedantic \
  -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude -Isrc \
  src/*.c tests/test_zavatar.c -o /tmp/test_zavatar_clang
/tmp/test_zavatar_clang

gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude -Isrc \
  src/*.c tests/test_zavatar.c -o /tmp/test_zavatar_gcc
/tmp/test_zavatar_gcc

clang-23 -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude -Isrc \
  src/*.c app/main.c -o /tmp/zavatar
/tmp/zavatar selftest
```
