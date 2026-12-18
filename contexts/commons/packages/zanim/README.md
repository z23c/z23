# zanim — skeleton, mesh primitives, PBR descriptor

Isolated C23 commons package (creator SDK wave 1 #6 and wave 4 #33 / #34).

No heap allocation. Callers own bone arrays, keyframe channels, vertex
and index buffers, and the JSON output buffer. Status functions
returns 0 on success and -1 on fail-closed rejection (NULL, non-finite
floats, broken topology, undersized buffers, truncated JSON).

## Skeleton

Bones are a flat array in topological order. `parent_idx == -1` is a
root. Any other parent must be strictly earlier in the array, so a
cycle or a forward parent cannot pass `zanim_validate_skeleton`.

`zanim_sample_clip` binary-searches sorted timestamps, linearly
interpolates translation and scale, and rotates with a shortest-path
normalized quaternion slerp. `ZANIM_SAMPLE_CLAMP` holds the end keys.
`ZANIM_SAMPLE_LOOP` wraps inside the first-to-last span.

`zanim_blend_poses` cross-fades two poses. `zanim_eval_world_poses`
folds local TRS down the hierarchy.

`zanim_solve_2bone_ik` keeps both bone lengths. Targets beyond reach
or inside the elbow collapse are clamped onto the reachable segment.
A target on the root (equal bone lengths) leaves the tip on the root
and the mid joint on a stable pole plane, with every component finite.

## Rigid animation

The rigid APIs require finite unit-scale poses with nonzero rotations.
Quaternions use (x,y,z,w) order. The older sampling and world-pose APIs
retain their zero-rotation identity fallback. Check status before using
outputs, which may be partially written on failure.

Use `zanim_layer` to combine local arrays, then `zanim_fk` for model
poses and the skinning palette. A layer uses weight times mask per bone.
Additive rotations postmultiply the base by a spherical interpolation
from identity. Translation deltas add in parent space. The skin transform
is animated model times inverse bind model.

Gather four palette entries for `zanim_skin4`. The first positive weight
sets the reference hemisphere. Negative dots reverse both quaternion
parts. Normalization produces a rigid transform for a given set of weights,
so a uniformly weighted cross section retains its radius under twist.
Varying weights across a mesh gives no general guarantee of volume conservation.

## Uniform clip format

`zanim_encode` and `zanim_decode` operate on frame-major arrays. The caller
supplies frame rate. All multibyte fields are little endian.

- Four bytes `ZAN1`, then two unsigned 32-bit counts for bones and frames.
- Each bone stores three binary32 minima and three maxima followed by
  its samples. Rotation bits 0–1 select the largest absolute component,
  made positive by a common sign flip. Three successive 15-bit fields
  hold the remaining components in order. Subtract 16383 and divide by
  16383 times the square root of two. Code 32767 and bit 47 are reserved.
  Translation uses three unsigned 16-bit fractions of the track ranges.
  Constant axes use code zero.
- A four-byte CRC-32 covers all preceding bytes. This detects accidental
  corruption and provides a reproducible digest. It provides no authentication.
  The package adds no cryptographic mechanism (HASH_PQ_ONLY).

For 64 bones and 60 frames, 47,632 bytes replace 153,600 bytes of
40-byte TRS poses including implicit unit scale. Translation error depends
on track extent, with a half-step of range / 131070 per axis before
floating-point rounding. The qualification clip uses metres.

## Mesh

`zmesh_gen_box` writes 24 vertices and 36 indices (6 faces, unique
normals). `zmesh_gen_uv_sphere(stacks, slices)` writes
`(stacks + 1) * (slices + 1)` vertices and `stacks * slices * 6`
indices. `zmesh_gen_grid(seg_x, seg_z)` writes
`(seg_x + 1) * (seg_z + 1)` vertices and `seg_x * seg_z * 6` indices.
Counts that overflow `uint32_t` or exceed the caller caps fail closed
and leave the buffers untouched.

`zmesh_recompute_normals` accumulates triangle crosses and normalizes.
`zmesh_compute_aabb` returns the position bounds.

## Material

`zmaterial` is a metallic-roughness descriptor. Base color, metallic,
roughness, and emissive must be finite and inside `[0, 1]`. Alpha mode
is 0 opaque, 1 mask, or 2 blend. `double_sided` is 0 or 1.
`zmaterial_to_json` writes one object. A short buffer is cleared at
`buf[0]` and the call returns -1.

## Build

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -I include src/*.c tests/test_zanim.c -lm
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -I include src/*.c app/main.c -lm
```

`zanim selftest` prints `ok`.

## License

Apache-2.0. See `LICENSE`.
