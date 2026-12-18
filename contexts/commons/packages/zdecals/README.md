# zdecals

Caller-owned projected surface marks for ISO C23. Apache-2.0, HASH_PQ_ONLY.
No heap allocation, renderer dependency or cryptographic operations.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zdecals.c -lm -o test_zdecals
./test_zdecals
cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo
./demo
```

## Projection

Use finite coordinates, positive half extents and an xyzw local-to-world
quaternion with squared length within 1e-5 of unity. Local +Z faces the
receiver normal. Local X and Y span U and V from zero at the negative
face to one at the positive face. Supply a nonzero surface normal.
A point outside any slab or invalid input returns false with a cleared hit.
Inside the closed box, even a transparent sample returns true.

Weight multiplies three cubic smoothsteps. Facing ramps from zero at
cos_max_angle in [0,1) to one at alignment. depth_fade in [0,1] is the
fraction of each half-depth over which opacity falls to zero at the face.
fade_out covers the final ticks of lifetime. Zero disables either fade.
Zero lifetime means persistent and requires zero fade_out.

## Forward drawing

Clip each wound world triangle separately. A miss, invalid input or zero
area returns false and count zero. Draw the returned polygon as a triangle
fan. UVs, local coordinates and weight are evaluated before displacing
position by nonnegative eps world units along the unit face normal.
Choose eps for the scene scale and depth precision. For nonlinear depth
fade across large faces, interpolate local coordinates and evaluate the
fade per fragment. Vertex weights alone can miss an interior maximum.

## Pool and visibility

Initialize with cap slots and use separate output storage. Keep pool fields
and slots read-only between calls. Tick with nondecreasing integer time
before spawning or querying. Age is pool.now minus slot.born. Pinning
prevents eviction but allows timed expiry. Spawn fails without mutation
on invalid data, exhausted sequence numbers or a full pool of pins.

Use up to six inward planes with dot(normal, point) + offset >= 0 inside.
A zero decal cluster mask is global. Other decals require a shared bit
with the view's 64-bit mask. Scan costs O(cap) plus O(k log k) to sort
k visible indices by ascending layer, material ID and spawn sequence.
Indices expire on mutation. An invalid query returns SIZE_MAX.

zdec_digest is a noncryptographic replay checksum over the ring state,
including slot order and binary32 input bits. It uses little-endian
64-bit words and excludes addresses and padding. The demo at tick 90
produces 81461057be63dd09.
