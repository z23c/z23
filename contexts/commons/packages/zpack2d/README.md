# zpack2d

A standalone ISO C23 skyline packer for texture atlases, sprite sheets and font
glyphs. Apache-2.0. The caller supplies distinct input and output buffers.
Scratch space consists of fixed-size automatic arrays. No external dependencies.

## Packing

Pass 1 to 512 nonempty rectangles and positive atlas dimensions to
`zp2_pack`. The stable sort uses descending area, then descending height.
At each skyline step the packer tries the original orientation and, if enabled,
a 90-degree turn. It prefers the lowest bottom edge, then the leftmost x,
then the original orientation. Outputs follow input order even for repeated IDs.

Coordinates start at the top left. Width and height describe the placed
orientation. UVs divide the content edges by the corresponding atlas dimension.
Occupancy counts content pixels divided by atlas pixels. Padding is the minimum
gap between neighbors along at least one axis, with no outer margin. For edge
extrusion of one pixel on each facing side, request a gap of two pixels and
clip at the atlas boundary. The caller rotates and copies pixels.

A successful call can leave sprites unpacked. Such entries retain their ID
with other fields zero. Check `failed_count` for a complete fit. Bad arguments
produce false and clear supplied stats and output entries for bounded counts.
Counts above 512 leave the output array untouched.

## Checking and sizing

`zp2_verify_disjoint` checks bounds and each packed pair independently in
quadratic time. A true function result means the check ran. Read `out_ok` for
the verdict. Bad arguments produce false and clear the verdict.

`zp2_min_pow2_atlas` searches power-of-two dimensions up to `max_dim` for the
smallest area that packs every input with this policy. Equal areas favor the
shorter longest side, then the narrower width. Other packing strategies may
fit a smaller atlas. Bad arguments or no fit produce false and clear both
supplied dimensions.

## Build and test

From the repository root run `make pkg-verify PKG=zpack2d`. For a standalone
demo from this directory run the following commands.

```sh
cc -std=c23 -Iinclude src/zpack2d.c app/main.c -o atlas
./atlas
```
