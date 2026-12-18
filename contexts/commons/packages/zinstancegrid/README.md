# zinstancegrid

A caller-owned ISO C23 grid for drawing a bounded neighborhood of a much
larger authored world. The example describes a 16 km by 16 km world with
4,096 cells and streams nine cells around the camera. The same storage
handles each of the 100,000, 1,000,000 and 10,000,000 instance worlds.

## Author and stream

Fill a directory sorted by signed cell coordinate in x, y, z order. Each
descriptor holds the number of authored instances for that cell. Allocate
the pages, dense rows and handle slots described in the public header.
Each cell must fit in one page. The caller can generate rows from the
coordinate and ordinal as in the example, or read them from a backing
store. Submit just the full pages selected for residency. Positions use
metres in a right-handed, Y-up frame. A positive uniform scale multiplies
the local sphere radius. Rotation is a unit quaternion.

Edits update authored counts and keep affected pages resident until the
caller saves them. For a cross-cell move, persist both changed pages and
their counts together before acknowledging either save. Handles survive
moves. A removal or unload invalidates the corresponding handles even
when a slot is immediately reused. Dense row removal uses a constant-time
swap. If the departing row supplied a bounding-box extreme, the grid
recomputes that cell's bounds from its remaining rows. The scan is bounded
by page capacity.

## Cull and draw

Supply six inward-facing planes relative to the camera origin in world
axes, a forward vector, and a focal length in pixels. Cells are rejected
by their tight bounds before any per-instance work. Instances in surviving
cells are tested against the remaining planes and by nearest sphere distance.
Projected sphere diameter selects HERO, MID, LOW or IMPOSTOR. A positive
minimum pixel size also culls subpixel instances. Draws and compacted slot
IDs use the instancing interface's mesh/material/LOD bucket format.

Frame telemetry reports the authored directory total, occupied resident
rows and emitted rows. `cells_tested` counts nonempty resident pages,
`cells_culled` counts coarse rejections, and `cells_visible` counts pages
contributing at least one draw instance. `instances_tested` records
fine-grained work after coarse rejection. Per-frame work scales with
resident pages, instances in surviving pages and the configured draw
buckets.

`app/main.c` prints the qualification counts for all three scales.
`tests/test_zinstancegrid.c` also compares each camera direction with
an unpartitioned oracle, exercises edits and rejects invalid inputs,
and pins the digest of the six indirect draw streams.

## Static visibility pages

Build the order and hulls for a zins_stream with zigrid_visibility_pages.
Choose XZ for ground placement or XYZ for stacked scenes. Coordinates outside
the 512-cell range saturate only for sorting. Reach classes end at 36, 92,
187 and 467 metres. Radii over 34 metres sort last. Original IDs break ties.
Pages union masks and enclose all centers plus the largest object radius.

### Cedar Street benchmark

From contexts/commons/packages, set CGLTF to the directory containing cgltf.h,
OUT to an existing scratch directory and CEDAR to Z23_Cedar_Street.glb.
Only the optional benchmark needs the single-header C reader.

```sh
devbuild --wait clang -std=c23 -O2 -Wall -Wextra -Werror -I"$CGLTF" \
  -Izinstancegrid/include -Izinstancing/include -Izcontract/include \
  -Izcell/include -Izcollision/include zinstancegrid/src/*.c \
  zinstancing/src/*.c zcontract/src/*.c zcell/src/*.c zcollision/src/*.c \
  zinstancegrid/tests/cedar.c -lm -o "$OUT/cedar"
devbuild --wait "$OUT/cedar" "$CEDAR"
```

The static opaque pass includes Downtown, StreetFurniture, Elm and Skyline.
It excludes the truck, wagons, mutable snow and transparent surfaces.
Repeated placements of one glTF primitive share a packed index range.
The test keeps all placements visible at full detail and checks each ID
and range. CPU time covers one page build and the mean of 2,000 checked
classifications with compaction. Loading and GPU execution are excluded.

Third-party notice for github.com/nim442/cdmx-eagle (94d5096d864e3847968b1efdf0bc9f74d928d27a)

MIT License

Copyright (c) 2026 nim442

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
