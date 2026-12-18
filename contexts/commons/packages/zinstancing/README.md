# zinstancing

This C23 package produces indexed indirect commands on the CPU. The caller owns
every buffer. The renderer binds geometry and materials by draw_key and indexes
ids with first_instance plus the local instance number. No graphics runtime is
required for qualification.

## Input contract

Use camera-aligned coordinates with +Z forward. Supply six inward planes in
camera-relative space (inside when dot(normal, point) + d >= 0). Plane normals
need not be unit length. Supply a matching square perspective viewport with
pixel coordinates side/2 + focal_pixels * (x,y)/z. Depth is near_z/z. The far
plane clips the view independently. Use opaque coverage from the same view,
zero for holes, and the minimum across samples for partially covered pixels.
The caller must provide valid, aligned, mutually disjoint arrays of the declared
lengths. Each cluster is a nonempty contiguous interval of enclosed spheres.
Instance ID is the array index.

Fill the first side squared floats of the packed pyramid, then call
zins_build_hiz. For power-of-two side S allocate S*S + (S*S-1)/3 samples.
Each parent stores the minimum of four children. Culling checks up to four
texels covering the projected box and requires all of them to be strictly
closer than the nearest possible depth. Near-plane intersections and ties
survive. Partial coverage can retain hidden instances. Exact visibility is
tested for the supplied separated scene, not claimed for arbitrary geometry.

## Frame processing

Allocate capacity at least count and buckets at least meshes * materials * 4.
zins_cull validates the entire input including containment and mip consistency
before writing. Validation and authored triangle accounting scan all entities.
Each rejected cluster then skips its interval in constant time. Accepted
instances use diameter 2 * radius * focal_pixels / max(z, near_z). LOD starts
at zero and increases once per threshold strictly above diameter. Geometry
uses mesh * 4 + lod. Draw keys use (mesh * materials + material) * 4 + lod.
Prefix sums and stable scatter cost O(buckets + visible). Submission visits
only the nonempty commands. Triangle totals assume indexed triangle lists.

Initialize tiers before the first zins_partition call. Each increasing distance
threshold has a symmetric margin. Bands must be disjoint. Crossing the outer
edge reduces precision and crossing the inner edge restores it. Equality
retains the current tier. Process ids[start[t]..start[t+1]) at the corresponding
rate and skip the sleeping range.

zins_digest uses SHA3-256 under HASH_PQ_ONLY. The input is little-endian 32-bit
words for draw count, visible count, each key and five command fields in order,
then the compacted IDs. Timing and unused storage are excluded.

## Qualification

From this package directory compile src/*.c with -std=c23 -O2 -Iinclude and
either tests/test_zinstancing.c or app/main.c. The app runs both 100,000 and
1,000,000 instances. CPU time covers one checked cull including compaction.
Scene generation, depth construction, digest and oracle run outside the timer.

## Paged classification

zins_classify uses world-space spheres, six inward unit planes (zero disables
a plane), a view mask and three ascending LOD distances. Use world units
where differences and distances fit in float. Bias one uses world distances.
Bias zero ignores near limits and selects at distance zero. The near limit
is inclusive and the object far limit exclusive. View far includes radius.
Give each compatible mesh/material family four indexed ranges, repeating a
range when no lower detail mesh exists.

Pass the immutable permutation and hulls from zinstancegrid for IDs below
fixed. Change later bounds directly between views. An all-dynamic stream
uses fixed zero, null order and pages, and positive group size. Supply
disjoint buffers with capacity at least count and buckets at least four
times families. Each call validates all objects and computes authored
triangles at LOD zero. Rejected pages skip individual plane and LOD tests.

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
