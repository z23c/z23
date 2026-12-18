# zvisdraw

Build stable indexed-indirect draw batches from world-space bounds using caller-owned buffers.

1. Initialize a view from a column-major view-projection matrix with forward NDC depth in `[-1, 1]`. For reverse-Z images, pass `true` to `zrender_hiz_build` and store near depth at 1. Supply depth rows bottom first.
2. Choose meshlet LOD by projected error with `zvisdraw_meshlet_lod`, or select a virtual-mesh cluster cut with `zvisdraw_cluster_cut`. Supply the selected draw parameters and conservative bounds as candidates.
3. Use `zvisdraw_classify` to test AABBs and optional meshlet spheres against the frustum. An optional historical pyramid marks deferred candidates. The remaining candidates can seed the current opaque depth pass.
4. Build a pyramid from that depth pass and call `zvisdraw_compact`. Current depth decides occlusion for both early and deferred candidates. Without current depth, all frustum survivors remain eligible. Batch prefix offsets place surviving records in a dense array, keeping input order within each pipeline and material pair.
5. Upload the resulting 20-byte records. With an active pass and index binding, call `zvisdraw_emit` to encode one indexed-indirect draw packet per nonempty batch. The caller provides index data, indirect storage, and backend resource bindings.

The example builds a 2,048-candidate scene with an opaque wall and a newly exposed region. It prints the reduction and a digest of the packet stream and indirect records. The test checks the exact visible records in both depth conventions.

## Paged compute path

zvisdraw_pages_glsl() returns Vulkan GLSL 450 for the zinstancing pass.
Supply validated streams. Bind std430 storage buffers in set zero.

| Binding | Contents |
| --- | --- |
| 0 | zins_pass, one view |
| 1–4 | zins_bound[count], uint order[fixed], zins_hull[ceil(fixed/group)], zins_geometry[4*families] |
| 5 | uint bins[4*families], cleared before each view |
| 6–7 | uvec2 slots[count], uint visible[count] |
| 8 | zins_draw_indirect[4*families] |
| 9 | uint draw count followed by up to 4*families uint keys |

Push count, fixed, group size, families and phase as five uints.
Dispatch phases 0, 1 and 2 with ceil(count/128), one and ceil(count/128)
workgroups along X. Insert compute storage write-to-read/write barriers
between phases. Make results visible to indirect command and shader storage
reads before drawing. Bind separate outputs for overlapping views.
Phase 0 classifies and reserves slots atomically. Phase 1 builds dense
commands in key order. Phase 2 scatters permanent IDs. Within a draw, ID
order may vary. Scene-specific water, pose and occlusion passes are excluded.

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
