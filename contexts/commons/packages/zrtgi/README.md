# zrtgi

`zrtgi` computes diffuse indirect lighting from one cosine-weighted hemisphere
ray per visible pixel. A binned SAH BVH accelerates bounce rays, area-light
shadow rays, and reuse visibility checks. ReSTIR GI resamples one reprojected
reservoir and the four closest cardinal neighbors, then an edge-stopping
À-Trous filter reduces residual luminance noise. The package is ISO C23 and
uses only the standard library.

## Build and run

From the package directory, compile and run the tests and the Cornell-box demo.

```sh
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
    src/*.c tests/test_zrtgi.c -lm -o test_zrtgi
./test_zrtgi
gcc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude \
    src/*.c app/main.c -lm -o zrtgi_demo
./zrtgi_demo
```

The demo renders eight 32×32 frames. It checks red and green wall bounce on
the two visible white box faces and measures per-pixel temporal luminance
variance at three stages. The FNV-1a digest covers quantized filtered RGB for
all eight frames in raster order. The same binary and inputs repeat the
digest. Floating-point and math library differences can change it across
toolchains. Throughput counts frame-pipeline BVH ray queries and uses CPU
time for the full demo, including setup and filtering.

## Integration

1. Build with immutable triangles, writable `zrtgi_bvh_node` storage, and a
   triangle-index array. Choose maximum arity 2 or 4. Capacity for
   `2 * triangle_count - 1` nodes and `triangle_count` indices is sufficient.
   Nodes and indices remain borrowed by the BVH. The builder may leave a
   large leaf when centroids coincide, splitting costs more than scanning,
   or it reaches the depth cap. Ray intervals are inclusive and tied hit
   distances select the smaller triangle index.
2. Fill a surface buffer with world positions, unit normals, diffuse
   reflectances in [0, 1], and positive linear depth. Use zero depth for
   background and zero motion for a fixed view. Motion is previous minus
   current pixel position. The temporal gate compares stored linear depths and
   normals, so moving-camera callers should use a consistent depth convention.
3. Specify an oriented rectangular emitter. The cross product of its two
   edges points in the emission direction. The integrator returns indirect
   radiance. The caller composites direct lighting and visible emission.
4. Supply disjoint arrays of `width * height` elements for every buffer
   field. For a fresh frame, both history inputs are null. For subsequent
   frames, pass the previous surfaces and temporal history and alternate two
   history arrays. Keep the scene and light stable while reusing history.
   The spatial reservoir estimates are also available to the caller.
5. Read filtered RGB from ping after zero or an even number of passes, and
   from pong after an odd number. The maximum is five passes. Positions
   and radiance are bounded to 10¹². The ray offset has a 10⁻⁴ minimum
   and increases with coordinate magnitude for binary32 endpoint precision.
   Treat outputs of a failed frame or build as invalid.

Reuse checks normal and relative depth compatibility before reconnecting the
selected bounce and testing its visibility. The solid-angle Jacobian accounts
for secondary hit foreshortening and squared distance. The frame also
accounts for the cosine proposal-density change. Reuse clamps the combined
ratio to [1/8, 8] and limits the carried sample count. These choices and the
denoiser trade bias for stability. The basic weighted reservoir update can
also be used independently with the caller's target and proposal weights.

## GPU buffer layout

Both arities use 64-byte size and 64-byte host alignment. The node fits four
16-byte `std430` slots in a compute storage buffer.

| Offset | Shader type | Contents |
| --- | --- | --- |
| 0 | `vec4` | Lower AABB XYZ, zero W |
| 16 | `vec4` | Upper AABB XYZ, zero W |
| 32 | `uvec4` | Global child node indices |
| 48 | `uvec4` | First triangle-index slot, triangle count, arity, reserved |

Root index is zero. Arity zero marks a leaf. The leaf indexes a separate
`uint[]` pointing into the caller's triangle array. Upload triangle geometry
with a shader-compatible vertex layout. The C triangle type uses packed XYZ
float triples.

For hardware `VK_KHR_ray_query`, use the same scene triangles as build input
for Vulkan's implementation-owned acceleration structures. Use this package's
node buffer for compute traversal. See the [Vulkan ray tracing guide](https://docs.vulkan.org/guide/latest/extensions/ray_tracing.html)
and the [shader layout guide](https://docs.vulkan.org/guide/latest/shader_memory_layout.html).
