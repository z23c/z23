# zvkmesh

Volume III.2 provides a pure ISO C23 reference for the Vulkan 1.3+
`VK_EXT_mesh_shader` task and mesh execution model. It requires no graphics
device, driver headers, shader compiler, or dynamic allocation.

1. Construct immutable meshlets with 64 vertices and 124 triangles at most.
   Bounds include an enclosing sphere, a perspective normal cone, and its
   apex. Each axis of the vertex box has a corresponding nearest-rounded
   UNORM16 coordinate. Flat axes encode as zero. Each primitive has three
   packed six-bit local indices.
2. Dispatch one task workgroup per 32 candidates. The command uses the
   12-byte `VkDrawMeshTasksIndirectCommandEXT` layout. Each payload is a
   stable lane compaction and its count models the mesh workgroup emission
   for that task. A graphics integration must enable the extension and
   features and check these workgroup and output sizes against device limits.
3. Shade the compacted meshlets into a visibility buffer. The reference
   clips against all six homogeneous planes and tests pixel centers with
   the top-left fill rule. The viewport has positive height and a top-left
   origin. Positive framebuffer triangle area is front-facing. Visibility
   IDs use a one-based meshlet ID and a zero-based primitive ID. Initialize
   depth to 1 and ID to 0. At equal depth between fragments the smaller ID
   wins. The same matrix must produce the task camera and the raster clip
   coordinates.
4. Build Hi-Z from an opaque depth prepass for the same frame and viewport.
   Use a smaller depth for nearer fragments. Each floor-halved mip takes
   the max of all source texels whose normalized footprints overlap it.
   An odd axis can contribute three texels to a footprint. The query
   projects sphere tangencies, checks all overlapping texels at the
   selected mip, and requires a strict depth gap. Spheres crossing the
   near plane or the projection eye bypass Hi-Z. Incompatible projection
   orientation and two-sided meshlets bypass the perspective cone test.

Storage and lifetime are caller-managed. Keep meshlets and pyramid storage
immutable while processing. The digest uses the shared contract's FNV-1a
implementation with a canonical byte order and 24-bit depth quantization.
The tests compare every pixel and depth against an independent exhaustive
reference for a scene with an opaque prepass, off-screen objects, reversed
winding and hidden geometry. They also check edge ownership and odd mips.

See [LICENSE](LICENSE) for the Apache-2.0 terms.
