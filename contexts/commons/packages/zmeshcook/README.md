# zmeshcook

Cook indexed triangle meshes into a virtualized cluster hierarchy and stream
the resulting geometry through fixed-budget pages. Storage belongs to the
caller.

## Cook and select

Pass a consistently wound, edge-manifold chunk of up to 8,192 triangles to
`zmc_cook_hierarchy`. Cache-local triangle ordering feeds bounded meshlets
with at most 64 vertices and 48 triangles. Groups grow across shared edges,
favoring the greatest number of shared edges. Each batch takes one to four
child groups. A singleton passes through unchanged. Batches of two to four
child groups emit replacement geometry.

Quadric simplification targets half the child triangle count. Every open
edge, cross-group shared vertex, and explicit vertex lock stays fixed. If
reduction would fold a patch that has consistent winding in a coordinate
projection, retry the reduction in that projection and restore the heights.
If the retry would fold another consistent projection, retain the child
geometry for that step. A group
sphere encloses the child spheres and the replacement meshlets. Its error
includes the largest child error, the reduction bound, and a position
quantization allowance. Disconnected or irreducible regions can yield
several roots.

`zmc_select_cut` compares the projected error against the pixel tolerance
at the nearest point of each group sphere. Set `zvm_view.scale` to viewport
height divided by twice the tangent of half the vertical field of view.
All meshlets in a selected group become active together. For a single-root
chunk, `zmc_export_paged` supplies the paged LOD runtime with equivalent
group bounds and links. Install every root page before enabling residency
fallback.

## Pages and chunks

`zmc_pack_pages` calls the sink with one page at a time, parent groups before
child groups. Each little-endian page starts with the four-byte magic
`ZMC1` followed by five 32-bit fields for page ID, group ID, first cluster
index, cluster count, and total byte count. A run of clusters from one group
follows, then a SHA3-256 digest of the header and payload.
Cluster records contain a local quantization frame, 12-bit coordinates,
octahedral normals and 8-bit triangle indices. Exact position overrides
preserve shared vertices and all leaf positions that would otherwise move
on decoding. Finer and coarser pages therefore agree along their seams.
`zmc_unpack_page` verifies the digest and record lengths before accepting a
page. `zmc_stream_page` supplies registration metadata for a page. Activate
geometry via group cuts so split groups wait for all their pages.

For larger scenes, have each independently cooked tile use identical source
positions along the shared border. Reuse the scratch and output arrays
after each tile's pages and metadata are consumed. The app's optional tile
count and starting tile index exercise this streaming path. A count
of 6,250 processes 20 million input triangles. With no
arguments it cooks the detailed terrain, checks the hierarchy and camera
sweep, and prints a deterministic page digest.
