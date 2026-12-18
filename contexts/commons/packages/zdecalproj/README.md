# zdecalproj

Pass a world-space triangle list and an orthonormal frame to
`zdecalproj_project`. Forward points toward accepted face normals.
The geometric unit normal from vertex order must have a forward dot
product at least `cos_angle_cutoff` in [-1,1]. Supply unit shading
normals or leave all three zero for flat shading.

Six half-space cuts retain up to nine corners per triangle. The result
is a triangle list in the original winding, at most 21 vertices per input.
Right and up map from negative to positive extent onto [0,1].
Interpolated normals are normalized after clipping. The nonnegative
world-space offset along each normal stops at the box boundary.
Alpha multiplies two smoothsteps, one from cutoff to full alignment
and one from either depth boundary over `depth_fade` in [0,1] half-depths.
At cutoff 1, only fully aligned shading normals get full angle weight.
A zero depth fade gives full depth weight. UVs and weights precede displacement.

Provide separate non-null buffers. A counting pass checks capacity
before writing. Invalid input or insufficient space returns false with
unchanged output. Component magnitudes and offsets are limited to 1e70,
half-extents to [1e-70,1e70]. Choose coordinates that resolve the box
in double precision. Basis dot products have tolerance 1e-12.
