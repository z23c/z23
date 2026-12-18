# zsoftbody

A double precision position solver for tetrahedral meshes, inflated shells
and cables. The caller supplies all arrays. Set up a zero-initialized
`zs_world` with one work entry per node, disjoint storage and zero-based
indices. An inverse mass of zero pins a node. See `app/main.c` for a
hanging spring.

`zs_step` advances a frame of duration dt in equal intervals h. Each
interval predicts motion under uniform gravity, resets multipliers, then
visits rules in array order for each iteration. With inverse masses w,
gradients g and a = compliance / h², the multiplier increment is
(-C - a λ) / (Σ w |g|² + a). Corrections are w g times this increment.
Zero compliance imposes a hard constraint. Finite iteration counts leave
residual error. Smaller intervals change transient motion even when the
static stretch agrees. Damping multiplies reconstructed velocities by
exp(-damping h).

* Stretch uses the distance between two nodes.
* For a uniform cable, use hard stretches on consecutive pairs and bends
  on consecutive triples. Bend measures |x₀ - 2x₁ + x₂|, the difference
  of successive edge vectors. Zero rest constrains all three
  components separately. Positive rest constrains the magnitude. This
  centerline model omits axial twist and material frames.
* A tetrahedron uses the signed rest determinant divided by six. When
  inverted it receives a hard volume correction. A collapsed or inverted
  result at the end of any interval rejects the frame.
* One pressure rule uses all outward oriented triangles of a closed shell.
  Set rest to the initial positive volume and pressure to the desired
  volume ratio. Each incident triangle contributes its oriented area
  vector divided by three to the vertex gradient. Add edge rules for
  shape resistance. Edge pairing checks take quadratic time in face count.
* Ground contact projects onto y = floor_y and limits tangential correction
  to friction times the normal displacement.

`zs_measure` reports current shell volume, inverted or flat tetrahedron
count and energy. Kinetic energy is Σ m |v|² / 2. Potential energy is
-Σ m gravity · x plus Σ C² / (2 compliance) over compliant rules.
Fixed nodes contribute only through the elastic terms. Contact and
damping dissipate energy.

Both calls use the work array. Check the boolean result before consuming
output. On failure the node array and report are unchanged. Rule
multipliers are scratch for stepping. Supply actual array extents and
finite values in consistent units.
