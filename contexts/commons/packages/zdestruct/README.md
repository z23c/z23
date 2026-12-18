# zdestruct

Runtime fracture for a uniform-density, axis-aligned solid seeded with 2 to
64 points. The C23 API and its bounded caller-owned storage are declared in
`include/zdestruct/zdestruct.h`. The package uses the shared contract for
status codes, SI validation, vector representations, and digest accumulation.

- `zds_voronoi_build` clips each box by perpendicular bisectors. Outward
  polygon fans give signed tetrahedral integrals for volume, centroid and
  inertia. The retained bisector polygons give bonded area and center of
  area. Cells reaching the bottom plane within a floating-point tolerance
  are ground anchors.
- `zds_apply_impact` loads bond centroids inside the impact radius. Normal
  and shear impulse magnitudes share the bond's area-scaled threshold.
  Their distance multiplier is `1 / (1 + distance / radius)`. Ground
  reachability and fragment IDs use seed order. Newly promoted fragments
  share the impact impulse in proportion to mass. If a moving island splits,
  its first component retains the ID and all fragments inherit its rigid
  velocity field before receiving their impulse shares.
- `zds_step_debris` advances island poses with gravity of 9.81 m/s². Floor
  contact uses the lowest transformed vertex and holds that support height
  for the step's ballistic segments. Restitution affects vertical speed,
  friction damps horizontal speed and spin, and small motion settles. Use
  short steps for rotating contacts. A step requiring more than 64 contacts
  returns a range error so it can be retried with smaller time steps.
- `zds_structure_digest` encodes live geometry and state in seed, bond, and
  island order. The quantization unit is 1/4096 and the encoding excludes
  padding and unused capacity.

All required input and output byte ranges must be disjoint. A failure leaves
the published structure and counts intact. The largest automatic temporary
is one staged structure. Dimensions, mass, moments and dynamics must be
representable in the implementation's floating-point range.
