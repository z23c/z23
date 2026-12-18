# zhumanmesh

Procedural humanoid mesh generator: a lofted head with brow, eye sockets,
nose, cheekbone and jaw relief, eyeballs, ears, neck, torso, arms, hands with
five digits, legs and shoes. Each vertex carries position, unit normal, UV,
RGBA8 colour and up to four bone weights over the 24 joints in
`enum zhm_joint`. Storage belongs to the caller; nothing is allocated.

- `zhm_default_params` fills a medium build.
- `zhm_required_counts` gives the exact vertex and triangle counts of a detail
  level (0 to 2).
- `zhm_build_humanoid` writes the mesh, or zeroes the counts and fails.
- `zhm_validate_mesh` checks finiteness, normals, weights, triangles and height.

Parts are closed shells that overlap at the joints; they are not welded into
one surface. Left and right parts share UV space. Link with the math library.
