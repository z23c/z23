# zobjmesh

Caller-owned OBJ and MTL reader. Parses positions, UVs, normals and faces
(including relative indices), fans polygons into triangles, welds identical
corners, and builds smooth normals plus UV tangents when a normal is omitted.

## Migrating from the retired `zobjload` reader

Use `zom_parse_obj` and give it separate caller-owned pools for attributes,
corners, vertices, indices, and groups. Start `material_count` at zero for
an OBJ without a preloaded MTL file. Positive indices can refer to later
records. Negative indices resolve against the attributes before each face.

For colored exports with `v x y z r g b` records, give `zom_buffers.rgb`
three floats per position slot. Every position must use the same record
format. Read the color of an indexed vertex at `rgb + 3 * vertex.attr_v`
when `mesh.has_colors` is set. Omit the optional RGB pool to discard colors.

For one vertex per triangle corner, copy vertices in the order given by
the index array. This produces the old triangle-soup layout with sequential
indices. Smoothing uses polygon area across the original corners.
The old reader ignored object, group and material records. Preprocess those
records away if an input relies on ignoring them. The welded reader's linear
corner lookup can be quadratic on large meshes.
