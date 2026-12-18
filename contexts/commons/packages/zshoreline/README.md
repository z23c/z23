# zshoreline

Sample coastal bathymetry, depth-limited swell, swash, foam, and linear RGB
shading from a rectangular terrain tile. Coordinates are in metres, with Y
up. The grid origin gives the world X and Z of the first row-major node.

Give `zsh_build_coast` the terrain heights, one distance/normal cell per
terrain node, and one index element per node. The terrain and index stay
caller-owned and immutable for the lifetime of the coast descriptor. The
distance cells can be used independently. Rebuild after changing heights,
sea level, spacing, or origin. Invalid inputs leave caller outputs intact.

Each terrain quad is split along its lower-index to higher-index diagonal.
The shoreline is the sea-level contour of those piecewise planar triangles.
A two-pass chamfer transform bounds the search at grid nodes. An indexed
search then measures Euclidean distance to the closest contour segment.
Distance is negative offshore and positive inland. Horizontal normals point
toward land. In a tile without a contour, the distance magnitude is the
tile diagonal and the normal is zero. At contour corners and equidistant
shorelines, the nearest contour or local triangle determines the normal.

`zsh_eval_point` evaluates any point inside the tile at any finite time.
The offshore direction points toward the source of the swell. Finite-depth
dispersion gives phase and group speeds. Conservation of wave energy flux
sets the shoaling height, and the height is limited to 0.78 times local
depth once breaking starts. The run-up is a vertical height with a faster
advance and slower retreat. Wetness uses elapsed time since contact on the
periodic front, so queries are independent of frame order. The optics use
vertical water depth and per-channel absorption, blending the wet bed with
deep water. This is a shading model for a single incident swell.
