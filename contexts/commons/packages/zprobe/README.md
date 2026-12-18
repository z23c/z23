# zprobe

A caller-owned diffuse irradiance cache in ISO C23. Link the four source
files with the math library and add `include` to the header search path.
The package uses no heap or global mutable state. Its policy is HASH_PQ_ONLY.
The digest is a non-cryptographic regression fingerprint of binary64 state
in physical storage order, including gutters and ring coordinates. It excludes
pointers and padding. Identical bits yield identical digests. Computed floating
point results can differ across math libraries.

## Updating a cascade

Initialize one grid per level with an array of nx × ny × nz probes. The origin
is the world position of logical probe (0,0,0). Keep the array live and use
`zprb_grid_index` to address it (SIZE_MAX outside the grid). Scroll in signed
whole cells. Only entering slabs need fresh rays. Add each probe's offset to
its lattice position when tracing. Pass unit directions, finite nonnegative
linear RGB and finite nonnegative distances with representable squares.
Use a finite far distance for misses. With more than a quarter backfaces,
call `zprb_relocate` before integration. Retrace after a move. If the nearest
exit plus clearance exceeds the 0.49-cell radius, skip integration and leave
the probe invalid until geometry changes.

Use approximately uniform solid-angle rays. The irradiance map stores E/π,
a cosine-weighted average. Depth uses cosine to power 64 and stores the first
two raw moments. An unsupported texel uses its nearest ray. The first frame
seeds both maps, subsequent frames mix in alpha of the new estimate.
One mirrored texel surrounds each map for bilinear filtering.

## Sampling

The equal-area square uses radius r = sqrt(1 − |z|) and splits the radius
linearly by quadrant angle. The lower hemisphere folds into the corners.
The area elements r dr dt and (π/2) d(r²) dt have constant ratio π.
Shared edge representatives denote the same direction. Encoding chooses
positive signs for zero components and maps the south pole to (1,1).

Supply a nonzero normal and direction to the eye. The two nonnegative biases
move the query before cage selection and visibility evaluation. Coordinates
clamp to the grid for interpolation. Each corner uses squared wrapped cosine from the original surface point
and a one-sided variance bound on visibility. Invalid probes contribute
nothing. Zero total weight returns black. A variance bound can still admit
light for broad distance distributions or missing dark-side coverage.
