# zvolfog

The grid faces positive Z in camera space. Set tan_x and tan_y to the tangents
of the horizontal and vertical half angles. Depth and inverse slice coordinates
include both endpoints, from boundary 0 to nz. Invalid mappings return NaN.

Provide nx × ny × nz elements for each array. X varies fastest, then Y, then
depth. Use one scalar channel per pass. Injection samples each cell at its
physical midpoint. The base scattering, absorption and emitted source scale
by exp(-falloff × y). Overlapping volumes add their coefficients. A sphere
uses extent.x as radius and a box uses three positive half widths.

Light directions follow photon travel. Point and spot intensity falls with
inverse squared distance. Keep emitters away from cell centers. The spot
cutoff is a cosine. Phase anisotropy g lies strictly between -1 and 1.
The source includes scattering times incident light weighted by phase.

Integration assumes constant coefficients per slice and measures path length
along Z. Each result holds accumulated radiance and transmission at the far
face. Sample using fractional column and row indices starting at zero and
physical depth. Interpolation is linear between faces, with (0, 1) at the
near plane. For temporal filtering, supply the previous frame coordinates,
component bounds from the current neighborhood and a history weight in
[0, 1]. On a miss the function returns false and the caller should use the current result.

Keep inputs and output storage separate. Counts are in elements. Discard
partial array output on failure. Link with -lm.
