# zrayshadow

The routines use double precision and caller-owned storage. Each returns
true on success. A failed call leaves the destination unchanged.

## Four moments

Supply the averages of z, z², z³ and z⁴ over the same footprint, with depth
and receiver in [0, 1]. Use a realizable moment sequence. The factorization
checks its pivots but does not certify the input distribution.

The bias is (1 − α) times the input plus α times (1/2, 1/3, 1/4, 1/5).
These are the moments of uniform depth. The supported range is 1e−8 to 1,
with 0.00003 used in the example. The lower limit leaves room for rounding
in the factorization. The Hamburger bound counts mass at the receiver as
lit. Visibility runs from zero in shadow to one in full light.

## Soft shadows

Depths are positive linear distances in a contiguous row-major image.
Integer coordinates mark texel centers. Supply the search radius and full
light width in texels. Samples clamp at the edges. The blocker distance is
the arithmetic mean of closer samples. The full penumbra width is

    (receiver − blocker) × light width / blocker

The filter uses half this width as its radius and interpolates comparison
results. With no blockers both distances are zero and visibility is one.

## Cascades

Split indices include zero and the cascade count. A blend of zero selects
uniform spacing and one selects logarithmic spacing. Snap each light-space
center using a fixed square extent and resolution. Keep the light basis
fixed. The origin moves only by whole texels, so crossing a rounding
boundary preserves the grid phase. Halfway cases round away from zero.
