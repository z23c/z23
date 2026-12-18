# zgeoworld

Use planetary latitude, longitude, and ellipsoidal height to address an Earth
position or query terrain. Geodetic coordinates use degrees and metres on the
WGS84 ellipsoid. ECEF positions share the Cartesian axes and metre units of
floating-origin frames. At either pole the inverse conversion returns zero
longitude. Conversion supports heights greater than −6,000,000 metres.

Geodesic distance follows the ellipsoid surface. Bearings use radians clockwise
from north. The final bearing gives the direction of continued travel at the
destination. Inverse paths at exact antipodes choose a meridian. Coincident
points produce zero distance and bearings.

The quadtree supports equirectangular and spherical conformal tile addressing.
The origin is northwest. Longitude +180° shares the −180° address, east-west
neighbors wrap, and north-south neighbors stop at the grid boundary. Conformal
addresses clip at approximately ±85.051129°. The elevation mosaic covers only
the actual projection domain. Ground sample distance is the length of one
east-west sample interval measured along the ellipsoidal parallel.

Initialize a mosaic by supplying a projection, an array of tile slots, zero
count, and the array's capacity. Each registration borrows an immutable
row-major sample grid and replaces any entry with the same key. Samples span
the tile from west to east and north to south in projected coordinates. The
highest available level at a point supplies the bilinear elevation and the
interpolated east, north, up surface normal. Coarser tiles cover missing fine
tiles. Shared edges use the east or south tile address. Producers can share
edge samples to maintain elevation continuity across tile boundaries.

Operations return false on invalid input or missing coverage and preserve
their outputs on failure. Storage remains with the caller.
