# zsplineik

Double-precision 3D splines, arc-length traversal, Bishop frames and fixed-length
chains. The caller supplies all arrays. Build the demo from this directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm`.
Replace `app/main.c` with `tests/test_zsplineik.c` to run the analytical checks.

## Curve and distance

Use `zsi_hermite` with endpoints and their local derivatives, or slide
`zsi_catmull` over four consecutive points to interpolate the middle pair.
Centripetal knots use the square root of chord length (alpha 0.5).
The absence of interior cusps and self-intersections applies to each
nondegenerate Catmull-Rom span. Distant spans may cross.

Give `zsi_build` connected regular cubics and one output span per cubic.
Keep the resulting table unchanged. Each entry stores a cubic and the
cumulative distance through its endpoint. Adaptive five-point Gauss-Legendre
integration supplies the distances. For constant speed, advance distance by
speed times elapsed time, call `zsi_inverse` and pass the result to `zsi_at`.
The inverse searches the table then uses Newton steps with bisection fallback.
Parameter i + t selects span i at local t. At an interior knot the outgoing
span supplies the derivatives. Curvature is the magnitude of the velocity
cross acceleration divided by speed cubed.

## Orientation and joints

Choose an up vector independent of the initial tangent. Use `zsi_start` once
and `zsi_transport` on successive distinct samples for Wang double reflection.
For a prescribed roll, apply `zsi_twist` to each transported frame with the
desired angle in radians times the fraction of distance traveled.

`zsi_chain` starts at the first point. It subdivides each cubic in order,
using the Bezier control hull to discard intervals inside the current bone
sphere. The first outward crossing gives the next joint. The returned axes
follow the curve tangent, normal and binormal. Roll varies linearly with
accumulated bone length. Supply one more joint than the number of bones.

Use disjoint buffers and finite inputs. A false result indicates invalid
input, a singular sample, exhausted numerical resolution or an unreachable
joint. Discard partial arrays on failure. Scale coordinates so double
precision resolves the shortest bone and the requested traversal precision.
