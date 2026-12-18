# zrope

A planar cable and rod solver in C23. Compile src/zrope.c with the include
directory on the header search path and link the math library. See app/main.c.

## Dynamics

Initialize a caller-owned array of zr_node to zero. Set positions in metres,
velocities in m/s, fixed anchors and payload masses in kg. Entry i carries
the rest length in metres, tension in newtons and break state of the edge
from i to i+1. The final entry has no outgoing edge. Each edge contributes
half its mass to each endpoint, including after separation.

Call zr_step with acceleration, seconds per step and a positive iteration
count. Use effective axial modulus in Pa, section area in square metres,
linear density in kg/m, bending rigidity in N m² and a positive snap limit
in newtons. This planar Cosserat reduction aligns the material direction
with the tangent. Braiding enters through effective properties. There is
no independent twist or shear. The axial spring resists extension and
compression. Its stiffness is young times area divided by rest length.
Set inextensible for rigid distance constraints. Rigidity zero disables
bending. Otherwise XPBD penalizes signed tangent rotation about a straight
rest shape. Longer chains may need more iterations for length convergence.

The final axial multiplier gives tensile force after division by squared
step time and sign reversal. Exceeding the limit marks the edge broken,
clears tension and removes its stretch and adjacent bend constraints from
subsequent steps. Failed steps leave physical state intact. Workspace fields
may change.

## Geometry and rigging

zr_catenary takes anchors in increasing horizontal order and length greater
than their distance. The vertical axis points up. For span d and rise h,
solve sinh(u)/u = sqrt(L²-h²)/d, then a = d/(2u). The result is
y = a cosh((x-x0)/a) + y0. Samples are equally spaced along the analytic
arc. Straight chords are shorter. Supply separate point and curve storage.
Discard sample data on failure. Extreme ratios outside the numerical
bracket and ill-conditioned spans can return false.

zr_capstan takes the lower tension, friction coefficient and wrap in radians
and returns the upper static limit. zr_pulley sums successive supporting
strand contributions 1, e, e², ... with bearing efficiency e in (0,1].

Initialize zr_drum with the controlled edge length and zero speed. Call
zr_winch before each step and copy its length into that edge's rest field.
Positive target speed pays out. Acceleration in m/s² limits speed changes
and max_delta bounds travel in metres per step. Incompatible bounds or
nonpositive resulting length leave the drum unchanged. For a taut suspended
mass the acceleration limit bounds the added inertial load. Choose travel
small relative to the edge length and keep the time step consistent.
