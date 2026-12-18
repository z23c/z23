# zstrand

Caller-owned C23 strand dynamics for hair, fur, cables and ropes. Apache-2.0.
HASH_PQ_ONLY. Link the four source files with the standard math library.

## Using the solver

Zero-initialize the records. Supply N particles and N−1 frames in disjoint
writable arrays, with N at least two. The scene and its input arrays must
remain readable and separate throughout the call. Use consistent units.
Each segment needs a positive rest length and a unit quaternion (scalar
first) rotating local +Z onto the strand tangent. Set inverse masses and
isotropic inverse inertias to positive values for movable degrees of freedom.
Zero fixes that particle or frame. With attachment enabled, the first
particle and frame follow the given end pose from their current pose by
linear translation and shortest-arc normalized quaternion interpolation.

Each substep of duration h predicts motion under gravity and implicit
linear drag. The wind is the sum of a uniform vector and optional per-particle
samples. Normal and tangential drag rates have units of inverse seconds.
Capsule endpoints start at a and b and move at their specified velocities.
Coincident endpoints define a sphere. Advance the input endpoints between
calls. Friction limits the relative tangential correction to the coefficient
times the normal correction.

## Constraints and limits

Stretch and shear use the world vector (x[i+1]−x[i])/length−d3(q[i]).
The joint residual is twice the vector part of the shortest relative
quaternion minus the frame's rest vector. For a rest rotation of angle
theta about a local unit axis, store 2 sin(theta/2) times the axis. Local
X and Y control bending and Z controls twist. The last rest vector is unused.
Keep neighboring rotations below a half turn. At a half turn the measure
has a singular derivative along the rotation axis.

Set each alpha to reciprocal stiffness for the corresponding residual.
Zero requests a hard constraint. XPBD divides compliance by h squared,
accumulates multipliers across iterations and resets them each substep.
Finite iteration counts leave residual errors. Increase iterations for
long, stiff strands. Collision projection acts on particles at discrete
times. Use small steps and close spacing for fast motion or thin obstacles.
There is no edge or self collision.

A false step result means invalid input, nonfinite state or unresolved final
contact (clearance below −1e−9). Physical state is preserved on failure.
Scratch fields may change. The digest returns the first 64 bits of SHA3-256
as a little-endian word over count, rod parameters, physical particles and
frames in declaration order, excluding pointers and scratch. It assumes
binary64 and returns zero for invalid rods. Use it for replay comparisons
under the same floating-point settings, never as authentication.

## Local checks

From the package directory run

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zstrand.c -lm -o test_zstrand
./test_zstrand
```

The example in app/main.c advances a wind-driven cantilever for one second.
