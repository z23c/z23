# zcuephys

Build the nine-ball break example from this directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm`.
Use `tests/test_zcuephys.c` in place of the example for the analytical checks.

## State and units

A caller owns one `zc_table` per simulation. Start with `zc_rack` for a
complete layout or `zc_init` and `zc_add` for individual shots. Index zero
is the cue ball in each rack. The snooker layout includes fifteen reds
and six colours. The pool layouts use a triangle or a diamond.

Use metres, kilograms, seconds and radians. The origin is the lower left
corner, x runs along the long rail, and z points up. Heading increases
counterclockwise from x. Elevation measures downward from horizontal.
The contact coordinates on the rear hemisphere are a to the shooter's
left and b upward. Both are distances from the projected centre.
Supply total cue mass and effective tip end mass separately.

Call `zc_strike` on a stationary ball and `zc_advance` for up to 3600 seconds.
Inputs to add and strike must be separate from the table. Failed updates
leave the table unchanged. A call can process up to 8192 events.
Pocket numbers run left to right along the lower edge (1–3) and upper
edge (4–6). A sunk ball keeps its index. The digest covers kinetic energy,
table settings and ordered ball states including pocket numbers. It hashes
binary64 values low byte first. Reproduce with the same floating point
environment and math library.

## Model

The point strike uses the solid sphere inertia 2 m R² / 5. The effective
mass includes the squared perpendicular distance from the centre to the
cue axis. The end mass sets the lateral squirt angle. The cloth supports
the vertical impulse immediately. There is no airborne phase.

Sliding acceleration opposes the contact velocity (vx − R wy, vy + R wx).
Its magnitude is slide times gravity. Slip decays at 7/2 that rate.
Each segment follows a parabola until contact, pure rolling or rest.
Vertical spin decays independently at the configured rate in rad/s².
The solver isolates roots of the relative distance quartic between
derivative zeros and refines them by bisection.

Ball contacts exchange normal velocity. Cushion restitution scales
outgoing normal speed. Tangential impulses oppose slip up to the friction
limit. Simultaneous contacts resolve sequentially in deterministic scan
order. The cushion ends form rounded contact arcs for ball centres.
Pocket capture occurs when the centre crosses an open rail segment.
Mouth dimensions and friction settings are adjustable approximations.
