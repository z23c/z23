# zbowl

Caller-owned bowling simulation in ISO C23. Link the files in `src/` with
the system math library and add `include/` to the header search path.
The application runs a 350 rpm shot and follows the pin rack for 0.3 seconds.
The qualification program in `tests/` runs independently of the application.

## Ball and shot

Use metres, kilograms, seconds and radians. The lane runs along +z, x is
measured from the centre line, and +y is up. Start with a zeroed state,
set `orientation.w = 1` for identity, set the world centre-of-mass position
and velocity, and supply angular velocity in body coordinates. Use the
output of `zbowl_build` unchanged. All storage belongs to the caller.

The sphere has uniform cover density. An axis-aligned ellipsoid with the
given semiaxes replaces its volume at core density. The bounding sphere
of the core must fit. Each drill removes one contained, uniform cylinder
at the supplied material density. Place its centre halfway down its axis.
Use separate non-overlapping bores. The separating-plane test may reject
closely spaced oblique holes. Surface lips and changes of material along
a bore are outside this idealization.

The tensor is about the resulting centre of mass. For ascending principal
moments the three radii are sqrt(moment / mass). RG is the lowest radius,
total differential is high minus low, and intermediate is high minus middle.
Divide by 0.0254 for inches. These measurements do not certify equipment.

## Integration and oil

Use 0.001 s steps. A null lane gives unconstrained motion with explicit
external force and torque. The implicit midpoint update conserves the two
quadratic free-rotation invariants up to solver and rounding error. Its
quaternion increment rotates about the midpoint spin. A failed solve returns
false so the caller can retry with a smaller step.

On a lane the vertical velocity is constrained and the normal load is mg.
Friction uses the horizontal contact velocity and a stopping impulse cap.
The 39 board centres and 61 foot marks span 1.054 by 18.288 m. Film is a
normalized cell volume interpolated bilinearly. House oil is walled, sport
oil is flat, and the short and long profiles taper over their last four feet.
A step samples the geometric contact after rotation and before translation.
A step can cross a lane edge. Stop on exit or switch to impact integration
before the ball reaches the head pin, allowing for both radii. Sampling outside the lane fails.

Flare is cumulative angular travel in radians of the body spin pole from
gyroscopic precession alone. The contact trace on the cover is the world
down vector rotated into the body frame. Its projection on the original
spin pole selects one of 33 latitude bands. Fresh bands start dry. Each
touched band absorbs part of the pickup and releases retained oil downstream.
The exchange rates and oil-to-friction curve are model parameters, without
empirical calibration. Retain the lane between shots to observe transition.

## Impacts and replay

`zbowl_rack` sets up ten pins. `zbowl_impact` advances both the ball and
pins in the lane plane. Smooth 1.55 kg disks exchange normal impulses with
restitution in [0,1]. Use at most 2 ms and 30 mm travel per body per step.
Overlap detection is discrete and grazing contacts can be missed. This
stage omits deck drag, tipping and spin transfer. A moving pin need not fall.

Invalid input returns false, NaN for scalar queries, or zero for an invalid
state digest. The digest covers the ball state including retained oil.
It uses binary64 words in low-byte-first order without structure padding.
Replay requires matching math and floating-point settings, initial ball,
lane and inputs. The test checks a fixed resting-state digest
and exact repeated shot replay. On the reference x86-64 environment with
system math library 2.39 and default floating-point settings, compile with
`-DZBOWL_REFERENCE_REPLAY` to check the full shot against its fixed digest.
The checksum has no cryptographic authority. HASH_PQ_ONLY.
