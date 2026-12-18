# zbowlphys

A caller-owned C23 simulator for ten-pin bowling. The coordinate frame is metres
with +X across the boards to the right, +Y up, and +Z down-lane from the foul
line. Board 1 is on the right and board 20 is on the centreline.

Initialize a world with `zbp_world_init`, initialize a ball specification with
`zbp_ball_spec_default`, and release with `zbp_ball_release`. If mass or radii of
gyration change, call `zbp_ball_spec_inertia` before releasing. Render from the
body position and body-to-world quaternion after each `zbp_world_step`. The
fixed 480 Hz step accumulates fractional frame time and accepts frame times
through 50 ms. Supply event storage or pass an event capacity of zero. Excess
events are discarded in solver order. A bounce reports the contact onset
position and cumulative normal impulse at separation.

The ball conserves world angular momentum between contact impulses. Its body
frame spin evolves with the principal inertias, including torque-free
precession. Board compression follows a Hunt–Crossley spring with a
discrete-work normal impulse solve. Sliding friction changes with both oil and
patch speed. The two-dimensional effective mass at the patch sets the rolling
impulse limit. The release’s loft height is additional centre height above
its rolling height. The angular telemetry gives signed tilt and rotation
relative to the horizontal direction of travel and peak body-frame axis
migration since release.

The lane stores 60 rows at one-foot intervals and 39 board centres. The
five presets vary in length and cross-lane shape. The contact patch samples
four cells, removes oil by absorption, and exchanges surface oil with the
ball according to the local concentration and distance travelled. Totals are
in equal-area cell equivalents of micrometres. The on-ball total includes
retired shots, while `ball.carried_oil_um` describes the current active band.
Reset the rack between shots with `zbp_rack_reset(world.pins)` and clear the
mask if reading it before the next simulation tick. The oil and elapsed
world time persist across releases.

The rack uses equilateral 0.3048 m spacing. The supplied pin meridian is
represented by rings including the base, belly, neck and crown. Ball
contacts query its piecewise-linear surface. Pin pairs query that surface
with overlapping spherical lobes and use reciprocal impulses. The model’s
principal moments follow circular-section integration with axial density
fitted to the specified mass and centre of mass. Deck support solves base,
body and head contacts. Gutter support uses the local tangent of the
semicircle with a finite slope at the lip. Kickbacks use wall contacts and
pins may return across the deck after a rebound.

The digest uses quantized, little-endian FNV-1a-64 over the numerical
world state. Quantization uses 10⁻⁶ units for physical fields and 10⁻¹² s
for fractional frame time. Signed zero is canonical.

The command-line program defaults to a pocket shot on a house pattern.
It prints bounce impulses, distances by phase, oil accounting, spin, pin
counts and the digest. Run `zbowlphys --help` for release parameters.
The default settled strike has digest `11ec58d6f1e8c9cf`.
For example, `zbowlphys --loft 0.25 --rpm 350 --axis 60` adds loft to
the release.
