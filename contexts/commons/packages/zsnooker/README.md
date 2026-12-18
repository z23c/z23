# zsnooker

Use metres, seconds, kilograms and radians. The long axis is x, left is
positive y when facing along x, and a resting centre has z equal to the
radius. Ball 0 is the cue ball. Bit i of a layout marks ball i in play.

Start with zs_preset and zs_rack, then call zs_strike on the stationary
cue ball. Heading is measured from x towards y. Elevation lowers the tip.
Side and high are fractions of radius in the plane normal to the cue,
with combined offset at most 0.8. Cue mass sets axial recoil and effective
tip mass sets transverse recoil. The latter gives squirt opposite the
offset. Downward motion is absorbed by the bed.

Call zs_next repeatedly, subtracting event.time from the time remaining.
ZS_TIME consumes the interval. ZS_PHASE marks landing, rolling, stopping
or the end of side spin. For a collision, a is the ball and b identifies
the other ball, cushion, jaw or pocket. Coincident impacts resolve one
at a time in scan order and may take zero time. See app/main.c.

## Motion

The sphere inertia is 2 m R² / 5. Cloth slip is (vx − R ωy, vy + R ωx).
Its direction stays fixed during sliding and its magnitude decreases at
7 μ g / 2. This gives a parabola until rolling starts, including the
lateral bend from an elevated strike. Rolling slows at constant rate.
Vertical spin decays towards zero at a fixed angular acceleration.
Airborne centres follow gravity until an inelastic landing.

Contact times come from squared distances along these parabolas.
Derivative roots bracket the crossings of each quartic for bisection
in double precision. Cushions are finite lines at nose height with
rounded ends. A grounded centre entering a pocket disk drops out of play.
Tangential impulses stop relative surface slip up to the Coulomb limit.

The event routine uses sliding and rolling coefficients 0.2 and 0.01,
spin decay 6 rad/s², ball restitution and friction 0.96 and 0.06,
and cushion values 0.85 and 0.18. For individual events use zs_move,
zs_hit and zs_bank with custom values. Supply touching balls to zs_hit
and a horizontal inward unit normal to zs_bank. Invalid calls return
false and leave outputs unchanged. zs_skid returns NaN for invalid input.

## Tables and shots

The 12 ft table uses 52.5 mm balls. Reds are 1 through 15 and colours
16 through 21 run from yellow through black. The two 9 ft games use
57.15 mm numbered balls. Rack validation checks the starting area,
spot positions, spacing and permutations including opposite groups at
the rear corners of the eight ball triangle.

For zs_legal supply object masks before the shot and potted during it,
the first object contacted, any subsequent rail contact and any scratch.
For snooker set target to zero for reds or the nominated colour number.
Set after_last_red for the single nomination before ordered clearance.
For eight ball use zero on an open table, 1 for low or 9 for high.
Nine ball derives the lowest target from the mask. The check covers
ordinary contact and pot fouls. Break exceptions, called pockets,
scoring, respotting and turn history belong to the caller.
