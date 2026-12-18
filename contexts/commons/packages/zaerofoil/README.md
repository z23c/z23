# zaerofoil

A double-precision simulation of a symmetric 1000 kg fixed-wing aircraft.
Compile both source files with the public include directory and the C math
library. The demo trims at 55 m/s and 1000 m, then flies for five seconds.

## Coordinates and units

Use SI units and radians. Position is north, east, down. Velocity and angular
rates use forward, right, down body axes. The scalar-first quaternion rotates
body vectors into the navigation frame. Positive elevator increases tail
lift. Positive aileron and rudder command right roll and right yaw.

The 1976 standard atmosphere takes geopotential height from 0 to 20000 m.
The lapse rate changes at 11000 m. The Prandtl-Glauert correction applies
below Mach 0.8. The polar takes angles from minus pi to pi, aspect ratios
from 0.1 to 100 and efficiency from 0.01 to 1.

## Flight model

Eight strips on each half wing, two tail strips and one fin strip sample
translation plus rotation about the mass center. Each strip ignores spanwise
flow. The polar combines linear lift and pitching moment, quadratic profile
drag and induced drag. A cubic blend from 15 to 20 degrees joins the
Viterna-Corrigan extrapolation. The rear hemisphere mirrors the polar.
There is no wake coupling or stall hysteresis.

Thrust in newtons acts along the body x axis. Set signed reaction torque
in newton metres for a propeller or zero for a jet. Throttle scales both
from zero to one. Control deflections are limited to 0.6 radians each way.
The principal inertias are 1300, 1800 and 2600 kg m².

The Newton solver seeks attached flow with a 4000 N centerline jet.
At equilibrium vertical thrust supplements lift and horizontal thrust
balances drag. The solver returns false for unreachable targets or failed
convergence. The fourth-order step accepts positive intervals through
0.05 s and supports updating the state in place. Use smaller steps for
rapid motion. Failed calls leave outputs unchanged.
