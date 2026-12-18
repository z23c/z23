# zpropeller

The demo sweeps an aircraft propeller from hover through cruise. Compile from
this directory with `cc -std=c23 -Iinclude src/*.c app/main.c -lm`.

Pass a rotor, flight condition, distinct array of at least `count` stations
and a result to `zp_solve`. All storage belongs to the caller. A false return
leaves the result unchanged. Station scratch may contain partial results.
Use metres, seconds, kilograms, radians and revolutions per minute.

## Model

A constant chord blade has local pitch equal to collective plus
`atan2(pitch_length, 2 pi r)`. The section lift slope is 2 pi per radian
with smooth saturation at 1.5. Drag is 0.012 plus 0.018 times lift squared.
The steady incompressible model omits compressibility and dynamic stall.

At each station the solver bisects the inflow angle between zero and pi/2.
It requires positive local pitch and a forward flow solution. With axial
airspeed V, induced speed v and angular speed w, the relative velocity
components are V + v and w r (1 - swirl_factor).
The thrust gradient equals 4 pi rho F r (V + v) v. The torque gradient
equals 4 pi rho F r cubed (V + v) w swirl_factor. The Prandtl factor F
enters both balances. The last station has zero loss factor and zero loads.
The axial factor is v / V. In hover its field is zero and `induced` gives v.
Uniform trapezoidal integration includes both endpoints. Use a positive
hub radius and 3 to 65536 stations. Zero rpm gives zero loads and coefficients.

Axes point forward, right and down. Positive rotation around the forward
axis moves the right blade down. Speed is airspeed magnitude. Advance and
efficiency use its axial component speed cos(alpha) cos(sideslip).
For oblique flow, the solver holds annular induction fixed and samples 32
azimuths for the first moment of blade thrust. Positive alpha increases
descending blade load and gives negative yaw. Positive sideslip gives
negative pitch. The two gyro fields give the separate reaction moments
from body rates and rotor angular momentum. Mean thrust and shaft torque
use axial flow alone.

## Governor and digest

`zp_govern` uses the requested rpm and available shaft torque. Supply an
increasing collective interval with valid flow solutions and torques
bracketing the requested load on a rising branch. The equilibrium collective
is returned with its loads. Failure includes unreachable loads.

`zp_digest` folds the result fields in declaration order as low byte first
binary64 values with FNV-1a-64. Identical field bits give identical digests.
