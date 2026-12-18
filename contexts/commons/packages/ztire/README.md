# ztire

Start with `ztire_default()` and a zeroed `ztire_state` for each wheel.
For steady forces initialize the state to the requested slip ratio and angle.
Supply tread temperature and wet fraction from the surrounding simulation.
The example coefficients need calibration against measured tire data.

`ztire_run` reads consecutive samples, writes one result per sample and keeps
the final relaxed slips. Provide four disjoint regions with space for the
declared counts. Count must be positive and at most the output capacity.
Invalid input returns false before any state or output changes.

Positive kappa means drive and negative means braking. Positive alpha and
positive camber with positive gain produce positive lateral force. Angles
are radians, forces newtons and moments newton metres. Each slip approaches
its target by a fraction `1 - exp(-abs(speed) * dt / sigma)` per step.
At rest both slips hold.

For each axis let `u = B * slip`. The pure response is
`sin(C * atan(u - E * (u - atan(u))))`. Lateral slip includes
`camber_gain * gamma`. Peak force is D times load, divided by
`1 + sensitivity * (load / reference_n - 1)` and scaled by grip.
Each axis gets a cosine weight from the other slip. Radial projection bounds
the normalized pair to the unit disk. Trail falls with squared relaxed slip
angle. The moment equals negative trail times lateral force plus a camber
moment that fades under braking.

Thermal grip is a Gaussian centered at optimum_c with standard deviation
width_c and a 45 percent floor. Wet fraction ranges from zero to one.
Above `hydro_coefficient * sqrt(pressure_kpa)` metres per second the wet
portion retains `1 / (1 + 9 * excess^2)` grip, where excess is the fractional
speed above onset. The dry portion retains full thermal grip.

Sample limits are absolute kappa up to 100, absolute angles up to 1.571,
load from 0 to 1e8 N, absolute speed up to 2000 m/s, time step from 0 to
1e6 s, tread from -273 to 1000 degrees Celsius and pressure from 1 to
1e5 kPa. Effective loads below 1e-290 N count as zero.

Build from this directory with the standard math library.

```sh
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/ztire.c tests/test_ztire.c -lm -o test_ztire
./test_ztire
cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/ztire.c app/main.c -lm -o demo
./demo
```
