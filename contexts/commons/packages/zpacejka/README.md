# zpacejka

A four-wheel flat-road dynamics model in SI units. Start with `zp_default()`
and a zeroed `zp_state`. For a rolling start along X set VX to the speed
and all four spins to speed divided by wheel radius. The demo advances
a powered left turn with a 1 ms step.

## Model

The reduced MF6.2 tire law uses separate longitudinal and lateral curves.
With slip s, x = B(s + Sh), the pure force is
D sin(C atan(x − E(x − atan(x)))) + Sv. D is normal load times
max(0, d + sensitivity × (load / reference_load − 1)). Sv is in newtons.
A common weight projects the force pair onto an ellipse with semiaxes
mu times normal load and that value times lateral_scale. The default is
a circle. Relaxation lengths are in metres. Transport speed has a 0.5 m/s
floor to regularize slip near rest.

The chassis uses world position and velocity, roll, pitch and yaw in radians,
and body angular rates. X points forward at zero yaw, Y left and Z up.
Suspension travel uses small roll and pitch angles and fixed contact arms.
The strut motion ratio is the cosine of inclination. Double wishbones also
scale it by pickup distance divided by arm length. Axle bars oppose
differential travel. Wheel loads are unilateral. There is no unsprung mass.

Steer is the virtual centre wheel angle. The signed gear ratio and final
drive multiply engine torque. Positive bias moves rear torque to the right.
Brake is per-wheel torque with a smooth transition through zero speed.

## Integration

`zp_rate` returns derivatives and wheel observations for one instant.
`zp_step` advances all 24 states with classical RK4. Both accept the input
state as the destination and leave outputs unchanged on failure. Keep
other objects distinct. Steps from 1 ns to 10 ms are accepted. Reduce
the step for high speeds, short relaxation lengths or stiff springs.
The model represents a subset of tire behaviour with illustrative
coefficients and omits camber, thermal effects and tire data file parsing.
