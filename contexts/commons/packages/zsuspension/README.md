# zsuspension

A four-wheel suspension model in C23. Link the source with the math library.
The caller owns the car, state, inputs and results. Start with `zs_default()`,
a zero state and zero inputs. Call `zs_step` to advance and `zs_measure` to
sample the current state. Use separate objects. Rejected calls return false
and leave the destination unchanged.

## Coordinates and units

Use metres, seconds, kilograms, newtons and radians. The four corners are
front left, front right, rear left and rear right. The origin for vertical
motion is loaded equilibrium on a flat road. Positive heave lifts the body,
positive pitch lifts the nose and positive roll lifts the left side.
Wheel heights and road displacements increase upwards.

Distances a and b run from the total mass centre to the front and rear
axles respectively. Height is the total mass centre above the road.
Unsprung mass is per wheel. The model subtracts the wheel weights from
static support and computes body moment arms about the sprung mass centre.

Forward and left accelerations drive X and Y in fixed reference axes
and apply pitch and roll moments. A separate yaw moment drives yaw.
Steering is a signed centre angle, positive left. The percentage scales
the difference in wheel cotangents from parallel at zero to exact Ackermann
at 100. The caller supplies cornering acceleration independently of steer.

## Suspension

Spring and damper coefficients are at the damper. Ratio is damper stroke
per wheel travel. Positive relative velocity selects bump damping.
The stop adds stop_rate times squared excess wheel compression beyond
stop_gap. Droop is a positive distance with an inelastic extension limit.
Axle bar rates are effective wheel rates in N/m. Tire forces are unilateral.
Anti-dive under braking and anti-squat under propulsion route a fraction
from zero to one of the pitch moment directly through the axles.

The small-angle model uses semi-implicit Euler steps from 1 ns to 1 ms.
Use shorter steps for stiff springs, deep stop engagement or light wheels.
Check convergence by halving the step. The example in app/main.c runs
a steady left turn and reports steering angles and tire loads.
