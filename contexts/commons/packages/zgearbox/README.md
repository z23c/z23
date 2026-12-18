# zgearbox

A double precision drivetrain and four-wheel brake controller for simulation.
The caller supplies vehicle dynamics, tire forces and the time step. Use
separate input and output objects. Calls return false and leave outputs
unchanged on invalid input. All storage belongs to the caller.

## Drivetrain

1. Give zg_torque two to sixteen knots in increasing RPM order. Each knot
   holds RPM, torque in Nm and slope in Nm per RPM. Cubic Hermite interpolation
   holds the end values outside the table. The combustion model raises throttle
   below idle. Both models cut drive at the limiter and apply speed-dependent
   drag on lift. Use zero idle for an electric motor.
2. Choose gear −1, 0 or 1 through 8. Supply a negative reverse ratio and
   positive forward ratios. zg_shift checks both current and predicted
   RPM against the shift band. Reverse and neutral stay selected.
3. Use zg_transmit with the mean wheel speed in rad/s to obtain gearbox
   input speed. Neutral reports zero torque and zero coupled speed.
   zg_couple models a capacity-limited slip damper with smooth engagement
   from zero to one. Set stall ratio to one for a clutch. The converter
   multiplies torque at stall and approaches unity at synchronism.
   Integrate motor torque minus engine load against engine inertia. Pass
   coupling torque to zg_transmit for axle torque. Powered motion multiplies
   torque by the gear ratio, final drive and efficiency. Backdriving divides
   the geared torque by efficiency and requires efficiency of at least 1e-6.
4. zg_distribute preserves total torque. Open mode halves it. Helical mode
   applies the bias limit at unequal speeds. Viscous mode scales bias with
   speed difference up to that limit. `ZG_LOCKED` models a lockable traction
   differential. It biases torque up to `bias_ratio` toward the slower wheel,
   assumed to have higher traction, then projects both wheel speeds to their
   common mean assuming equal wheel inertias. A 1:1 split occurs at equal
   speeds or when `bias_ratio` is one. Supply a ratio of at least one.

## Braking and traction

Start with a zeroed zg_control and retain it between zg_update calls.
Use seconds, metres, signed m/s, wheel rad/s, yaw rad/s positive to the left,
and Nm for peak brake torque per wheel. Throttle, pedal and pressure span
zero to one. Wheel order is front left, front right, rear left, rear right.

Positive slip denotes spin. Above 10 percent spin, TCS applies the smallest
of the four wheel throttle factors once.
ABS raises pressure below 9 percent braking slip and releases above 15 percent,
returning to pedal control below 1 m/s. ESP converts target minus measured
yaw rate to moment using the supplied gain. In forward turns it brakes the
outer front wheel for oversteer and the inner rear wheel for understeer.
The reported brake moment reflects pressure limits and ABS intervention.

The ice test uses a 1 ms step, a 350 kg quarter vehicle and peak friction
of 0.1. It compares five seconds of full braking with and without modulation.
The demo in app/main.c shows second gear driving a viscous axle.
