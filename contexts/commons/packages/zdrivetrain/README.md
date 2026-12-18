# zdrivetrain

Start with `zd_default()`, a `zd_state` and a `zd_input`. Call `zd_step`
with four distinct objects. On success it updates the state and replaces
the result. On failure both outputs retain their previous values.

## Units and inputs

Engine speeds use rpm. Wheel speeds and rolling_speed use signed rad/s,
with rolling_speed equal to vehicle speed divided by tire radius.
Torques use Nm, inertias kg m² and dt seconds. Use small steps such as
0.005 s. Gear -1 selects reverse, 0 neutral and 1 through count forward.
Ratios include the final drive. Throttle and clutch engagement span 0 to 1.

Supply per-wheel grip limits as friction coefficient times normal load
times radius. Supply signed road reaction torques separately. The caller
updates chassis speed and tire loads. Brake is a positive request per
wheel. Above 1 rad/s the service brake limits deceleration to the target
slip in the direction of travel and releases beyond it. Opposing spin
and low-speed braking can reach zero. Road and clutch forces can still
change wheel speed independently.

## Solver

An idle governor adds torque below idle. Full-load torque rises from
60 percent at idle to the peak, then falls to 70 percent just before
fuel cut. Closed throttle applies speed-dependent drag. The engine
torque result is the map request before speed limits.

The clutch impulse cancels predicted relative speed up to the engagement,
traction and engine speed limits. Gear losses depend on power direction.
Reflected inertia is engine inertia times squared ratio plus shaft inertia.
The solver advances the engine separately and assigns half the shaft
inertia to each wheel. Opening the clutch during a shift preserves shaft
speed in the absence of external torque.

`zd_distribute` clips the requested axle torque to deliverable torque.
Open mode splits equally. Limited slip allows the stronger side up to
bias times the weaker side. A 3 to 1 bias with limits of 100 and 900 Nm
delivers 100 and 300 Nm at saturation. During integration the bias also
respects available relative motion to avoid adding energy. Locked mode
synchronizes both wheels and applies the summed torque to their combined
inertia.

`zd_balanced` checks external work minus dissipated energy against the
change in rotational energy with an absolute tolerance in joules.
Divide these quantities by dt for mean power in watts. Work uses the
actual speed-limited engine impulse and road reactions. Loss includes
braking, synchronization and transmission losses. `zd_digest` hashes
the three state values in fixed byte order with normalized signed zero.
