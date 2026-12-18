# Marine helm control

The controller advances one helm actuator per step and returns the propulsion
and steering forces in newtons and the torques about the hull's centre of mass
in newton metres. Pass the world wrench to the rigid body along with forces
from the hull and water. Initialize the state to zero and retain it between
steps for the same hull.

Supply body-to-world orientation as a unit quaternion. The body axes are
starboard, up, and aft. Heading, helm, and yaw rate are positive clockwise
when viewed from above. A starboard turn therefore has negative body Y
torque. The vertical and longitudinal distances in the configuration are
nonnegative magnitudes relative to the centre of mass.

Supply forward water-relative speed and the fraction of each propeller disk
below the local water surface. The `wet_fraction` curve approximates surface
ventilation, where air enters the propeller flow, and reduces thrust and shaft
torque toward zero as the disk emerges.

Also supply each shaft's depth below the local water surface in metres
(`shaft_submergence` and, for twins, `starboard_shaft_submergence`). Use zero
for surface pressure when the shaft is at or above the surface or depth is
unavailable. Hydrodynamic cavitation occurs when local pressure falls below
the water's vapor pressure. The model uses the tip-speed cavitation number
`sigma_c = (101325 + rho * 9.80665 * depth - 2339) / (0.5 * rho * v_tip^2)`,
where `v_tip = pi * n * D`, `n` is shaft revolutions per second, and `D` is
propeller diameter. It assumes atmospheric and vapor pressures of 101325 Pa
and 2339 Pa. Below the model threshold of 0.35, both thrust and shaft torque
are multiplied by `1 - (1 - sigma_c / 0.35)^2`. The multiplier joins smoothly
to 1 at the threshold, leaving operation above it at the open-water values
for the given immersion. An unpowered screw contributes zero thrust and shaft
torque.

A single screw uses the common throttle and a stern rudder. Twin screws use
independent throttles, with the stronger screw trimmed on the opposing portion
of the commands to balance a low-speed pivot. The available pivot thrust
depends on both disk immersion and cavitation losses. An azimuth pod uses the helm
actuator to swivel its thrust. Bow control acts independently of the helm
and propulsion. Set maximum bow force to zero on a hull without a bow
thruster.

Heading hold chooses the port direction when the target is exactly opposite
the current heading. It applies proportional steering and yaw-rate damping through the
same rate-limited actuator as manual helm. Its gains are expressed in
normalized helm per radian and normalized helm per radian per second.
Calibrate for the hull's ahead maneuvering response. Cruise uses bounded
proportional-integral throttle to track signed water-relative speed. For
twins, cruise commands common throttle and retains as much manual
differential as the remaining throttle range permits.

An invalid step returns an error and preserves both the state and output.
