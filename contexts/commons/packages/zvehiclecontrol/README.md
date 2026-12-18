# zvehiclecontrol

Vehicle input processing for a physics simulation. Each call reads driver
demands and chassis feedback and produces front-wheel angles, engine throttle,
per-wheel brake torques, and a gear request. The caller owns every object and
applies the commands to its actuators.

Initialize the rack state to zero and use `zvc_default` for a baseline
configuration. Set wheelbase, track, and drive layout to match the simulated
vehicle. Pass the chassis state from the previous tick and a positive step
duration in seconds. The controller converts signed wheel slip into the
direction of travel before evaluating ABS and TCS. A rejected call leaves the
rack and output intact.

Positive steering and yaw point left. The front wheels share a turn centre
on the rear axle line. The inner wheel takes the sharper angle. Steering uses
a centre deadzone and a progressive curve. The requested rack angle falls
with speed, and the rack moves toward it at up to 2.5 rad/s. In assisted modes,
the rack reinforces driver counter-steer when the vehicle is sliding sideways.

Throttle demand starts at the pedal position. The service pedal commands up
to 3,000 N·m per front wheel and 1,800 N·m per rear wheel. The handbrake provides
an independent rear torque request up to 1,800 N·m. Gear requests pass through
as reverse, neutral, or one of six forward gears.

- ABS reduces service and corrective brake torque independently at each
  slipping wheel. Below 2 m/s the requested brake torque is available for
  stopping.
- TCS reduces throttle as the largest positive slip on a driven wheel rises.
- ESC compares measured yaw with the bicycle-model target. Braking the
  outer-front wheel opposes excess yaw. Braking the inner-rear wheel helps
  bring insufficient yaw up to the target. ESC also trims throttle.

Full assists use the configured thresholds. Sport allows more wheel slip and
yaw error before intervening. Off leaves the speed-sensitive rack and direct
pedal mapping active.
