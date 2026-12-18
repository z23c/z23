# zswim

Caller-owned C23 controller for wading, treading, swimming, diving, and leaving water.

Initialize a `zswim_state` with the capsule radius, full height, and mass in SI
units. Set its embedded character's feet position and pass a character world,
a water sample, and controls to `zswim_step`. The capsule stays upright for
collision. Animation can use the returned pitch, roll, and stroke phase
independently. Land movement uses world X/Z controls. Swimming uses stroke
throttle, yaw about +Y with zero facing -Z, and pitch positive upward. Release
dive to tread and resurface. Hold climb while stroking toward a nearby low
ledge to help lift the capsule. The world collision solver still controls
clearance and grounding.

The water plane is horizontal at the sampled height for each integration
slice. Provide a height function for spatially varying or animated waves and
sample the current for the character's location before each call. Immersion
is the fraction of the upright capsule volume below the plane, using exact
spherical caps and the cylinder between them. Density times displaced volume
times gravity gives lift. Swimming drag acts against velocity relative to the current.
The controller assumes one water surface per character per call.

Grounded characters start wading at 5% of capsule height and start swimming at
68%. They regain the walking gait once the capsule finds walkable support and
the water drops below the swim exit threshold (57% of capsule height for the
demo character). A shallower threshold returns them to dry movement. Oxygen
measures remaining breath and recovers when the water drops below the airway.
Splash speed is the downward entry speed during the current call, in m/s.
Immersion and oxygen are in [0,1], and stroke phase is in [0,1).

Step calls accept 1 microsecond to 250 milliseconds and subdivide longer
ticks into slices of at most 1/120 second. Invalid input or unresolved
collision leaves the state unchanged. The height callback should return
finite values and can be called at several positions in one step.

The demo runs the beach entry, current and dive, and splash and beach exit
scenarios. The tests replay the trajectories against a digest of quantized
state and also exercise low-ledge exit, exact immersion, and rejected inputs.
