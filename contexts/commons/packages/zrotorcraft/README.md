# zrotorcraft

Build from this directory with
`cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm -o demo`.
Replace app/main.c with tests/test_zrotorcraft.c for qualification.

## Flight loop

Call zrot_hover_trim() on zrot_reference() at the desired hub height.
Set pos[2] to that height, set the scalar-first body-to-world quaternion
to (cos(roll_trim/2), sin(roll_trim/2), 0, 0), and zero all velocities.
Pass the returned control to zrot_step() with a separate output state.
The demo holds hover for five seconds before pitching forward.

Axes are right-handed with x forward, y left and z up at identity.
Position and velocity are world quantities. Angular rates, principal
inertias, aerodynamic forces and moments use body axes. Gravity enters
only in the step. All inputs use SI units. Shaft speed is positive in
rad/s. Solidity and profile drag coefficient are dimensionless, lift
slope is per radian, drag area is in square metres, hub stiffness is
in N m/rad and tail limit is in newtons.

Collective spans 0 to 0.5 radians. Cyclic angles span ±0.5 radians.
Positive pitch tilts thrust forward and positive roll tilts it right.
Pedal spans ±1 and positive input counters positive shaft reaction.
Trim fails when pitch or pedal authority is insufficient.
Use disjoint storage and a unit quaternion. Failure preserves outputs.
The replay checksum processes binary64 words in field order, preserving
signed zero. It provides no cryptographic integrity.

## Model limits

One equivalent disk uses uniform inflow, constant shaft speed and linear
blade lift. Cyclic specifies the steady tip-path tilt directly. A linear
hub moment drives attitude. Tail force acts behind the mass centre at
the same elevation. Individual motor mixing, flapping transients, wing
lift and wake interactions are outside its scope.

Free-air thrust supplies induced power. Shaft power also includes
profile drag and axial work. Ground effect multiplies thrust at fixed
controls, saturating at 4/3 below half a radius. Heights at or above
20 radii define the free-air reference. The surface is flat. Supply
contact handling separately. Use small steps such as 1/60 s.
Deep descent, vortex ring flow and stall are outside the qualified
envelope. The force solver rejects ambiguous descent where it cannot
match the normal working inflow branch.
