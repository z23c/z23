# zsportsaero

Simulate golf, tennis, soccer, baseball and basketball flight in SI units.
The caller supplies all storage. Link the source with the math library.

Choose a ball with `zsa_preset`. Set gravity to 9.80665 and density to -1
for the standard troposphere from -1000 to 11000 m above sea level.
A nonnegative density selects uniform air in kg/m³. Zero gives vacuum.
Wind equals ground wind plus shear times height above the playing surface.

Use distinct input and output states. Each `zsa_step` advances one RK4
interval in (0, 1] seconds. Start with 0.001 s and check convergence
by halving the interval. Position z measures clearance above contact.
The caller locates impacts and invokes `zsa_bounce` on the incoming state.
A failed call leaves the output unchanged.

The presets are illustrative. The drag coefficient transitions between
two plateaus with weight 1/(1 + (Re/Recritical)^8). Dimples move the
transition earlier, fuzz keeps drag high, and seams shift the transition
relative to a smooth sphere. Dynamic viscosity is fixed at 1.81e-5 Pa s.
Lift follows angular velocity crossed with air-relative velocity.
Its coefficient is the lift limit times S/(0.12 + S), where S is transverse
surface speed divided by airspeed. Spin decays at a rate proportional to
airspeed. For travel along +x, negative y spin gives backspin.

Normal and tangential restitution range from zero to one. The tangential
impulse reverses contact slip by the specified fraction, subject to the
friction coefficient times the normal impulse. Zero tangential restitution
produces rolling when friction suffices. The demo samples the first bounce
to the nearest completed millisecond. The tests refine crossings by bisection.
