# zairengine

Caller-owned aircraft propulsion simulation for piston propellers, turboprops,
turbofans and reheat jets. The example prints steady loads at sea level and
6 km for each engine.

Use `zae_defaults` for a representative rating and `zae_init` to initialize the
engine and its fuel. Pass the current controls and elapsed seconds to
`zae_step`. State, input and output use separate caller-provided objects.
For consistent time integration, call at a fixed interval such as 0.05 s.
The result describes loads and fuel flow at the end of the interval. Positive
thrust points forward. Propeller reaction torque opposes shaft rotation.

`zae_isa` returns standard-atmosphere temperature, pressure, density, density
ratio and sound speed between 0 and 20,000 m. Use metres per second for true
airspeed. The supported speed range is 0 to 2,000 m/s.

Piston manifold power follows density above the configured critical altitude
and is reduced by leaning the mixture. Both propeller types combine a lagged
shaft load and RPM governor with an axial momentum disk. A static blade
calculation estimates disk power losses at initialization. Turbine speeds use
separate low- and high-pressure spool targets with slower acceleration from
idle. Jet thrust accounts for density and Mach-dependent inlet recovery.
Reheat lights at 85 percent throttle or higher on the reheat model and is inhibited
while ground reverse is commanded. Jet reversers deploy progressively on
the ground.

Fuel flow follows shaft power or gross jet thrust. Midpoint samples integrate
consumption at intervals up to 0.25 s during the transient and use settled
flow for any time beyond 128 s. Fuel exhaustion splits the interval. Cutoff,
zero mixture or an empty tank stops combustion. Spools and propeller loads
coast toward windmilling drag. Restoring fuel and controls permits relight.
EGT follows a lagged exhaust temperature with airflow-dependent cooling.
The overheat flag compares EGT against the rated continuous limit. At sea
level, sustained full power (with reheat on the reheat jet) exceeds the
default ratings, while settling at 75 percent throttle clears the flag.

The engine ratings and coefficients represent generic propulsion classes.
The model treats the propeller as an axial disk and uses fitted spool,
inlet and heat responses. It does not model individual cylinders,
compressor maps or installation-specific calibration.
