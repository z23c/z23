# zsurface

A shared physical surface registry for contact physics, tire behavior, footsteps,
acoustics, projectiles, and weather. Initialize a caller-owned `zsrf_registry`
with `zsrf_registry_init` to install 14 built-in archetypes. Register up to 50
additional surfaces with unused nonzero IDs. Lookups copy the base properties
into caller-owned storage.

| Consumer | Shared properties |
| --- | --- |
| Contact physics and tires | Static and kinetic friction, restitution, rolling resistance, tire abrasion factor, and sinkage stiffness in pascals per metre |
| Footsteps and acoustics | Normalized loudness, sound class ordered from muted to ringing, low/mid/high absorption fractions, and transmission loss in decibels |
| Projectiles and other impacts | Bulk density in kilograms per cubic metre, penetration resistance in pascals, and contact effects class |
| Weather | Porosity, puddle capacity as water depth in metres, maximum wet darkening, and mud susceptibility |

For each material query, look up the base surface and pass it to `zsrf_eval_env`
with wetness and ice-film coverage fractions, snow depth in metres, and air
temperature in degrees Celsius. A water film reduces grip and darkens linear
albedo. Mud-prone surfaces approach the mud archetype as saturation increases.
Snow cover raises asphalt's rolling resistance and absorbs more high-frequency
sound, with a stronger powder response below freezing. Ice is the top contact
layer and reduces grip on typical solid surfaces. Surface cover changes contact
and footstep properties, while bulk density, penetration resistance, and
transmission loss continue to describe the substrate.

The result's `wet_darkening` is the applied fractional reduction in albedo.
Keep the base properties for each subsequent evaluation. A cover selects the
footstep and contact effects classes when its weight reaches one half.
`zsrf_contact_pair` accepts two base or effective surfaces and returns
geometric-mean friction, the larger restitution, and the higher acoustic class
regardless of argument order.

Invalid inputs leave registry and output bytes unchanged. The archetype values
are simulation defaults. Register custom properties for measured materials.
