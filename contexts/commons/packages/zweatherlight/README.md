# zweatherlight

A caller-owned outdoor weather controller. Initialize a `zwl_env` with a
location, UTC time, seed, and initial weather. Call `zwl_step` with the target
weather and elapsed seconds. Each successful positive step advances the
calendar and publishes one `zwl_state` epoch. A response time of zero applies
the target immediately. Positive values apply exponential easing.

Renderers and physics consumers call `zwl_query_point` against the same epoch
for local sunlight, cloud transmission, wind and gusts, fog coefficients,
reflection ambient, wetness, and snow cover. Coordinates are east, up, and south
in metres. The snapshot also supplies zenith and horizon radiance and an ocean
spectrum configuration driven by the same 10 m wind sample that advects the
clouds. Significant wave height estimates a fully developed sea.

The zenith and horizon use linear RGB radiance per unit incident solar
irradiance. The zenith model includes multiple scattering. The horizon model
uses single scattering and a view perpendicular to the sun to exclude its disk.
The snapshot's direct sunlight uses a bulk cloud transmission estimate.
Point queries apply Beer–Lambert transmission from the local cloud density
along the sun ray above the query position.

Weather input fractions run from zero to one. Full precipitation represents
80 mm/h rain above freezing or 24 mm/h water equivalent snowfall at or below
freezing. Snow coverage reaches one at 4 cm of snow depth. Meltwater drains
away while sunlight and wind dry the surface film. Use `zwl_surface_response`
to apply those changes to material albedo, roughness, and grip.

The package test and demo replay the same storm, blizzard, and thaw and print
a deterministic digest of sampled values. The test checks it against a golden
value.
