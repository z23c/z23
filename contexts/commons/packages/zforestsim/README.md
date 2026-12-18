# zforestsim

Simulate individual trees in a rectangular forest plot with four guilds.
Pioneer pines rapidly occupy sunny gaps. Broad-crowned canopy oaks cast
deep shade, slow-growing firs persist beneath the canopy, and shrubs
favor partial shade. Tree coordinates, heights, crown radii, and stem
diameters are in metres.

Initialize a stand with `zfs_init` and a caller-owned tree array, then use
`zfs_plant` to place initial cohorts. Positions run from zero up to, but
excluding, the stand width and depth. `zfs_step_year` accepts soil moisture
and temperature suitability from zero to one, and a positive step of up
to 1,000 years. Steps crossing year boundaries run in annual segments.
Recruitment happens at each boundary using the stand's seed, the year,
and the order of mature trees. It stops when the array fills.

For each tree, overlapping higher crowns add optical depth in proportion
to the fraction of its sampling area they cover. Light falls exponentially
with accumulated optical depth. All trees sample the same canopy before
growth. Light, moisture, temperature, and vigor limit growth towards the
guild's size ceilings. Prolonged shade kills sensitive trees, while a
shade-tolerant tree can grow faster after its overhead canopy opens.
Query the current canopy with `zfs_light_at`.

`zfs_clear_circle` turns live stems inside a circle into fallen logs.
`zfs_fire_event` leaves standing snags and uses fire intensity and guild
susceptibility to thin the patch. Snags fall after eight years. At annual
boundaries, deadwood that has aged 38 years is removed and remaining
records shift down to make room for new seedlings, so array indices can
change. Recovery depends on remaining seed sources within dispersal range.

The example follows a 25-metre clearing for 40 years and reports living
guild counts, deadwood, and light at the center of the gap. The
qualification digest hashes quantized records from the competition,
clearing, and fire scenarios with a fixed field and byte order.
