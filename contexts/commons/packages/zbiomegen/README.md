# zbiomegen

Use a row-major height field with unit horizontal spacing. The caller supplies
all arrays and the droplet state. Capacities count elements. Keep the active
height range separate from each output. Each call checks the complete grid
before processing it and returns false for invalid input. Grid size and step
count are limited to 2^32 − 1. Heights have magnitude at most 10^12.

## Erosion

Each zb_thermal call visits each horizontal and vertical edge once. Pass the
tangent of the repose angle as talus and one scratch double per cell. One
eighth of the excess height moves downhill across each edge simultaneously.

Start zb_hydraulic inside a complete four-corner cell. A drop moves one cell
length along the negative bilinear gradient. Capacity equals the larger of
the sampled downhill fall and min_slope times speed, water and the capacity
coefficient. Erosion and deposition move a fraction of the deficit or excess
through the four interpolation weights on downhill steps. Uphill steps
deposit up to the sampled rise. Evaporation removes water alone.
All three fractions range from zero to one. Other rate fields, speed, water
and sediment range from zero to 10^12. The drop stops before crossing a grid
or numeric boundary, on flat terrain or when dry. Its remaining sediment
belongs in the mass balance.

## Drainage and climate

zb_drain chooses the steepest downhill neighbor by distance, breaking ties
in row order. A sink points to itself. The order fields give the sequence
of cell indices from sources to sinks. Flux includes the cell itself.
The river flag marks flux at or above the supplied positive threshold.

zb_classify interpolates latitude in degrees from north to south. A single
row uses north. Heights are metres above sea level. Temperature in degrees
Celsius falls with latitude and elevation. Annual rainfall in millimetres
falls with latitude and downwind of ridges under a west wind. The Whittaker
approximation blends adjacent temperature and moisture bands with smooth
cubic curves. Sea level, coastline and high ground have separate weights.

The demo prints rivers as ~ over tundra T, taiga t, temperate forest F,
grassland g, desert d, rainforest R, alpine A, ocean O and beach B.
