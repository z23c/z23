# zscatter

Generate environmental object transforms on demand from a world seed,
prioritized species rules, and a deterministic surface sampler. Tiles own
half-open horizontal bounds. Cell locations, jitter, and priorities are
anchored in world coordinates, so order and shared edges have no effect on
placement.

Each species has one jittered candidate per world cell. An eligible point
survives same-species thinning when no eligible neighbor with higher hash
priority lies closer than its minimum spacing. Earlier layers then reserve
the configured horizontal radius around each surviving placement. Lower
layers use those reservations across tile edges as well as within tiles.

Supply one rule per species, ordered from highest to lowest priority, and a
surface callback that can sample beyond the tile. Keep these settings and
surface results consistent across calls, including calls on adjacent tiles.
Altitude uses metres, slope uses degrees, and moisture ranges from zero to
one. Every set exclusion bit blocks placement. Aquatic rules admit standing
water as well as dry ground. Supply an upward surface normal for alignment,
or leave it zero for world up. Apply the returned yaw about the returned up
vector. Instance IDs are stable hashes of the seed, species, and cell.

Provide disjoint scratch and output buffers of the same capacity. Each
successful call emits a prefix in layer order, then in world cell row order
within each layer. The counts report both the written length and the total
available. A short buffer returns the capacity status with a valid prefix.
The count still requires scanning the tile and its halo.
With capacity zero, pass two distinct valid pointers to get the total.
Validation and surface failures preserve the output and counts. The scratch
buffer may be overwritten before a surface failure.

A call supports up to eight species. Each exclusion radius may be at most
twice its species' minimum spacing. Earlier layers cover the cumulative
halo needed by all later layers, so a blocker outside the tile obeys the
same placement rules as one inside it.

The sum of the rounded cell rectangles across all layers, including the
halo and boundary padding, may contain up to 16,384 cells. Queries beyond
that limit or without room for fractional jitter in world cell coordinates
return out-of-range before sampling. Use smaller tiles for denser queries.
Placement visits each cell once and uses a 2 KiB occupancy bitset for the
call. Each visit checks at most 25 same-species candidates and at most
81 cached cells per earlier species. Caller scratch only needs room for the
instances it can emit.
