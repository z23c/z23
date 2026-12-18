# zradcache

Supply a handle and a separate contiguous cell array reserved for the cache.
Initialization clears the array. Reads return snapshots by value. A miss or
invalid request returns a cleared result or false. Valid lookups report the
number of slots examined in last_probes, including on misses.

## Spatial lookup

Use finite world coordinates, a unit normal and a nonnegative camera distance.
Level zero has the supplied positive spacing. Each doubling of distance starting
at twice that spacing doubles cell width, up to the last of 1 to 32 levels.
Coordinates round down and must fit signed 32 bits after scaling. The key also
includes the level and three normal sign bits. Linear probing compares full keys.

Each successful read or update advances the clock and refreshes recency.
Lookups probe at most eight distinct consecutive slots, wrapping at the end.
If the window is full, insertion replaces its least recently touched cell. An entry expires after
more than max_age intervening accesses, with zero disabling expiration.
Reinitialize after clock exhaustion.

## Lighting

One update supplies eight finite nonnegative scalar radiances in world octants.
Negative x, y and z set bits 0, 1 and 2 of the index respectively. Use separate
caches for independent spectral channels. Keep inputs separate from cache storage.
The first eight observations use a running mean. Later updates use a weight
of 1/8. If the mean squared lobe difference exceeds nine times the temporal
variance, the history weight falls to variance divided by squared difference.
This bounds the remaining discrepancy by one standard deviation. Variance
keeps the usual 1/8 update weight on a break so it reflects the jump. The returned
priority is temporal variance times nonnegative screen area. Larger values
favor earlier updates.

The four real orthonormal spherical harmonic coefficients integrate the
piecewise constant lobes in constant, x, y, z order. Diffuse evaluation applies
cosine convolution factors pi and 2 pi / 3 and floors negative estimates at zero.
Sharp lighting loses detail in this approximation. The eight filtered lobes
remain available in the snapshot.

## Closed box reference

For a uniform incident field of radiance L, integrating the cosine over a
hemisphere gives irradiance pi L. A closed cubical room of side s receives
6 s² pi L across its inward faces, equal to their combined outgoing flux for
the same uniform radiance. The box function returns this reference or a
negative value for invalid inputs. The test sums six independent face queries.
