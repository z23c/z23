# zradiance

The solver transports one radiance channel through a plane or a volume.
Run it once per channel for color. See app/main.c for a disk light sampled
by distance.

## Layout

Set dimension to 2 or 3, levels to 1 through 16, angles to at least 2 and
steps to the maximum samples per interval. Use nz = 1 in the plane. The
first probe is at origin. At level c the spacing is spacing times 2^c.
Each axis keeps every second probe, rounding the count up. For base length
b, the half-open radial interval is

    [b (4^c - 1) / 3, b (4^(c+1) - 1) / 3)

The plane starts with equal sectors. The sphere starts with the same
azimuth sectors and four equal bands in the vertical direction cosine.
Each bin splits into four equal measures per level. Spherical children
halve both azimuth and vertical cosine. Samples use bin centers.

zr_capacity returns the required number of ray records or zero on error.
zr_layout gives the level offset and dimensions. Within a level, direction
varies fastest, then x, y and z. Keep scene data, callback state and the
ray array separate. Discard partial results if zr_solve returns false.

## Transport

The field receives a position, a unit direction and the caller's context.
Return a finite positive safe advance, a nonnegative source radiance and
opacity in [0,1]. In empty space use zero opacity and a distance bound.
At a surface supply its opacity and source. For a transmitting surface
advance past that interaction. Opacity covers the full step. A fraction
f of a step transmits (1 - opacity)^f. To preserve adaptive step boundaries,
each interval replays the field from the ray origin, ignoring attenuation
before the interval. Return consistent samples for repeated queries. Allow
up to steps skipped samples and steps overlapping samples per ray interval.
Exhaustion or stalled progress fails the call.

zr_trace accumulates source times opacity times incoming transmission
over one interval. zr_solve adds the background beyond the last interval
and preserves the path transmission. Each finer level averages four
angular children per coarse neighbor, interpolates in two or three axes
with clamped edges and adds the result times local transmission.

zr_integrate returns the normalized cosine-weighted mean for a surface
normal, or the full angular mean for a zero vector. A uniform enclosure
therefore returns its radiance. Finite bins and spatial interpolation can
blur or miss thin features. Increase angular sampling or reduce spacing
to resolve them.
