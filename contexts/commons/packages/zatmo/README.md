# zatmo

Caller-owned spherical atmosphere for linear RGB rendering. The standard
profile uses kilometres and inverse kilometres. Solar irradiance is unit
white. Scale radiance by incident irradiance before tone mapping.
Ground is opaque and black. Sky excludes the solar disc.

Allocate disjoint transmission, psi and factor grids and call
`zatm_precompute` once per profile. Keep the arrays immutable during queries.
Capacities count elements. Axes include both endpoints and require at least
two samples. Storage is row major, x fastest. See `app/main.c`. Build with
`cc -std=c23 -O2 -Iinclude src/*.c app/main.c -lm`. Substitute
`tests/test_zatmo.c` for qualification.

* Transmission uses normalized distance to the outer boundary between
  vertical and ground-grazing rays, and normalized tangent length as y.
  Use `zatm_transmittance` inside the shell. Ground occlusion returns zero.
* Higher orders use 64 equal-weight directions with isotropic scattering.
  Feedback stays below 0.99. Psi stores the geometric sum.
  Grid x is half of one plus signed square root of solar zenith cosine.
  Grid y is square root of fractional altitude.
* Camera radius is measured from the centre. Direction cosines use the
  local outward vertical. Sky and fog x span relative solar azimuth from
  zero to pi by reflection symmetry. For normalized row v, set t = 2v - 1.
  With horizon cosine h, view cosine is h + t abs(t) (1 + h) below the
  horizon and h + t abs(t) (1 - h) above. Odd heights sample h exactly.
  Fog distance is maximum distance times squared normalized slice index.
  Composite as inscatter + transmittance times surface radiance.
  Integration stops at ground or space. Vacuum contributes identity.
* `zatm_trace` evaluates arbitrary rays using the same fixed 128 midpoint
  cells and analytic constant-cell attenuation. Long grazing paths,
  narrow phase peaks and coarse tables incur quadrature or interpolation error.

Ground radius starts at 1 km, shell thickness is 0.001 to 1000 km,
outer radius at most 10 million km and camera radius at most 100 million km.
Coefficient range is 0 to 1000 per km. Supply aligned buffers of the declared
capacity. Invalid descriptors fail before writing.

HASH_PQ_ONLY. `zatm_digest` hashes nonempty finite RGB arrays with SHA3-256,
little-endian binary64 words in RGB order, preserving signed zero. Identical
bits give identical digests. Math library rounding may vary across platforms.
