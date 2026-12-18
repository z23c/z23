# zwater

Caller-owned ISO C23 water optics. Include `zwater/zwater.h`, compile the
four C files in src and link the math library. No allocation or global
mutable state. Apache-2.0. HASH_PQ_ONLY.

* Supply nonzero direction vectors and positive refractive indices
  with a finite, positive representable ratio. Orient
  the normal against the incident ray. For air and water use 1 and 1.333,
  swapping indices and reversing the normal on exit. R and T are unpolarized
  power fractions. Total internal reflection leaves a zero transmitted ray.
* Pass optical path length in metres and extinction per metre for each band.
  The example RGB coefficients approximate clear pool water. For lakes use
  site-specific extinction and asymptotic radiance. Multiply incident radiance
  by transmission and add scatter.
* Sample a periodic receiver plane at x,y in metres and time in seconds.
  Four travelling gravity-capillary modes use the vertical component of a
  Gerstner wave with no horizontal displacement. Period is the base spatial
  wavelength in metres, amplitude the height coefficient of each base mode.
  Depth is constant vertical travel from the mean surface. For overhead light,
  solve for the source point by Newton iteration and return inverse area
  expansion there. Integration over the receiver tile recovers incident flux
  by change of variables. Apply interface losses separately. Foam is a
  heuristic combining shallow depth, slope and convex crest curvature.
* Use periods from 0.0001 to 1000000 m. With k = 2π/period and amplitude A,
  require Ak ≤ 1 and 0.38 A k² depth < 0.9. The Hessian norm is bounded by
  (1 + 0.32 + 0.192) A k² and the refraction derivative by 1 − 1/1.333.
  This excludes folds and multiple arrivals. Invalid, overlapping or
  nonconverging calls return false without writing the output.

The regression digest consumes binary64 normal components, intensity and
foam in that order, least significant byte first, including signed zeros.
It is a noncryptographic checksum. Math library rounding can change sample
bits across platforms. See tests/test_zwater.c for analytical checks.
