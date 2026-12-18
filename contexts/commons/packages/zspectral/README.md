# zspectral

Pass a uniform variate in [0, 1) to `zs_sample`. Lane zero follows the hero
wavelength. The other lanes advance by 100 nm and wrap at 780 nm. Average
many packets for smooth color. Each sample represents 100 nm of bandwidth.

`zs_planck` accepts 1 through 1000000 nm and positive kelvin. Its result is
spectral radiance in W per square metre per steradian per metre. Multiply
by 1e-9 for density per nm. The remaining spectral functions use 380 to
780 nm. The Cauchy fits interpolate the crown, flint and diamond Sellmeier
curves at 400, 550 and 720 nm.

`zs_film` computes unpolarized coherent Airy reflectance from air through
one lossless layer into a semi-infinite substrate. Supply thickness in nm
from 0 to 1e9, both indices from 1 to 100 and incident cosine from 0 to 1.
Use substrate index 1 for a suspended film.

`zs_encode` integrates nonnegative densities per nm against the asymmetric
Gaussian approximation of the CIE 1931 two-degree curves. The first three
outputs are XYZ or linear sRGB or Rec.2020 with primaries referenced
to D65 white at (0.3127, 0.3290). Signed channels retain out-of-gamut colors.
The fourth output is integrated radiance. Keep this value and the same
wavelengths for `zs_decode`, which solves the four simultaneous equations.
Dependent rows prevent recovery. Nearly dependent rows amplify rounding
error. Arbitrary edited colors can yield signed densities.

Scalar errors return NaN. Array calls accept in-place data and return false
on invalid inputs or insufficient numerical range, preserving the output.
