# zfire

Compile src/zfire.c with the include directory and link the math library.
The example in app/main.c ignites a fuel pocket and samples its rising flow.

## Grid

Start with zfire_defaults(nx, ny, nz). Set nz to one for a plane.
Use two distinct arrays of nx times ny times nz cells, indexed by
x + nx * (y + ny * z). Positive y points up. Pass capacities in cells
and the time step in seconds to zfire_step. Swap the arrays on success.
A zero step copies the input. On failure the source stays intact and
the destination may contain a partial step. The overlap check assumes
flat byte addresses.

Set fuel and oxygen mass fractions in [0, 1], temperature in [1, 1000000]
kelvin, soot density in kg/m³ and velocity in m/s. Spacing is in metres.
The solver backtraces each cell with linear interpolation along each
axis and clamps samples at the edges. Use small steps to resolve ignition
and keep travel near or below one cell per step. This transport can
diffuse sharp fronts and does not conserve global mass exactly.

The reaction starts at ignition. The prefactor is in inverse seconds,
activation in J/mol, oxygen_ratio in kg per kg of fuel, heat in J/kg and
cp in J/(kg K). Soot yield converts burned fraction to density at a
reference mixture density of 1 kg/m³. Cooling multiplies net radiant
exitance above ambient by an effective area per heat capacity in m² K/J.
Set cooling to zero for an adiabatic cell.

Gravity scales relative temperature excess. Expansion accelerates the
flow down the relative temperature gradient, using a coefficient in m²/s².
Confinement scales the cross product of the normalized curl magnitude
gradient and curl by cell spacing and an inverse time. This model describes
hot gas motion without resolving pressure waves.

## Light

zfire_planck takes kelvin and wavelength in nm (0.01 through 1e12),
returning spectral radiance in W/(m² sr m). zfire_peak_nm gives the
wavelength maximum. zfire_exitance returns hemispherical power in W/m²
over all wavelengths. Scalar errors return NaN.

For zfire_emission, multiply soot density by mass extinction in m²/kg
and path length in metres to obtain optical depth. Emissivity is one
minus the exponential of negative depth. The full Planck law is integrated
numerically by the trapezoidal rule from 360 to 830 nm at 1 nm intervals.
The result is radiometric XYZ transformed to linear D65 RGB with primaries
(0.64, 0.33), (0.30, 0.60), (0.15, 0.06). Signed channels retain colors
outside the gamut. Choose exposure and clip for display after integration.

The CIE 1931 2° color-matching functions use the asymmetric Gaussian
fit from [Wyman, Sloan and Shirley (2013), equation 4](https://jcgt.org/published/0002/02/01/paper.pdf).
Each wavelength is evaluated directly, with no sampled observer data.
To preserve the Illuminant A white point at 2856 K, the integral is
normalized before RGB conversion. The fit gives (x, y) = (0.44622998,
0.40865589). Scale X/Y and Z/Y to the ratios for (0.44757, 0.40745)
using the same two gains at every temperature, leaving Y unchanged.
