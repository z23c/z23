# zspectralbrdf

All wavelengths are in nm. The observer and daylight tables cover 380 through
780 inclusive, with linear interpolation between 1 nm entries. The data are
excerpts from the CIE [1931 two-degree observer](https://doi.org/10.25039/CIE.DS.xvudnb9b)
and [D65 illuminant](https://doi.org/10.25039/CIE.DS.hjfjmt59).

- `zsb_planck` returns radiance per nm in W/(m² sr nm) at positive wavelength
  and temperature in kelvin. Its range extends beyond the observer.
- `zsb_xyz` integrates 401 consecutive spectral densities starting at 380
  using trapezoidal endpoint weights. Multiply reflectance by `zsb_d65`
  for a perfect diffuser with Y = 1. The two RGB matrices return unclipped
  linear channels. The finite observer range shifts nominal white by less
  than 0.0005 per channel.
- `zsb_fit` uses damped Newton iteration to fit linear sRGB in [0,1] relative
  to that diffuser. `zsb_eval` applies the bounded sigmoid to a quadratic
  in (wavelength − 580)/100. Neutral colors have constant reflectance.
- `zsb_hero` rotates a uniform draw in [0,1) by quarters of the band.
  Pass four nonnegative path densities in lane order. Balance weights are
  each density divided by their sum. Use four ones for uniform sampling.
  `zsb_estimate` integrates four spectral densities with those weights and
  the 400 nm bandwidth. Average packets over draws. For path sampling,
  include the corresponding path throughput and inverse sampling density
  in each contribution. Weighting alone cannot guarantee zero variance.

The caller supplies all storage. Four-lane arguments require four entries.
The density array may be the packet's own weight array. Checked operations
return false without changing the destination on failure. Scalar queries
return NaN for invalid inputs. Link with the C math library.
