# zthinfilm

A transparent film sits between a dielectric and a substrate of index
`base + i extinction`. All inputs and results belong to the caller. Each
function returns true on success. Invalid or overlapping arguments leave
the result unchanged.

```c
zthinfilm_stack bubble = {1, 1.33, 1, 0, 340};
double reflectance;
if (zthinfilm_airy(&bubble, 550, 0.8, &reflectance)) {
    /* Use the reflected fraction at 550 nm. */
}
```

- `zthinfilm_fresnel` returns electric field amplitudes with time dependence
  exp(−iωt). The p basis rotates with the ray, so rp = −rs at normal incidence.
  Transmission amplitudes require a flux factor for power conversion.
- `zthinfilm_airy` sums coherent internal reflections for each polarization
  and returns their mean power in [0, 1]. A decaying wave in the film can
  couple through to the substrate.
- `zthinfilm_reference` integrates exact Airy samples by the trapezoidal rule
  at 1 nm intervals from 380 through 780 nm. It uses the CIE 1931 two-degree
  observer (CIE 2019, DOI 10.25039/CIE.DS.xvudnb9b) and sets white Y to one.
- `zthinfilm_fast` integrates four Fourier harmonics against Gaussian
  sensitivity fits in reciprocal wavelength following Belcour and Barla
  (2017, DOI 10.1145/3072959.3073620). It uses quadrature for zero thickness,
  grazing incidence and evanescent or critical film angles. High interface
  reflectivity can require more harmonics. Use the reference for those cases.
- Both color paths assume constant indices and equal energy per wavelength.
  The XYZ conversion produces linear sRGB without chromatic adaptation or
  clipping. Components may be negative or exceed one.
- `zthinfilm_ggx` returns the spectral BRDF in inverse steradians using
  isotropic GGX and height-correlated Smith G2. Supply the slope parameter
  alpha in [1e-6, 1] and dot products N·V, N·L, N·H, V·H for unit vectors
  with H along V + L. N·V and N·L must be positive.

Cosines range from zero to one. Real indices range from 1e-6 to 1e6,
extinction from zero to 1e6, thickness from zero to 1e9 nm and vacuum
wavelength from 1e-6 to 1e9 nm. Very large optical paths lose phase
precision and the fixed wavelength grid can undersample narrow fringes.

Build the example from this directory with
`cc -std=c23 -O1 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm`.
