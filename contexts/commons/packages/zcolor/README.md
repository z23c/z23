# zcolor

Convert normalized sRGB, linear sRGB and OKLab, blend in OKLab, tone map
linear HDR, and measure WCAG 2.1 contrast. The C23 library uses caller-owned
outputs and the standard math library. It allocates no heap storage.

## Using the library

Include `<zcolor/zcolor.h>` and compile `src/zcolor.c` with your program.
Each operation reports success with `true`. A null output pointer or an
invalid input produces `false` and clears every field of a supplied output.
Inputs are passed by value, so the same RGB variable can hold the result.

- sRGB and linear RGB channels range from 0 to 1. Transfer functions use
  the IEC 61966-2-1 breakpoints 0.04045 and 0.0031308.
- OKLab lightness ranges from 0 to 1. The inverse accepts finite a and b
  whose linear RGB result is in gamut, clipping up to 1e-6 of rounding
  error per channel at the boundary.
- Mixing checks both endpoints and a weight from 0 to 1. Weights 0 and 1
  copy the corresponding input exactly. Interior blends interpolate in
  OKLab and clip linear RGB before encoding to sRGB.
- HDR channels are finite and nonnegative. A finite positive exposure
  multiplies each channel before Reinhard, the ACES filmic curve fit,
  or direct clipping. Output is linear RGB in [0, 1].
- Contrast uses relative luminance after decoding sRGB. Ratios range
  from 1 for equal luminance to 21 for black against white.

Calculations use double precision and public components use float.
Round trips are approximate because the intermediate coordinates are rounded.

## Build from the package directory

```sh
cc -std=c23 -Iinclude src/zcolor.c tests/test_zcolor.c -lm -o test_zcolor
./test_zcolor
cc -std=c23 -Iinclude src/zcolor.c app/main.c -lm -o zcolor_demo
./zcolor_demo
```

The test prints an FNV-1a-64 digest of sampled results rounded to millionths
and serialized as little-endian 32-bit integers. The demo maps an HDR color,
blends it with blue and measures contrast against white.

Licensed under Apache-2.0.
