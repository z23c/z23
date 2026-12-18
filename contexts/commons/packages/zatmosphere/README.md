# zatmosphere

ISO C23 single-scattering sky, exponential height fog and procedural clouds.
All storage belongs to the caller or lives on the stack. Link the standard
math library. The package has no external dependencies.

## Build and run

```sh
cc -std=c23 -O2 -Iinclude src/zatmosphere.c tests/test_zatmosphere.c -lm -o test_zatmosphere
./test_zatmosphere
cc -std=c23 -O2 -Iinclude src/zatmosphere.c app/main.c -lm -o demo
./demo
```

The tests hash sampled binary32 values least-significant byte first using
FNV-1a-64. Compare builds on the same platform with the same math library.

## Coordinates and outputs

- Call `zatm_earth_default` and place the eye at `{0, planet_radius_m + 2, 0}`
  for a point two metres above ground. Supply nonzero view and sun vectors
  pointing toward their respective targets. Directions are normalized
  internally. Try 48 view and 24 solar midpoint samples.
  The sky integrates Rayleigh and Henyey–Greenstein scattering in double
  precision. The planet clips the atmospheric path and casts a shadow.
  Transmission covers only the air up to the surface or shell exit.
  Linear RGB includes a uniform attenuated sun disk and can exceed one.
- Fog and clouds use local Y-up metres. Fog density and height falloff
  are inverse metres. The analytic integral blends nonnegative scene RGB
  toward the fog color, capped by max_opacity in [0,1]. In-place blending
  is supported.
- Cloud coverage in [0,1] controls a threshold on a seeded trigonometric
  field. Wind offsets translate its coordinates in metres. The layer uses
  32 midpoint samples over at most 32 km from entry, including horizontal
  paths within the layer. With optical depth D, transmission is exp(-D)
  and the scalar silver lining is 2 exp(-D) (1 - exp(-2D)). Multiply the
  latter by the desired illumination color. A miss returns (1, 0).

Queries require finite inputs and distinct output buffers. On failure they
return false and clear each supplied output. See `app/main.c` for all three
queries and `include/zatmosphere/zatmosphere.h` for the public interface.
