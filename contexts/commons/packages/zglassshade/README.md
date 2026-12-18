# zglassshade

Caller-owned C23 optics for architectural panes, frosted surfaces and solid
dielectric volumes. Six presets supply linear RGB parameters for clear,
tinted and frosted panes, crown and flint glass, and water.

## Using the library

Load a preset with `zglassshade_preset` or fill a material directly. The
exterior is air. Supply the outward normal and a direction from the surface
toward the viewer. A viewer on the back side of a thick surface sees the
glass-to-air interface. Thin sheets face air on either side. All functions
return a contract status and leave output storage unchanged on error.

- `zglassshade_trace` returns the mirror direction, one transmitted direction
  per RGB channel, and the corresponding smooth-interface power fractions.
  Green is the central ray. At total internal reflection the affected channel
  returns unit reflectance, zero transmittance and a zero transmitted direction.
- Thin sheets use incoherent double-interface Fresnel weights and transmit
  straight through. Thick volumes use Snell refraction and exponential
  attenuation over the supplied distance traveled inside the medium, in
  meters. For multiple boundaries, count each internal segment once. Zero
  attenuation distance disables volume absorption. Abbe zero disables
  dispersion. Positive Abbe numbers set the blue-to-red index difference to
  `(ior - 1) / abbe` and must keep all indices in range.
- `zglassshade_bsdf_eval` returns continuous GGX reflection or transmission
  density for an outgoing direction. Positive perceptual roughness uses
  `alpha = max(roughness, 0.02)^2`. Zero roughness and index-matched channels
  have delta directions in the trace result. The density uses a power
  transport convention. Multiply by the outgoing absolute cosine to
  integrate power, or apply the appropriate squared index ratio for
  radiance transport across a volume boundary.
- `zglassshade_audit` estimates power over the two outgoing hemispheres.
  It integrates the visible GGX normal distribution, applies Fresnel and
  outgoing Smith masking, and includes delta events analytically. Each
  facet contributes at most unit power. Single scattering leaves some
  masked energy unreturned, and tint and bulk absorption reduce transmitted
  power further.

The capsule program exercises the angle sweep, volume refraction and
absorption, spectral bending, and rejected inputs. The tests verify these
scenarios and pin a digest of quantized results.
