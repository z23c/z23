# ztriplanar

Project repeating materials onto world-space terrain, cliffs, overhangs and
caves. Positions are in metres, +Y is up, and tiling is in repeats per metre.
The caller owns all inputs and outputs and performs the texture lookups.

1. Use `ztp_project_uv` for one UV lookup per axis or `ztp_eval_stochastic`
   for four translated lookups per axis. Transform world position
   differentials using the returned `du_dp` and `dv_dp` for texture filtering.
2. Sample the three planes and fill `ztp_layers`. Supply a separate bottom
   sample and enable `use_bottom` to replace the Y layer on ceilings. This
   supports a grass cap and a rock underside with continuous side blending.
3. Call `ztp_eval_material` for the combined material and world-space normal.
   `ztp_weights` and `ztp_blend_normals` also work independently.

## Projection and weights

| Axis | U | V |
| --- | --- | --- |
| X | −sign(nx) × z | y |
| Y | sign(ny) × x | −z |
| Z | sign(nz) × x | y |

Zero components use the positive sign. The UV derivative directions satisfy
U × V = signed face normal. A plane whose face sign changes has zero weight
at the change. Weights are proportional to the absolute components raised
to a sharpness in [1, 32]. Dividing by the largest component before raising
to a power preserves axis selection and keeps at least one term exactly 1.
Terms below the normal power range may be rounded to zero.

Stochastic sampling hashes the vertices of a four-repeat grid. Within a cell,
a cubic blend fades the four translations in and out. Adjacent cells share
the same translations on their common edge. The entering and departing
weights have zero first derivative there. Texture taps stay aligned with
the original frame because each translation is constant. Evaluate normal
maps at those same taps and blend their decoded normals as slopes when
combining multiple samples from one plane. Full differentiation of a blend
of height maps also needs their heights and the derivatives of the blend
weights. At large world coordinates, sub-repeat detail is limited by the
precision of the input UVs.

## Normal and material blending

Pass the same finite, positive `tiling_per_m` to projection and normal
blending. In whiteout mode, a decoded tangent normal `(x, y, z)` contributes
the world-space slope `tiling_per_m * (x U + y V) / z`, where U and V are
the signed unit directions from the table. The combined slope is projected
onto the geometry tangent plane and added to the unit geometry normal.
UDN uses the same tiling factor and omits the division by the sample's Z.
Use `normal_scale` to control each material layer's decoded bump strength.

Reoriented mode rotates each normal from its signed face to the geometry
normal along the shortest arc before weighting. The rotation is unitless
and independent of tiling. With flat samples, whiteout
and UDN have zero lateral contribution. Reoriented mode sends each flat
sample to the same geometry normal. Since the weights sum to one, the final
normalization preserves that normal in every octant.

The material blend uses linear channels and interpolates squared roughness
and reflectance, corresponding to the microfacet roughness parameter and
dielectric normal-incidence reflectance. The result stays within the input
channel bounds. Use the returned world normal directly for shading. The
blended normal scale is material metadata after its per-layer application.

Invalid input leaves the output untouched. Tangent normals must be unit
length within 1e-6 and have positive Z. Projection rejects coordinates that
overflow after tiling.
