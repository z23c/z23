# zeyeshade

Caller-owned ISO C23 eye shading for one punctual light in linear Rec.709.
Load a pigment preset with `zes_material_preset`, advance the normalized
aperture with `zes_adapt_pupil`, then pass the current aperture and sample to
`zes_evaluate`. The presets cover amber, hazel, green, blue, dark brown and gray.

Set the outward eye axis and the iris right axis in the same coordinate space
as the mesh normal and the directions toward the viewer and light. Supply
the surface point's projected offsets from the corneal apex in iris radii.
On the spherical cap, the shader intersects the Snell-refracted view ray with
the recessed iris plane. The lookup can be used to sample iris textures.
Pupil changes remap the inner iris fibers and leave the outer limbus fixed.

A refracted ray from the lit side of the corneal cap and a paraxial convergence estimate approximate the
light footprint on the iris. The sclera uses a warm diffusion profile
beneath a wet dielectric lobe. The result includes the diffuse terms, the
specular term and their sum. The albedo bound budgets the directional coat
reflectance and substrate return. A direct punctual highlight can exceed one
in scene-linear radiance.

Use `zes_adapt_pupil` with ambient luminance in cd/m^2 and elapsed seconds.
It moves toward a light-dependent aperture with a faster constriction than
dark adaptation. Values and bounds are documented in the public header.
Errors leave caller outputs intact.

Run the demonstration and golden test through the package check from the
checkout root.

```sh
./build/bin/z23-capsule check zeyeshade --root=.
```
