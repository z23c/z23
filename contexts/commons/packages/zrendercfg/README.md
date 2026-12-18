# zrendercfg

Section 5 rendering contract for zgpu, zrender, zmaterial, zlightmap,
zprobe, zreflect, zsurfel, zdenoise and zoptics. Include
`zrendercfg/zrendercfg.h`, compile all four C23 translation units under
`src/` and link the math library. The app and tests are separate programs.
All storage belongs to the caller. Failed calls leave outputs unchanged.
Read-only inputs can be shared. Output objects cannot overlap pointer inputs.

## Signal conventions

Rec.709 and Rec.2020 are linear D65. ACEScg uses AP1 with adapted D60 white.
Only sRGB applies the IEC 61966-2-1 transfer curve. Negative components use
its odd extension. No conversion clips HDR or out-of-gamut channels.
Albedo is unlit linear reflectance in [0.02, 0.98]. Store directional light
separately. Normal length tolerance is 1e-6. Roughness starts at 0.04.
Roughness, metallic and AO top out at one. Emission is nonnegative linear HDR.

Point flux covers the sphere. Spot flux is uniform inside the full cone angle.
A one-sided diffuse emitter has luminance lm / (pi * area). The sun helper
returns a pre-exposed photometric response to incident lux for unit diffuse
reflectance at normal incidence, lux * exposure / pi. Physical source radiance
in watts would also require spectral and angular information.

## Camera and history

Use metres, right-handed Y up and forward along negative Z. World origins
remain double until subtraction. The view matrix contains only the camera's
inverse rotation and the model matrix contains its linear transform. Projection
uses vertical radians and width / height. Clip Z is near and W is -view Z.
Clear depth to zero and compare greater. Only the scalar depth query accepts
negative infinity as the analytical far limit.

Supply the same local surface point in both frames, reconstructing it per
pixel if needed. Motion is current minus previous NDC with positive Y up.
Multiply by (width / 2, -height / 2) for top-left pixel coordinates.
Reject history on projection failure, including points before either near
plane. Previous projected depth is depth minus depth_delta. Compare that
with sampled history to detect disocclusion. A change in depth alone cannot
prove an occluder was present.

## Layout and quality

Populate counted arrays from reflection. Ordering is immaterial. Set/binding
pairs and attribute locations are unique. Buffer stride is a positive multiple
of four bytes. Textures and samplers have zero stride. Push ranges and vertex
fields use four-byte alignment and cannot overlap within their address space.
Attributes in a shared binding have a common stride. Stage masks are nonempty.

| Tier | Minimum MB | Minimum texture side | Additional requirements | Frame MB | Shadow / probe / reflection sides |
| --- | ---: | ---: | --- | ---: | --- |
| Low | 1 | 1 | none | 256 | 1024 / 64 / 256 |
| Medium | 2048 | 2048 | reversed Z | 512 | 2048 / 128 / 512 |
| High | 6144 | 4096 | FP16 and bindless | 1024 | 4096 / 256 / 1024 |
| Ultra | 12288 | 8192 | hardware tracing and mesh shaders | 2048 | 8192 / 512 / 2048 |

Requirements accumulate. Low clamps memory and texture sides to device limits.
High can enable hardware tracing when available. The version 1 digest uses
64-bit FNV-1a over little-endian 32-bit words for version, tier, budgets and
flags in declaration order. It identifies equivalent policies across ABIs.
HASH_PQ_ONLY applies. This checksum has no authentication role.
