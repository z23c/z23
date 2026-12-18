# zvolumetricgpu

A C23 reference renderer and OpenGL shaders for single-scattering winter
fog. Cedar Street places two truck headlights, a flashing amber beacon,
two streetlamps and a warm shop window in blue ambient light. A moving
sinusoidal density field approximates windblown snow in view space.
It represents unresolved flakes at froxel scale.

From this directory run the regression suite and CPU benchmark.

```sh
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c tests/test_zvolumetricgpu.c -lm -o test_zvg
./test_zvg
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic -Iinclude src/*.c app/main.c -lm -o cedar
./cedar
```

The benchmark times 24 frames with clock(), including far-face reduction.
It checks mean summed RGB within 0.0001 of the reference.

## Coordinates and transport

Use positive view Z, linear RGB and metres. Set tan_x and tan_y to the
tangents of the half field angles. Slice boundary i lies at
near × (far / near)^(i / slices). Each column follows the pixel centre
with path length corrected for obliquity. A frame-indexed hash jitters
the sample inside each slice. Supply finite values in normal scene ranges,
extinction per metre, albedo and snow in [0,1], and -1 < anisotropy < 1.
Positive anisotropy favours photons travelling toward the eye along the
beam. Light direction follows photon travel. Point intensity falls as
inverse distance squared with a 10 cm floor. At the emitter itself the
direction is undefined and its contribution is skipped. A positive flash
frequency applies a cosine pulse starting at peak for zero phase.

A shadow matrix maps view positions to homogeneous texture coordinates.
Divide XYZ by W to obtain UV and comparison depth, all in [0,1).
Outside this volume light is unoccluded. Store width × height normalized
depth values row-major in increasing V order. Bias subtracts from receiver
depth. Use one projected map per light.

Allocate zvg_count(grid) elements per buffer. Alternate two independent
history arrays, resetting weight to zero on the first frame, camera cuts
or projection changes. Use an affine view_to_previous matrix to map current
view positions to previous view positions. Nearest history at the cell
centre smooths jittered incident light. Out-of-bounds samples use fresh
lighting. Lower the weight for rapidly changing lights. Each face holds
accumulated radiance and remaining Beer-Lambert transmission at the far
boundary. Discard partial results on false.

## OpenGL bindings

Compile zvg_compute_450 on OpenGL 4.5. Uniforms match scene fields with
planes = (near_z, far_z), tans = (tan_x, tan_y), g = anisotropy,
weight = history_weight, toPrev = view_to_previous and count = light_count.
Upload lights individually by name, mapping hz to flash_hz, phase to
phase_cycles, shadow to view_to_shadow and bias to shadow bias. Set layer
to the shadow array index or -1. Upload matrices column-major.

* Bind layered RGBA32F 3D images of grid size at 0 (next history) and
  1 (faces). Bind previous history on texture unit 2 and a depth-value
  2D array on 3, both nearest with comparison disabled.
* Dispatch ceil(width/8) × ceil(height/8) × 1 groups. Insert a texture
  fetch and shader image access memory barrier before sampling or reuse.
  Swap history textures for the next dispatch.
* Pair zvg_fragment_330 with a fullscreen vertex shader emitting vec2 uv.
  Assign distinct texture units to sceneColor (linear RGBA), linearDepth
  (positive view Z in red), faces and the newly written history (linear
  filtering, clamp to edge for both volumes). Set planes as above.
  History alpha stores slice optical depth for partial integration even
  when transmission underflows. The shader preserves scene alpha.
