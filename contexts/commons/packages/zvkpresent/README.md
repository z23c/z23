# zvkpresent

Caller-owned Vulkan presentation for indexed graphics. The presenter selects a
surface format and present mode, manages swapchain image views and frame slots,
and records a compiled framegraph with validated command packets. It reports
GPU elapsed time in ticks, microseconds and milliseconds. Frame digests use
graph, command and target state with no device handles or clock readings.

## Frame lifecycle

1. Initialize a `zvp_presenter` with `zvp_init` and create its swapchain with
   `zvp_resize`. Dispatch tables, the presenter and input arrays stay at stable
   addresses while in use.
2. Prepare a graphics-queue framegraph describing writes to the swapchain color
   attachment and optional depth or stencil attachment. Add a scheduled
   presentation usage for the color resource. Import both render attachments
   with an undefined initial layout. A later pass preserves contents unless the
   graph discards the attachment. The bridge accepts indexed graphics streams
   and transition-only passes on this queue.
3. Pass the compiled plan, per-pass command streams, buffer bindings and
   pipeline and descriptor IDs to `zvp_execute`. Stamp the frame with the
   presenter's current generation. Buffer bindings refer to caller-owned
   buffers and their packet sizes must describe the actual available bytes.
4. On `ZVP_OUTDATED`, inspect the generation and swapchain descriptor. Rebuild
   extent-dependent attachments and any pipelines whose formats changed. Pass
   the new framebuffer extent to `zvp_resize` when the surface uses variable
   extents. A minimized surface can defer recreation until it reports a usable
   extent.
5. On `ZVP_DEVICE_LOST`, create a replacement device with fresh dispatch and
   call `zvp_recover` while the original device handle is still available for
   object destruction. Recreate caller-owned GPU resources on the replacement
   device before submitting frames. Call `zvp_destroy` before retiring the
   active device.

## Native dispatch and house mesh

Initialize the loader with `zvk_loader_open`, discover and select through
`zvk_device_load` and `zvk_select_device`, and load the device dispatch with
`zvk_loader_load_device`. Supply an existing surface and a common graphics and
presentation queue to `zvp_native_load`. The native path requires Vulkan 1.3
dynamic rendering and synchronization2, the swapchain extension and either
maintenance1 swapchain extension with its feature enabled for present fences.
Populate `zvp_device` with `&native.dispatch`, `&native`, the frame dispatch and
the queue family's timestamp width and device timestamp period. Each execution
waits for its timestamp queries before queueing presentation.

Use `zvp_layout_create` and `zvp_pipeline_create` with caller-provided shader
modules. The vertex layout is position at location 0 and UV at location 1.
Set 0 binding 0 is a vertex-stage MVP uniform and binding 1 is a fragment-stage
combined sampler. The caller owns shader modules, descriptor allocation,
geometry and texture storage, and optional depth or stencil images and views.
For a combined depth-stencil format, provide both attachment aspects.

`zvp_mesh_upload` validates imported geometry and invokes the supplied upload
dispatch. `zvp_native_upload_bind` supplies a native uploader for caller-owned
mapped buffers and texture resources. Use `zvp_house_pass` to generate the
stream for an existing frame or `zvp_render_house` to encode, draw and present
with caller-provided scratch.

## Verification

Run the capsule check from the checkout root.

```sh
./build/bin/z23-capsule check zvkpresent --root=.
```

The headless fixture checks the textured house draw, graphics bindings,
timestamps, swapchain recreation, device replacement and deterministic output.
