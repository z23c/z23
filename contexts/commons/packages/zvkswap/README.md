# zvkswap

Apache-2.0 ISO C23 Vulkan WSI swapchain management with runtime dispatch and
caller-owned storage. The application owns the native window, Vulkan instance,
device, queues and rendering resources. The library supports Xlib, Wayland,
Win32, Metal through MoltenVK, and the headless surface extension. The
deterministic lifecycle accepts any backend implementing `zvs_backend`.

## Integrate

1. Bind the caller-resolved `vkGetInstanceProcAddr` with `zvs_loader_open`. Use `instance_proc` to find
   global and instance functions, and obtain `vkGetDeviceProcAddr` for renderer
   functions. Enable `VK_KHR_surface` and the extension for your window
   backend before creating the instance. Enable `VK_EXT_swapchain_colorspace`
   if advertised and HDR10 is desired. For the Khronos loader on macOS,
   enable `VK_KHR_portability_enumeration` and its instance create flag.
2. Pass the native window handles to `zvs_vk_create_surface` or supply an
   existing surface. Enable `VK_KHR_swapchain` on the device and
   `VK_KHR_portability_subset` if the physical device advertises it. Supply the
   graphics and present queues and their families to `zvs_vk_bind`. The default
   image usage is color attachment. For separate families the adapter uses
   concurrent sharing. Give the adapter a finite fence and acquisition timeout
   in nanoseconds. Zero polls.
3. Initialize `zvs_swap` with `zvs_vk_backend()` and tell it the drawable
   size in pixels with `zvs_resize`. Serialize access on the rendering thread
   and externally synchronize any other users of the same queues.
4. On `ZVS_SUCCESS` or `ZVS_SUBOPTIMAL` from `zvs_begin_frame`, record a
   primary command buffer against the returned image, extent and format using
   resources for that generation and slot. Transition the image to
   `VK_IMAGE_LAYOUT_PRESENT_SRC_KHR` in the command buffer. Pass the executable
   buffer to `zvs_end_frame`. If recording is abandoned, forward the error to
   `zvs_handle_result`. Use `ZVS_NOT_READY` for a retryable abandon.
5. Release renderer references to a generation in the `retire` callback.
   Implement `recover` to replace a lost surface or device and rebind the
   adapter in place. The library has already retired its old objects when
   it calls this callback. Make the callback retry-safe and keep application
   objects valid until the replacement succeeds or they are explicitly
   released by the application. Call `zvs_shutdown` before destroying the
   device, surface, instance or loader.

FIFO is the default. Mailbox takes priority when preferred and available.
Immediate is an explicit opt-in and allows tearing. HDR preference pairs
10-bit A2B10G10R10 with HDR10/ST2084 where advertised. SDR prefers sRGB BGRA8
then RGBA8. The renderer supplies any tone mapping and HDR metadata.

The engine uses three frame slots and up to 32 swapchain images. Each slot
has an acquire semaphore and submission fence. Each image tracks its last
submission slot and has its own render-complete semaphore for presentation.
Resize drains work and passes the old handle to Vulkan. Once Vulkan retires
that handle, failed replacement leaves no active chain and a later retry uses
a null old handle. A zero-sized drawable returns `ZVS_SUSPENDED`. Resume on a
drawable size event. Treat out-of-date as a request to refresh the drawable
size and retry on a subsequent frame.

On surface or device loss, pass a monotonic `now_ns` to begin and end, in
the same time domain as the optional clock callback. `ZVS_RETRY` defers the
next attempt until `retry_at_ns`. Recovery starts at 50 ms and doubles across
attempts, with five attempts per failure streak. A successful present resets
the budget. Shutdown can return a drain error. If it returns a result other
than success or device loss, it retains ownership for a later shutdown retry.

Set `present_fences` if the device enabled the swapchain maintenance1
extension and feature. This lets retirement wait on presentation fences.
With base Vulkan WSI, retirement uses the conventional device-idle path.
Base Vulkan lacks a present-completion fence, so device idle alone does not
provide the same specification guarantee for releasing presentation resources.

Pacing reports nearest-rank p50/p95/p99 across up to 120 samples per metric
and counts samples strictly over 16.7 ms and 25 ms. CPU duration runs from
frame begin to present return, and present delta measures host-side present
returns. These timestamps do not report actual display scanout. Acquisition
timing uses the optional clock callback. For GPU telemetry, supply `gpu_ns`
to read timestamp query results after a slot fence completes. Use
`zvs_timestamp_elapsed` with the queue's `timestampValidBits` and the
device's `timestampPeriod` to account for counter wrap.

## Build and probe

From the package directory on Linux:

```sh
cc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude src/*.c tests/test_zvkswap.c -o /tmp/test_zvkswap
/tmp/test_zvkswap
cc -std=c23 -Wall -Wextra -Werror -O2 -Iinclude src/*.c app/main.c -o /tmp/zvkswap_demo
/tmp/zvkswap_demo
```

The library never opens a shared library directly; the caller supplies
`vkGetInstanceProcAddr` to `zvs_loader_open` or `zvs_probe_runtime`. The
remaining demo drives a simulated 120-frame sequence with resize, minimize,
surface and device loss.

Design references

- [Khronos Hello Triangle sample](https://docs.vulkan.org/samples/latest/samples/api/hello_triangle/README.html)
- [Khronos swapchain semaphore reuse guide](https://docs.vulkan.org/guide/latest/swapchain_semaphore_reuse.html)
- [Vulkan WSI specification](https://docs.vulkan.org/spec/latest/chapters/VK_KHR_surface/wsi.html)
