# zvulkan

`zvulkan` is a standalone ISO C23 Vulkan 1.2/1.3 runtime adapter. It declares
its own Vulkan ABI subset and has no Vulkan header or link-time dependency.
The package never opens a library: the caller resolves `vkGetInstanceProcAddr`
(from whatever Vulkan loader it chooses) and injects it. All other entry points
are resolved through it. No package code allocates heap metadata.

## Runtime model

`zvk_loader_open` takes the caller's `vkGetInstanceProcAddr`;
`zvk_loader_create_instance` then creates an instance through it. The caller
keeps its library loaded until every object created through it is destroyed.
`zvk_device_load` fills caller-provided physical-device records, including
queue, memory, and Vulkan 1.2/1.3 feature data. `zvk_select_device` ranks
discrete, integrated, virtual, CPU, and other devices in that order, then
considers features, queue separation, dedicated memory, and BAR visibility.
Ties preserve enumeration order. `zvk_plan_queues` selects graphics, async
compute, and dedicated transfer families with deterministic fallbacks.
`zvk_classify_memory` identifies device-local, coherent host-visible, and BAR
memory, including unified memory and resizable BAR.

`zvk_caps` mirrors `zgpu_caps` field-for-field. `zvk_backend_kind` and
`zvk_vendor` use the same numeric values as their `zgpu` counterparts, but all
identifiers are `zvk_`-prefixed so both headers can be included together.
The package has no dependency on `zgpu`.

A frame ring owns two or three caller-provided slots. Each slot tracks a
command pool/buffer, fence, binary or timeline semaphore, and two timestamp
queries. Acquisition waits for the slot's previous submission, so in-flight
work is bounded. Recording translates abstract resource states into
Synchronization2 stage/access masks and image layouts. Timeline submission signals the
slot timeline semaphore and fence; fence-only submission signals just the fence.
Callers serialize access to a ring. Only discrete GPUs report dedicated VRAM.

A `VK_ERROR_DEVICE_LOST` result moves a ready ring to `LOST`. After the caller
retires the lost logical device, `zvk_frame_recover` moves through `RECOVERING`
and recreates every slot on the replacement device. Success increments the
epoch and returns to `READY`; creation failure or epoch exhaustion returns
`FAILED`. Do not destroy handles from the lost device through the ring.

## Headless and deterministic operation

`zvk_loader_bind_mock` copies a caller-supplied dispatch table and resolves no
symbols. `zvk_probe_mock` runs the same instance, discovery, scoring,
and planning path as a host probe. `zvk_probe_host` reports `ZVK_ERR_NO_LOADER`
when no proc loader is supplied and `ZVK_ERR_NO_DEVICE` when no usable ICD
or device is available. The `zvulkan probe` CLI supplies no proc loader, so it
reports `ZVK_ERR_NO_LOADER` and exits successfully.

## Isolated verification

From this directory:

```sh
clang -std=c23 -O1 -g -fsanitize=address,undefined -Wall -Wextra -Werror \
  -Iinclude src/zvulkan.c src/vk_loader.c src/vk_device.c src/vk_frame.c \
  tests/test_zvulkan.c -o test-zvulkan
./test-zvulkan
cc -std=c23 -O2 -Wall -Wextra -Werror -pedantic \
  -Iinclude src/zvulkan.c src/vk_loader.c src/vk_device.c src/vk_frame.c \
  app/main.c -o zvulkan
./zvulkan probe
```

Define `ZVK_TEST_ZGPU_COEXIST` and add `-I../zgpu/include` to the test compile
to enable compile-time layout and enum-value assertions against `zgpu`.
Apache-2.0. See [LICENSE](LICENSE).
