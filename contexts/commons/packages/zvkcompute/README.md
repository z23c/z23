# zvkcompute

zvkcompute compiles a whole-resource graphics, asynchronous compute and
transfer frame graph into queue submissions, Vulkan 1.3 Synchronization2
barrier descriptions and an aligned transient VRAM binding plan. It uses
ISO C23 with no Vulkan headers, driver calls or dynamic allocation.

## Build and run

From this package directory, compile the demo and the standalone tests.

```sh
gcc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c app/main.c -o zvkcompute
gcc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c tests/test_zvkcompute.c -o test_zvkcompute
./zvkcompute
./test_zvkcompute
```

The demo models a deferred frame with asynchronous Hi-Z, culling, volumetrics
and post-processing. It prints live waves by queue, barrier scopes, timeline
values, transient heap savings and a deterministic FNV-1a plan digest.

## Describe a frame

Initialize a caller-owned `zvc_graph`, add passes and resources, then declare
one `zvc_use` per pass/resource pair. Pass IDs establish access order for each
whole buffer or image. Supply Vulkan stage flags and separate Vulkan read and
write access flags. A write-only use declares a full overwrite. Use both masks
when a pass needs the previous contents. A pass synchronizes its own internal
commands and declares their combined external use.

Mark external outputs with `zvc_resource.sink` and side-effect passes with
`zvc_pass.sink`. A `PRESENT_SRC_KHR` use also roots liveness and consumes the
image contents with both access masks zero. Culling follows value producers
and explicit prerequisites. An overwritten value without a consumer can die.
Use `zvc_require` for execution dependencies or side effects that resource
accesses cannot express. Cycles are rejected across the declared graph.

Supply a `zvc_plan` and `zvc_workspace` to `zvc_compile`. The header declares
the fixed capacities. A failed compile clears the plan. Separate calls can
run concurrently with independent output and scratch objects.

## Execute the plan

Each queue kind represents one distinct ordered Vulkan queue. Queue kinds
may share a family. An external resource declares its initial layout and
owning family. Use `ZVC_FAMILY_IGNORED` for concurrent sharing and provide all
required families when creating the Vulkan resource. The first use of an
exclusive import must run in its owning family. A transient exclusive
resource begins in the family of its first use.

Submit in `plan.order` and preserve that order on each queue. Waves show
dependency depth and permit work on different queues to overlap. Multiple
passes may share a wave on a single queue. The wave list is diagnostic;
submission order places merged read scopes before the corresponding reads.

- Emit an indicated global barrier before the resource barriers. Use
  `VkMemoryBarrier2` with `ALL_COMMANDS` at both ends. An alias barrier uses
  `MEMORY_WRITE` as source access and `MEMORY_READ | MEMORY_WRITE` as
  destination access. An execution-only barrier uses empty access masks.
- Emit `ZVC_BEFORE` and `ZVC_ACQUIRE` records before the pass and
  `ZVC_RELEASE` records after it, outside rendering scopes. Copy the numeric
  stages, access masks, layouts and family indices into the corresponding
  `VkBufferMemoryBarrier2` or `VkImageMemoryBarrier2`. The application
  supplies resource handles and their whole ranges. Use ordinary
  synchronization2 ownership transfer semantics with dependency flags zero.
- Use one timeline semaphore per queue with `vkQueueSubmit2`. Add nonzero
  wait entries to `VkSubmitInfo2.pWaitSemaphoreInfos` using the source queue's
  semaphore. Signal the current queue's semaphore if `signal` is nonzero.
  Set every generated semaphore entry's stage to `ALL_COMMANDS`. With legacy
  `vkQueueSubmit`, use corresponding values in `VkTimelineSemaphoreSubmitInfo`
  and `ALL_COMMANDS` wait stages. Reserve timeline ranges with
  `timeline_base` across frames and respect the device's timeline value limits.
- The application handles acquire and present binary semaphores, external
  ownership, imports and exports, frame completion and heap lifetime.
  Synchronize imports through all commands that first touch them, including
  initial layout transitions. If rendering and presentation families differ,
  create the swapchain for concurrent sharing or do the external ownership
  handoff in the application. The demo assumes a storage-capable swapchain.

The compiler merges compatible consecutive readers per queue and emits
execution-only barriers for pure WAR hazards. An unchanged-layout hazard
covered by a semaphore needs no resource barrier unless queue-family ownership
must move. Each image is tracked as a whole. Supply Vulkan-valid access and
layout combinations supported by the queues and device. The compiler plans
pass-level synchronization with full-stage queue waits.

## Bind transient memory

Supply Vulkan memory requirement sizes and power-of-two alignments for
transients. Images start in `UNDEFINED`, and every transient starts with a
whole-resource write. The heap assumes one compatible device memory type
and excludes resources requiring dedicated allocations. Create aliasable
images with `VK_IMAGE_CREATE_ALIAS_BIT` and supply the physical device's
`bufferImageGranularity`.

The allocator uses first fit in lifetime order. Lifetimes are inclusive
indices into `plan.order`; their endpoints may share a wave. Minima are
64 KiB for tiled images and 256 B for buffers, increased when required by
the device. The allocator keeps live byte ranges disjoint and respects
buffer/image granularity between simultaneous allocations. Reuse inserts
dependencies on each previous queue's last use of the overlapping range
before any new activation, including its initial layout transition.

`zvc_verify_heap` checks the plan's lifetimes, placements, alignment and
live-range collisions. The plan's barriers and submissions carry the
execution requirements for realizing those placements. The high-water
mark `heap.bytes` and the non-aliased baseline include binding padding
under the same placement rules. The exact savings percentage is the
fraction `100 × saved_bytes / unaliased_bytes`. The CLI displays a rounded
percentage.

See the Khronos [synchronization examples](https://docs.vulkan.org/guide/latest/synchronization_examples.html)
and [queue submission reference](https://docs.vulkan.org/refpages/latest/refpages/source/vkQueueSubmit2.html).
