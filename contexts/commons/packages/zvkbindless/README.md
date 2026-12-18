# zvkbindless

A caller-owned C23 bindless descriptor table for Vulkan 1.2/1.3 descriptor
indexing, D3D12 Shader Model 6.6 descriptor heaps, and Metal argument buffers.
The application binds its backend tables and supplies a synchronous writer for
descriptor changes. Draws pass handles or material indices through constants or
GPU buffers.

## Storage and frame lifecycle

1. For each enabled kind, supply `count` slots, `count` descriptors, and
   `zvb_dirty_word_count(count)` words. Set `count = 0` to disable a kind.
   Each pool covers `[first_index, first_index + count)` within the 20-bit
   index space. Supply a caller-owned retirement ring and a nonzero frame lag
   to `zvb_init`. All backing arrays must be disjoint and outlive the table.
   Serialize table access and keep handles scoped to the table that issued them.
2. Frame zero opens on initialization. Use `zvb_begin_frame` for later frames.
   Pass the highest consecutively completed frame to `zvb_advance_frame` using
   fence completion across every queue that can read the table. Completion is
   inclusive. Once the current frame has completed, open a later one before
   allocating, updating, flushing, retiring, or recording uses.
3. Acquire slots with `zvb_acquire` and stage payload changes with `zvb_update`.
   The two payload words are application-defined IDs. Keep any resources or view
   records they refer to valid for the applicable CPU and GPU lifetime.
   `zvb_lookup` exposes the latest staged CPU payload. A writer receives minimal
   contiguous dirty runs in kind and index order, with the latest value per
   slot. It must consume each view synchronously and accept or reject the whole
   batch. After a rejection, retry the flush to publish that batch and the
   remaining runs. Earlier accepted batches stay published.
4. Flush before handing handles to the GPU. Call `zvb_mark_used` in the open
   frame for every slot reachable by that frame's GPU work, including material
   references and indirect indexing. Repeated use in a frame is safe. Updates
   to a used slot return `ZVB_BUSY` until its last recorded frame completes.
   During streaming, allocate a fresh slot if the old slot is still in use.
5. On successful `zvb_release` or `zvb_retire`, the old handle becomes stale
   immediately. The physical slot remains untouched until completion reaches
   the release frame plus the configured lag. Stop issuing new GPU work with
   the retired handle and retain the backend resource and descriptor for that
   fence interval. For a ring-full or frame-overflow error, the handle stays
   live. For teardown, wait for every submitted reader, including readers of
   still-live slots, and fence through any pending retirement tags before
   reinitializing. Discard outstanding handle copies before reinitializing.

The 32-bit layout places the index in bits 0–19, the generation in bits 20–28,
and the kind in bits 29–31. Kind tags 1–5 select sampled images, storage
images, storage buffers, samplers, and acceleration structures respectively.
Index zero is valid. Handle zero and generation zero are reserved. A slot
retired at generation 511 is permanently removed from that table's free
list so stale handles cannot alias new ones. Plan capacity for churn and
keep persistent resources at stable indices where practical.

A shader can extract the index with `handle & 0xfffffu`. The runtime validates
generations on the CPU. Only send handles validated and marked for the current
frame. `zvb_pack_material_ref` packs four published sampled-image indices and a
published sampler index. Pass zero for absent handles and test the resulting
`0xffffffffu` sentinel before descriptor access. The scalar `std430` struct has
five consecutive unsigned 32-bit fields, four-byte alignment, and 20-byte
array stride. Update future material snapshots when a referenced handle
retires. Preserve snapshots still in use by the GPU until their fences complete.

## Backend writers

- **Vulkan** — Map each kind and index range to a descriptor binding or typed
  subranges, with matching shader image dimensions for 2D, cube, and 3D
  sampled views. Enable supported per-descriptor-type update-after-bind,
  partially-bound, and nonuniform indexing features as needed. Give the set
  layout and pool their update-after-bind flags. For writes to unused entries
  while other users of the same binding are pending, enable
  `descriptorBindingUpdateUnusedWhilePending` and use
  `VK_DESCRIPTOR_BINDING_UPDATE_UNUSED_WHILE_PENDING_BIT`. Otherwise wait until
  pending users of the set finish before writing. Translate each contiguous run
  to `VkWriteDescriptorSet` entries with `dstArrayElement` relative to the binding.
  Split a run at a native binding boundary. Use the appropriate
  acceleration-structure write extension structure for TLAS entries.
  [Khronos descriptor indexing guide](https://docs.vulkan.org/guide/latest/extensions/VK_EXT_descriptor_indexing.html)
- **D3D12** — Assign disjoint index ranges to kinds sharing
  `ResourceDescriptorHeap` and use a separate `SamplerDescriptorHeap` for
  samplers. Enable the corresponding directly indexed root-signature flags.
  A writer can stage descriptors in contiguous CPU-only ranges and copy each
  run with `CopyDescriptorsSimple` into the shader-visible heap.
  [SM 6.6 dynamic resources](https://microsoft.github.io/DirectX-Specs/d3d/HLSL_SM_6_6_DynamicResources.html)
  [D3D12 resource binding specification](https://microsoft.github.io/DirectX-Specs/d3d/ResourceBinding.html)
- **Metal** — Map indices to argument-buffer member IDs or array elements and
  encode resources with the appropriate argument encoder. Match the layout to
  the device tier and the shader's resource types. The application handles
  backend synchronization and resource residency declarations for indirect
  access.
  [Apple argument-buffer guide](https://developer.apple.com/documentation/metal/improving-cpu-performance-by-using-argument-buffers)

## Build and run

From this package directory:

```sh
gcc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c tests/test_zvkbindless.c -o /tmp/test-zvkbindless
/tmp/test-zvkbindless
gcc -std=c23 -Wall -Wextra -Werror -Iinclude src/*.c app/main.c -o /tmp/bench-zvkbindless
/tmp/bench-zvkbindless
```

The benchmark streams 512 textures and 512 storage buffers over 100 frames
with three simulated frames in flight. Its simulated GPU checks submitted
descriptor snapshots before signaling fences and checks physical reuse
against independent retirement deadlines. The benchmark checks 7,360 descriptor
writes in 200 batches, 5,952 physical slot reuses, and the FNV-1a digest
`8254bbcd662412de` over the stream in canonical little-endian order.
