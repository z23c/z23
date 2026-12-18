# zd3d12

Apache-2.0 C23 Direct3D 12 planning and Windows runtime binding. The planner
uses caller-owned storage and the pinned zcontract capsule. The native loader
uses the operating system D3D12 and DXGI libraries. Public headers require
only C23 and zcontract.

The default demo plans Shadow, GBuffer, Hi-Z, Lighting, and Present from a
fixed adapter fixture. It reports the binding tier, root DWORD cost, barrier
coalescing, PSO lookup rate, and canonical frame digest. On Windows, run the
demo with `--probe` to load the system libraries, enumerate DXGI 1.6 adapters,
query D3D12 capabilities and reopen the winning adapter by LUID. A software
adapter is considered when no hardware adapter supports the SM 6.0 baseline.

- `zd12_plan_swapchain` produces a flip-model descriptor and present settings.
  Use the HDR10 color space with RGB10A2 or linear scRGB with RGBA16F. The
  window integration must confirm output support and set the chosen color
  space. Tearing settings assume windowed or borderless presentation.
- `zd12_root_sig_build` validates the DWORD budget and register ranges for
  Root Signature 1.1. Bindless flags require SM 6.6 and binding tier 3.
  Pass the validated parameter array in a versioned root descriptor to the
  runtime serializer. Keep that array and its descriptor ranges alive
  through serialization.
- Descriptor handles belong to the heap that issued them. Static slots
  remain allocated until released. The caller must retire all GPU use
  before releasing a static slot or sealing a frame for its final submission.
  Sealed transient slots are recycled only after the frame fence completes.
- Indirect streams are tightly packed little-endian words. Supply disjoint
  input and output storage, align the destination to 4 bytes, and use the
  matching stride for the signature.
  Indexed draw base vertex retains its signed 32-bit bit pattern.
- Barrier uses follow pass order, with one use per resource subresource per
  pass. State, scratch, use, and output arrays must be disjoint. Texture
  slots are flattened D3D12 subresources, buffer slots cover a whole buffer,
  and a global slot tracks one caller-defined dependency domain. The first
  write to an uninitialized slot must fully initialize it. A no-access
  present transition ends use of that subresource in the execution batch.
  Synchronize successive executions before importing state where needed.
  Use `zd12_barrier_lower` to get native descriptors, splitting texture ranges
  at mip-array boundaries when needed.
- PSO state arrays hold canonical 32-bit fields in caller-defined order.
  Initialize unused words to zero, preserve float bits, and include all
  application state that distinguishes pipelines. Cache probing compares
  complete keys after hashing, including each stage's digest and byte
  length. The binary record stores the key and an application-issued
  pipeline library token. The caller owns the driver library and its data.
- Device removal invalidates descriptor handles and fences while resize
  waits for submitted backbuffers. The host owns release and recreation of
  native resources, queue submission, window presentation, and native PSO
  library lifetime.

ABI references for the supported subset include [DXGI swapchain descriptors](
https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_2/ns-dxgi1_2-dxgi_swap_chain_desc1),
[DXGI adapter selection](
https://learn.microsoft.com/en-us/windows/win32/api/dxgi1_6/nf-dxgi1_6-idxgifactory6-enumadapterbygpupreference),
[D3D12 feature queries](
https://learn.microsoft.com/en-us/windows/win32/api/d3d12/ne-d3d12-d3d12_feature),
[indirect drawing](https://learn.microsoft.com/en-us/windows/win32/direct3d12/indirect-drawing),
and [Enhanced Barriers](https://microsoft.github.io/DirectX-Specs/d3d/D3D12EnhancedBarriers.html).

Verify the capsule from the repository root with `z23-capsule check zd3d12 --root=.`.
