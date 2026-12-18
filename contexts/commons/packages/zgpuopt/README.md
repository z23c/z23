# zgpuopt

Volume III.1 provides an Apache-2.0, ISO C23 GPU planner and closed-loop frame
governor. It uses caller-owned storage and the Commons `zcontract` package.

Populate `zgo_device_caps` from the graphics API or software rasterizer that
owns the device. Report the intersection of host-visible and device-local heap
capacity separately from total host-visible capacity. The caller supplies the
device class and the supported dispatch subgroup size. PCI identifiers and API
versions are descriptive. Decisions use the reported class, limits and features.

`zgo_plan_hardware` uses one subgroup per 2D compute workgroup. Task workgroups
prefer 32 through 64 lanes, capped by the device's workgroup limit. The plan
selects a memory path, render-pass preferences and optional feature tiers. It
reserves approximately a quarter of discrete memory or half of shared or host
memory for other uses. Geometry and textures get a quarter and half of the
resulting budget, respectively. A staging ring uses up to 32 MiB, or 64 MiB
with a transfer queue, bounded by one eighth of both the budget and host-visible
capacity. Treat these values as starting budgets and feed live usage into the
governor. For device selection, higher scores win. Discrete devices lead
integrated and tile-based devices, which lead software. Inside each class
scores sort by whole GiB, then favor resizable BAR, then compare remaining
bytes. The caller can resolve ties using its own device enumeration.

Initialize one `zgo_governor` per rendering stream. Pass measured CPU and GPU
microseconds and current VRAM usage to `zgo_governor_step` once per frame. Times
range from zero through 4,294,967,295 µs and are rounded to integer nanoseconds.
The target must round to a positive value. The positive minimum render scale
is rounded up to a multiple of 1/1024. A GPU overrun cuts render scale and
lighting quality immediately. A dominant CPU overrun increases LOD bias to
reduce scene work. Timing recovery waits for 12 consecutive frames with raw
and EWMA times at or below 85 percent of target. VRAM usage above 90 percent
raises texture mip bias immediately, with one level restored per 12 frames at
or below 85 percent. The reported VRAM bottleneck takes priority while timing
control continues independently.

Pass disjoint objects to the API. Errors leave outputs byte-identical. Digest
functions serialize versioned field sequences as little-endian 64-bit words
and use FNV-1a-64. Governor timing uses integer nanoseconds and quality uses
units of 1/1024. Structure padding and native byte order do not enter the digest.

The showcase prints the five capability profiles and the golden digest. The
capsule checks the qualification program under the sanitizer and optimized
compiler profiles and compares their output.

```sh
./build/bin/z23-capsule check zgpuopt --root=.
```
