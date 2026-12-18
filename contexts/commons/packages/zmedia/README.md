# zmedia

Four standalone Creator SDK surfaces in one Apache-2.0 C23 library.
Compile the implementation into the application. All buffers and state belong
to the caller. Use separate, non-overlapping input and output buffers and
initialize receiver and cache structs to zero.

```sh
cc -std=c23 -O2 -Iinclude src/zmedia.c app/main.c -o demo
./demo
cc -std=c23 -O2 -Iinclude src/zmedia.c tests/test_zmedia.c -o test_zmedia
./test_zmedia
```

The demo sends one short frame through an in-memory link. Tests measure CPU
time for 1280×720 frame encoding with 360 of 3600 tiles changed and for
verification of six-level inclusion proofs.

## zmedia · #25

Pass packed RGBA8 frames of identical dimensions (1–65535 on each axis,
with the byte count representable by size_t). Start with a null previous
frame. Apply each subsequent delta to the exact previous image. After loss,
request a full frame. Reserve 8 + 6 × tile count + 4 × pixel count bytes,
checking the arithmetic before allocation. A zero encoded size indicates
failure. Decode validates the complete stream before writing.

All wire integers are little endian. The delta begins with 16-bit width and
height and a 32-bit changed-tile count. Each row-major record has 16-bit x,
y and compressed length. Zero length selects raw pixels clipped at the image
edge. Otherwise the payload repeats a one-byte run count and four color bytes.

Call zmedia_packets with an MTU of 33–65535 bytes, then zmedia_packet for
each zero-based index. Zero indicates failure. The private RTP-like ZMP1
header carries total bytes, index, stride, PTS, DTS and offset. One receiver
tracks up to 8192 fragments per frame in any order. Keep its output buffer
stable until COMPLETE. A frame with both timestamps strictly higher replaces
an incomplete one. Duplicates, regressions and wrap are rejected. Reset state
for a new stream. Transport integrity and retransmission belong to the caller.

Populate zmedia_caps from the host backend. Query one H.264, HEVC, AV1, VP9
or Opus bit per call. Use zero dimensions for Opus. This describes hardware
support without accessing device APIs.

## zidentity · #27

Use a nonzero profile ID, a 1–47 byte NUL-terminated public name and a
nonzero application scope. Supply a private 16-byte key and consistent
unsigned time units. Grants apply from issue time up to but excluding expiry.
Every requested bit must be present, including ADMIN when requested.
The tag covers subject, scope, times, permissions, FNV-1a-64 name fingerprint
and the full zero-padded name using SipHash-2-4. Tag comparison uses fixed
integer operations. The display helper takes only public profile data.
The demo key is a fixture. Anyone holding the shared key can issue grants.
Applications manage key distribution, replay policy and revocation.

## zcompute · #28

Supply up to 16 nodes with relative resource and cost scores. Untrusted nodes,
nodes at 90% load or above and nodes without CPU or GPU capacity are skipped.
Weight starts at twice CPU plus four times GPU plus VRAM and bandwidth.
Multiply by remaining load percentage, double for local data, divide by
one plus cost and clamp to at least one. Largest remainders receive leftover
items with ties in input order. The returned count covers nonempty half-open
ranges in node order. Zero indicates no work, invalid input or no eligible node.

## zdelivery · #29

Build a tree for 1–16384 bytes and distribute nodes[1] through a trusted
channel. Leaves hash byte 0 followed by up to 256 data bytes. Unused leaves
hash byte 2 alone. Parents hash byte 1 and both child hashes in order. The
root hashes byte 3, the four-byte little-endian size and the top hash.
The SHA-256 compression routine comes from the Apache-2.0 Commons zsha256
package. Proof siblings run from leaf to root.

Start a resume record with the expected root and size. Each verified chunk
clears its zero-based bit in missing. Persist accepted bytes separately.
The optional eight-entry LRU cache is keyed by root and index. Eviction leaves
the resume bitmap intact. A cache lookup returns bytes copied or zero.
