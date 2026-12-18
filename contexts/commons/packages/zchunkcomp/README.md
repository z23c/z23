# zchunkcomp

Pack a sorted package once, compress the archive, then slice the frame
into uniform payloads. The library uses caller storage and a fixed 16 KiB
match table on the encoder stack. It performs no heap allocation.

## Wire format

All integers spanning multiple bytes are little-endian.

* An archive starts with `ZPA1` and a one-byte file count (1 through 32).
  Each entry contains a NUL-terminated ASCII path, a 32-bit byte count and
  exactly that many bytes. Paths must increase in byte order. Use 1 to 255
  characters from letters, digits, underscore, hyphen, dot and slash. Empty
  components, single-dot components and double dots anywhere are invalid.
  Unpacked views point into the original archive. Keep it alive and unchanged.
* A frame starts with `ZC1`, one flag byte, the 32-bit original size and a
  64-bit FNV-1a checksum of the stored body. The checksum detects accidental
  corruption. Use an authenticated outer layer for untrusted transport.
  Flag 1 stores raw bytes whenever encoding would fail to shrink the body.
  Flag 0 stores groups of up to eight LZSS tokens. Read control bits low
  first, with zero for a literal byte and one for a 16-bit pair. Add one to
  the low 12 bits for the distance and three to the high four for the length.
  Copies can overlap. Unused control bits must be zero.
* Buckets occupy consecutive 4096 or 65536 byte spans. Only the final span
  can have zero padding. Retain `used_bytes` for decompression, then unpack
  the restored archive. Efficiency is exactly `used_bytes / padded_bytes`
  for nonempty streams. An empty slice has zero buckets.

Pass non-null pointers and disjoint output buffers with their actual
capacities. A false result clears supplied output buffers and counts.
Reserve the input length plus `ZCCMP_HEADER` bytes for compression, checking
the addition for overflow. The frame accepts at most UINT32_MAX input bytes.

## Reproduce the example

From the package directory, run the following commands.

```sh
cc -std=c23 -Wall -Wextra -Werror -Iinclude src/zchunkcomp.c app/main.c -o demo
./demo
cc -std=c23 -Wall -Wextra -Werror -Iinclude src/zchunkcomp.c tests/test_zchunkcomp.c -o check
./check
```

The deterministic seven-file fixture includes a generated C23 lookup table.
Its 98,729-byte archive fits in 18 small buckets after compression, using
70,452 of 73,728 bytes (4.44% padding). The example prints the FNV-1a-64
digest of the padded payloads and also verifies raw storage of pseudorandom
bytes. Padding depends on the input size and the selected bucket width.

Apache-2.0. See LICENSE.
