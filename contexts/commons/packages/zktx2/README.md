# zktx2

Little-endian texture container reader.

The reader checks the 12-byte identifier and the 80-byte header, then the
level index for bounds, overflow, and overlap. It reads the basic data-format
block: color model, transfer function, channel count, and bits per channel.
It records the supercompression scheme and any global scheme bytes. Each mip
level is returned as a pointer and length into the caller buffer. No heap
allocation is used.
