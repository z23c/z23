# zogg

Caller-owned RFC 3533 page framing, unreflected CRC-32, segment lacing,
and a multi-serial demuxer.

CRC-32 uses polynomial `0x04C11DB7`, initial value 0, and no final xor.
Bytes 22..25 of a page are read as zero while the sum is computed.
The nine-digit check value is `0x89A1897F`.

Capture bytes are `4f 67 67 53`. The version byte is 0. Header flags are
continued `0x01`, beginning `0x02`, and ending `0x04`. Granule position,
bitstream serial, and page sequence are little-endian.

The caller supplies every buffer. A short window returns a need-more
status while bytes are still expected. A finished short window, a bad
capture, a bad version, a bad checksum, a lacing table that runs off the
window, a sequence gap, a repeated beginning flag after a later page, an
ending flag that is followed by another page, an overlapping source and
destination, and a packet that does not fit the assembly buffer are
rejected.

A lace value of 255 continues the current packet. A smaller value ends
it. Zero ends an empty packet or a packet whose size is a multiple of 255.
One packet may occupy several pages. Several serial numbers may alternate
in one byte stream. `zogg_demux_closed` reports that every open serial
has seen its ending page.
