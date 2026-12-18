# zflac

Lossless FLAC stream validator and bounded frame decoder.

A stream begins with the four-byte marker `fLaC` and a STREAMINFO block.
The decoder reads the sample rate, channel count (1..8), bits per sample
(4..24), and total sample count. Each frame is checked for sync `0x3FFE`,
a UTF-8 frame or sample number, a CRC-8 header, and a CRC-16 trailer.

Subframes cover constant, verbatim, fixed prediction of orders 0..4, and
linear prediction of orders 1..32. Residuals use Rice or Rice2 coding.
Stereo frames restore left-side, right-side, and mid-side pairs.

`zflac_decode` writes interleaved signed samples into a caller-owned buffer
and does not request heap storage. A short input, a bad sync, a bad checksum,
or a field outside the ranges above returns a status from `zflac_status_name`.
