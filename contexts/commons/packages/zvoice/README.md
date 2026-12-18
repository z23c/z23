# zvoice

## Independent 20 ms packets

Use the zvc functions with 320 samples at 16 kHz or 960 at 48 kHz.
All buffers and state belong to the caller. Use distinct objects, serialize
operations per stream and supply capacities in elements of the destination.
Link the standard math library. The package has no external dependencies.

Zero-initialize a zvc_vad per talker. zvc_gate modifies PCM in place and
returns whether to transmit. It uses a 10 dB power margin over a tracked
floor and 4 through 136 sign changes per frame, a 2 ms attack and six
hangover frames. This heuristic can pass tonal noise in the speech band.
Reset playout at a new talk spurt after intentional suppression.

zvc_encode writes 164 or 484 bytes. Bytes 0 and 1 carry the signed initial
predictor (sample zero) in little-endian order. Byte 2 contains the exact
initial step index (0 through 88). The low nibble of byte 4 selects the
predictor in bit 0 (1 for adaptive second-order linear prediction) and
the rate in bit 1 (1 for 48 kHz). Bits 2 and 3 must be zero. The encoder
chooses the lower squared error. Sample one uses the high nibble of byte 4.
Both modes use IMA step adaptation and four-bit codes, low nibble first thereafter.
Byte 3 is CRC-8 (polynomial 0x07, seed 1 for 164 bytes or 2 for 484)
over all other bytes. This catches accidental errors but cannot authenticate
packets. Use authenticated transport. zvc_digest computes SHA3-256 over
the supplied bytes under HASH_PQ_ONLY.

Initialize a zvc_jitter with zvc_init. Push packets with wrapping 16-bit
sequence numbers and monotonic millisecond arrival times. Pull every 20 ms.
The 16-slot ring rejects duplicates and late arrivals. The target is two
frames plus four times smoothed transit variation rounded down to frames,
capped at six frames. Startup returns silence. Delay growth inserts pitch
extrapolation. Shrinkage skips one frame after 50 ticks of headroom.
Loss repeats the strongest positively correlated period in the 100 to
400 Hz range with exponential decay. Returning audio fades in over 2 ms.
Reinitialize on stream discontinuities.

zvc_spatial_mix adds mono to interleaved stereo with saturation. Clear the
bus once per tick. Gain is 1/(1+distance) with equal-power panning based
on the sine of listener-relative azimuth in radians, positive to the right.

## Legacy 8 kHz API

Caller-owned mono voice processing in ISO C23. Each frame holds 80 signed
16-bit samples (10 ms at 8 kHz). The only runtime requirements are the
standard C and math libraries. All pointers must refer to valid, distinct
objects. Zero-initialize state once per stream.

## Legacy frame processing

- G.711 µ-law converts one PCM sample to one byte and back. Both encoded
  zeros decode to silence. The encoder emits 0xff for zero.
- IMA ADPCM packs the earlier sample into the low nibble of each byte.
  Each 40-byte payload omits headers. Start encoder and decoder with matching
  predictor and index and keep their states across frames. Reorder encoded
  packets before decoding. After loss, restore matching state from the
  transport or reset both endpoints at a shared frame boundary.
- Configure VAD with a minimum RMS in PCM units, a maximum number of sign
  changes per 79 adjacent pairs (zero counts as nonnegative), and a hangover
  in frames. Both thresholds are inclusive. A qualifying frame restarts the
  hangover. The integer energy comparison avoids square-root rounding.

## Playout

Push decoded PCM with a 16-bit sequence number. The first push sets the
starting sequence. The ring admits the next 16 positions across rollover
and rejects duplicates, past frames and packets beyond that window.
Reset the buffer on stream discontinuities. Serialize push and pop calls.

Pop once per frame period. WAIT writes silence before startup and during
a one-tick delay increase. AUDIO returns the next frame. PLC advances past
a missing frame, fading the previous frame to zero and using silence for
further losses. The target starts at two frames, grows by one per loss up
to five, and shrinks by discarding one queued frame after 64 consecutive
successful reads when possible, down to one. This PCM ring suits µ-law
and independently decodable frames.

Mix each speaker into a zeroed interleaved left/right bus. Coordinates
are listener-relative with positive x to the right. Gain is reciprocal
distance beyond one unit and unity inside. Pan uses x divided by the
same clamped distance to reduce the opposite channel. Each addition
saturates. Nonfinite positions contribute silence.

## Build from this directory

```sh
cc -std=c23 -Iinclude src/*.c tests/test_zvoice.c -lm -o test_zvoice
./test_zvoice
cc -std=c23 -Iinclude src/*.c app/main.c -lm -o demo
./demo
```

Licensed under Apache-2.0.
