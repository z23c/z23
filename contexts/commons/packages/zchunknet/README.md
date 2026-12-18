# zchunknet

Caller-owned ISO C23 routing policy, frame codec and transfer estimates.
The package allocates no heap memory and performs no network I/O.

## Routing

Zero-initialize a zcn_request for private chunks. Only locally trusted LAN
devices with Noise XXhfs qualify for direct connections. Other peers need
an onion endpoint. Explicit ZCN_MODE_PUBLIC_GAMING permits direct Noise
for public content on any peer. Both modes prefer eligible direct links,
then onion links. Ties within each class favor lower RTT, higher bandwidth,
then lower peer ID. A zero RTT can represent a sub-millisecond LAN.

The caller must establish trust locally, authenticate the selected peer
and use the specified encrypted transport. Abort on connection failure
or rerun selection with the failed peer excluded. Never downgrade to TCP
plaintext. This library neither negotiates Noise nor builds Tor circuits.

## Version 1 wire format

Supply separate, valid input and output objects and the exact buffer size
from zcn_frame_size. Zero size indicates invalid input. On failure, supplied
outputs are cleared, including all len bytes of an encode buffer. Decoding
borrows the input until the caller finishes using the payload.

| Offset | Contents |
| --- | --- |
| 0 | Four ASCII bytes ZCHN |
| 4 | Version 1 |
| 5 | Opcode (1 HAVE, 2 GET_CHUNK, 3 CHUNK_DATA, 4 PARITY_DATA, 5 USK_HEAD) |
| 6–7 | Zero |
| 8–11 | Unsigned little-endian payload length |
| 12–43 | Opaque locator hash |
| 44–127 | Zero |
| 128 onward | Payload followed by zeros to the cell boundary |

Control opcodes 1, 2 and 5 carry 0–384 bytes in 512 bytes. Data opcodes
3 and 4 carry 1–4096 bytes in 4224 bytes or 4097–65536 bytes in 65664
bytes. Apply padding before authenticated encryption. Cell class, timing
and count can still reveal traffic patterns.

## Estimates

Pass the padded byte count and a selected route. The example model assumes
one RTT and 3% overhead for either Noise path, three RTTs and 20% for Tor.
These are illustrative parameters. Total milliseconds add first-byte delay
to transmission time rounded up at the advertised decimal kbps. A zero
bandwidth yields no estimate. Padding is separate from transport overhead.

## Local check

From this directory, compile the test or replace its path with app/main.c
for a three-route comparison.

```sh
cc -std=c23 -Wall -Wextra -Werror -Iinclude src/zchunknet.c tests/test_zchunknet.c -o test_zchunknet
./test_zchunknet
```
