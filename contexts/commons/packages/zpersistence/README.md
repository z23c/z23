# zpersistence

An ISO C23 save slot with two banks, ordered schema upgrades and a typed
snapshot codec. Apache-2.0. All storage is caller-owned or bounded automatic
storage. Compile the source with the include directory on the search path.

```sh
cc -std=c23 -Iinclude src/zpersistence.c app/main.c -o demo
cc -std=c23 -Iinclude src/zpersistence.c tests/test_zpersistence.c -o tests-run
./demo && ./tests-run
```

Start with zeroed records, slots and migrators. Use zpers_put to insert or
replace one of 16 unsigned 32-bit keys. Match the type to the union member.
A pointer from zpers_get is valid until the next mutation. Encode and decode
use disjoint buffers. One count byte precedes strictly increasing fields,
each with a four-byte key, one-byte type and one-byte length followed by the
value. Integers and binary64 occupy eight bytes. BYTES holds 0 through 64
bytes inline. Numbers are little-endian on the wire. Hosts must use binary64
with the same byte order as uint64_t.

Register up to 16 nonoverlapping steps in ascending version order. Versions
start at one. Call zpers_migrate on a loaded record, then commit at the new
version. Gaps, overshoots and callback failures discard the working copy.
Callbacks must be deterministic and confine changes to the supplied record.

## Recovery contract

Each bank contains ZPS1, schema (4 bytes), generation (8), payload length
(4), FNV-1a-64 (8), CRC-32/ISO-HDLC (4) and the encoded record. Both checks
cover the first 20 bytes and the exact payload. Unused tail bytes are ignored.
Load validates both banks and picks the highest valid generation, preferring
A on ties. Failure leaves the output untouched. Commit rejects generation
wrap and schema downgrade. When neither bank validates, a commit starts a
new slot at generation one.

Serialize access. A null writer updates memory only. For persistent storage,
initialize the slot from the backing image and provide a synchronous writer
that durably writes each requested range before returning success. In order,
commit clears the inactive bank's first byte, writes the body and publishes
the first byte. The device must support atomic single-byte marker updates,
ordered durability and independent banks. Reload the image after any I/O
error, including ambiguous acknowledgment of the final marker. Under these
conditions an interrupted commit always leaves the previous bank available.
The checks detect accidental damage subject to checksum collisions. They
provide no authentication or recovery if both copies are lost.
