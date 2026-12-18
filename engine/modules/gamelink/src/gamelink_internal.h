/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Internal shape shared by the three gamelink translation units: the parsed
 * header, the codec, and the constant-time helpers. Not installed and not
 * part of the module's contract — engine/modules/gamelink/include/gamelink/
 * gamelink.h is. */

#ifndef ZCL_GAMELINK_INTERNAL_H
#define ZCL_GAMELINK_INTERNAL_H

#include "gamelink/gamelink.h"
#include "sha3/shake_wrap.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The header as fields. Every one of them is big-endian on the wire and is
 * covered by the AEAD as additional data. */
struct gamelink_header {
    uint64_t session_id;
    uint64_t seq;
    uint64_t ack;      /* highest sequence the sender has accepted */
    uint32_t ack_bits; /* the 32 sequences below `ack`, bit 0 = ack-1 */
    uint8_t flags;
};

/* Byte-equality that does not branch on the bytes. Used on the magic and
 * version so a probe cannot time its way to "which field was wrong". */
bool gamelink_ct_equal(const uint8_t *a, const uint8_t *b, size_t len);

/* Serialize the header into exactly GAMELINK_HEADER_BYTES bytes. */
void gamelink_wire_put_header(uint8_t out[GAMELINK_HEADER_BYTES],
                              const struct gamelink_header *header);

/* Parse a header from the front of a datagram. Every bound is checked before
 * any field is read; returns false on a short buffer, wrong magic, wrong
 * version, or a non-zero reserved byte. The caller counts the refusal — this
 * function never logs, because an open UDP port receives whatever the
 * internet feels like sending and a log line per packet is a denial of
 * service somebody else controls. */
bool gamelink_wire_parse_header(const uint8_t *in, size_t len,
                                struct gamelink_header *out);

/* Seal `payload` under `key` with the header as additional data and the
 * header's sequence number as the AEAD nonce. Writes header + ciphertext +
 * tag to `out` and the total length to `*out_len`. `out` must hold at least
 * GAMELINK_MAX_DATAGRAM bytes. */
bool gamelink_wire_seal(const uint8_t key[32],
                        const struct gamelink_header *header,
                        const uint8_t *payload, size_t len, uint8_t *out,
                        size_t *out_len);

/* Open one datagram: parse the header, verify the tag over it, and write the
 * plaintext to `payload_out` (which must hold GAMELINK_MAX_PAYLOAD bytes).
 * `*status` says which counter the caller should raise on a refusal. */
enum gamelink_open_result {
    GAMELINK_WIRE_OK = 0,
    GAMELINK_WIRE_MALFORMED,
    GAMELINK_WIRE_AUTH
};
enum gamelink_open_result gamelink_wire_open(const uint8_t key[32],
                                             const uint8_t *in, size_t in_len,
                                             struct gamelink_header *header,
                                             uint8_t *payload_out,
                                             size_t *payload_len);

#define GAMELINK_V2_HEADER_BYTES 32u
#define GAMELINK_V2_ACK_RANGE_BYTES 16u
#define GAMELINK_V2_MIN_UDP_CEILING \
    (GAMELINK_V2_HEADER_BYTES + SHAKE_WRAP_TAG_SIZE + 8u + \
     GAMELINK_V2_ACK_RANGE_BYTES * GAMELINK_V2_MAX_ACK_RANGES)

struct gamelink_v2_header {
    uint64_t session_id;
    uint64_t seq;
    uint64_t key_epoch;
    uint8_t flags;
    uint8_t ack_count;
    struct gamelink_ack_range ack_ranges[GAMELINK_V2_MAX_ACK_RANGES];
};

size_t gamelink_wire_v2_overhead(uint8_t ack_count);
/* Parse writes the header only on success and returns the header size, or 0. */
size_t gamelink_wire_v2_parse_header(const uint8_t *in, size_t len,
                                     struct gamelink_v2_header *out);
bool gamelink_wire_v2_seal(const uint8_t key[32], bool from_initiator,
                           const struct gamelink_v2_header *header,
                           const uint8_t *payload, size_t len, uint8_t *out,
                           size_t out_cap, size_t *out_len);
/* Takes the validated header size from gamelink_wire_v2_parse_header.
 * On refusal, both payload_out and payload_len are untouched. */
enum gamelink_open_result gamelink_wire_v2_open(
    const uint8_t key[32], bool from_initiator, const uint8_t *in, size_t in_len,
    size_t header_len, uint8_t *payload_out, size_t payload_cap,
    size_t *payload_len);

/* Authenticate a reconstructed v2 source, validate its plaintext, then
 * commit replay state alone. The validator must not reenter the session. */
bool gamelink_accept_reconstructed(struct gamelink *link,
    const uint8_t *wire, size_t len, uint8_t payload[GAMELINK_MAX_PAYLOAD],
    size_t *payload_len, bool (*validate)(const void *, const uint8_t *, size_t),
    const void *context);

struct gamelink_prepared {
    struct gamelink_v2_header header;
    uint8_t data[GAMELINK_DPLPMTUD_MAX];
    size_t len;
};

/* V2 only. Preparation reserves byte credit and spends the nonce. Flush
 * commits the kernel's successful prefix and refunds unsent byte credit.
 * A NULL transport cancels the prepared batch. */
bool gamelink_prepare_v2(struct gamelink *link, const uint8_t *payload,
    size_t len, int64_t now, struct gamelink_prepared *packet);
struct gamelink_batch_result gamelink_flush_v2(struct gamelink *link,
    const struct gamelink_ops *net, const struct gamelink_prepared *packets,
    size_t count,
    void (*before_commit)(void *ctx, size_t index), void *ctx);

/* Monotonic nanoseconds from the session's injected clock. */
enum gamelink_status gamelink_send_probe(struct gamelink *link, size_t size, uint64_t *out_seq);
void gamelink_discovery_ack(struct gamelink *link, const struct gamelink_v2_header *packet);
void gamelink_discovery_fallback(struct gamelink *link, size_t rejected);
void gamelink_discovery_sent(struct gamelink *link, uint64_t seq, size_t len);
int64_t gamelink_now_ns(const struct gamelink *link);

#endif /* ZCL_GAMELINK_INTERNAL_H */
