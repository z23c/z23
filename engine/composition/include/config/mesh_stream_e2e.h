/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Define the protected endpoint stream wire limits and session API. */
#ifndef ZCL_CONFIG_MESH_STREAM_E2E_H
#define ZCL_CONFIG_MESH_STREAM_E2E_H

#include "sha3/shake_wrap.h"

#define MESH_STREAM_E2E_HELLO_SIZE 68u
#define MESH_STREAM_E2E_HEADER_SIZE 12u
#define MESH_STREAM_E2E_CHUNK SHAKE_WRAP_MAX_PLAINTEXT
#define MESH_STREAM_E2E_WIRE_MAX \
    (MESH_STREAM_E2E_HEADER_SIZE + MESH_STREAM_E2E_CHUNK + SHAKE_WRAP_TAG_SIZE)
#define MESH_STREAM_E2E_RATCHET_RECORDS UINT64_C(64)

enum mesh_stream_e2e_phase {
    MESH_STREAM_E2E_FRESH = 0,
    MESH_STREAM_E2E_HELLO,
    MESH_STREAM_E2E_TRAFFIC,
    MESH_STREAM_E2E_CLOSED,
    MESH_STREAM_E2E_FAILED,
};

enum mesh_stream_e2e_event_kind {
    MESH_STREAM_E2E_MORE = 0,
    MESH_STREAM_E2E_REPLY,
    MESH_STREAM_E2E_READY,
    MESH_STREAM_E2E_DATA,
    MESH_STREAM_E2E_FIN,
};

struct mesh_stream_e2e_event {
    enum mesh_stream_e2e_event_kind kind;
    size_t consumed;
    size_t length;
    uint8_t bytes[MESH_STREAM_E2E_CHUNK];
};

struct mesh_stream_e2e_direction {
    struct shake_wrap_state wrap;
    uint8_t chain[32];
    uint64_t sequence;
    bool finished;
};

struct mesh_stream_e2e {
    enum mesh_stream_e2e_phase phase;
    bool initiator;
    bool peer_confirmed;
    uint8_t endpoints[64];
    uint8_t service[4];
    uint8_t client_nonce[32];
    uint8_t server_nonce[32];
    uint8_t psk[32];
    uint8_t transcript[32];
    struct mesh_stream_e2e_direction tx;
    struct mesh_stream_e2e_direction rx;
    size_t incoming_used;
    uint8_t incoming[MESH_STREAM_E2E_WIRE_MAX];
};

/* Ordered, transport-independent endpoint envelope for a protected service.
 * The carrier owns service selection, grant checks, deadlines and queueing.
 * It must take the PSK from an authority that binds this service to these two
 * endpoints and keeps the secret from every relay. This symmetric protocol
 * protects record contents and detects alteration, replay, reordering and
 * truncation even across a tampering relay. Traffic sizes, timing and carrier
 * routing/control stay visible. Compromise of the pairing secret exposes
 * captured sessions and permits impersonation. Random nonces and the ratchet
 * provide neither asymmetric forward secrecy nor post-compromise recovery.
 *
 * Initialize storage to zero and give it one owner. Arguments and output
 * spans must be disjoint from each other and from the session. Start emits
 * CLIENT_HELLO to hello_out for the initiator. Pass NULL for the responder.
 * The initiator verifies SERVER_HELLO before sending application data. The
 * responder must wait for a valid first client record before acting on any
 * application intent or sealing a reply, since CLIENT_HELLO is replayable.
 * A protected session accepts only this protocol. Never retry plaintext
 * after any protected handshake or record failure.
 *
 * Feed consumes at most one hello or record, reports how many input bytes
 * were consumed, and emits authenticated plaintext only on DATA. Queue a
 * REPLY before other outgoing bytes. Seal consumes one chunk, or emits FIN
 * for a zero-length input. Retain sealed bytes across partial carrier writes
 * and send in FIFO order. Call carrier_eof on transport EOF and treat only
 * authenticated FIN as orderly read-side completion. A failed carrier write
 * aborts the session. Destroy clears all state. Callers must clear any
 * plaintext copies they own, including the event buffer. */
bool mesh_stream_e2e_start(struct mesh_stream_e2e *session, bool initiator,
    const uint8_t local_pub[32], const uint8_t peer_pub[32], uint32_t service,
    const uint8_t psk[32], uint8_t hello_out[MESH_STREAM_E2E_HELLO_SIZE]);
bool mesh_stream_e2e_feed(struct mesh_stream_e2e *session,
    const uint8_t *wire, size_t length, struct mesh_stream_e2e_event *event);
bool mesh_stream_e2e_seal(struct mesh_stream_e2e *session,
    const uint8_t *plain, size_t length, uint8_t *wire, size_t capacity,
    size_t *written);
bool mesh_stream_e2e_carrier_eof(struct mesh_stream_e2e *session);
void mesh_stream_e2e_abort(struct mesh_stream_e2e *session);
void mesh_stream_e2e_destroy(struct mesh_stream_e2e *session);

#endif
