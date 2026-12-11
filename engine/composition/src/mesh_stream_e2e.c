/* purpose: Protect a paired mesh endpoint byte stream with a hash-only envelope. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */

#include "config/mesh_stream_e2e.h"

#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "crypto/hkdf_sha3.h"
#include "crypto/hmac_sha3.h"
#include "platform/rng.h"
#include "util/log_macros.h"

#include <string.h>

enum {
    E2E_VERSION = 1,
    SHAKE256_WRAP_V1 = 1,
    CLIENT_HELLO = 1,
    SERVER_HELLO = 2,
    RECORD_DATA = 3,
    RECORD_FIN = 4,
    CLIENT_TO_SERVER = 1,
    SERVER_TO_CLIENT = 2,
};

static const uint8_t domain[] = "Z23/mesh-stream-e2e/v1";

void mesh_stream_e2e_destroy(struct mesh_stream_e2e *session)
{
    shake_wrap_destroy(&session->tx.wrap);
    shake_wrap_destroy(&session->rx.wrap);
    memory_cleanse(session, sizeof(*session));
}

void mesh_stream_e2e_abort(struct mesh_stream_e2e *session)
{
    mesh_stream_e2e_destroy(session);
    session->phase = MESH_STREAM_E2E_FAILED;
}

static bool refuse(struct mesh_stream_e2e *session, const char *why)
{
    mesh_stream_e2e_abort(session);
    LOG_FAIL("mesh_stream_e2e", "%s", why);
}

static bool equal_tag(const uint8_t *a, const uint8_t *b)
{
    unsigned difference = 0;
    for (size_t i = 0; i < HMAC_SHA3_256_OUTPUT_SIZE; i++)
        difference |= a[i] ^ b[i];
    return difference == 0;
}

static bool fill_nonce(uint8_t nonce[32])
{
#ifdef ZCL_TESTING
    return rng_fill(nonce, 32);
#else
    return rng_host_fill(nonce, 32);
#endif
}

/* Distinct purposes bind the version, suite, identities, and service in both
 * hello MACs and the traffic KDF. The first hello uses an absent (zero)
 * server nonce. The server hello and traffic bind both fresh nonces. */
static void handshake_context(const struct mesh_stream_e2e *session,
                              uint8_t purpose, uint8_t out[32])
{
    const uint8_t profile[] = { E2E_VERSION, SHAKE256_WRAP_V1, purpose };
    struct sha3_256_ctx hash;
    sha3_256_init(&hash);
    sha3_256_write(&hash, domain, sizeof(domain) - 1u);
    sha3_256_write(&hash, profile, sizeof(profile));
    sha3_256_write(&hash, session->endpoints, sizeof(session->endpoints));
    sha3_256_write(&hash, session->service, sizeof(session->service));
    sha3_256_write(&hash, session->client_nonce, sizeof(session->client_nonce));
    sha3_256_write(&hash, session->server_nonce, sizeof(session->server_nonce));
    sha3_256_finalize(&hash, out);
    memory_cleanse(&hash, sizeof(hash));
}

static void hello_mac(const struct mesh_stream_e2e *session, uint8_t type,
                      uint8_t mac[32])
{
    uint8_t context[32];
    handshake_context(session, type, context);
    struct hmac_sha3_256_ctx hmac;
    hmac_sha3_256_init(&hmac, session->psk, sizeof(session->psk));
    hmac_sha3_256_write(&hmac, context, sizeof(context));
    hmac_sha3_256_finalize(&hmac, mac);
    memory_cleanse(&hmac, sizeof(hmac));
    memory_cleanse(context, sizeof(context));
}

static void write_hello(const struct mesh_stream_e2e *session, uint8_t type,
                        const uint8_t nonce[32], uint8_t *wire)
{
    wire[0] = E2E_VERSION;
    wire[1] = SHAKE256_WRAP_V1;
    wire[2] = type;
    wire[3] = 0;
    memcpy(wire + 4, nonce, 32);
    hello_mac(session, type, wire + 36);
}

bool mesh_stream_e2e_start(struct mesh_stream_e2e *session, bool initiator,
    const uint8_t local_pub[32], const uint8_t peer_pub[32], uint32_t service,
    const uint8_t psk[32], uint8_t hello_out[MESH_STREAM_E2E_HELLO_SIZE])
{
    if (session->phase != MESH_STREAM_E2E_FRESH || !local_pub || !peer_pub ||
        !psk || equal_tag(psk, (const uint8_t[32]){0}) ||
        !memcmp(local_pub, peer_pub, 32) || (initiator && !hello_out))
        return refuse(session, "invalid protected stream setup");

    session->initiator = initiator;
    memcpy(session->endpoints, initiator ? local_pub : peer_pub, 32);
    memcpy(session->endpoints + 32, initiator ? peer_pub : local_pub, 32);
    zcl_write_u32_be(session->service, service);
    memcpy(session->psk, psk, sizeof(session->psk));
    session->phase = MESH_STREAM_E2E_HELLO;
    if (initiator) {
        if (!fill_nonce(session->client_nonce))
            return refuse(session, "client nonce unavailable");
        write_hello(session, CLIENT_HELLO, session->client_nonce, hello_out);
    }
    return true;
}

static bool start_direction(struct mesh_stream_e2e_direction *direction,
                            const uint8_t prk[32], uint8_t role)
{
    const uint8_t traffic[] = { 'T', role };
    const uint8_t chain[] = { 'C', role };
    uint8_t key[SHAKE_WRAP_KEY_SIZE];
    bool ok = hkdf_sha3_256_expand(prk, traffic, sizeof(traffic), key, sizeof(key)) &&
        hkdf_sha3_256_expand(prk, chain, sizeof(chain), direction->chain,
                            sizeof(direction->chain)) &&
        shake_wrap_init(&direction->wrap, key);
    memory_cleanse(key, sizeof(key));
    return ok;
}

static bool establish(struct mesh_stream_e2e *session)
{
    uint8_t prk[HKDF_SHA3_256_PRK_SIZE];
    handshake_context(session, 0, session->transcript);
    hkdf_sha3_256_extract(session->transcript, sizeof(session->transcript),
                         session->psk, sizeof(session->psk), prk);
    struct mesh_stream_e2e_direction *c2s = session->initiator ? &session->tx : &session->rx;
    struct mesh_stream_e2e_direction *s2c = session->initiator ? &session->rx : &session->tx;
    bool ok = start_direction(c2s, prk, CLIENT_TO_SERVER) &&
              start_direction(s2c, prk, SERVER_TO_CLIENT);
    memory_cleanse(prk, sizeof(prk));
    memory_cleanse(session->psk, sizeof(session->psk));
    return ok;
}

static bool ratchet(struct mesh_stream_e2e_direction *direction)
{
    /* The sequence is the number of records completed in this direction. */
    if (direction->sequence % MESH_STREAM_E2E_RATCHET_RECORDS != 0)
        return true;

    uint8_t key[SHAKE_WRAP_KEY_SIZE];
    uint8_t next[sizeof(direction->chain)];
    uint8_t info[9] = { 'R' };
    zcl_write_u64_be(info + 1, direction->sequence);
    bool ok = hkdf_sha3_256_expand(direction->chain, info, sizeof(info), key, sizeof(key));
    info[0] = 'N';
    ok = ok && hkdf_sha3_256_expand(direction->chain, info, sizeof(info), next, sizeof(next));
    if (ok) {
        shake_wrap_destroy(&direction->wrap);
        memory_cleanse(direction->chain, sizeof(direction->chain));
        memcpy(direction->chain, next, sizeof(next));
        ok = shake_wrap_init(&direction->wrap, key);
    }
    memory_cleanse(key, sizeof(key));
    memory_cleanse(next, sizeof(next));
    return ok;
}

static void finish_direction(struct mesh_stream_e2e *session,
                             struct mesh_stream_e2e_direction *direction)
{
    shake_wrap_destroy(&direction->wrap);
    memory_cleanse(direction, sizeof(*direction));
    direction->finished = true;
    if (session->rx.finished && session->tx.finished) {
        mesh_stream_e2e_destroy(session);
        session->phase = MESH_STREAM_E2E_CLOSED;
    }
}

static void record_ad(const struct mesh_stream_e2e *session, const uint8_t *header,
                      uint8_t ad[32 + MESH_STREAM_E2E_HEADER_SIZE])
{
    memcpy(ad, session->transcript, 32);
    memcpy(ad + 32, header, MESH_STREAM_E2E_HEADER_SIZE);
}

bool mesh_stream_e2e_seal(struct mesh_stream_e2e *session,
    const uint8_t *plain, size_t length, uint8_t *wire, size_t capacity,
    size_t *written)
{
    *written = 0;
    struct mesh_stream_e2e_direction *tx = &session->tx;
    if (session->phase != MESH_STREAM_E2E_TRAFFIC || !session->peer_confirmed ||
        tx->finished || tx->sequence == UINT64_MAX ||
        length > MESH_STREAM_E2E_CHUNK || (!plain && length) || !wire ||
        capacity < MESH_STREAM_E2E_HEADER_SIZE + length + SHAKE_WRAP_TAG_SIZE)
        return refuse(session, "invalid protected stream send");

    wire[0] = length ? RECORD_DATA : RECORD_FIN;
    wire[1] = session->initiator ? CLIENT_TO_SERVER : SERVER_TO_CLIENT;
    zcl_write_u16_le(wire + 2, (uint16_t)length);
    zcl_write_u64_be(wire + 4, tx->sequence);
    uint8_t ad[32 + MESH_STREAM_E2E_HEADER_SIZE];
    record_ad(session, wire, ad);
    if (!shake_wrap_seal(&tx->wrap, ad, sizeof(ad), plain, length,
            wire + MESH_STREAM_E2E_HEADER_SIZE, capacity - MESH_STREAM_E2E_HEADER_SIZE))
        return refuse(session, "protected record sealing failed");

    tx->sequence++;
    if (!length)
        finish_direction(session, tx);
    else if (!ratchet(tx))
        return refuse(session, "protected send ratchet failed");
    *written = MESH_STREAM_E2E_HEADER_SIZE + length + SHAKE_WRAP_TAG_SIZE;
    return true;
}

static bool gather(struct mesh_stream_e2e *session, const uint8_t *wire,
                   size_t length, size_t required, size_t *consumed)
{
    size_t take = required - session->incoming_used;
    if (take > length - *consumed)
        take = length - *consumed;
    if (take)
        memcpy(session->incoming + session->incoming_used, wire + *consumed, take);
    session->incoming_used += take;
    *consumed += take;
    return session->incoming_used == required;
}

static bool read_hello(struct mesh_stream_e2e *session, const uint8_t *wire,
                       size_t length, struct mesh_stream_e2e_event *event)
{
    uint8_t expected = session->initiator ? SERVER_HELLO : CLIENT_HELLO;
    const uint8_t header[] = { E2E_VERSION, SHAKE256_WRAP_V1, expected, 0 };
    if (session->incoming_used < sizeof(header)) {
        bool ready = gather(session, wire, length, sizeof(header), &event->consumed);
        if (memcmp(session->incoming, header, session->incoming_used))
            return refuse(session, "protected hello profile mismatch");
        if (!ready)
            return true;
    }
    if (!gather(session, wire, length, MESH_STREAM_E2E_HELLO_SIZE, &event->consumed))
        return true;

    uint8_t *nonce = session->initiator ? session->server_nonce : session->client_nonce;
    memcpy(nonce, session->incoming + 4, 32);
    uint8_t mac[32];
    hello_mac(session, expected, mac);
    bool ok = equal_tag(mac, session->incoming + 36);
    memory_cleanse(mac, sizeof(mac));
    if (!ok)
        return refuse(session, "protected hello authentication failed");

    if (!session->initiator) {
        if (!fill_nonce(session->server_nonce))
            return refuse(session, "server nonce unavailable");
        write_hello(session, SERVER_HELLO, session->server_nonce, event->bytes);
    }
    if (!establish(session)) {
        memory_cleanse(event->bytes, sizeof(event->bytes));
        return refuse(session, "protected stream key derivation failed");
    }

    session->phase = MESH_STREAM_E2E_TRAFFIC;
    session->peer_confirmed = session->initiator;
    event->kind = session->initiator ? MESH_STREAM_E2E_READY : MESH_STREAM_E2E_REPLY;
    event->length = session->initiator ? 0u : MESH_STREAM_E2E_HELLO_SIZE;
    return true;
}

static bool valid_record_header(const struct mesh_stream_e2e *session, size_t body)
{
    const uint8_t *header = session->incoming;
    uint8_t direction = session->initiator ? SERVER_TO_CLIENT : CLIENT_TO_SERVER;
    return header[0] == (body ? RECORD_DATA : RECORD_FIN) && header[1] == direction &&
        body <= MESH_STREAM_E2E_CHUNK && session->rx.sequence != UINT64_MAX &&
        zcl_read_u64_be(header + 4) == session->rx.sequence;
}

static bool read_record(struct mesh_stream_e2e *session, const uint8_t *wire,
                        size_t length, struct mesh_stream_e2e_event *event)
{
    if (session->incoming_used < MESH_STREAM_E2E_HEADER_SIZE &&
        !gather(session, wire, length, MESH_STREAM_E2E_HEADER_SIZE, &event->consumed))
        return true;

    struct mesh_stream_e2e_direction *rx = &session->rx;
    const uint8_t *header = session->incoming;
    size_t body = zcl_read_u16_le(header + 2);
    if (!valid_record_header(session, body))
        return refuse(session, "protected record header invalid");

    size_t sealed = body + SHAKE_WRAP_TAG_SIZE;
    if (!gather(session, wire, length, MESH_STREAM_E2E_HEADER_SIZE + sealed,
                &event->consumed))
        return true;

    uint8_t ad[32 + MESH_STREAM_E2E_HEADER_SIZE];
    record_ad(session, header, ad);
    if (!shake_wrap_open(&rx->wrap, ad, sizeof(ad),
            header + MESH_STREAM_E2E_HEADER_SIZE, sealed, event->bytes, sizeof(event->bytes)))
        return refuse(session, "protected record authentication failed");
    if (!body && event->consumed < length)
        return refuse(session, "unexpected protected stream bytes after FIN");

    rx->sequence++;
    if (body && !ratchet(rx)) {
        memory_cleanse(event->bytes, sizeof(event->bytes));
        return refuse(session, "protected receive ratchet failed");
    }
    session->peer_confirmed = true;
    event->kind = body ? MESH_STREAM_E2E_DATA : MESH_STREAM_E2E_FIN;
    event->length = body;
    if (!body)
        finish_direction(session, rx);
    return true;
}

bool mesh_stream_e2e_feed(struct mesh_stream_e2e *session,
    const uint8_t *wire, size_t length, struct mesh_stream_e2e_event *event)
{
    memory_cleanse(event, sizeof(*event));
    if ((!wire && length) || (session->phase != MESH_STREAM_E2E_HELLO &&
        (session->phase != MESH_STREAM_E2E_TRAFFIC || session->rx.finished)))
        return refuse(session, "unexpected protected stream bytes");

    bool ok = session->phase == MESH_STREAM_E2E_HELLO ?
        read_hello(session, wire, length, event) : read_record(session, wire, length, event);
    if (event->kind != MESH_STREAM_E2E_MORE) {
        memory_cleanse(session->incoming, session->incoming_used);
        session->incoming_used = 0;
    }
    return ok;
}

bool mesh_stream_e2e_carrier_eof(struct mesh_stream_e2e *session)
{
    if (session->phase == MESH_STREAM_E2E_FAILED)
        return false;
    if (session->phase == MESH_STREAM_E2E_CLOSED ||
        (session->phase == MESH_STREAM_E2E_TRAFFIC && session->rx.finished))
        return true;
    return refuse(session, "protected stream ended before authenticated FIN");
}
