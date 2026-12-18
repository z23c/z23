/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Exercise protected streams over fragmented input and a native relay. */
#include "config/mesh_stream_e2e.h"

#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "chain/chainparams.h"
#include "config/boot_internal.h"
#include "config/db_service.h"
#include "config/mesh_relay.h"
#include "config/mesh_stream.h"
#include "config/runtime.h"
#include "models/mesh_pairing.h"
#include "platform/rng.h"
#include "test/mesh_stream_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "test/mesh_term_fixture.h"
#include "test/test_core.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t client_pub[32] = {1};
static const uint8_t server_pub[32] = {2};
static const uint8_t pairing_key[32] = {3};
static const uint8_t wrong_key[32] = {4};
static const uint32_t service = UINT32_C(0x5a54554e);
static const uint8_t canary[] = "PRIVATE ZTUN STREAM CANARY 5294e578";

struct endpoint_pair {
    struct mesh_stream_e2e client;
    struct mesh_stream_e2e server;
    struct mesh_stream_e2e_event event;
};

/* The relay sees and inspects the continuous wire, including spans crossing
 * carrier fragment and record boundaries. Only endpoints own session state. */
struct relay_direction {
    uint8_t tail[sizeof(canary) - 1u];
    size_t bytes;
};

static bool relay_observe(struct relay_direction *relay, const uint8_t *wire,
                          size_t length)
{
    for (size_t i = 0; i < length; i++) {
        memmove(relay->tail, relay->tail + 1, sizeof(relay->tail) - 1u);
        relay->tail[sizeof(relay->tail) - 1u] = wire[i];
        relay->bytes++;
        if (relay->bytes >= sizeof(relay->tail) &&
            !memcmp(relay->tail, canary, sizeof(relay->tail)))
            return false;
    }
    return true;
}

static bool forward(struct relay_direction *relay, struct mesh_stream_e2e *to,
                    const uint8_t *wire, size_t length,
                    struct mesh_stream_e2e_event *event)
{
    static const size_t fragments[] = {1, 3, 5, 17, 63, 277, 1024};
    for (size_t offset = 0, index = 0; offset < length; index++) {
        size_t take = fragments[index % (sizeof(fragments) / sizeof(fragments[0]))];
        if (take > length - offset)
            take = length - offset;
        if (!relay_observe(relay, wire + offset, take) ||
            !mesh_stream_e2e_feed(to, wire + offset, take, event) ||
            event->consumed != take)
            return false;
        offset += take;
        if (offset < length && event->kind != MESH_STREAM_E2E_MORE)
            return false;
    }
    return true;
}

static bool start_pair(struct endpoint_pair *pair,
                       struct relay_direction *out, struct relay_direction *in)
{
    uint8_t client_hello[MESH_STREAM_E2E_HELLO_SIZE];
    uint8_t server_hello[MESH_STREAM_E2E_HELLO_SIZE];
    if (!mesh_stream_e2e_start(&pair->client, true, client_pub, server_pub,
                              service, pairing_key, client_hello) ||
        !mesh_stream_e2e_start(&pair->server, false, server_pub, client_pub,
                              service, pairing_key, NULL) ||
        !forward(out, &pair->server, client_hello, sizeof(client_hello), &pair->event) ||
        pair->event.kind != MESH_STREAM_E2E_REPLY ||
        pair->event.length != sizeof(server_hello))
        return false;

    memcpy(server_hello, pair->event.bytes, sizeof(server_hello));
    return forward(in, &pair->client, server_hello, sizeof(server_hello), &pair->event) &&
        pair->event.kind == MESH_STREAM_E2E_READY &&
        pair->client.peer_confirmed && !pair->server.peer_confirmed;
}

static bool terminal_wiped(const struct mesh_stream_e2e *session,
                           enum mesh_stream_e2e_phase phase)
{
    /* The implementation explicitly clears the whole allocation before
     * writing the terminal phase. Check padding and buffered ciphertext too. */
    struct mesh_stream_e2e expected;
    memset(&expected, 0, sizeof(expected));
    expected.phase = phase;
    return !memcmp(session, &expected, sizeof(expected));
}

static int stream_round_trip(void)
{
    int failures = 0;
    struct endpoint_pair pair = {0};
    struct relay_direction out = {0}, in = {0};
    uint8_t plain[MESH_STREAM_E2E_CHUNK], wire[MESH_STREAM_E2E_WIRE_MAX];
    uint8_t initial_chain[2][32];
    size_t len;
    TEST("split bidirectional records through an opaque relay and across a ratchet") {
        ASSERT(start_pair(&pair, &out, &in));
        memcpy(initial_chain[0], pair.client.tx.chain, sizeof(initial_chain[0]));
        memcpy(initial_chain[1], pair.server.tx.chain, sizeof(initial_chain[1]));
        ASSERT(memcmp(initial_chain[0], initial_chain[1], sizeof(initial_chain[0])));
        for (uint64_t i = 0; i <= MESH_STREAM_E2E_RATCHET_RECORDS; i++) {
            memset(plain, (int)i, sizeof(plain));
            memcpy(plain + 7, canary, sizeof(canary));
            ASSERT(mesh_stream_e2e_seal(&pair.client, plain, sizeof(plain),
                                       wire, sizeof(wire), &len));
            ASSERT(forward(&out, &pair.server, wire, len, &pair.event));
            ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_DATA);
            ASSERT_EQ(pair.event.length, sizeof(plain));
            ASSERT(!memcmp(plain, pair.event.bytes, sizeof(plain)));
            ASSERT(pair.server.peer_confirmed);

            ASSERT(mesh_stream_e2e_seal(&pair.server, plain, sizeof(plain),
                                       wire, sizeof(wire), &len));
            ASSERT(forward(&in, &pair.client, wire, len, &pair.event));
            ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_DATA);
            ASSERT_EQ(pair.event.length, sizeof(plain));
            ASSERT(!memcmp(plain, pair.event.bytes, sizeof(plain)));

            const struct mesh_stream_e2e_direction *const tx[] = {
                &pair.client.tx, &pair.server.tx,
            };
            const struct mesh_stream_e2e_direction *const rx[] = {
                &pair.server.rx, &pair.client.rx,
            };
            /* Check all four directions while idle at the boundary, before
             * sending the first record of the next generation. */
            uint64_t records = i + 1;
            uint64_t generation = records / MESH_STREAM_E2E_RATCHET_RECORDS;
            unsigned offset = records % MESH_STREAM_E2E_RATCHET_RECORDS == 0 ?
                0u : SHAKE_WRAP_TAG_SIZE;
            for (unsigned d = 0; d < 2; d++) {
                ASSERT_EQ(tx[d]->sequence, records);
                ASSERT_EQ(rx[d]->sequence, records);
                ASSERT_EQ(memcmp(initial_chain[d], tx[d]->chain,
                                 sizeof(initial_chain[d])) != 0, generation == 1);
                ASSERT(!memcmp(tx[d]->chain, rx[d]->chain, sizeof(initial_chain[d])));
                ASSERT_EQ(tx[d]->wrap.offset, offset);
                ASSERT_EQ(rx[d]->wrap.offset, offset);
                ASSERT(!memcmp(&tx[d]->wrap, &rx[d]->wrap, sizeof(tx[d]->wrap)));
            }
        }
        ASSERT_EQ(out.bytes, MESH_STREAM_E2E_HELLO_SIZE +
                   (MESH_STREAM_E2E_RATCHET_RECORDS + 1u) * MESH_STREAM_E2E_WIRE_MAX);
        ASSERT_EQ(in.bytes, out.bytes);

        ASSERT(mesh_stream_e2e_seal(&pair.client, NULL, 0, wire, sizeof(wire), &len));
        ASSERT(forward(&out, &pair.server, wire, len, &pair.event));
        ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_FIN);
        ASSERT(mesh_stream_e2e_carrier_eof(&pair.server));
        ASSERT(!memcmp(pair.server.rx.chain, (const uint8_t[32]){0}, 32));
        ASSERT_EQ(pair.server.rx.wrap.initialized, 0u);
        ASSERT(mesh_stream_e2e_seal(&pair.server, NULL, 0, wire, sizeof(wire), &len));
        ASSERT(forward(&in, &pair.client, wire, len, &pair.event));
        ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_FIN);
        ASSERT(mesh_stream_e2e_carrier_eof(&pair.client));
        ASSERT(terminal_wiped(&pair.client, MESH_STREAM_E2E_CLOSED));
        ASSERT(terminal_wiped(&pair.server, MESH_STREAM_E2E_CLOSED));
        PASS();
    }
_test_next:
    mesh_stream_e2e_destroy(&pair.client);
    mesh_stream_e2e_destroy(&pair.server);
    memory_cleanse(&pair.event, sizeof(pair.event));
    memory_cleanse(initial_chain, sizeof(initial_chain));
    return failures;
}

enum alteration { CIPHERTEXT, HEADER, TAG, REORDER, REPLAY, TRUNCATE, OVERSIZE, DROP_FIN };

static void alter_record(enum alteration attack, uint8_t *wire, size_t *len,
                         const uint8_t *second, size_t second_len)
{
    switch (attack) {
    case CIPHERTEXT: wire[MESH_STREAM_E2E_HEADER_SIZE] ^= 1; break;
    case HEADER: wire[1] ^= 1; break;
    case TAG: wire[*len - 1] ^= 1; break;
    case REORDER:
        memcpy(wire, second, second_len);
        *len = second_len;
        break;
    case TRUNCATE: (*len)--; break;
    case OVERSIZE: zcl_write_u16_le(wire + 2, MESH_STREAM_E2E_CHUNK + 1u); break;
    case REPLAY:
    case DROP_FIN:
        break;
    }
}

static bool deliver_alteration(struct endpoint_pair *pair, struct relay_direction *out,
                                enum alteration attack, const uint8_t *wire, size_t len)
{
    if (attack == REPLAY || attack == DROP_FIN) {
        if (!forward(out, &pair->server, wire, len, &pair->event) ||
            pair->event.kind != MESH_STREAM_E2E_DATA)
            return false;
    }
    if (attack == DROP_FIN)
        return !mesh_stream_e2e_carrier_eof(&pair->server);
    if (attack == TRUNCATE)
        return forward(out, &pair->server, wire, len, &pair->event) &&
            pair->event.kind == MESH_STREAM_E2E_MORE &&
            !mesh_stream_e2e_carrier_eof(&pair->server);
    return !mesh_stream_e2e_feed(&pair->server, wire, len, &pair->event);
}

static bool record_refusal(enum alteration attack)
{
    struct endpoint_pair pair = {0};
    struct relay_direction out = {0}, in = {0};
    uint8_t first[MESH_STREAM_E2E_WIRE_MAX], second[MESH_STREAM_E2E_WIRE_MAX];
    size_t first_len, second_len;
    bool ok = start_pair(&pair, &out, &in) &&
        mesh_stream_e2e_seal(&pair.client, canary, sizeof(canary),
                             first, sizeof(first), &first_len) &&
        mesh_stream_e2e_seal(&pair.client, canary, sizeof(canary),
                             second, sizeof(second), &second_len);
    if (!ok)
        goto done;
    alter_record(attack, first, &first_len, second, second_len);
    ok = deliver_alteration(&pair, &out, attack, first, first_len);
    if (attack != DROP_FIN)
        ok = ok && pair.event.kind == MESH_STREAM_E2E_MORE && pair.event.length == 0;
    ok = ok && terminal_wiped(&pair.server, MESH_STREAM_E2E_FAILED) &&
        !mesh_stream_e2e_carrier_eof(&pair.server);
done:
    mesh_stream_e2e_destroy(&pair.client);
    mesh_stream_e2e_destroy(&pair.server);
    memory_cleanse(&pair.event, sizeof(pair.event));
    return ok;
}

static int record_failures(void)
{
    int failures = 0;
    static const char *const cases[] = {
        "ciphertext bit flip", "header bit flip", "tag bit flip", "record reorder",
        "record replay", "partial record EOF", "oversized record", "missing FIN",
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        TEST(cases[i]) {
            ASSERT(record_refusal((enum alteration)i));
            PASS();
        }
_test_next:;
    }
    return failures;
}

enum hello_failure { WRONG_KEY, WRONG_ENDPOINT, WRONG_SERVICE, BAD_MAC, BAD_VERSION, PLAINTEXT };

static bool refuse_bad_server_mac(struct endpoint_pair *pair,
                                  uint8_t hello[MESH_STREAM_E2E_HELLO_SIZE])
{
    if (!mesh_stream_e2e_feed(&pair->server, hello, MESH_STREAM_E2E_HELLO_SIZE,
                             &pair->event) || pair->event.kind != MESH_STREAM_E2E_REPLY)
        return false;
    memcpy(hello, pair->event.bytes, MESH_STREAM_E2E_HELLO_SIZE);
    hello[MESH_STREAM_E2E_HELLO_SIZE - 1u] ^= 1;
    return !mesh_stream_e2e_feed(&pair->client, hello, MESH_STREAM_E2E_HELLO_SIZE,
                                 &pair->event) &&
        terminal_wiped(&pair->client, MESH_STREAM_E2E_FAILED);
}

static bool hello_refusal(enum hello_failure failure)
{
    struct endpoint_pair pair = {0};
    uint8_t hello[MESH_STREAM_E2E_HELLO_SIZE];
    const uint8_t *key = failure == WRONG_KEY ? wrong_key : pairing_key;
    const uint8_t *peer = failure == WRONG_ENDPOINT ? wrong_key : client_pub;
    uint32_t selected_service = failure == WRONG_SERVICE ? service + 1 : service;
    bool ok = mesh_stream_e2e_start(&pair.client, true, client_pub, server_pub,
                                    service, pairing_key, hello) &&
        mesh_stream_e2e_start(&pair.server, false, server_pub, peer, selected_service, key, NULL);
    if (!ok)
        goto done;
    if (failure == BAD_MAC) {
        ok = refuse_bad_server_mac(&pair, hello);
    } else {
        if (failure == BAD_VERSION)
            hello[0] ^= 1;
        const uint8_t *wire = failure == PLAINTEXT ? canary : hello;
        size_t len = failure == PLAINTEXT ? 1u : sizeof(hello);
        ok = !mesh_stream_e2e_feed(&pair.server, wire, len, &pair.event) &&
            terminal_wiped(&pair.server, MESH_STREAM_E2E_FAILED);
    }
    ok = ok && pair.event.kind == MESH_STREAM_E2E_MORE && pair.event.length == 0;
done:
    mesh_stream_e2e_destroy(&pair.client);
    mesh_stream_e2e_destroy(&pair.server);
    memory_cleanse(&pair.event, sizeof(pair.event));
    return ok;
}

static int handshake_failures(void)
{
    int failures = 0;
    static const char *const cases[] = {
        "different pairing credentials", "different endpoint identity", "different service",
        "bad server confirmation", "unsupported version", "protected service rejects plaintext",
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        TEST(cases[i]) {
            ASSERT(hello_refusal((enum hello_failure)i));
            PASS();
        }
_test_next:;
    }
    return failures;
}

static int replay_across_sessions(void)
{
    int failures = 0;
    struct endpoint_pair pair = {0};
    struct mesh_stream_e2e replay = {0}, unconfirmed = {0};
    uint8_t hello[MESH_STREAM_E2E_HELLO_SIZE];
    uint8_t wire[MESH_STREAM_E2E_WIRE_MAX];
    size_t len;
    TEST("replayed CLIENT_HELLO cannot authorize a response or replay old data") {
        ASSERT(mesh_stream_e2e_start(&pair.client, true, client_pub, server_pub,
                                     service, pairing_key, hello));
        ASSERT(mesh_stream_e2e_start(&pair.server, false, server_pub, client_pub,
                                     service, pairing_key, NULL));
        ASSERT(mesh_stream_e2e_start(&replay, false, server_pub, client_pub,
                                     service, pairing_key, NULL));
        ASSERT(mesh_stream_e2e_start(&unconfirmed, false, server_pub, client_pub,
                                     service, pairing_key, NULL));
        ASSERT(mesh_stream_e2e_feed(&unconfirmed, hello, sizeof(hello), &pair.event));
        ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_REPLY);
        ASSERT(!mesh_stream_e2e_seal(&unconfirmed, canary, sizeof(canary),
                                     wire, sizeof(wire), &len));
        ASSERT_EQ(len, 0u);
        ASSERT(terminal_wiped(&unconfirmed, MESH_STREAM_E2E_FAILED));

        ASSERT(mesh_stream_e2e_feed(&pair.server, hello, sizeof(hello), &pair.event));
        ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_REPLY);
        uint8_t reply[MESH_STREAM_E2E_HELLO_SIZE];
        memcpy(reply, pair.event.bytes, sizeof(reply));
        ASSERT(mesh_stream_e2e_feed(&pair.client, reply, sizeof(reply), &pair.event));
        ASSERT(mesh_stream_e2e_seal(&pair.client, canary, sizeof(canary),
                                    wire, sizeof(wire), &len));
        ASSERT(mesh_stream_e2e_feed(&pair.server, wire, len, &pair.event));
        ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_DATA);
        ASSERT(mesh_stream_e2e_feed(&replay, hello, sizeof(hello), &pair.event));
        ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_REPLY);
        ASSERT(memcmp(reply, pair.event.bytes, sizeof(reply)));
        ASSERT(!mesh_stream_e2e_feed(&replay, wire, len, &pair.event));
        ASSERT_EQ(pair.event.kind, MESH_STREAM_E2E_MORE);
        ASSERT(terminal_wiped(&replay, MESH_STREAM_E2E_FAILED));
        mesh_stream_e2e_destroy(&pair.client);
        mesh_stream_e2e_destroy(&pair.server);
        ASSERT(terminal_wiped(&pair.client, MESH_STREAM_E2E_FRESH));
        ASSERT(terminal_wiped(&pair.server, MESH_STREAM_E2E_FRESH));
        PASS();
    }
_test_next:
    mesh_stream_e2e_destroy(&pair.client);
    mesh_stream_e2e_destroy(&pair.server);
    mesh_stream_e2e_destroy(&replay);
    mesh_stream_e2e_destroy(&unconfirmed);
    memory_cleanse(&pair.event, sizeof(pair.event));
    return failures;
}

static bool next_nonce(void *self, uint8_t *out, size_t len)
{
    uint8_t *nonce = self;
    (*nonce)++;
    memset(out, *nonce, len);
    return true;
}

enum native_leg { A_TO_RELAY, RELAY_TO_A, RELAY_TO_B, B_TO_RELAY, NATIVE_LEGS };

#define NATIVE_DATA_OFFSET (MESH_STREAM_FRAME_PREFIX_LEN + 1u + 8u + 2u)

struct native_relay {
    struct mesh_term_fixture fixture;
    struct net_manager net;
    struct msg_processor processor;
    struct p2p_node *node[NATIVE_LEGS];
    struct send_segment *queue[NATIVE_LEGS];
    struct endpoint_pair pair;
    struct relay_direction frames[2];
    struct relay_direction payloads[2];
    uint32_t server_handle;
    unsigned delivered[2];
    size_t tamper_record_len;
    bool tampered;
    bool refused;
};

static bool native_relay_deliver(const uint8_t origin[32], const uint8_t relay[32],
                                 uint32_t handle, void *ctx)
{
    struct native_relay *test = ctx;
    test->server_handle = handle;
    return !memcmp(origin, test->fixture.term_peer.noise_pub, 32) &&
        !memcmp(relay, test->fixture.resp_noise_pub, 32);
}

static void native_relay_data(const uint8_t peer[32], uint32_t handle,
                              const uint8_t *data, size_t len, bool is_client, void *ctx)
{
    (void)peer;
    struct native_relay *test = ctx;
    struct mesh_stream_e2e *endpoint = is_client ? &test->pair.client : &test->pair.server;
    struct mesh_stream_e2e_event *event = &test->pair.event;
    while (len && !test->refused) {
        if (!mesh_stream_e2e_feed(endpoint, data, len, event) || !event->consumed) {
            test->refused = true;
            return;
        }
        if (event->kind == MESH_STREAM_E2E_REPLY)
            test->refused = !mesh_relay_send(handle, event->bytes, event->length);
        if (event->kind == MESH_STREAM_E2E_DATA) {
            test->refused = event->length != sizeof(canary) ||
                memcmp(event->bytes, canary, sizeof(canary)) != 0;
            test->delivered[is_client]++;
        }
        len -= event->consumed;
        data += event->consumed;
    }
}

static bool inspect_relay_ingress(struct native_relay *test, size_t direction,
                                  const uint8_t *frame, size_t len)
{
    uint8_t kind;
    uint64_t id;
    if (!relay_observe(&test->frames[direction], frame, len) ||
        !mesh_stream_test_read_header(frame, len, &kind, &id))
        return false;
    if (kind != MESH_STREAM_KIND_DATA)
        return true;
    return len >= NATIVE_DATA_OFFSET &&
        relay_observe(&test->payloads[direction], frame + NATIVE_DATA_OFFSET,
                      len - NATIVE_DATA_OFFSET);
}

static bool native_relay_pump(struct native_relay *test)
{
    for (unsigned round = 0; round < 8; round++) {
        mesh_relay_step();
        mesh_stream_test_pump_tick();
        for (unsigned leg = 0; leg < NATIVE_LEGS; leg++) {
            struct p2p_node *peer = test->node[leg ^ 1u];
            bool more;
            do {
                uint8_t frame[MESH_LOOP_WIRE_MAX];
                size_t len = mesh_loop_take(test->node[leg], test->queue[leg],
                                            peer->transport, frame, sizeof(frame), &more);
                if (!more)
                    break;
                if (!len || ((leg == A_TO_RELAY || leg == B_TO_RELAY) &&
                    !inspect_relay_ingress(test, leg == B_TO_RELAY, frame, len)))
                    return false;
                /* R1 controls this outgoing hop. Keep the carrier and record
                 * headers intact and change the first protected body byte. */
                if (leg == RELAY_TO_B && test->tamper_record_len && !test->tampered &&
                    len == NATIVE_DATA_OFFSET + test->tamper_record_len &&
                    frame[MESH_STREAM_FRAME_PREFIX_LEN] == MESH_STREAM_KIND_DATA) {
                    frame[NATIVE_DATA_OFFSET + MESH_STREAM_E2E_HEADER_SIZE] ^= 1u;
                    test->tampered = true;
                }
                if (!mesh_stream_frame(&test->processor, peer, frame, len, NULL))
                    return false;
            } while (more);
        }
    }
    return !test->refused;
}

static bool native_relay_nodes(struct native_relay *test)
{
    struct mesh_term_fixture *f = &test->fixture;
    struct noise_transport *const links[] = {
        f->term_peer.ini, f->res_term, f->res_status, f->status_peer.ini,
    };
    struct net_address address = {0};
    const unsigned char loopback[4] = {127, 0, 0, 1};
    net_addr_set_ipv4(&address.svc.addr, loopback);
    address.svc.port = 18033;
    for (unsigned i = 0; i < NATIVE_LEGS; i++) {
        bool inbound = i == RELAY_TO_A || i == RELAY_TO_B;
        struct p2p_node *node = p2p_node_create(&test->net, ZCL_INVALID_SOCKET,
                                               &address, "e2e-fixture", inbound);
        if (!node)
            return false;
        test->node[i] = node;
        node->state = PEER_HANDSHAKE_COMPLETE;
        test->queue[i] = mesh_loop_sentinel(node);
        if (!test->queue[i])
            return false;
        node->transport = links[i];
    }
    test->net.nodes = test->node;
    test->net.num_nodes = NATIVE_LEGS;
    memcpy(test->net.identity_pub, f->resp_noise_pub, 32);
    test->processor.net_mgr = &test->net;
    test->processor.params = chain_params_get();
    return true;
}

static int native_relay_round_trip(const rng_iface_t *fixture_rng)
{
    int failures = 0;
    struct native_relay test = {0};
    struct mesh_term_fixture *f = &test.fixture;
    struct boot_svc_ctx svc = {.msg_processor = &test.processor};
    struct db_service database = {.node_db = &f->ndb, .started = true};
    struct app_runtime_context runtime = {.db_service = &database};
    struct mesh_relay_hooks hooks = {
        .on_deliver = native_relay_deliver, .on_data = native_relay_data, .ctx = &test,
    };
    const rng_iface_t *prior = rng_default();
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "mesh_stream_e2e", "relay");
    zcl_mutex_init(&test.net.cs_nodes);
    zcl_mutex_init(&test.net.cs_last_node_id);
    bool bound = false;
    TEST("native A-R1-B splice carries opaque records and B rejects relay tampering") {
        ASSERT(mesh_term_fixture_open(f, dir));
        uint64_t caps = MESH_PAIRING_CAP_STATUS_READ | MESH_PAIRING_CAP_TUNNEL;
        const int64_t expires = INT64_C(4102444800);
        ASSERT(mesh_term_pair_row(f, &f->term_peer, caps, 1, expires));
        ASSERT(mesh_term_pair_row(f, &f->status_peer, caps, 1, expires));
        struct db_mesh_pairing relay = f->term_peer.pairing;
        memset(relay.pairing_id, 'e', MESH_PAIRING_ID_HEX);
        memcpy(relay.peer_noise_pubkey, f->resp_noise_pub, 32);
        ASSERT(db_mesh_pairing_insert(&f->ndb, &relay));
        ASSERT(native_relay_nodes(&test));

        app_runtime_set_current(&runtime);
        mesh_stream_test_bind(&svc);
        mesh_stream_test_reset();
        mesh_relay_test_bind(&svc);
        mesh_relay_test_reset();
        mesh_relay_set_hooks(&hooks);
        bound = true;

        rng_set_default(fixture_rng);
        uint8_t hello[MESH_STREAM_E2E_HELLO_SIZE];
        ASSERT(mesh_stream_e2e_start(&test.pair.client, true, f->term_peer.noise_pub,
                                     f->status_peer.noise_pub, service, pairing_key, hello));
        ASSERT(mesh_stream_e2e_start(&test.pair.server, false, f->status_peer.noise_pub,
                                     f->term_peer.noise_pub, service, pairing_key, NULL));
        uint32_t handle = 0;
        ASSERT_EQ(mesh_relay_open_via(f->resp_noise_pub, f->status_peer.noise_pub, &handle),
                  MESH_STREAM_OK);
        ASSERT(native_relay_pump(&test));
        ASSERT(test.server_handle && test.server_handle != handle);
        ASSERT(mesh_relay_send(handle, hello, sizeof(hello)));
        ASSERT(native_relay_pump(&test));
        ASSERT(test.pair.client.peer_confirmed);

        uint8_t wire[MESH_STREAM_E2E_WIRE_MAX];
        size_t len;
        ASSERT(mesh_stream_e2e_seal(&test.pair.client, canary, sizeof(canary),
                                    wire, sizeof(wire), &len));
        ASSERT(mesh_relay_send(handle, wire, len));
        ASSERT(native_relay_pump(&test));
        ASSERT_EQ(test.delivered[0], 1u);
        ASSERT(mesh_stream_e2e_seal(&test.pair.server, canary, sizeof(canary),
                                    wire, sizeof(wire), &len));
        ASSERT(mesh_relay_send(test.server_handle, wire, len));
        ASSERT(native_relay_pump(&test));
        ASSERT_EQ(test.delivered[1], 1u);
        ASSERT_EQ(test.payloads[0].bytes, sizeof(hello) + len);
        ASSERT_EQ(test.payloads[1].bytes, sizeof(hello) + len);
        ASSERT(test.frames[0].bytes > test.payloads[0].bytes);
        ASSERT(test.frames[1].bytes > test.payloads[1].bytes);

        ASSERT(mesh_stream_e2e_seal(&test.pair.client, canary, sizeof(canary),
                                    wire, sizeof(wire), &len));
        test.tamper_record_len = len;
        ASSERT(mesh_relay_send(handle, wire, len));
        ASSERT(!native_relay_pump(&test));
        ASSERT(test.tampered && test.refused);
        ASSERT_EQ(test.payloads[0].bytes, sizeof(hello) + 2u * len);
        ASSERT_EQ(test.delivered[0], 1u);
        ASSERT_EQ(test.delivered[1], 1u);
        /* Full consumption distinguishes the authentication refusal from a
         * rejected record header or an incomplete carrier delivery. */
        ASSERT_EQ(test.pair.event.consumed, len);
        ASSERT_EQ(test.pair.event.kind, MESH_STREAM_E2E_MORE);
        ASSERT_EQ(test.pair.event.length, 0u);
        ASSERT(!memcmp(test.pair.event.bytes, (const uint8_t[MESH_STREAM_E2E_CHUNK]){0},
                       sizeof(test.pair.event.bytes)));
        ASSERT(terminal_wiped(&test.pair.server, MESH_STREAM_E2E_FAILED));
        PASS();
    }
_test_next:
    rng_set_default(prior);
    if (bound) {
        mesh_relay_test_reset();
        mesh_relay_test_bind(NULL);
        mesh_stream_test_reset();
        mesh_stream_test_bind(NULL);
        app_runtime_set_current(NULL);
    }
    for (unsigned i = 0; i < NATIVE_LEGS; i++) {
        if (test.node[i]) {
            mesh_loop_free_queue(test.node[i], test.queue[i]);
            free(test.queue[i]);
            p2p_node_release(test.node[i]);
        }
    }
    zcl_mutex_destroy(&test.net.cs_last_node_id);
    zcl_mutex_destroy(&test.net.cs_nodes);
    mesh_stream_e2e_destroy(&test.pair.client);
    mesh_stream_e2e_destroy(&test.pair.server);
    memory_cleanse(&test.pair.event, sizeof(test.pair.event));
    mesh_term_fixture_close(f);
    test_rm_rf_recursive(dir);
    return failures;
}

int test_mesh_stream_e2e(void)
{
    uint8_t nonce = 0;
    const rng_iface_t fixture = {.fill = next_nonce, .self = &nonce};
    const rng_iface_t *prior = rng_default();
    rng_set_default(&fixture);
    int failures = stream_round_trip();
    failures += record_failures();
    failures += handshake_failures();
    failures += replay_across_sessions();
    rng_set_default(prior);
    failures += native_relay_round_trip(&fixture);
    return failures;
}
