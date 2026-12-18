/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Dual-signed receipt session scenarios for the zcode_swarm group. */
#include "test/test_core.h"
#include "base/hex.h"
#include "chain/chainparams.h"
#include "config/boot_zcode_swarm_receipt.h"
#include "config/boot_zcode_swarm_membership.h"
#include "net/fast_sync.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "vcs/zcode_work_node.h"
#include <pthread.h>
#include "json/json.h"
#include "vcs/package_service.h"
#include "vcs/package_swarm_node.h"
#include "vcs/service_receipt.h"
#include <secp256k1.h>
#include <stdlib.h>
#include <string.h>
#include "test/test_zcode_swarm_priv.h"

static bool sw_secp_pair(secp256k1_context *ctx, uint8_t last,
                         uint8_t sec[32], uint8_t pub[33])
{
    memset(sec, 0, 32);
    sec[31] = last;
    secp256k1_pubkey parsed;
    size_t plen = 33;
    return secp256k1_ec_pubkey_create(ctx, &parsed, sec) == 1 &&
           secp256k1_ec_pubkey_serialize(ctx, pub, &plen, &parsed,
                                         SECP256K1_EC_COMPRESSED) == 1;
}

struct receipt_session_ctx {
    secp256k1_context *ctx;
    uint8_t up_sec[32], down_sec[32], other_sec[32];
    uint8_t up_pub[33], down_pub[33], other_pub[33];
    struct vcs_swarm_receipt_session *up;
    struct vcs_swarm_receipt_session *down;
    struct vcs_swarm_receipt_session *stranger;
    uint64_t peer;
    struct vcs_swarm_transfer seed_x, leech_x;
    uint8_t offer[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    uint8_t *reply;
    size_t reply_len;
};

static int session_case_setup_keys_and_identity(struct receipt_session_ctx *rc)
{
    int failures = 0;
    rc->ctx = secp256k1_context_create(SECP256K1_CONTEXT_SIGN |
                                       SECP256K1_CONTEXT_VERIFY);
    SW_CHECK("session: secp keys",
             rc->ctx && sw_secp_pair(rc->ctx, 0x91, rc->up_sec, rc->up_pub) &&
             sw_secp_pair(rc->ctx, 0x92, rc->down_sec, rc->down_pub) &&
             sw_secp_pair(rc->ctx, 0x93, rc->other_sec, rc->other_pub) &&
             memcmp(rc->up_pub, rc->other_pub, 33) != 0);
    rc->up = vcs_swarm_receipt_session_open_secret(rc->up_sec);
    rc->down = vcs_swarm_receipt_session_open_secret(rc->down_sec);
    rc->stranger = vcs_swarm_receipt_session_open_secret(rc->other_sec);
    uint8_t got[33];
    SW_CHECK("session: open secrets",
             rc->up && rc->down && rc->stranger &&
             vcs_swarm_receipt_session_local_pub(rc->up, got) &&
             memcmp(got, rc->up_pub, 33) == 0 &&
             vcs_swarm_receipt_session_local_pub(rc->down, got) &&
             memcmp(got, rc->down_pub, 33) == 0);

    uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES];
    size_t ilen = 0;
    rc->peer = 77;
    SW_CHECK("session: seeder identity once",
             vcs_swarm_receipt_identity_take(rc->up, rc->peer, ident,
                                             sizeof(ident), &ilen) &&
             ilen == VCS_SWARM_RECEIPT_IDENTITY_BYTES);
    SW_CHECK("session: seeder identity not resent",
             !vcs_swarm_receipt_identity_take(rc->up, rc->peer, ident,
                                              sizeof(ident), &ilen));
    SW_CHECK("session: leecher notes seeder",
             vcs_swarm_receipt_identity_note(rc->down, rc->peer, ident,
                                             ilen));
    SW_CHECK("session: leecher identity",
             vcs_swarm_receipt_identity_take(rc->down, rc->peer, ident,
                                             sizeof(ident), &ilen));
    SW_CHECK("session: seeder notes leecher",
             vcs_swarm_receipt_identity_note(rc->up, rc->peer, ident, ilen));
    return failures;
}

static int session_case_offer_and_complete(struct receipt_session_ctx *rc,
                                            struct sw_node *seeder,
                                            struct sw_node *leecher)
{
    int failures = 0;
    memset(&rc->seed_x, 0, sizeof(rc->seed_x));
    memset(&rc->leech_x, 0, sizeof(rc->leech_x));
    memset(rc->seed_x.package_root, 0x44, 32);
    memcpy(rc->leech_x.package_root, rc->seed_x.package_root, 32);
    rc->seed_x.served = 4096;
    rc->leech_x.fetched = 4096;

    SW_CHECK("session: seeder offers",
             vcs_swarm_receipt_session_offer(rc->up, &rc->seed_x, rc->peer,
                                             SW_DAY, rc->offer));
    SW_CHECK("session: second identical offer withheld",
             !vcs_swarm_receipt_session_offer(rc->up, &rc->seed_x, rc->peer,
                                              SW_DAY, rc->offer));
    rc->reply = NULL;
    rc->reply_len = 0;
    SW_CHECK("session: leecher completes",
             vcs_swarm_receipt_session_handle(
                 rc->down, leecher->book, &rc->leech_x, rc->peer, SW_DAY,
                 rc->offer, sizeof(rc->offer), &rc->reply, &rc->reply_len) ==
                 VCS_SWARM_RECEIPT_OK &&
             rc->reply && rc->reply_len == VCS_SERVICE_RECEIPT_WIRE_BYTES);
    SW_CHECK("session: seeder accepts completed",
             vcs_swarm_receipt_session_handle(
                 rc->up, seeder->book, &rc->seed_x, rc->peer, SW_DAY,
                 rc->reply, rc->reply_len, NULL, NULL) ==
                 VCS_SWARM_RECEIPT_OK);
    SW_CHECK("session: both settled",
             vcs_swarm_receipt_session_settled(rc->up, rc->peer) &&
             vcs_swarm_receipt_session_settled(rc->down, rc->peer));
    return failures;
}

static int session_case_replay_and_refusals(struct receipt_session_ctx *rc,
                                             struct sw_node *seeder,
                                             struct sw_node *leecher)
{
    int failures = 0;
    SW_CHECK("session: replay is duplicate",
             vcs_swarm_receipt_session_handle(
                 rc->up, seeder->book, &rc->seed_x, rc->peer, SW_DAY,
                 rc->reply, rc->reply_len, NULL, NULL) ==
                 VCS_SWARM_RECEIPT_DUPLICATE);
    struct vcs_swarm_transfer grown = rc->leech_x;
    grown.fetched = rc->leech_x.fetched + 1;
    SW_CHECK("session: superseded offer is stale",
             vcs_swarm_receipt_session_handle(
                 rc->down, leecher->book, &grown, rc->peer, SW_DAY,
                 rc->offer, sizeof(rc->offer), NULL, NULL) ==
                 VCS_SWARM_RECEIPT_STALE);
    SW_CHECK("session: stranger refused",
             vcs_swarm_receipt_session_handle(
                 rc->stranger, seeder->book, &rc->seed_x, rc->peer, SW_DAY,
                 rc->reply, rc->reply_len, NULL, NULL) ==
                 VCS_SWARM_RECEIPT_NOT_PARTY);
    uint8_t tamper[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    memcpy(tamper, rc->offer, sizeof(tamper));
    tamper[40] ^= 0xff;
    enum vcs_swarm_receipt_status tst = vcs_swarm_receipt_session_handle(
        rc->down, leecher->book, &rc->leech_x, 78, SW_DAY, tamper,
        sizeof(tamper), NULL, NULL);
    SW_CHECK("session: tampered offer refused",
             tst == VCS_SWARM_RECEIPT_UNVERIFIED ||
             tst == VCS_SWARM_RECEIPT_NOT_PARTY);
    free(rc->reply);
    return failures;
}

static int session_case_persist(struct sw_node *seeder)
{
    int failures = 0;
    struct vcs_swarm_receipt_session *persisted =
        vcs_swarm_receipt_session_open(seeder->zcode_dir);
    uint8_t pub_a[33], pub_b[33];
    SW_CHECK("session: persist open",
             persisted &&
             vcs_swarm_receipt_session_local_pub(persisted, pub_a));
    vcs_swarm_receipt_session_free(persisted);
    persisted = vcs_swarm_receipt_session_open(seeder->zcode_dir);
    SW_CHECK("session: persist reload",
             persisted &&
             vcs_swarm_receipt_session_local_pub(persisted, pub_b) &&
             memcmp(pub_a, pub_b, 33) == 0);
    vcs_swarm_receipt_session_free(persisted);
    return failures;
}

static int session_case_observation_identity(struct receipt_session_ctx *rc)
{
    int failures = 0;
    uint8_t root[32], ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES];
    uint64_t bytes = 0;
    size_t len = 0;
    SW_CHECK("observation: duplicate preserves accepted values",
             vcs_swarm_receipt_session_last_accepted(rc->up, rc->peer,
                                                      root, &bytes) &&
             !memcmp(root, rc->seed_x.package_root, 32) && bytes == 4096);
    SW_CHECK("observation: unknown peer has no evidence",
             !vcs_swarm_receipt_session_last_accepted(rc->up, rc->peer + 1,
                                                       root, &bytes));
    SW_CHECK("observation: another key is noted on the same peer id",
             vcs_swarm_receipt_identity_encode(rc->stranger, ident,
                                                sizeof(ident), &len) &&
             vcs_swarm_receipt_identity_note(rc->up, rc->peer, ident, len));
    SW_CHECK("observation: rebound key cannot inherit the receipt",
             vcs_swarm_receipt_session_settled(rc->up, rc->peer) &&
             !vcs_swarm_receipt_session_last_accepted(rc->up, rc->peer,
                                                       root, &bytes));
    struct vcs_swarm_receipt_session *fresh =
        vcs_swarm_receipt_session_open_secret(rc->up_sec);
    SW_CHECK("observation: a fresh session has no inherited evidence",
             fresh && !vcs_swarm_receipt_session_last_accepted(
                          fresh, rc->peer, root, &bytes));
    vcs_swarm_receipt_session_free(fresh);
    return failures;
}

static int session_case_delayed_credit(struct receipt_session_ctx *rc,
                                        struct sw_node *seeder,
                                        struct sw_node *leecher)
{
    int failures = 0;
    size_t seed_events = vcs_service_book_event_count(seeder->book);
    size_t leech_events = vcs_service_book_event_count(leecher->book);
    SW_CHECK("delayed: completed receipt replay is duplicate at both ends",
             vcs_swarm_receipt_session_handle(
                 rc->up, seeder->book, &rc->seed_x, rc->peer, SW_DAY,
                 rc->reply, rc->reply_len, NULL, NULL) ==
                 VCS_SWARM_RECEIPT_DUPLICATE &&
             vcs_swarm_receipt_session_handle(
                 rc->down, leecher->book, &rc->leech_x, rc->peer, SW_DAY,
                 rc->reply, rc->reply_len, NULL, NULL) ==
                 VCS_SWARM_RECEIPT_DUPLICATE);
    SW_CHECK("delayed: replay adds no credit events",
             seed_events > 0 && leech_events > 0 &&
             vcs_service_book_event_count(seeder->book) == seed_events &&
             vcs_service_book_event_count(leecher->book) == leech_events);
    /* Each local book records its transfer with the counterparty key. */
    struct vcs_service_key_totals up_totals, down_totals;
    SW_CHECK("delayed: exact verified bytes credited",
             vcs_service_key_totals(seeder->book, rc->down_pub, SW_DAY,
                                    &up_totals) &&
             vcs_service_key_totals(leecher->book, rc->up_pub, SW_DAY,
                                    &down_totals) &&
             up_totals.verified_bytes_uploaded == 4096 &&
             down_totals.verified_bytes_downloaded == 4096);
    return failures;
}

static int session_case_accepted_dump(struct receipt_session_ctx *rc)
{
    int failures = 0;
    uint8_t root[32];
    uint64_t bytes = 0;
    SW_CHECK("delayed: both peers expose the accepted root and bytes",
             vcs_swarm_receipt_session_last_accepted(rc->up, rc->peer, root, &bytes) &&
             !memcmp(root, rc->seed_x.package_root, 32) && bytes == 4096 &&
             vcs_swarm_receipt_session_last_accepted(rc->down, rc->peer, root, &bytes) &&
             !memcmp(root, rc->leech_x.package_root, 32) && bytes == 4096);
    struct json_value dump;
    json_init(&dump);
    bool dumped = boot_zcode_swarm_receipt_dump_session_json(&dump, rc->down);
    const struct json_value *rows = json_get(&dump, "peers");
    const struct json_value *row = rows ? json_at(rows, 0) : NULL;
    char expected_root[65];
    zcl_hex_encode(rc->leech_x.package_root, 32, expected_root);
    const char *shown_root = row ? json_get_str(json_get(row, "last_accepted_root")) : NULL;
    const char *shown_bytes = row ? json_get_str(json_get(row, "last_accepted_bytes")) : NULL;
    SW_CHECK("delayed: dump exposes the exact accepted observation",
             dumped && shown_root && shown_bytes &&
             !strcmp(shown_root, expected_root) && !strcmp(shown_bytes, "4096"));
    json_free(&dump);
    return failures;
}

static int session_case_ahead_preserves(struct receipt_session_ctx *rc,
                                         struct sw_node *leecher)
{
    int failures = 0;
    uint8_t root[32];
    uint64_t bytes = 0;
    struct vcs_swarm_transfer ahead = rc->seed_x;
    ahead.served++;
    SW_CHECK("delayed: a newer sender offer is created",
             vcs_swarm_receipt_session_offer(rc->up, &ahead, rc->peer,
                                             SW_DAY, rc->offer));
    SW_CHECK("delayed: ahead offer cannot overwrite accepted evidence",
             vcs_swarm_receipt_session_handle(
                 rc->down, leecher->book, &rc->leech_x, rc->peer, SW_DAY,
                 rc->offer, sizeof(rc->offer), NULL, NULL) ==
                 VCS_SWARM_RECEIPT_BYTES_MISMATCH &&
             vcs_swarm_receipt_session_last_accepted(rc->down, rc->peer, root, &bytes) &&
             !memcmp(root, rc->leech_x.package_root, 32) && bytes == 4096);
    return failures;
}

/* A receipt may precede verified DATA accounting. Keep the session alive:
 * the receiver's ordinary offer after catch-up must settle the exact count,
 * even though the sender withholds its unchanged offer. */
static int session_case_delayed_verification(struct receipt_session_ctx *rc,
                                             struct sw_node *seeder,
                                             struct sw_node *leecher)
{
    int failures = 0;
    memset(&rc->seed_x, 0, sizeof(rc->seed_x));
    memset(&rc->leech_x, 0, sizeof(rc->leech_x));
    memset(rc->seed_x.package_root, 0x45, 32);
    memcpy(rc->leech_x.package_root, rc->seed_x.package_root, 32);
    rc->seed_x.served = 4096;
    rc->leech_x.fetched = 106;
    rc->reply = NULL;
    rc->reply_len = 0;
    uint8_t accepted_root[32];
    uint64_t accepted_bytes = 0;
    SW_CHECK("delayed: no accepted observation before a receipt",
             !vcs_swarm_receipt_session_last_accepted(
                 rc->down, rc->peer, accepted_root, &accepted_bytes));
    SW_CHECK("delayed: sender offers final count",
             vcs_swarm_receipt_session_offer(rc->up, &rc->seed_x, rc->peer,
                                             SW_DAY, rc->offer));
    SW_CHECK("delayed: ahead receipt refused without countersigning",
             vcs_swarm_receipt_session_handle(
                 rc->down, leecher->book, &rc->leech_x, rc->peer, SW_DAY,
                 rc->offer, sizeof(rc->offer), &rc->reply, &rc->reply_len) ==
                 VCS_SWARM_RECEIPT_BYTES_MISMATCH &&
             !rc->reply && rc->reply_len == 0);
    SW_CHECK("delayed: no settlement or credit before verification",
             !vcs_swarm_receipt_session_settled(rc->up, rc->peer) &&
             !vcs_swarm_receipt_session_settled(rc->down, rc->peer) &&
             vcs_service_book_event_count(seeder->book) == 0 &&
             vcs_service_book_event_count(leecher->book) == 0);
    free(rc->reply);
    rc->reply = NULL;
    rc->reply_len = 0;

    rc->leech_x.fetched = rc->seed_x.served;
    SW_CHECK("delayed: unchanged sender offer still withheld",
             !vcs_swarm_receipt_session_offer(rc->up, &rc->seed_x, rc->peer,
                                              SW_DAY, rc->offer));
    SW_CHECK("delayed: verified receiver offers matching count",
             vcs_swarm_receipt_session_offer(rc->down, &rc->leech_x,
                                             rc->peer, SW_DAY, rc->offer));
    SW_CHECK("delayed: sender completes receiver offer",
             vcs_swarm_receipt_session_handle(
                 rc->up, seeder->book, &rc->seed_x, rc->peer, SW_DAY,
                 rc->offer, sizeof(rc->offer), &rc->reply, &rc->reply_len) ==
                 VCS_SWARM_RECEIPT_OK &&
             rc->reply && rc->reply_len == VCS_SERVICE_RECEIPT_WIRE_BYTES);
    SW_CHECK("delayed: receiver accepts completed receipt",
             vcs_swarm_receipt_session_handle(
                 rc->down, leecher->book, &rc->leech_x, rc->peer, SW_DAY,
                 rc->reply, rc->reply_len, NULL, NULL) == VCS_SWARM_RECEIPT_OK);
    SW_CHECK("delayed: both peers settled",
             vcs_swarm_receipt_session_settled(rc->up, rc->peer) &&
             vcs_swarm_receipt_session_settled(rc->down, rc->peer));
    failures += session_case_accepted_dump(rc);
    failures += session_case_delayed_credit(rc, seeder, leecher);
    free(rc->reply);
    rc->reply = NULL;
    failures += session_case_ahead_preserves(rc, leecher);
    return failures;
}

static int test_receipt_session_churn_and_fail_closed_bind(
    const struct receipt_session_ctx *rc, struct vcs_service_book *book)
{
    int failures = 0;
    struct vcs_swarm_receipt_session *s =
        vcs_swarm_receipt_session_open_secret(rc->down_sec);
    struct vcs_swarm_transfer grown = rc->leech_x;
    grown.fetched++;
    bool churned = s != NULL;
    for (uint64_t peer = 1; peer <= VCS_SWARM_MAX_PEERS; peer++) {
        churned &= vcs_swarm_receipt_session_handle(
            s, book, &grown, peer, SW_DAY, rc->offer, sizeof(rc->offer),
            NULL, NULL) == VCS_SWARM_RECEIPT_STALE;
        vcs_swarm_receipt_session_peer_drop(s, peer);
    }
    const uint64_t next = VCS_SWARM_MAX_PEERS + 1u;
    uint8_t got[33];
    SW_CHECK("session: 64 disconnected peers release slots for peer 65",
             churned && vcs_swarm_receipt_session_handle(
                 s, book, &grown, next, SW_DAY, rc->offer, sizeof(rc->offer),
                 NULL, NULL) == VCS_SWARM_RECEIPT_STALE &&
             vcs_swarm_receipt_session_remote_pub(s, next, got) &&
             memcmp(got, rc->up_pub, sizeof(got)) == 0);
    vcs_swarm_receipt_session_peer_drop(s, next);

    bool full = s != NULL;
    for (uint64_t peer = 1; peer <= VCS_SWARM_MAX_PEERS; peer++)
        full &= vcs_swarm_receipt_session_handle(
            s, book, &grown, peer, SW_DAY, rc->offer, sizeof(rc->offer),
            NULL, NULL) == VCS_SWARM_RECEIPT_STALE;
    uint8_t *reply = NULL;
    size_t reply_len = 1;
    SW_CHECK("session: full table refuses peer 200 without co-signing",
             full && vcs_swarm_receipt_session_handle(
                 s, book, &rc->leech_x, 200, SW_DAY, rc->offer,
                 sizeof(rc->offer), &reply, &reply_len) ==
                 VCS_SWARM_RECEIPT_NOT_PARTY && !reply && reply_len == 0);
    free(reply);
    vcs_swarm_receipt_session_free(s);
    return failures;
}

struct membership_lock_probe {
    zcl_mutex_t *lock;
    bool available;
};

static void *membership_probe_nodes_lock(void *arg)
{
    struct membership_lock_probe *probe = arg;
    probe->available = zcl_mutex_trylock(probe->lock);
    if (probe->available)
        zcl_mutex_unlock(probe->lock);
    return NULL;
}

static uint64_t membership_score(const uint8_t key[33], void *arg)
{
    (void)key;
    struct membership_lock_probe *probe = arg;
    pthread_t thread;
    if (pthread_create(&thread, NULL, membership_probe_nodes_lock, probe) == 0)
        (void)pthread_join(thread, NULL);
    return SW_CONTRIBUTOR_SCORE;
}

static bool membership_announced(struct vcs_swarm_engine *engine,
                                 uint64_t peer, const uint8_t root[32])
{
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    uint64_t target = 0;
    size_t len = 0;
    struct vcs_package_swarm_message msg;
    return vcs_swarm_engine_next_outbound(engine, peer, &target, frame, &len) &&
           target == peer && vcs_package_swarm_parse(frame, len, &msg) &&
           msg.type == VCS_PACKAGE_SWARM_ANNOUNCE &&
           memcmp(msg.body.announce.package_root, root, 32) == 0;
}

static bool membership_receipt_count(size_t count)
{
    struct json_value state = {0};
    bool ok = boot_zcode_swarm_receipt_dump_state_json(&state, NULL) &&
              json_get_bool(json_get(&state, "present")) &&
              json_size(json_get(&state, "peers")) == count;
    json_free(&state);
    return ok;
}

static int test_membership_drop_and_announce(struct sw_node *seed,
                                              const uint8_t remote_pub[33])
{
    int failures = 0;
    struct p2p_node node = {
        .id = 97, .services = NODE_ZCL23, .addr_name = "198.51.100.9:8233",
    };
    atomic_init(&node.state, PEER_HANDSHAKE_COMPLETE);
    struct p2p_node *nodes[] = { &node };
    struct net_manager nm = { .nodes = nodes, .num_nodes = 1 };
    struct msg_processor mp = { .net_mgr = &nm };
    zcl_mutex_init(&nm.cs_nodes);
    struct membership_lock_probe probe = { .lock = &nm.cs_nodes };
    struct vcs_swarm_engine *engine = vcs_swarm_engine_create(
        seed->store, seed->book, seed->zcode_dir, membership_score, &probe);
    struct vcs_zcode_work_node *work = vcs_zcode_work_node_create();
    uint8_t root[32];
    bool ready = engine && work && sw_seed_in_tree_package(
        seed, "contexts/commons/packages/zhex", 0x61, 1, root);
    SW_CHECK("membership: announce fixture ready", ready);
    if (ready) {
        uint64_t peer = boot_zcode_swarm_peer_id(&node);
        uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES] =
            VCS_SWARM_RECEIPT_IDENTITY_MAGIC;
        memcpy(ident + 4, remote_pub, 33);
        boot_zcode_swarm_lock();
        boot_zcode_swarm_sync_membership(&mp, engine, work);
        bool consumed = boot_zcode_swarm_receipt_frame(
            &mp, &node, engine, seed->book, seed->zcode_dir, ident,
            sizeof(ident), SW_DAY);
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        SW_CHECK("membership: peer registration releases cs_nodes",
                 probe.available);
        SW_CHECK("membership: sync queues the package announcement",
                 membership_announced(engine, peer, root));
        SW_CHECK("membership: receipt identity is present",
                 consumed && membership_receipt_count(1));

        atomic_store(&node.disconnect, true);
        boot_zcode_swarm_lock();
        boot_zcode_swarm_sync_membership(&mp, engine, work);
        zcl_mutex_unlock(&zcode_swarm_lock_state);
        SW_CHECK("membership: disconnect removes engine and receipt peers",
                 !vcs_swarm_engine_peer_known(engine, peer) &&
                 membership_receipt_count(0));
        boot_zcode_swarm_lock();
        boot_zcode_swarm_receipt_close();
        zcl_mutex_unlock(&zcode_swarm_lock_state);
    }
    vcs_zcode_work_node_free(work);
    vcs_swarm_engine_free(engine);
    zcl_mutex_destroy(&nm.cs_nodes);
    return failures;
}

static bool adapter_frame(struct sw_node *n, struct p2p_node *node,
                          const uint8_t *wire, size_t len, int64_t day)
{
    boot_zcode_swarm_lock();
    bool consumed = boot_zcode_swarm_receipt_frame(
        NULL, node, n->engine, n->book, n->zcode_dir, wire, len, day);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return consumed;
}

static void adapter_clear_send(struct p2p_node *node)
{
    while (node->send_head) {
        struct send_segment *seg = node->send_head;
        node->send_head = seg->next;
        send_segment_free(seg);
    }
    node->send_tail = NULL;
    node->send_size = 0;
}

static bool adapter_reply(struct sw_node *n, struct p2p_node *node,
                          const uint8_t *wire, int64_t day, bool expect_reply)
{
    struct msg_processor mp = { .params = chain_params_get() };
    node->socket = ZCL_INVALID_SOCKET;
    zcl_mutex_init(&node->cs_send);
    boot_zcode_swarm_lock();
    bool ok = mp.params && boot_zcode_swarm_receipt_frame(
        &mp, node, n->engine, n->book, n->zcode_dir, wire,
        VCS_SERVICE_RECEIPT_WIRE_BYTES, day);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    struct send_segment *seg = node->send_head;
    if (expect_reply) {
        struct vcs_service_receipt offer, full;
        uint8_t wanted[32], received[32];
        ok = ok && seg && !seg->next &&
             seg->size == MSG_HEADER_SIZE + VCS_SERVICE_RECEIPT_WIRE_BYTES &&
             vcs_service_receipt_parse(wire, VCS_SERVICE_RECEIPT_WIRE_BYTES, &offer)
                 == VCS_SERVICE_RECEIPT_OK &&
             vcs_service_receipt_verify(seg->data + MSG_HEADER_SIZE,
                                        seg->size - MSG_HEADER_SIZE, &full)
                 == VCS_SERVICE_RECEIPT_OK;
        if (ok) {
            vcs_service_receipt_id(&offer, wanted);
            vcs_service_receipt_id(&full, received);
            ok = !memcmp(wanted, received, sizeof(wanted));
        }
    } else {
        ok = ok && !seg;
    }
    adapter_clear_send(node);
    zcl_mutex_destroy(&node->cs_send);
    return ok;
}

static bool adapter_serve(struct sw_node *n, uint64_t peer, int64_t day,
                          const uint8_t *root, unsigned request,
                          struct vcs_swarm_transfer *xfer)
{
    struct vcs_package_swarm_message want = {.type = VCS_PACKAGE_SWARM_WANT};
    want.body.want.request_id = 91000 + request;
    want.body.want.object_kind = VCS_PACKAGE_SWARM_OBJECT_MANIFEST;
    want.body.want.file_index = UINT32_MAX;
    want.body.want.chunk_index = UINT32_MAX;
    uint8_t wire[512];
    size_t len = 0;
    if (root)
        memcpy(want.body.want.package_root, root, 32);
    else if (!sw_seed_in_tree_package(n, "contexts/commons/packages/zhex", 0x61,
                                      1, want.body.want.package_root))
        return false;
    if (!vcs_package_swarm_serialize(&want, wire, sizeof(wire), &len))
        return false;
    struct vcs_swarm_frame_result res = vcs_swarm_engine_handle_frame(
        n->engine, peer, wire, len, day, request);
    bool served = res.reply && res.penalty == VCS_SWARM_PENALTY_NONE;
    free(res.reply);
    return served && vcs_swarm_engine_transfer_snapshot(n->engine, peer, xfer);
}

static bool adapter_conflicted(const struct vcs_service_receipt *expected,
                               const struct vcs_service_receipt *received)
{
    struct json_value state = {0};
    uint8_t id[32];
    char a[65], b[65];
    vcs_service_receipt_id(expected, id);
    zcl_hex_encode(id, 32, a);
    vcs_service_receipt_id(received, id);
    zcl_hex_encode(id, 32, b);
    bool ok = boot_zcode_swarm_receipt_dump_state_json(&state, NULL);
    const struct json_value *row = json_at(json_get(&state, "peers"), 0);
    const char *first = json_get_str(json_get(row, "expected_id"));
    const char *second = json_get_str(json_get(row, "conflicting_id"));
    ok = ok && first && second && !strcmp(first, a) && !strcmp(second, b) &&
         json_get_bool(json_get(row, "have_remote")) &&
         json_get_bool(json_get(row, "conflict")) &&
         !json_get_bool(json_get(row, "settled")) &&
         json_get(row, "last_accepted_root");
    json_free(&state);
    return ok;
}

static bool adapter_offer(struct receipt_session_ctx *rc,
                          struct vcs_service_receipt *body, uint8_t *wire)
{
    return vcs_service_receipt_sign(body, VCS_SERVICE_RECEIPT_DOWNLOADER,
                                    rc->ctx, rc->down_sec) == VCS_SERVICE_RECEIPT_OK &&
           vcs_service_receipt_serialize(body, wire, VCS_SERVICE_RECEIPT_WIRE_BYTES)
               == VCS_SERVICE_RECEIPT_OK;
}

static bool adapter_survivor(uint64_t peer)
{
    struct json_value state = {0};
    bool ok = boot_zcode_swarm_receipt_dump_state_json(&state, NULL);
    const struct json_value *peers = json_get(&state, "peers");
    const struct json_value *row = json_at(peers, 1);
    ok = ok && json_size(peers) == 2 &&
         json_get_int(json_get(row, "peer_id")) == (int64_t)peer &&
         json_get_bool(json_get(row, "have_remote")) &&
         !json_get_bool(json_get(row, "conflict"));
    json_free(&state);
    return ok;
}

static int adapter_registration_failure(struct sw_node *n, struct p2p_node *node,
                                        const uint8_t remote[33])
{
    int failures = 0;
    struct p2p_node honest = {
        .id = 801, .services = NODE_ZCL23, .addr_name = "198.51.100.8:8233",
    };
    struct p2p_node fresh = {
        .id = 802, .services = NODE_ZCL23, .addr_name = "198.51.100.7:8233",
    };
    atomic_init(&honest.state, PEER_HANDSHAKE_COMPLETE);
    atomic_init(&fresh.state, PEER_HANDSHAKE_COMPLETE);
    struct vcs_zcode_work_node *work = vcs_zcode_work_node_create();
    if (!work)
        return 1;
    uint64_t survivor = boot_zcode_swarm_peer_id(&honest);
    uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES] = VCS_SWARM_RECEIPT_IDENTITY_MAGIC;
    memcpy(ident + 4, remote, 33);
    boot_zcode_swarm_lock();
    bool ready = boot_zcode_swarm_add_peer(n->engine, work, &honest, false);
    for (unsigned i = 1; ready && i < VCS_ZCODE_WORK_NODE_MAX_PEERS; i++)
        ready = vcs_zcode_work_node_peer_add(work, 10000u + i);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    adapter_frame(n, &honest, ident, sizeof(ident), SW_DAY + 1);
    uint8_t key[33];
    SW_CHECK("adapter: work table full with live survivor and valid peer keys",
             ready && adapter_survivor(survivor) &&
             boot_zcode_swarm_peer_key(node, key) && boot_zcode_swarm_peer_key(&fresh, key));
    boot_zcode_swarm_lock();
    bool known_failed = !boot_zcode_swarm_add_peer(n->engine, work, node, false);
    bool fresh_failed = !boot_zcode_swarm_add_peer(n->engine, work, &fresh, false);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    adapter_frame(n, node, ident, sizeof(ident), SW_DAY + 1);
    SW_CHECK("adapter: failed registration rolls back only the new peer",
             known_failed && fresh_failed &&
             vcs_swarm_engine_peer_known(n->engine, boot_zcode_swarm_peer_id(node)) &&
             !vcs_swarm_engine_peer_known(n->engine, boot_zcode_swarm_peer_id(&fresh)));
    SW_CHECK("adapter: honest peer retains membership and identity",
             vcs_swarm_engine_peer_known(n->engine, survivor) && adapter_survivor(survivor));
    vcs_zcode_work_node_free(work);
    return failures;
}

static int adapter_same_day_growth(struct sw_node *n, struct p2p_node *node,
                                   struct receipt_session_ctx *rc,
                                   const struct vcs_service_receipt *original,
                                   uint8_t *wire, uint64_t credited)
{
    int failures = 0;
    uint64_t peer = boot_zcode_swarm_peer_id(node);
    int64_t day = SW_DAY + 1;
    struct vcs_swarm_transfer grown;
    struct vcs_service_key_totals after;
    enum vcs_service_receipt_role role;
    struct vcs_service_receipt next;
    if (!adapter_serve(n, peer, day, original->package_root, 4, &grown) ||
        grown.served <= original->verified_bytes ||
        !vcs_swarm_receipt_draft(&grown, original->uploader_pubkey, rc->down_pub,
                                 day, day, &next, &role))
        return failures + 1;
    size_t events = vcs_service_book_event_count(n->book);
    SW_CHECK("adapter: original reply still recoverable after growth",
             adapter_reply(n, node, wire, day, true));
    SW_CHECK("adapter: same-day growth refused without reply or credit",
             adapter_offer(rc, &next, wire) && adapter_reply(n, node, wire, day, false) &&
             vcs_service_book_event_count(n->book) == events &&
             vcs_service_key_totals(n->book, rc->down_pub, day, &after) &&
             after.verified_bytes_uploaded == credited);
    return failures;
}

static int adapter_reconnect(struct sw_node *n, struct p2p_node *node,
                             struct receipt_session_ctx *rc,
                             struct vcs_service_receipt good, uint64_t credited)
{
    int failures = 0;
    uint64_t peer = boot_zcode_swarm_peer_id(node);
    int64_t day = SW_DAY + 1;
    uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES] = VCS_SWARM_RECEIPT_IDENTITY_MAGIC;
    memcpy(ident + 4, rc->down_pub, 33);
    atomic_store(&node->disconnect, true);
    adapter_frame(n, node, ident, sizeof(ident), day);
    vcs_swarm_engine_peer_drop(n->engine, peer);
    atomic_store(&node->disconnect, false);
    struct vcs_swarm_transfer fresh;
    struct vcs_service_receipt next;
    struct vcs_service_key_totals after;
    enum vcs_service_receipt_role role;
    uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    if (!vcs_swarm_engine_peer_add(n->engine, peer, rc->up_pub) ||
        !adapter_frame(n, node, ident, sizeof(ident), day) ||
        !adapter_serve(n, peer, day, good.package_root, 3, &fresh) ||
        !vcs_swarm_receipt_draft(&fresh, good.uploader_pubkey, rc->down_pub,
                                 day, day, &next, &role) || !adapter_offer(rc, &next, wire))
        return 1;
    /* Serving the manifest records a separate upload for the engine peer. */
    size_t events = vcs_service_book_event_count(n->book);
    credited += fresh.served;
    SW_CHECK("adapter: reconnect settles a fresh transfer",
             adapter_reply(n, node, wire, day, true) &&
             vcs_service_book_event_count(n->book) == events + 1 &&
             vcs_service_key_totals(n->book, rc->down_pub, day, &after) &&
             after.verified_bytes_uploaded == credited);
    /* A duplicate book entry leaves the same empty reply cache as a
     * post-commit allocation failure. Recreate that state without fault injection. */
    boot_zcode_swarm_lock();
    boot_zcode_swarm_receipt_peer_drop(peer);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    SW_CHECK("adapter: retry rebuilds a missing reply for an existing credit",
             adapter_frame(n, node, ident, sizeof(ident), day) &&
             adapter_frame(n, node, wire, sizeof(wire), day) &&
             adapter_reply(n, node, wire, day, true) &&
             vcs_service_book_event_count(n->book) == events + 1);
    return failures + adapter_same_day_growth(n, node, rc, &next, wire, credited);
}

static int adapter_rollover(struct sw_node *n, struct p2p_node *node,
                            struct receipt_session_ctx *rc,
                            struct vcs_service_receipt good, uint64_t credited)
{
    int failures = 0;
    uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    struct vcs_service_key_totals after;
    size_t events = vcs_service_book_event_count(n->book);
    good.day_start = good.day_end = SW_DAY + 1;
    SW_CHECK("adapter: same nonce signed for next day",
             adapter_offer(rc, &good, wire) &&
             vcs_service_receipt_verify_role(&good, VCS_SERVICE_RECEIPT_DOWNLOADER)
                 == VCS_SERVICE_RECEIPT_OK);
    SW_CHECK("adapter: rollover replay consumed without a second credit",
             adapter_reply(n, node, wire, SW_DAY + 1, false) &&
             vcs_service_book_event_count(n->book) == events &&
             vcs_service_key_totals(n->book, rc->down_pub, SW_DAY + 1, &after) &&
             after.verified_bytes_uploaded == credited);
    struct vcs_swarm_transfer grown;
    struct vcs_service_receipt next;
    enum vcs_service_receipt_role role;
    if (!adapter_serve(n, boot_zcode_swarm_peer_id(node), SW_DAY + 1,
                       good.package_root, 2, &grown) ||
        grown.served <= good.verified_bytes ||
        !vcs_swarm_receipt_draft(&grown, good.uploader_pubkey, rc->down_pub,
                                 SW_DAY + 1, SW_DAY + 1, &next, &role) ||
        !memcmp(next.session_nonce, good.session_nonce, 32) ||
        !adapter_offer(rc, &next, wire))
        return failures + 1;
    events = vcs_service_book_event_count(n->book);
    SW_CHECK("adapter: larger signed cumulative receipt cannot credit earlier bytes again",
             adapter_reply(n, node, wire, SW_DAY + 1, false) &&
             vcs_service_book_event_count(n->book) == events &&
             vcs_service_key_totals(n->book, rc->down_pub, SW_DAY + 1, &after) &&
             after.verified_bytes_uploaded == credited);
    good = next;
    struct vcs_service_receipt other = good;
    other.session_nonce[0] ^= 1;
    SW_CHECK("adapter: signed conflicting body", adapter_offer(rc, &other, wire));
    adapter_frame(n, node, wire, sizeof(wire), SW_DAY + 1);
    SW_CHECK("adapter: retry original", adapter_offer(rc, &good, wire));
    adapter_frame(n, node, wire, sizeof(wire), SW_DAY + 1);
    SW_CHECK("adapter: conflict retains both ids and supersedes settlement",
             adapter_conflicted(&good, &other) &&
             vcs_service_key_totals(n->book, rc->down_pub, SW_DAY + 1, &after) &&
             after.verified_bytes_uploaded == credited);
    failures += adapter_registration_failure(n, node, rc->other_pub);
    SW_CHECK("adapter: failed re-registration preserves pin and conflict evidence",
             adapter_conflicted(&good, &other));
    failures += adapter_reconnect(n, node, rc, good, credited);
    return failures;
}

static int adapter_exchange(struct sw_node *n, struct p2p_node *node,
                            struct receipt_session_ctx *rc)
{
    int failures = 0;
    struct vcs_swarm_transfer xfer;
    struct vcs_service_receipt good;
    enum vcs_service_receipt_role role;
    uint8_t local[33], wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    struct vcs_swarm_receipt_session *s = vcs_swarm_receipt_session_open(n->zcode_dir);
    bool ready = vcs_swarm_receipt_session_local_pub(s, local);
    vcs_swarm_receipt_session_free(s);
    if (!ready || !adapter_serve(n, boot_zcode_swarm_peer_id(node), SW_DAY, NULL, 1, &xfer) ||
        !vcs_swarm_receipt_draft(&xfer, local, rc->down_pub, SW_DAY, SW_DAY,
                                 &good, &role) || !adapter_offer(rc, &good, wire))
        return 1;
    struct vcs_service_key_totals before = {0}, after;
    SW_CHECK("adapter: baseline", vcs_service_key_totals(n->book, rc->down_pub,
                                                          SW_DAY, &before));
    wire[sizeof(wire) - 1] ^= 1;
    adapter_frame(n, node, wire, sizeof(wire), SW_DAY);
    struct vcs_service_receipt other = good;
    other.package_root[0] ^= 1;
    SW_CHECK("adapter: signed other root", adapter_offer(rc, &other, wire));
    adapter_frame(n, node, wire, sizeof(wire), SW_DAY);
    SW_CHECK("adapter: invalid signature and other root earn no credit",
             vcs_service_key_totals(n->book, rc->down_pub, SW_DAY, &after) &&
             after.verified_bytes_uploaded == before.verified_bytes_uploaded);
    SW_CHECK("adapter: canonical offer", adapter_offer(rc, &good, wire));
    adapter_frame(n, node, wire, sizeof(wire), SW_DAY);
    size_t events = vcs_service_book_event_count(n->book);
    wire[sizeof(wire) - 1] ^= 1;
    SW_CHECK("adapter: invalid signature cannot retrieve a cached reply",
             adapter_reply(n, node, wire, SW_DAY, false));
    wire[sizeof(wire) - 1] ^= 1;
    SW_CHECK("adapter: exact retry recovers signed reply without another event",
             adapter_reply(n, node, wire, SW_DAY, true) &&
             vcs_service_book_event_count(n->book) == events);
    SW_CHECK("adapter: replay credits once",
             vcs_service_key_totals(n->book, rc->down_pub, SW_DAY, &after) &&
             after.verified_bytes_uploaded == before.verified_bytes_uploaded + xfer.served);
    failures += adapter_rollover(n, node, rc, good,
                                 before.verified_bytes_uploaded + xfer.served);
    return failures;
}

static bool adapter_churn(struct sw_node *n, struct p2p_node *node,
                          const uint8_t *ident)
{
    for (unsigned i = 0; i <= VCS_SWARM_MAX_PEERS; i++) {
        vcs_swarm_engine_peer_drop(n->engine, boot_zcode_swarm_peer_id(node));
        node->id++;
        atomic_store(&node->disconnect, false);
        if (!vcs_swarm_engine_peer_add(n->engine, boot_zcode_swarm_peer_id(node),
                                       ident + 4))
            return false;
        adapter_frame(n, node, ident, VCS_SWARM_RECEIPT_IDENTITY_BYTES, SW_DAY);
        if (!membership_receipt_count(2))
            return false;
        atomic_store(&node->disconnect, true);
        adapter_frame(n, node, ident, VCS_SWARM_RECEIPT_IDENTITY_BYTES, SW_DAY);
        if (!membership_receipt_count(1))
            return false;
    }
    return true;
}

static int adapter_membership(struct sw_node *n, struct receipt_session_ctx *rc)
{
    int failures = 0;
    struct p2p_node a = {
        .id = 101, .services = NODE_ZCL23, .addr_name = "198.51.100.9:8233",
    };
    struct p2p_node b = {.id = 102, .services = NODE_ZCL23};
    atomic_init(&a.state, PEER_HANDSHAKE_COMPLETE);
    atomic_init(&b.state, PEER_HANDSHAKE_COMPLETE);
    uint64_t first = boot_zcode_swarm_peer_id(&a);
    uint64_t second = boot_zcode_swarm_peer_id(&b);
    uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES] = VCS_SWARM_RECEIPT_IDENTITY_MAGIC;
    memcpy(ident + 4, rc->down_pub, 33);
    SW_CHECK("adapter: peers registered",
             vcs_swarm_engine_peer_add(n->engine, first, rc->up_pub) &&
             vcs_swarm_engine_peer_add(n->engine, second, rc->other_pub));
    SW_CHECK("adapter: truncated identity consumed",
             adapter_frame(n, &a, ident, sizeof(ident) - 1, SW_DAY));
    adapter_frame(n, &a, ident, sizeof(ident), SW_DAY);
    memcpy(ident + 4, rc->other_pub, 33);
    adapter_frame(n, &a, ident, sizeof(ident), SW_DAY);
    adapter_frame(n, &b, ident, sizeof(ident), INT64_MAX);
    adapter_frame(n, &b, ident, sizeof(ident), SW_DAY - 1);
    SW_CHECK("adapter: rollback and impossible day allocate no peer",
             membership_receipt_count(1));
    adapter_frame(n, &b, ident, sizeof(ident), SW_DAY);
    SW_CHECK("adapter: second member admitted", membership_receipt_count(2));
    atomic_store(&b.disconnect, true);
    adapter_frame(n, &b, ident, sizeof(ident), SW_DAY);
    SW_CHECK("adapter: disconnected member excluded before membership sweep",
             membership_receipt_count(1) &&
             !boot_zcode_swarm_receipt_drain(NULL, &b, n->engine, n->zcode_dir, SW_DAY));
    SW_CHECK("adapter: disconnect churn reuses slots", adapter_churn(n, &b, ident));
    failures += adapter_exchange(n, &a, rc);
    boot_zcode_swarm_lock();
    boot_zcode_swarm_receipt_close();
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    return failures;
}

static bool adapter_equal_transfer(struct sw_node *n, uint64_t peer, struct sw_pkg *p)
{
    sw_announce(n->engine, peer, p);
    if (vcs_swarm_engine_fetch(n->engine, p->root, SW_DAY, 1) != VCS_SWARM_FETCH_OK)
        return false;
    vcs_swarm_engine_tick(n->engine, SW_DAY, 2);
    struct vcs_package_swarm_object want;
    if (sw_drain_wants(n, peer, &want, 1) != 1 ||
        sw_answer(n, peer, &want, p->wire, p->wire_len, UINT32_MAX).penalty !=
            VCS_SWARM_PENALTY_NONE)
        return false;
    /* Complete the store locally so only the manifest crosses the wire. */
    for (size_t i = 0; i < p->count; i++)
        if (vcs_package_store_put_chunk(n->store, p->root, p->manifest.files[i].path,
                                        0, p->contents[i], p->lens[i]) != VCS_PACKAGE_STORE_OK)
            return false;
    struct vcs_swarm_transfer xfer;
    return sw_publish_release(n->store, p->root, 0x61, "swarm-receipt/equal") &&
           adapter_serve(n, peer, SW_DAY, p->root, 91, &xfer) &&
           !memcmp(xfer.package_root, p->root, 32) &&
           xfer.served == p->wire_len && xfer.fetched == p->wire_len;
}

static bool adapter_drain(struct sw_node *n, struct p2p_node *node,
                          struct vcs_service_receipt *offer, bool identity)
{
    struct msg_processor mp = {.params = chain_params_get()};
    boot_zcode_swarm_lock();
    size_t sent = boot_zcode_swarm_receipt_drain(&mp, node, n->engine, n->zcode_dir, SW_DAY);
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    struct send_segment *seg = node->send_head;
    bool ok = sent == (size_t)identity + (offer != NULL);
    if (identity && seg && seg->size == MSG_HEADER_SIZE + VCS_SWARM_RECEIPT_IDENTITY_BYTES &&
        !memcmp(seg->data + MSG_HEADER_SIZE, VCS_SWARM_RECEIPT_IDENTITY_MAGIC, 4))
        seg = seg->next;
    else if (identity)
        ok = false;
    if (offer)
        ok = ok && seg && !seg->next &&
             seg->size == MSG_HEADER_SIZE + VCS_SERVICE_RECEIPT_WIRE_BYTES &&
             vcs_service_receipt_parse(seg->data + MSG_HEADER_SIZE,
                                       seg->size - MSG_HEADER_SIZE, offer) == VCS_SERVICE_RECEIPT_OK;
    else
        ok = ok && !seg;
    adapter_clear_send(node);
    return ok;
}

static bool adapter_queue_full(struct sw_node *n, struct p2p_node *node)
{
    node->send_size = net_send_peer_bytes_hard_cap();
    bool refused = adapter_drain(n, node, NULL, false) &&
                   atomic_load(&node->disconnect_reason) == P2P_DISCONNECT_RESOURCE_LIMIT;
    /* adapter_drain cleared the queue. Keep the same peer for the retry. */
    atomic_store(&node->disconnect_reason, P2P_DISCONNECT_NONE);
    atomic_store(&node->disconnect, false);
    return refused;
}

static bool adapter_equal_offer(struct sw_node *n, struct p2p_node *node,
                                const struct sw_pkg *p, bool upload,
                                struct vcs_service_receipt *offer)
{
    enum vcs_service_receipt_role local = upload ? VCS_SERVICE_RECEIPT_UPLOADER :
                                                  VCS_SERVICE_RECEIPT_DOWNLOADER;
    return adapter_drain(n, node, offer, false) &&
           !memcmp(offer->package_root, p->root, 32) && offer->verified_bytes == p->wire_len &&
           vcs_service_receipt_verify_role(offer, local) == VCS_SERVICE_RECEIPT_OK &&
           adapter_drain(n, node, NULL, false);
}

static bool adapter_equal_credit(struct sw_node *n, struct p2p_node *node,
                                 struct receipt_session_ctx *rc, bool upload,
                                 struct vcs_service_receipt *offer, size_t events)
{
    uint8_t wire[VCS_SERVICE_RECEIPT_WIRE_BYTES];
    struct vcs_service_key_totals totals;
    enum vcs_service_receipt_role remote = upload ? VCS_SERVICE_RECEIPT_DOWNLOADER :
                                                   VCS_SERVICE_RECEIPT_UPLOADER;
    return vcs_service_receipt_sign(offer, remote, rc->ctx, rc->down_sec) == VCS_SERVICE_RECEIPT_OK &&
           vcs_service_receipt_serialize(offer, wire, sizeof(wire)) == VCS_SERVICE_RECEIPT_OK &&
           adapter_frame(n, node, wire, sizeof(wire), SW_DAY) &&
           adapter_frame(n, node, wire, sizeof(wire), SW_DAY) &&
           vcs_service_book_event_count(n->book) == events &&
           vcs_service_key_totals(n->book, rc->down_pub, SW_DAY, &totals) &&
           totals.verified_bytes_uploaded == offer->verified_bytes &&
           totals.verified_bytes_downloaded == (upload ? 0 : offer->verified_bytes);
}

static int adapter_equal_directions(struct receipt_session_ctx *rc)
{
    int failures = 0;
    struct sw_node n;
    if (!sw_node_open(&n, "rcpt-equal", sw_score_contributor))
        return 1;
    struct sw_pkg p;
    struct p2p_node node = {.id = 103, .services = NODE_ZCL23, .socket = ZCL_INVALID_SOCKET};
    atomic_init(&node.state, PEER_HANDSHAKE_COMPLETE);
    zcl_mutex_init(&node.cs_send);
    uint64_t peer = boot_zcode_swarm_peer_id(&node);
    uint8_t ident[VCS_SWARM_RECEIPT_IDENTITY_BYTES] = VCS_SWARM_RECEIPT_IDENTITY_MAGIC;
    memcpy(ident + 4, rc->down_pub, 33);
    SW_CHECK("equal: same manifest fetched and served",
             sw_make_package(&p, 2, 91) &&
             vcs_swarm_engine_peer_add(n.engine, peer, rc->up_pub) &&
             adapter_equal_transfer(&n, peer, &p));
    SW_CHECK("equal: full queue refused initial identity and counted no send",
             adapter_queue_full(&n, &node));
    SW_CHECK("equal: next drain retries identity exactly once",
             adapter_drain(&n, &node, NULL, true) &&
             adapter_drain(&n, &node, NULL, false) &&
             adapter_frame(&n, &node, ident, sizeof(ident), SW_DAY));
    size_t events = vcs_service_book_event_count(n.book);
    for (unsigned i = 0; i < 2 && !failures; i++) {
        bool upload = i == 0;
        struct vcs_service_receipt offer;
        SW_CHECK("equal: queue refused offer and counted no send",
                 adapter_queue_full(&n, &node));
        SW_CHECK(upload ? "equal: upload offered once" : "equal: download offered once",
                 adapter_equal_offer(&n, &node, &p, upload, &offer));
        SW_CHECK(upload ? "equal: upload credited once" : "equal: download credited once",
                 !failures && adapter_equal_credit(&n, &node, rc, upload, &offer, events + i + 1));
    }
    SW_CHECK("equal: settled drains stay quiet", adapter_drain(&n, &node, NULL, false) &&
             adapter_drain(&n, &node, NULL, false) && vcs_service_book_event_count(n.book) == events + 2);
    boot_zcode_swarm_lock();
    boot_zcode_swarm_receipt_close();
    zcl_mutex_unlock(&zcode_swarm_lock_state);
    zcl_mutex_destroy(&node.cs_send);
    sw_free_package(&p);
    sw_node_close(&n);
    test_rm_rf_recursive(n.datadir);
    return failures;
}

int t_swarm_receipt_session(void)
{
    int failures = 0;
    struct sw_node seeder, leecher;
    if (!sw_node_open(&seeder, "rcpt-s", sw_score_contributor) ||
        !sw_node_open(&leecher, "rcpt-l", sw_score_contributor))
        return 1;

    struct receipt_session_ctx rc;
    memset(&rc, 0, sizeof(rc));

    failures += session_case_setup_keys_and_identity(&rc);
    failures += session_case_delayed_verification(&rc, &seeder, &leecher);
    failures += session_case_offer_and_complete(&rc, &seeder, &leecher);
    failures += session_case_replay_and_refusals(&rc, &seeder, &leecher);
    failures += session_case_observation_identity(&rc);
    failures += session_case_persist(&seeder);
    failures += test_receipt_session_churn_and_fail_closed_bind(&rc, leecher.book);
    failures += test_membership_drop_and_announce(&seeder, rc.down_pub);
    failures += adapter_membership(&leecher, &rc);
    failures += adapter_equal_directions(&rc);

    vcs_swarm_receipt_session_free(rc.up);
    vcs_swarm_receipt_session_free(rc.down);
    vcs_swarm_receipt_session_free(rc.stranger);
    if (rc.ctx)
        secp256k1_context_destroy(rc.ctx);
    sw_node_close(&seeder);
    sw_node_close(&leecher);
    test_rm_rf_recursive(seeder.datadir);
    test_rm_rf_recursive(leecher.datadir);
    return failures;
}
