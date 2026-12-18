/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * The fleet board's per-peer carriage record: every reason the pull lane did
 * not pull a peer is named and recorded, a drained answer bumps the counters
 * and clears the reason, and `fleet board status` renders it under
 * carriage.peers and carriage.totals. The recording helpers are driven
 * directly; the gate reasons are also driven through the real
 * board_peer_due by pulling a store of pairing rows. The full tick with a
 * live peer session is not driven here: the board group's session fixture
 * covers the pull and drain themselves, and these cases do not repeat it. */
#include "test/test_core.h"
#include "config/boot_fleet_board.h"
#include "config/boot_internal.h"
#include "config/runtime.h"
#include "config/boot_zcode_dht.h"
#include "models/mesh_pairing.h"
#include "services/mesh_pairing_service.h"
#include "vcs/zcode_dht_identity.h"
#include "../../../engine/composition/src/boot_fleet_board_carriage_peers_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_rpc_internal.h"

#include "config/boot_fleet_roster.h"
#include "config/mesh_stream.h"
#include "fleet_enrol.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "crypto/ed25519.h"
#include "util/fleet_roster_check.h"
#include "util/fleet_role_check.h"
#include "models/database.h"
#include "models/fleet_board_delivery.h"
#include "models/fleet_board_post.h"
#include "platform/clock.h"
#include "platform/time_compat.h"
#include "rpc/server.h"
#include "test/fleet_board_two_node_fixture.h"
#include "test/mesh_stream_loopback.h"
#include "session/fleet_board_proto.h"
#include "net/onion_v3_address.h"
#include "../../../engine/composition/src/boot_fleet_board_roster_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_push_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_push_round_internal.h"
#include "../../../engine/composition/src/boot_fleet_board_frame_internal.h"
#define FBC_TTL 3600u

#include <stdio.h>
#include <string.h>

static void fbc_key(uint8_t fill, uint8_t out[32])
{
    memset(out, fill, 32);
}

/* The record for the peer keyed by `fill`, or false. */
static bool fbc_find(uint8_t fill, struct board_carriage_peer *out)
{
    struct board_carriage_peer rows[FLEET_BOARD_FLEET_PEERS_MAX];
    uint8_t key[32];
    fbc_key(fill, key);
    size_t n = board_carriage_snapshot(rows, FLEET_BOARD_FLEET_PEERS_MAX);
    for (size_t i = 0; i < n && i < FLEET_BOARD_FLEET_PEERS_MAX; i++)
        if (memcmp(rows[i].peer, key, 32) == 0) {
            *out = rows[i];
            return true;
        }
    return false;
}

/* "reason" or "reason:detail", as the status reply shows it. */
static bool fbc_reason_is(uint8_t fill, const char *want)
{
    struct board_carriage_peer p;
    char got[BOARD_CARRIAGE_DETAIL_MAX + 40];
    if (!fbc_find(fill, &p))
        return false;
    (void)snprintf(got, sizeof got, "%s%s%s",
                   board_carriage_reason_name(p.reason),
                   p.detail[0] ? ":" : "", p.detail);
    return strcmp(got, want) == 0;
}

static int fbc_record_case1(void)
{
    int failures = 0;
    uint8_t k1[32], k2[32];
    fbc_key(1, k1);
    fbc_key(2, k2);
    TEST("carriage: each silent decision is recorded under its own name") {
        board_carriage_test_reset();
        board_carriage_gate(k1, FLEET_BOARD_GATE_PAIRING, 100);
        ASSERT(fbc_reason_is(1, "pairing_window_closed"));
        board_carriage_gate(k1, FLEET_BOARD_GATE_DELEGATION_UNRESOLVED, 101);
        ASSERT(fbc_reason_is(1, "no_delegation"));
        board_carriage_gate(k1, FLEET_BOARD_GATE_DELEGATION_REFUSED, 102);
        ASSERT(fbc_reason_is(1, "delegation_refused"));
        board_carriage_gate(k1, FLEET_BOARD_GATE_ROSTER, 103);
        ASSERT(fbc_reason_is(1, "roster_gated"));
        board_carriage_skip(k1, BOARD_CARRIAGE_PULL_IN_FLIGHT, NULL, 104);
        ASSERT(fbc_reason_is(1, "pull_in_flight"));
        board_carriage_pull(k1, 105, false, true, "stream_peer_not_connected");
        ASSERT(fbc_reason_is(1, "peer_not_connected"));
        board_carriage_pull(k1, 106, false, false, "stream_cap");
        ASSERT(fbc_reason_is(1, "stream_open_failed:stream_cap"));
        board_carriage_refused(k1, "stream_peer_unpaired", 107);
        ASSERT(fbc_reason_is(1, "answer_refused:stream_peer_unpaired"));
        board_carriage_gate(k2, (enum boot_fleet_board_gate_reason)99, 108);
        ASSERT(!fbc_find(2, &(struct board_carriage_peer){0}));
        PASS();
    } _test_next:;
    return failures;
}

static int fbc_record_case2(void)
{
    int failures = 0;
    uint8_t k1[32], k2[32];
    fbc_key(1, k1);
    fbc_key(2, k2);
    TEST("carriage: a drained answer counts, stamps and clears the reason") {
        struct board_carriage_peer p;
        board_carriage_test_reset();
        board_carriage_pull(k1, 200, false, true, "x");
        board_carriage_refused(k1, "malformed", 201);
        ASSERT(fbc_find(1, &p));
        ASSERT_EQ(p.pulls, (uint64_t)1);
        ASSERT_EQ(p.refused, (uint64_t)1);
        ASSERT_EQ(p.answers, (uint64_t)0);
        ASSERT_EQ(p.last_pull_attempt_at, (int64_t)200);
        ASSERT_EQ(p.last_answer_at, (int64_t)0);
        board_carriage_answer(k1, 3, 202);
        board_carriage_answer(k1, 2, 203);
        ASSERT(fbc_find(1, &p));
        ASSERT_EQ(p.answers, (uint64_t)2);
        ASSERT_EQ(p.stored, (uint64_t)5);
        ASSERT_EQ(p.refused, (uint64_t)1);
        ASSERT_EQ(p.last_answer_at, (int64_t)203);
        ASSERT(p.reason == BOARD_CARRIAGE_NONE && p.detail[0] == '\0');
        PASS();
    } _test_next:;
    return failures;
}

static int fbc_record_case3(void)
{
    int failures = 0;
    uint8_t k1[32], k2[32];
    fbc_key(1, k1);
    fbc_key(2, k2);
    TEST("carriage: an opened stream ends a skip but not a refused answer") {
        board_carriage_test_reset();
        board_carriage_gate(k1, FLEET_BOARD_GATE_ROSTER, 300);
        board_carriage_gate(k2, FLEET_BOARD_GATE_ROSTER, 300);
        board_carriage_refused(k2, "malformed", 300);
        board_carriage_pull(k1, 301, true, false, "");
        board_carriage_pull(k2, 301, true, false, "");
        ASSERT(fbc_reason_is(1, ""));
        ASSERT(fbc_reason_is(2, "answer_refused:malformed"));
        PASS();
    } _test_next:;
    return failures;
}

static int fbc_record_case4(void)
{
    int failures = 0;
    uint8_t k1[32], k2[32];
    fbc_key(1, k1);
    fbc_key(2, k2);
    TEST("carriage: not_due_yet marks only peers with no reason on record") {
        board_carriage_test_reset();
        board_carriage_answer(k1, 0, 400);
        board_carriage_gate(k2, FLEET_BOARD_GATE_PAIRING, 400);
        board_carriage_not_due(401);
        ASSERT(fbc_reason_is(1, "not_due_yet"));
        ASSERT(fbc_reason_is(2, "pairing_window_closed"));
        board_carriage_pull(k1, 415, true, false, "");
        ASSERT(fbc_reason_is(1, ""));
        PASS();
    } _test_next:;
    return failures;
}

/* The status projection: one row per peer plus totals. */
static const struct json_value *fbc_row(const struct json_value *peers,
                                        const char *fingerprint)
{
    for (size_t i = 0; peers && i < peers->num_children; i++)
        if (!strncmp(json_get_str(json_get(&peers->children[i], "peer")),
                     fingerprint, 12))
            return &peers->children[i];
    return NULL;
}

static int fbc_status_cases(void)
{
    int failures = 0;
    uint8_t k1[32], k2[32];
    fbc_key(1, k1);
    fbc_key(2, k2);
    TEST("carriage: the status reply carries one row per peer and totals") {
        struct json_value result, *c, *peers, *t;
        board_carriage_test_reset();
        board_carriage_pull(k1, 500, false, true, "x");
        board_carriage_answer(k1, 4, 501);
        board_carriage_pull(k2, 502, false, false, "stream_cap");
        board_carriage_refused(k2, "malformed", 503);
        json_init(&result);
        json_set_object(&result);
        ASSERT(fb_render_carriage(&result));
        c = (struct json_value *)json_get(&result, "carriage");
        ASSERT(c != NULL);
        peers = (struct json_value *)json_get(c, "peers");
        t = (struct json_value *)json_get(c, "totals");
        ASSERT(peers && peers->type == JSON_ARR && t);
        ASSERT_EQ(peers->num_children, (size_t)2);
        ASSERT_EQ(json_get_int(json_get(t, "peers")), (int64_t)2);
        ASSERT_EQ(json_get_int(json_get(t, "pulls")), (int64_t)2);
        ASSERT_EQ(json_get_int(json_get(t, "answers")), (int64_t)1);
        ASSERT_EQ(json_get_int(json_get(t, "stored")), (int64_t)4);
        ASSERT_EQ(json_get_int(json_get(t, "refused")), (int64_t)1);
        const struct json_value *r = &peers->children[1];
        ASSERT_STR_EQ(json_get_str(json_get(r, "last_skip_reason")),
                      "answer_refused:malformed");
        ASSERT_EQ(json_get_int(json_get(r, "last_pull_attempt_at")),
                  (int64_t)502);
        r = &peers->children[0];
        ASSERT_STR_EQ(json_get_str(json_get(r, "last_skip_reason")), "");
        ASSERT_EQ(json_get_int(json_get(r, "last_answer_at")), (int64_t)501);
        ASSERT(strlen(json_get_str(json_get(r, "peer"))) == 12);
        ASSERT(fbc_row(peers, json_get_str(json_get(r, "peer"))) == r);
        json_free(&result);
        PASS();
    } _test_next:;
    return failures;
}

static bool fbc_pairing(struct node_db *db, uint8_t master, uint8_t noise,
                        int64_t expires)
{
    struct db_mesh_pairing row;
    memset(&row, 0, sizeof row);
    memset(row.network_genesis, 0x01, 32);
    memset(row.peer_master_pubkey, master, 32);
    memset(row.peer_noise_pubkey, noise, 32);
    row.capability_mask = MESH_PAIRING_CAP_STATUS_READ;
    row.delegation_sequence = 1;
    row.paired_at = 1000;
    row.expires_at = expires;
    return mesh_pairing_id_derive(row.network_genesis, row.peer_master_pubkey,
                                  row.peer_noise_pubkey, row.pairing_id) &&
           db_mesh_pairing_insert(db, &row);
}

static bool fbc_chain_ok(void *ctx, const struct vcs_zcode_dht_delegation *d)
{
    (void)ctx;
    return d != NULL;
}

static struct vcs_zcode_dht_service *fbc_enabled_service(void)
{
    char dir[PATH_MAX], err[160];
    uint8_t genesis[32], noise[32], seed[32], pub[32], master[32], beacon[32];
    struct vcs_zcode_dht_delegation d;
    if (!test_mkdtemp(dir, sizeof dir, "fleet_carriage_dht"))
        return NULL;
    memset(genesis, 1, 32); memset(noise, 0x55, 32);
    memset(master, 0x66, 32); memset(beacon, 0x44, 32);
    if (!vcs_zcode_dht_online_key_load_or_create(dir, seed, pub, err, sizeof err) ||
        vcs_zcode_dht_delegation_sign(&d, genesis, pub, noise, 120, beacon,
                                      1000, 90000, 1, master) != VCS_ZCODE_DHT_DELEGATION_OK ||
        !vcs_zcode_dht_delegation_save(dir, &d, err, sizeof err))
        return NULL;
    struct vcs_zcode_dht_service_params p = {
        .datadir = dir, .transport_enabled = true,
        .now = {.wall_unix = 2000, .monotonic_s = 2000},
        .transport_verify = fbc_chain_ok, .authority_verify = fbc_chain_ok };
    memcpy(p.network_genesis, genesis, 32);
    memcpy(p.local_noise_static, noise, 32);
    return vcs_zcode_dht_service_create(&p);
}

/* The real board_peer_due over a store of pairing rows. */
static int fbc_driven_cases(void)
{
    int failures = 0;
    struct node_db db = {0};
    bool opened = node_db_open(&db, ":memory:");
    struct vcs_zcode_dht_service *dht = NULL;
    struct db_service service = {.node_db = &db, .started = true};
    struct app_runtime_context runtime = {.db_service = &service};
    TEST("carriage: the pull gate records why it did not pull, per peer") {
        struct board_carriage_peer p;
        ASSERT(opened);
        dht = fbc_enabled_service();
        ASSERT(dht && vcs_zcode_dht_service_enabled(dht));
        boot_zcode_dht_test_adopt(dht, NULL);
        ASSERT(fbc_pairing(&db, 0xA1, 0x11, 1500)); /* window closed at 2000 */
        ASSERT(fbc_pairing(&db, 0xA2, 0x12, 9000)); /* open, no delegation */
        board_carriage_test_reset();
        app_runtime_set_current(&runtime);
        boot_fleet_board_fleet_test_pull_paired(2000);
        app_runtime_set_current(NULL);
        ASSERT(fbc_reason_is(0xA1, "pairing_window_closed"));
        ASSERT(fbc_reason_is(0xA2, "no_delegation"));
        ASSERT(fbc_find(0xA1, &p));
        ASSERT_EQ(p.pulls, (uint64_t)0);
        PASS();
    } _test_next:;
    boot_zcode_dht_test_adopt(NULL, NULL);
    app_runtime_set_current(NULL);
    vcs_zcode_dht_service_free(dht, (struct vcs_zcode_dht_time){0});
    if (db.open)
        node_db_close(&db);
    return failures;
}

#define FBR_ROOT 0x71          /* fleet root: a seed byte */
#define FBR_OTHER_ROOT 0x72    /* a different operator */
#define FBR_MEMBER 5           /* a member's board identity */
#define FBR_STRANGER 7         /* nobody's board identity */
#define FBR_PEER 9             /* stands for the paired peer's online key */
#define FBR_LINE_NOW INT64_C(1000000)

struct fbr_ctx {
    bool present;
    bool root_fail;
    bool manager;
    uint8_t root_pub[32];
    char lines[8][ZCL_FLEET_ROSTER_LINE_MAX];
    size_t n_lines;
    bool remap;
    uint8_t remap_from[32];
    uint8_t remap_to[32];
    struct zcl_fleet_head head; /* the test double's roster head */
};
static struct fbr_ctx g_fbr;

static void fbr_root_pub(uint8_t id, uint8_t seed[32], uint8_t pub[32])
{
    uint8_t secret[32];
    memset(seed, id, 32);
    ed25519_keypair(pub, secret, seed);
    memset(secret, 0, sizeof secret);
}

static bool fbr_root_cb(uint8_t root[32], bool *present, bool *manager,
                        void *ctx)
{
    (void)ctx;
    if (g_fbr.root_fail)
        return false;
    *present = g_fbr.present;
    *manager = g_fbr.manager;
    memcpy(root, g_fbr.root_pub, 32);
    return true;
}

static bool fbr_verify_cb(const char *line, const uint8_t root[32],
                          enum zcl_fleet_root_state state, bool require,
                          uint8_t signer[32], uint8_t box[32], bool *sealed,
                          const char **why,
                          void *ctx)
{
    (void)ctx;
    const struct zcl_fleet_roster_provider *real = zcl_fleet_roster_gate_provider();
    bool ok = real->verify(line, root, state, require, signer, box, sealed, why,
                           real->ctx);
    if (ok && g_fbr.remap && memcmp(signer, g_fbr.remap_from, 32) == 0)
        memcpy(signer, g_fbr.remap_to, 32);
    return ok;
}

static void fbr_head_cb(const uint8_t root[32], struct zcl_fleet_head *out,
                        void *ctx)
{
    (void)root;
    (void)ctx;
    *out = g_fbr.head;
}

static bool fbr_each_cb(void (*visit)(const char *line, void *user),
                        void *user, void *ctx)
{
    (void)ctx;
    for (size_t i = 0; i < g_fbr.n_lines; i++)
        visit(g_fbr.lines[i], user);
    return true;
}

static void fbr_install(uint8_t root_id, bool manager)
{
    uint8_t seed[32];
    static const struct zcl_fleet_roster_provider provider = {
        .root = fbr_root_cb, .verify = fbr_verify_cb, .head = fbr_head_cb,
        .each_line = fbr_each_cb, .ctx = NULL, .name = "fleet-board-test" };
    memset(&g_fbr, 0, sizeof g_fbr);
    g_fbr.present = true;
    g_fbr.manager = manager;
    fbr_root_pub(root_id, seed, g_fbr.root_pub);
    memset(seed, 0, sizeof seed);
    zcl_fleet_roster_provider_install(&provider);
    boot_fleet_roster_test_reset();
}

static void fbr_uninstall(void)
{
    zcl_fleet_roster_provider_install(NULL);
    memset(&g_fbr, 0, sizeof g_fbr);
    boot_fleet_roster_test_reset();
}

/* One sealed machine line: `root_id` seals a receipt for `name` whose board
 * signing key is test identity `signer_id`. */
static bool fbr_line(uint8_t root_id, const char *name, uint8_t signer_id,
                     char *out, size_t cap)
{
    uint8_t op_seed[32], op_pub[32], box_seed[32], box_pub[32];
    uint8_t invite_wire[FLEET_ENROL_INVITE_WIRE_MAX];
    uint8_t receipt_wire[FLEET_ENROL_RECEIPT_WIRE_MAX];
    char token[FLEET_ENROL_MACHINE_TEXT_MAX];
    char receipt[FLEET_ENROL_MACHINE_TEXT_MAX];
    struct fleet_invite invite;
    struct fleet_receipt parsed;
    struct fleet_box_facts facts;
    struct fleet_signing_key signer;
    size_t invite_len = 0, receipt_len = 0;
    const char *why = NULL;
    memset(&facts, 0, sizeof facts);
    (void)snprintf(facts.hostname, sizeof facts.hostname, "%s", name);
    fbr_root_pub(root_id, op_seed, op_pub);
    fbr_root_pub((uint8_t)(0x80 + signer_id), box_seed, box_pub);
    fb_test_identity(signer_id, signer.seed, signer.pubkey);
    return fleet_invite_mint(name, 24, "", op_seed, op_pub, FBR_LINE_NOW,
                             token, sizeof token, &invite, &why) &&
           fleet_invite_parse(token, &invite, invite_wire, sizeof invite_wire,
                              &invite_len, &why) &&
           fleet_receipt_mint(invite_wire, invite_len, "", &facts, "",
                              box_seed, box_pub, &signer, receipt,
                              sizeof receipt, &why) &&
           fleet_receipt_parse(receipt, &parsed, receipt_wire,
                               sizeof receipt_wire, &receipt_len, &why) &&
           fleet_machine_mint(receipt_wire, receipt_len, FBR_LINE_NOW,
                              FLEET_ENROL_PORT_FIRST, op_seed, op_pub, out,
                              cap, &why);
}

/* Store one roster-shaped row (a fleet-scope note) in `db` straight through
 * the store's own ingest, as if it had been accepted earlier, authored by
 * test identity `author` and living `ttl` seconds. `id` (optional) receives
 * the row id. This deliberately skips the roster screen: the screen is what
 * the ingress tests prove, and these rows are how they plant junk. */
static bool fbr_store_row_id(struct node_db *db, uint8_t author,
                             const char *line, int64_t now, uint32_t ttl,
                             uint8_t id[32])
{
    uint8_t seed[32], pk[32];
    struct fleet_board_post p;
    fb_test_identity(author, seed, pk);
    fb_test_compose(&p, FLEET_BOARD_KIND_NOTE, BOOT_FLEET_ROSTER_AGENT, line,
                    (uint64_t)now, ttl);
    fb_test_scope(&p, FLEET_BOARD_SCOPE_FLEET, "");
    bool ok = fleet_board_post_sign(&p, seed, pk) == FLEET_BOARD_OK &&
              db_fleet_board_post_ingest(db, &p, now, NULL) == FLEET_BOARD_OK;
    if (ok && id)
        memcpy(id, p.id, 32);
    boot_fleet_roster_invalidate();
    return ok;
}

static bool fbr_store_row(struct node_db *db, uint8_t author,
                          const char *line, int64_t now, uint32_t ttl)
{
    return fbr_store_row_id(db, author, line, now, ttl, NULL);
}
static void fbr_key(uint8_t id, uint8_t pub[32])
{
    uint8_t seed[32];
    fb_test_identity(id, seed, pub);
    memset(seed, 0, sizeof seed);
}
static void frc_sign_as(enum fleet_board_roster_side side, uint8_t id)
{
    uint8_t seed[32], pk[32];
    fb_test_identity(id, seed, pk);
    boot_fleet_board_fleet_test_roster_identity((int)side, seed, pk);
    memset(seed, 0, sizeof seed);
}

/* Each side signs as the box it stands in for. */
static void frc_boxes(uint8_t asking, uint8_t answering)
{
    frc_sign_as(FLEET_BOARD_ROSTER_SIDE_ASK, asking);
    frc_sign_as(FLEET_BOARD_ROSTER_SIDE_ANSWER, answering);
    /* The answering box is the one that pushes its own posts. */
    frc_sign_as(FLEET_BOARD_ROSTER_SIDE_PUSH, answering);
}

static void frc_ask_begin(struct fbw *w)
{
    mesh_loop_discard(w->asker, w->ask_q, w->f.res_term);
    mesh_loop_discard(w->answerer, w->answer_q, w->f.term_peer.ini);
    mesh_stream_test_reset();
}

/* The OPEN reaches the answering box, it answers, and the answer is committed
 * into `into`. */
static size_t frc_finish(struct fbw *w, struct node_db *into, size_t *frames)
{
    *frames = 0;
    if (mesh_loop_pump(w->asker, w->ask_q, w->f.res_term, &w->mp,
                       w->answerer) != 1)
        return SIZE_MAX;
    boot_fleet_board_fleet_test_serve(); /* the answer, when there is one */
    boot_fleet_board_fleet_test_serve(); /* nothing left: close */
    *frames = mesh_loop_pump(w->answerer, w->answer_q, w->f.term_peer.ini,
                             &w->mp, w->asker);
    return boot_fleet_board_fleet_test_drain_into(into);
}

/* One whole roster pull over the real encrypted stream path. */
static size_t frc_pull(struct fbw *w, struct node_db *into, size_t *frames)
{
    frc_ask_begin(w);
    if (!boot_fleet_board_fleet_test_pull_roster(&w->svc, w->f.resp_noise_pub))
        return SIZE_MAX;
    return frc_finish(w, into, frames);
}

static bool frc_plant(struct node_db *a, struct node_db *b, const char *name,
                      uint8_t signer, int64_t now)
{
    char line[FLEET_ENROL_MACHINE_TEXT_MAX];
    return fbr_line(FBR_ROOT, name, signer, line, sizeof line) &&
           fbr_store_row(a, 1, line, now, FBC_TTL) &&
           (!b || fbr_store_row(b, 1, line, now, FBC_TTL));
}

struct fbc_disabled_fixture {
    struct node_db db;
    struct db_service db_service;
    struct app_runtime_context runtime;
    struct vcs_zcode_dht_service *dht;
};

static bool fbc_disabled_open(struct fbc_disabled_fixture *f)
{
    struct vcs_zcode_dht_service_params params = {
        .datadir = ":memory:", .transport_enabled = false };
    memset(f, 0, sizeof *f);
    if (!node_db_open(&f->db, ":memory:"))
        return false;
    f->db_service = (struct db_service){.node_db = &f->db, .started = true};
    f->runtime = (struct app_runtime_context){.db_service = &f->db_service};
    f->dht = vcs_zcode_dht_service_create(&params);
    if (!f->dht)
        return false;
    boot_zcode_dht_test_adopt(f->dht, NULL);
    app_runtime_set_current(&f->runtime);
    return fbc_pairing(&f->db, 0xA2, 0x12, 9000);
}

static void fbc_disabled_close(struct fbc_disabled_fixture *f)
{
    boot_fleet_board_fleet_test_bind_authority(NULL, NULL, 0);
    boot_zcode_dht_test_adopt(NULL, NULL);
    app_runtime_set_current(NULL);
    vcs_zcode_dht_service_free(f->dht, (struct vcs_zcode_dht_time){0});
    if (f->db.open)
        node_db_close(&f->db);
    fbr_uninstall();
    zcl_fleet_role_checker_install_permissive_for_testing();
    boot_fleet_board_fleet_test_roster_identity(1, NULL, NULL);
}

static int fbc_disabled_pull(void)
{
    int failures = 0;
    struct fbc_disabled_fixture f;
    TEST("disabled DHT: paired pull names local cause in status") {
        struct json_value result;
        ASSERT(fbc_disabled_open(&f));
        board_carriage_test_reset();
        boot_fleet_board_fleet_test_pull_paired(2000);
        ASSERT(fbc_reason_is(0xA2, "dht_disabled:NOISE_TRANSPORT_DISABLED"));
        json_init(&result);
        json_set_object(&result);
        ASSERT(fb_render_carriage(&result));
        const struct json_value *peers = json_get(json_get(&result, "carriage"), "peers");
        ASSERT(peers && peers->num_children == 1);
        ASSERT_STR_EQ(json_get_str(json_get(&peers->children[0], "last_skip_reason")),
                      "dht_disabled:NOISE_TRANSPORT_DISABLED");
        json_free(&result);
        PASS();
    } _test_next:;
    fbc_disabled_close(&f);
    return failures;
}

/* A stale test delegation makes the explicit disabled-service rule visible:
 * it must override even a positive lookup result, not infer absence from it. */
static bool fbc_disabled_roster_setup(struct fbc_disabled_fixture *f,
                                      struct fleet_board_roster_bind *bind,
                                      uint8_t noise[32], uint8_t proof[96])
{
    struct vcs_zcode_dht_delegation stale = {0};
    uint8_t genesis[32];
    if (!fbc_disabled_open(f))
        return false;
    memset(noise, 0x12, 32);
    memcpy(stale.noise_static_pubkey, noise, 32);
    memset(genesis, 1, 32);
    boot_fleet_board_fleet_test_bind_authority(&stale, genesis, 2000);
    fbr_install(FBR_ROOT, false);
    zcl_fleet_role_checker_install_permissive_for_testing();
    if (!frc_plant(&f->db, NULL, "member", FBR_MEMBER, 2000))
        return false;
    memset(bind, 0, sizeof *bind);
    memcpy(bind->network_genesis, genesis, 32);
    memset(bind->transcript_hash, 0x44, 32);
    bind->connection_generation = 1;
    frc_sign_as(FLEET_BOARD_ROSTER_SIDE_ASK, FBR_MEMBER);
    return fleet_board_roster_proof_make(FLEET_BOARD_ROSTER_SIDE_ASK, bind, proof);
}

static int fbc_disabled_roster_active(void)
{
    int failures = 0;
    struct fbc_disabled_fixture f;
    struct fleet_board_roster_bind bind;
    uint8_t noise[32], proof[96];
    TEST("disabled DHT: active pairing does not block proven roster member") {
        ASSERT(fbc_disabled_roster_setup(&f, &bind, noise, proof));
        ASSERT(fleet_board_roster_admit(&f.db, &f.db, &bind, noise, proof, 2000));
        boot_fleet_board_fleet_test_bind_authority(NULL, NULL, 0);
        ASSERT(fleet_board_roster_admit(&f.db, &f.db, &bind, noise, proof, 2000));
        boot_zcode_dht_test_adopt(NULL, NULL);
        ASSERT(!fleet_board_roster_admit(&f.db, &f.db, &bind, noise, proof, 2000));
        boot_zcode_dht_test_adopt(f.dht, NULL);
        ASSERT(fbc_pairing(&f.db, 0xA3, 0x12, 1500));
        ASSERT(!fleet_board_roster_admit(&f.db, &f.db, &bind, noise, proof, 2000));
        PASS();
    } _test_next:;
    fbc_disabled_close(&f);
    return failures;
}

static int fbc_disabled_roster_revoked(void)
{
    int failures = 0;
    struct fbc_disabled_fixture f;
    struct fleet_board_roster_bind bind;
    struct db_mesh_pairing row;
    uint8_t noise[32], proof[96];
    TEST("disabled DHT: revoked pairing still blocks proven roster member") {
        ASSERT(fbc_disabled_roster_setup(&f, &bind, noise, proof));
        ASSERT(db_mesh_pairing_list(&f.db, &row, 1) == 1);
        ASSERT(db_mesh_pairing_revoke(&f.db, row.pairing_id, 1900));
        ASSERT(!fleet_board_roster_admit(&f.db, &f.db, &bind, noise, proof, 2000));
        PASS();
    } _test_next:;
    fbc_disabled_close(&f);
    return failures;
}

static void frc_revoke(uint8_t id)
{
    g_fbr.head.state = ZCL_FLEET_HEAD_OK;
    g_fbr.head.count = 1;
    fbr_key(id, g_fbr.head.revoked[0]);
    boot_fleet_roster_invalidate();
}

static void frc_unrevoke(void)
{
    memset(&g_fbr.head, 0, sizeof g_fbr.head);
    boot_fleet_roster_invalidate();
}
static size_t frc_to_asker(struct fbw *w)
{
    return mesh_loop_pump(w->answerer, w->answer_q, w->f.term_peer.ini, &w->mp,
                          w->asker);
}

static size_t frc_to_answerer(struct fbw *w)
{
    return mesh_loop_pump(w->asker, w->ask_q, w->f.res_term, &w->mp, w->answerer);
}

static size_t frc_offer(struct fbw *w, const char *text, int64_t at,
                        struct fleet_board_post *post, bool fanout)
{
    uint8_t own[32], target[32];
    char to[65];
    fbr_key(FBR_MEMBER, own);
    fbr_key(FBR_PEER, target);
    zcl_hex_encode(target, 32, to);
    if (!fbw_post(&w->a, FBR_MEMBER, FLEET_BOARD_SCOPE_FLEET, text, at,
                  FBC_TTL, at, post))
        return SIZE_MAX;
    enum fleet_board_push_hint hint = fanout
        ? boot_fleet_board_fleet_push_enqueue_all(post, own, to)
        : boot_fleet_board_fleet_push_enqueue_to(post, own, to);
    if (hint != FLEET_BOARD_PUSH_HINT_QUEUED)
        return SIZE_MAX;
    return boot_fleet_board_fleet_test_push_send_at(&w->svc, &w->a, at);
}

enum frc_burst_mode {
    FRC_BURST_OK,
    FRC_BURST_REVOKED,
    FRC_BURST_READ_DENIED,
    FRC_BURST_SESSION_LOST,
    FRC_BURST_GENERATION,
    FRC_BURST_TRANSCRIPT,
    FRC_BURST_DEADLINE,
    FRC_BURST_LAST_SECOND,
    FRC_BURST_MODES
};

struct frc_burst_fixture {
    struct fbw w;
    struct p2p_node *competing;
    struct send_segment *competing_q;
    struct p2p_node *nodes[3];
    struct noise_transport_snapshot original;
    bool original_valid;
    struct fleet_board_post posts[2];
};

static bool frc_burst_prepare(struct frc_burst_fixture *f)
{
    struct fbw *w = &f->w;
    size_t frames = 0;

    boot_fleet_board_fleet_test_bind_authority(&w->f.term_peer.delegation,
                                               w->f.genesis, FBW_NOW);
    boot_fleet_board_fleet_test_bind(&w->a);
    fbr_install(FBR_ROOT, false);
    if (!frc_plant(&w->a, &w->b, "answerbox", FBR_MEMBER, FBW_NOW) ||
        !frc_plant(&w->a, &w->b, "askbox", FBR_PEER, FBW_NOW))
        return false;
    fleet_board_roster_forget();
    frc_boxes(FBR_PEER, FBR_MEMBER);
    if (frc_pull(w, &w->b, &frames) == SIZE_MAX)
        return false;
    f->original_valid =
        noise_transport_snapshot(w->f.res_term, &f->original);
    return f->original_valid;
}

static bool frc_burst_enqueue(struct frc_burst_fixture *f, size_t i)
{
    struct fbw *w = &f->w;
    uint8_t own[32];
    const int64_t at = 2501 + (int64_t)i;
    const char *text = i == 0 ? "roster burst first" : "roster burst held";

    /* Enqueue uses board_now(), not the send_at argument. */
    boot_fleet_board_fleet_test_bind_authority(&w->f.term_peer.delegation,
                                               w->f.genesis, at);
    fbr_key(FBR_MEMBER, own);
    if (!fbw_post(&w->a, FBR_MEMBER, FLEET_BOARD_SCOPE_FLEET, text,
                  at, FBC_TTL, at, &f->posts[i]))
        return false;
    if (boot_fleet_board_fleet_push_enqueue_all(&f->posts[i], own, NULL) !=
        FLEET_BOARD_PUSH_HINT_NONE)
        return false;
    return boot_fleet_board_fleet_test_push_send_at(
               &w->svc, &w->a, at) == 0;
}

/* Introduce a second eligible route only after the burst has been held. */
static bool frc_burst_competing(struct frc_burst_fixture *f)
{
    struct fbw *w = &f->w;
    struct net_address addr = {0};
    struct noise_transport_snapshot snap;
    uint8_t target[32], proved[32];

    addr.svc.port = 18035;
    f->competing = p2p_node_create(&w->nm, ZCL_INVALID_SOCKET, &addr,
                                   "burst-competing", false);
    if (!f->competing)
        return false;
    f->competing->transport = w->f.res_status;
    f->competing->state = PEER_HANDSHAKE_COMPLETE;
    f->competing_q = mesh_loop_sentinel(f->competing);
    if (!f->competing_q ||
        !noise_transport_snapshot(f->competing->transport, &snap))
        return false;
    fbr_key(FBR_PEER, target);
    fleet_board_roster_learn(snap.remote_static, target, snap.transcript_hash,
                             snap.connection_generation);
    f->nodes[0] = w->asker;
    f->nodes[1] = w->answerer;
    f->nodes[2] = f->competing;
    w->nm.nodes = f->nodes;
    w->nm.num_nodes = 3;
    return fleet_board_roster_session_standing(
               &w->f.ndb, &w->a, snap.remote_static, snap.transcript_hash,
               snap.connection_generation, 2502, proved) &&
           memcmp(proved, target, 32) == 0;
}

/* Drain every candidate outbound queue, even if its frame would fail to
 * decode. mesh_loop_take accounts sealed bytes before decoder acceptance. */
static void frc_burst_drain(struct frc_burst_fixture *f)
{
    struct fbw *w = &f->w;

    mesh_loop_discard(w->answerer, w->answer_q, w->f.term_peer.ini);
    mesh_loop_discard(w->asker, w->ask_q, w->f.res_term);
    mesh_loop_discard(f->competing, f->competing_q, w->f.status_peer.ini);
}

static void frc_burst_change(struct frc_burst_fixture *f,
                              enum frc_burst_mode mode)
{
    struct fbw *w = &f->w;
    struct noise_transport_snapshot snap;
    uint8_t target[32];

    switch (mode) {
    case FRC_BURST_REVOKED:
        frc_revoke(FBR_PEER);
        break;
    case FRC_BURST_READ_DENIED:
        g_fbw_deny_read = true;
        break;
    case FRC_BURST_SESSION_LOST:
        f->nodes[1] = f->competing;
        w->nm.num_nodes = 2;
        break;
    case FRC_BURST_GENERATION:
    case FRC_BURST_TRANSCRIPT:
        zcl_mutex_lock(&w->f.res_term->lock);
        if (mode == FRC_BURST_GENERATION)
            w->f.res_term->connection_generation ^= UINT64_C(1);
        else
            w->f.res_term->transcript_hash[0] ^= 1;
        zcl_mutex_unlock(&w->f.res_term->lock);
        if (noise_transport_snapshot(w->f.res_term, &snap)) {
            fbr_key(FBR_PEER, target);
            fleet_board_roster_learn(
                snap.remote_static, target, snap.transcript_hash,
                snap.connection_generation);
        }
        break;
    default:
        break;
    }
}

static void frc_burst_restore(struct frc_burst_fixture *f)
{
    struct fbw *w = &f->w;
    uint8_t target[32];

    g_fbw_deny_read = false;
    frc_unrevoke();
    w->nm.nodes = w->nodes;
    w->nm.num_nodes = 2;
    if (!f->original_valid)
        return;
    zcl_mutex_lock(&w->f.res_term->lock);
    memcpy(w->f.res_term->transcript_hash,
           f->original.transcript_hash, 32);
    w->f.res_term->connection_generation =
        f->original.connection_generation;
    zcl_mutex_unlock(&w->f.res_term->lock);
    fbr_key(FBR_PEER, target);
    fleet_board_roster_learn(
        f->original.remote_static, target, f->original.transcript_hash,
        f->original.connection_generation);
}

static void frc_burst_close(struct frc_burst_fixture *f)
{
    frc_burst_restore(f);
    if (f->competing) {
        mesh_loop_free_queue(f->competing, f->competing_q);
        free(f->competing_q);
        f->competing->transport = NULL;
        p2p_node_free(f->competing);
    }
    boot_fleet_board_fleet_test_roster_identity(1, NULL, NULL);
    boot_fleet_board_fleet_test_roster_identity(2, NULL, NULL);
    boot_fleet_board_fleet_test_roster_identity(
        (int)FLEET_BOARD_ROSTER_SIDE_PUSH, NULL, NULL);
    fbr_uninstall();
    fbw_close(&f->w);
    zcl_fleet_role_checker_install_permissive_for_testing();
}

static int frc_burst_case(enum frc_burst_mode mode)
{
    static const char *const names[FRC_BURST_MODES] = {
        "roster burst delivers the held post exactly once",
        "roster burst sends zero bytes after roster revocation",
        "roster burst sends zero bytes after read-role revocation",
        "roster burst cannot reroute after original session loss",
        "roster burst refuses a replacement session generation",
        "roster burst refuses a replacement session transcript",
        "roster burst sends zero bytes at the ten-second boundary",
        "roster burst still delivers at the ninth second",
    };
    int failures = 0;
    static struct frc_burst_fixture f;
    struct boot_fleet_board_fleet_counts before, after;
    struct zcl_fleet_role_checker checker = {
        .allow = fbw_role_check, .name = "fleet-board-burst-test"
    };
    const bool healthy =
        mode == FRC_BURST_OK || mode == FRC_BURST_LAST_SECOND;
    int64_t retry_at = 2503;

    memset(&f, 0, sizeof f);
    g_fbw_deny_read = false;
    zcl_fleet_role_checker_install(&checker);
    bool opened = fbw_open(&f.w);
    TEST(names[mode]) {
        ASSERT(opened);
        ASSERT(frc_burst_prepare(&f));
        boot_fleet_board_fleet_counts(&before);
        ASSERT(frc_burst_enqueue(&f, 0));
        ASSERT(frc_burst_enqueue(&f, 1));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)1);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(after.push_fanout_roster_unpushed,
                  before.push_fanout_roster_unpushed);

        ASSERT_EQ(frc_to_asker(&f.w), (size_t)1);
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&f.w.b),
                  (size_t)1);
        ASSERT(db_fleet_board_have(&f.w.b, f.posts[0].id));
        ASSERT(!db_fleet_board_have(&f.w.b, f.posts[1].id));
        ASSERT(frc_burst_competing(&f));

        /* The receipt is queued, but the original sender stream is live
         * at the instant authority/session state changes. */
        ASSERT(boot_fleet_board_roster_push_out_live(
            f.original.remote_static));

        /* Revocations happen while the first stream remains live.
         * Session-token changes happen after its receipt is consumed. */
        if (mode == FRC_BURST_REVOKED ||
            mode == FRC_BURST_READ_DENIED)
            frc_burst_change(&f, mode);
        ASSERT(frc_to_answerer(&f.w) >= 1);
        ASSERT(!boot_fleet_board_roster_push_out_live(
            f.original.remote_static));
        frc_burst_drain(&f);
        if (mode != FRC_BURST_REVOKED &&
            mode != FRC_BURST_READ_DENIED)
            frc_burst_change(&f, mode);

        if (mode == FRC_BURST_DEADLINE)
            retry_at = 2512; /* original second enqueue was at 2502 */
        if (mode == FRC_BURST_LAST_SECOND)
            retry_at = 2511;
        boot_fleet_board_fleet_test_bind_authority(
            &f.w.f.term_peer.delegation, f.w.f.genesis, retry_at);
        uint64_t bytes = mesh_loop_wire_bytes();
        (void)boot_fleet_board_fleet_test_push_send_at(
            &f.w.svc, &f.w.a, retry_at);

        if (healthy) {
            ASSERT_EQ(frc_to_asker(&f.w), (size_t)1);
            ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&f.w.b),
                      (size_t)1);
            ASSERT(db_fleet_board_have(&f.w.b, f.posts[1].id));
            ASSERT(frc_to_answerer(&f.w) >= 1);
            frc_burst_drain(&f);
            ASSERT(mesh_loop_wire_bytes() > bytes);
            boot_fleet_board_fleet_counts(&after);
            ASSERT_EQ(after.push_fanout, before.push_fanout + 1);
        } else {
            /* Includes the competing queue even when a fallback frame
             * would be refused or would not decode on the original peer. */
            frc_burst_drain(&f);
            ASSERT_EQ(mesh_loop_wire_bytes(), bytes);
            ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&f.w.b),
                      (size_t)0);
            ASSERT(!db_fleet_board_have(&f.w.b, f.posts[1].id));
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);

        /* Restore authority and the original session. A terminated hold
         * must not resurrect; session cases are still inside the deadline. */
        frc_burst_restore(&f);
        boot_fleet_board_fleet_test_bind_authority(
            &f.w.f.term_peer.delegation, f.w.f.genesis, retry_at + 1);
        bytes = mesh_loop_wire_bytes();
        (void)boot_fleet_board_fleet_test_push_send_at(
            &f.w.svc, &f.w.a, retry_at + 1);
        frc_burst_drain(&f);
        ASSERT_EQ(mesh_loop_wire_bytes(), bytes);
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&f.w.b),
                  (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)0);
        PASS();
    } _test_next:;
    frc_burst_close(&f);
    return failures;
}

static int frc_burst_cases(void)
{
    int failures = 0;

    for (unsigned i = 0; i < FRC_BURST_MODES; i++)
        failures += frc_burst_case((enum frc_burst_mode)i);
    return failures;
}

struct frc_publication {
    size_t calls;
    size_t owners;
};

static void frc_published(const struct mesh_stream *st, void *ctx)
{
    struct frc_publication *p = ctx;
    p->calls++;
    if (st->service_state)
        p->owners++;
}

/* Keep the production proof and record encoding; only stream allocation is
 * synthetic, so four distinct inbound peers can fill the bounded inbox. */
static bool frc_direct_open(struct fbw *w, struct mesh_stream *st,
                             const struct fleet_board_post *post, uint8_t peer)
{
    uint8_t body[FLEET_BOARD_PUSH_MAX];
    uint8_t wire[FLEET_BOARD_PUSH_MAX + FLEET_BOARD_ROSTER_PROOF_BYTES];
    uint8_t proof[FLEET_BOARD_ROSTER_PROOF_BYTES];
    struct fleet_board_roster_bind bind = {
        .connection_generation = peer,
        .after = FLEET_BOARD_ROSTER_PUSH_AFTER,
    };
    size_t len = FLEET_BOARD_PUSH_HEAD;
    memset(st, 0, sizeof *st);
    memset(st->peer_static, peer, 32);
    memset(st->transcript_hash, peer, 32);
    st->connection_generation = peer;
    memcpy(bind.network_genesis, w->f.genesis, 32);
    memcpy(bind.transcript_hash, st->transcript_hash, 32);
    frc_sign_as(FLEET_BOARD_ROSTER_SIDE_PUSH, FBR_MEMBER);
    board_push_begin(body);
    if (!fleet_board_roster_proof_make(FLEET_BOARD_ROSTER_SIDE_PUSH,
                                       &bind, proof) ||
        !board_push_append_post(body, &len, post))
        return false;
    memcpy(wire, body, FLEET_BOARD_PUSH_HEAD);
    memcpy(wire + FLEET_BOARD_PUSH_HEAD, proof, sizeof proof);
    memcpy(wire + FLEET_BOARD_PUSH_HEAD + sizeof proof,
           body + FLEET_BOARD_PUSH_HEAD, len - FLEET_BOARD_PUSH_HEAD);
    return boot_fleet_board_roster_push_test_open(st, wire,
               len + sizeof proof) == MESH_STREAM_OK;
}

static int frc_inbox_case(void)
{
    int failures = 0;
    static struct frc_burst_fixture f;
    struct mesh_stream streams[4] = {0};
    struct fleet_board_post posts[4];
    struct frc_publication publication = {0};
    memset(&f, 0, sizeof f);
    bool opened = fbw_open(&f.w);
    TEST("roster push publishes receipt owners and drains all inbox slots once") {
        ASSERT(opened);
        ASSERT(frc_burst_prepare(&f));
        boot_fleet_board_roster_push_test_published(frc_published, &publication);
        for (size_t i = 0; i < 4; i++) {
            char text[48];
            (void)snprintf(text, sizeof text, "distinct inbox slot %zu", i);
            ASSERT(fbw_post(&f.w.a, FBR_MEMBER, FLEET_BOARD_SCOPE_FLEET,
                            text, FBW_NOW, FBC_TTL, FBW_NOW, &posts[i]));
            ASSERT(frc_direct_open(&f.w, &streams[i], &posts[i],
                                    (uint8_t)(0x40 + i)));
            ASSERT(!db_fleet_board_have(&f.w.b, posts[i].id));
        }
        ASSERT_EQ(publication.calls, (size_t)4);
        ASSERT_EQ(publication.owners, publication.calls);
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&f.w.b), (size_t)4);
        for (size_t i = 0; i < 4; i++)
            ASSERT(db_fleet_board_have(&f.w.b, posts[i].id));
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&f.w.b), (size_t)0);
        PASS();
    } _test_next:;
    boot_fleet_board_roster_push_test_published(NULL, NULL);
    for (size_t i = 0; i < 4; i++)
        boot_fleet_board_roster_push_test_release(&streams[i]);
    frc_burst_close(&f);
    return failures;
}

static char g_frc_cache_line[FLEET_ENROL_MACHINE_TEXT_MAX];
static char g_frc_cache_onion[80];

static bool frc_cache_endpoint(const char *line, const uint8_t root[32],
                                char *onion, size_t cap, bool *self, void *ctx)
{
    (void)root;
    (void)ctx;
    (void)snprintf(onion, cap, "%s",
                   strcmp(line, g_frc_cache_line) == 0 ? g_frc_cache_onion : "");
    *self = false;
    return true;
}

static bool frc_cache_post(struct fleet_board_post *post)
{
    uint8_t seed[32], key[32];
    if (!fbr_line(FBR_ROOT, "new-dial-target", FBR_STRANGER,
                   g_frc_cache_line, sizeof g_frc_cache_line))
        return false;
    fb_test_identity(FBR_MEMBER, seed, key);
    fb_test_compose(post, FLEET_BOARD_KIND_NOTE, BOOT_FLEET_ROSTER_AGENT,
                    g_frc_cache_line, FBW_NOW, FBC_TTL);
    fb_test_scope(post, FLEET_BOARD_SCOPE_FLEET, "");
    return fleet_board_post_sign(post, seed, key) == FLEET_BOARD_OK;
}

static int frc_cache_case(void)
{
    int failures = 0;
    static struct frc_burst_fixture f;
    struct p2p_node *crowd[FLEET_BOARD_FLEET_PEERS_MAX + 2];
    struct mesh_stream stream = {0};
    struct fleet_board_post post;
    uint8_t targets[2][32], key[32];
    static const struct zcl_fleet_roster_provider provider = {
        .root = fbr_root_cb, .verify = fbr_verify_cb, .head = fbr_head_cb,
        .each_line = fbr_each_cb, .endpoint = frc_cache_endpoint,
        .name = "roster-push-cache-test",
    };
    memset(&f, 0, sizeof f);
    bool opened = fbw_open(&f.w);
    TEST("roster push invalidates cached dial targets at the same lane time") {
        ASSERT(opened);
        ASSERT(frc_burst_prepare(&f));
        ASSERT(frc_cache_post(&post));
        fbr_key(FBR_STRANGER, key);
        ASSERT(onion_v3_address_from_pubkey(key, g_frc_cache_onion));
        ASSERT(net_addr_from_onion(g_frc_cache_onion,
                                    &f.w.asker->addr.svc.addr));
        zcl_fleet_roster_provider_install(&provider);
        fleet_board_roster_forget();
        boot_fleet_roster_invalidate();
        struct roster_targets scan = fleet_board_roster_targets(
            &f.w.svc, &f.w.f.ndb, &f.w.b, FBW_NOW, targets, 2);
        ASSERT_EQ(scan.count, (size_t)0);
        ASSERT_EQ(scan.stage, ROSTER_NO_MATCH);
        ASSERT(frc_direct_open(&f.w, &stream, &post, 0x50));
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&f.w.b), (size_t)1);
        ASSERT(db_fleet_board_have(&f.w.b, post.id));
        scan = fleet_board_roster_targets(&f.w.svc, &f.w.f.ndb, &f.w.b, FBW_NOW, targets, 2);
        ASSERT_EQ(scan.count, (size_t)1);
        ASSERT_EQ(scan.stage, ROSTER_SELECTED);
        uint8_t expected[32];
        memcpy(expected, targets[0], sizeof expected);
        /* Repeat the unrelated ready session to fill the old snapshot, then
         * put the only roster match and a duplicate beyond that boundary. */
        for (size_t i = 0; i < FLEET_BOARD_FLEET_PEERS_MAX; ++i)
            crowd[i] = f.w.answerer;
        crowd[FLEET_BOARD_FLEET_PEERS_MAX] = f.w.asker;
        crowd[FLEET_BOARD_FLEET_PEERS_MAX + 1] = f.w.asker;
        f.w.nm.nodes = crowd;
        f.w.nm.num_nodes = sizeof crowd / sizeof crowd[0];
        int before = f.w.answerer->ref_count;
        int matched = f.w.asker->ref_count;
        memset(targets, 0, sizeof targets);
        scan = fleet_board_roster_targets(&f.w.svc, &f.w.f.ndb, &f.w.b, FBW_NOW, targets, 2);
        ASSERT_EQ(scan.count, (size_t)1);
        ASSERT_EQ(scan.stage, ROSTER_SELECTED);
        ASSERT(memcmp(expected, targets[0], sizeof expected) == 0);
        zcl_alloc_fault_fail_next("fleet_roster_snapshot");
        scan = fleet_board_roster_targets(&f.w.svc, &f.w.f.ndb, &f.w.b, FBW_NOW, targets, 1);
        zcl_alloc_fault_clear();
        ASSERT_EQ(scan.count, (size_t)0);
        ASSERT_EQ(scan.stage, ROSTER_UNAVAILABLE);
        scan = fleet_board_roster_targets(&f.w.svc, &f.w.f.ndb, &f.w.b, FBW_NOW, targets, 1);
        ASSERT_EQ(scan.count, (size_t)1);
        ASSERT_EQ(scan.stage, ROSTER_SELECTED);
        ASSERT_EQ(f.w.answerer->ref_count, before);
        ASSERT_EQ(f.w.asker->ref_count, matched);
        PASS();
    } _test_next:;
    boot_fleet_board_roster_push_test_release(&stream);
    frc_burst_close(&f);
    return failures;
}

static bool frc_malformed_close(struct mesh_stream *st, void *ctx)
{
    (void)ctx;
    if (!st->local_initiator)
        return true;
    mesh_stream_close(st, MESH_STREAM_REFUSED_MALFORMED, NULL, 0);
    return false;
}

static int frc_addressed_cases(void)
{
    int failures = 0;
    static struct fbw w;
    struct fleet_board_post post, second;
    struct p2p_node *competing = NULL;
    struct send_segment *competing_q = NULL;
    struct p2p_node *nodes[3];
    struct zcl_fleet_role_checker checker = {
        .allow = fbw_role_check, .name = "fleet-board-addressed-test" };
    struct boot_fleet_board_fleet_counts before, after;
    size_t frames = 0;
    g_fbw_deny_read = false;
    zcl_fleet_role_checker_install(&checker);
    bool opened = fbw_open(&w);
    TEST("addressed roster push sends once, retries busy and records storage") {
        struct db_fleet_board_delivery delivered;
        ASSERT(opened);
        boot_fleet_board_fleet_test_bind_authority(&w.f.term_peer.delegation,
                                                   w.f.genesis, FBW_NOW);
        boot_fleet_board_fleet_test_bind(&w.a);
        fbr_install(FBR_ROOT, false);
        ASSERT(frc_plant(&w.a, &w.b, "answerbox", FBR_MEMBER, FBW_NOW));
        ASSERT(frc_plant(&w.a, &w.b, "askbox", FBR_PEER, FBW_NOW));
        fleet_board_roster_forget();
        frc_boxes(FBR_PEER, FBR_MEMBER);
        ASSERT(frc_pull(&w, &w.b, &frames) != SIZE_MAX);
        boot_fleet_board_fleet_counts(&before);
        ASSERT_EQ(frc_offer(&w, "addressed", 2501, &post, true), (size_t)0);
        ASSERT_EQ(frc_offer(&w, "busy", 2502, &second, false), (size_t)0);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(after.push_fanout_no_session, before.push_fanout_no_session);
        ASSERT_EQ(frc_to_asker(&w), (size_t)1);
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&w.b), (size_t)1);
        ASSERT(frc_to_answerer(&w) >= 1);
        ASSERT(board_delivery_flush(&w.a) >= 1);
        ASSERT_EQ(db_fleet_board_delivery_for_post(&w.a, post.id, &delivered, 1), 1);
        ASSERT_EQ(delivered.verdict, (int64_t)FLEET_BOARD_DELIVERY_STORED);
        (void)boot_fleet_board_fleet_test_push_send_at(&w.svc, &w.a, 2503);
        ASSERT_EQ(frc_to_asker(&w), (size_t)1);
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&w.b), (size_t)1);
        ASSERT(db_fleet_board_have(&w.b, second.id));
        ASSERT(frc_to_answerer(&w) >= 1);
        PASS();
    }
    TEST("addressed roster push refuses a revoked recipient") {
        frc_revoke(FBR_PEER);
        ASSERT_EQ(frc_offer(&w, "revoked", 2504, &post, false), (size_t)0);
        ASSERT_EQ(frc_to_asker(&w), (size_t)0);
        ASSERT(!db_fleet_board_have(&w.b, post.id));
        frc_unrevoke();
        PASS();
    }
    TEST("addressed roster push refuses the wrong board key") {
        uint8_t own[32], wrong[32];
        char to[65];
        fbr_key(FBR_MEMBER, own);
        fbr_key(FBR_STRANGER, wrong);
        zcl_hex_encode(wrong, 32, to);
        ASSERT(fbw_post(&w.a, FBR_MEMBER, FLEET_BOARD_SCOPE_FLEET, "wrong key",
                        2505, FBC_TTL, 2505, &post));
        ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_to(&post, own, to),
                  FLEET_BOARD_PUSH_HINT_QUEUED);
        (void)boot_fleet_board_fleet_test_push_send_at(&w.svc, &w.a, 2505);
        ASSERT_EQ(frc_to_asker(&w), (size_t)0);
        PASS();
    }
    TEST("addressed roster push refuses competing learned Noise identities") {
        struct net_address addr = {0};
        struct noise_transport_snapshot snap;
        uint8_t target[32], frame[MESH_LOOP_WIRE_MAX];
        bool more = false;
        addr.svc.port = 18035;
        competing = p2p_node_create(&w.nm, ZCL_INVALID_SOCKET, &addr,
                                    "competing", false);
        ASSERT(competing);
        competing->transport = w.f.res_status;
        competing->state = PEER_HANDSHAKE_COMPLETE;
        competing_q = mesh_loop_sentinel(competing);
        ASSERT(competing_q);
        ASSERT(noise_transport_snapshot(competing->transport, &snap));
        fbr_key(FBR_PEER, target);
        fleet_board_roster_learn(snap.remote_static, target, snap.transcript_hash,
                                 snap.connection_generation);
        nodes[0] = w.asker; nodes[1] = w.answerer; nodes[2] = competing;
        w.nm.nodes = nodes; w.nm.num_nodes = 3;
        boot_fleet_board_fleet_counts(&before);
        ASSERT_EQ(frc_offer(&w, "ambiguous", 2505, &post, false), (size_t)0);
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(after.push_skipped[FLEET_BOARD_PUSH_SKIP_AMBIGUOUS],
                  before.push_skipped[FLEET_BOARD_PUSH_SKIP_AMBIGUOUS] + 1);
        ASSERT_EQ(frc_to_asker(&w), (size_t)0);
        (void)mesh_loop_take(competing, competing_q, w.f.status_peer.ini,
                             frame, sizeof frame, &more);
        ASSERT(!more);
        w.nm.nodes = w.nodes; w.nm.num_nodes = 2;
        mesh_loop_free_queue(competing, competing_q);
        free(competing_q); competing_q = NULL;
        competing->transport = NULL; p2p_node_free(competing); competing = NULL;
        fleet_board_roster_forget();
        ASSERT(frc_pull(&w, &w.b, &frames) != SIZE_MAX);
        PASS();
    }
    TEST("addressed roster push refuses a recipient without read role") {
        g_fbw_deny_read = true;
        ASSERT_EQ(frc_offer(&w, "denied", 2505, &post, false), (size_t)0);
        ASSERT_EQ(frc_to_asker(&w), (size_t)0);
        g_fbw_deny_read = false;
        PASS();
    }
    TEST("malformed empty roster push close keeps the session supported") {
        uint64_t unsupported = boot_fleet_board_roster_push_test_unsupported();
        ASSERT_EQ(frc_offer(&w, "malformed close", 2506, &post, false), (size_t)0);
        ASSERT_EQ(mesh_stream_test_live_count(FLEET_BOARD_ROSTER_PUSH_SERVICE_NAME),
                  (size_t)1);
        mesh_stream_visit(FLEET_BOARD_ROSTER_PUSH_SERVICE_NAME,
                           frc_malformed_close, NULL);
        ASSERT_EQ(boot_fleet_board_roster_push_test_unsupported(), unsupported);
        frc_ask_begin(&w);
        ASSERT_EQ(frc_offer(&w, "retry after malformed", 2507, &second, false),
                  (size_t)0);
        ASSERT_EQ(frc_to_asker(&w), (size_t)1);
        ASSERT_EQ(boot_fleet_board_roster_push_test_commit(&w.b), (size_t)1);
        ASSERT(db_fleet_board_have(&w.b, second.id));
        ASSERT(frc_to_answerer(&w) >= 1);
        ASSERT_EQ(boot_fleet_board_roster_push_test_unsupported(), unsupported);
        PASS();
    }
    TEST("addressed roster push leaves unsupported recipients to pull") {
        boot_fleet_board_roster_push_test_unknown(true);
        ASSERT_EQ(frc_offer(&w, "unsupported", 2506, &post, false), (size_t)0);
        ASSERT_EQ(frc_to_asker(&w), (size_t)1);
        ASSERT(frc_to_answerer(&w) >= 1);
        ASSERT_EQ(frc_offer(&w, "still unsupported", 2507, &second, false), (size_t)0);
        ASSERT_EQ(frc_to_asker(&w), (size_t)0);
        boot_fleet_board_roster_push_test_unknown(false);
        PASS();
    }
    _test_next:;
    w.nm.nodes = w.nodes; w.nm.num_nodes = 2;
    if (competing) {
        if (competing_q) mesh_loop_free_queue(competing, competing_q);
        free(competing_q);
        competing->transport = NULL; p2p_node_free(competing);
    }
    g_fbw_deny_read = false;
    boot_fleet_board_roster_push_test_unknown(false);
    boot_fleet_board_fleet_test_roster_identity(1, NULL, NULL);
    boot_fleet_board_fleet_test_roster_identity(2, NULL, NULL);
    boot_fleet_board_fleet_test_roster_identity((int)FLEET_BOARD_ROSTER_SIDE_PUSH, NULL, NULL);
    fbr_uninstall();
    fbw_close(&w);
    zcl_fleet_role_checker_install_permissive_for_testing();
    return failures;
}
static int frc_catchup_and_cursor_batch_case(void)
{
    int failures = 0;
    static struct frc_burst_fixture f;
    char cursor_dir[PATH_MAX] = {0};
    struct fleet_board_post post;
    size_t frames = 0;
    memset(&f, 0, sizeof f);
    bool opened = fbw_open(&f.w);
    TEST("full-page pull marks immediate catch-up pull and batches cursor sync") {
        ASSERT(opened);
        ASSERT(frc_burst_prepare(&f));
        ASSERT(test_mkdtemp(cursor_dir, sizeof cursor_dir, "fleet_board_catchup"));
        boot_fleet_board_fleet_test_cursor_dir(cursor_dir);
        /* Seed 37 fleet posts (> FLEET_BOARD_FLEET_ANSWER_POSTS_MAX = 32). */
        const unsigned total = FLEET_BOARD_FLEET_ANSWER_POSTS_MAX + 5u;
        for (unsigned i = 0; i < total; i++) {
            char text[64];
            (void)snprintf(text, sizeof text, "catchup post %u", i);
            ASSERT(fbw_post(&f.w.a, FBR_MEMBER, FLEET_BOARD_SCOPE_FLEET, text,
                            FBW_NOW + 1 + (int64_t)(i % 4), FBC_TTL,
                            FBW_NOW + 1 + (int64_t)(i % 4), &post));
        }
        /* Arm g_last_second and g_last_pull at FBW_NOW. */
        boot_fleet_board_fleet_test_tick(&f.w.svc, FBW_NOW);
        frc_ask_begin(&f.w);
        /* Page 1: full 32-post page triggers catch-up mark. */
        ASSERT_EQ(frc_pull(&f.w, &f.w.b, &frames),
                  (size_t)FLEET_BOARD_FLEET_ANSWER_POSTS_MAX);
        ASSERT_EQ(boot_fleet_board_fleet_test_catchup_due(), (size_t)1);
        /* Same-second tick immediately opens catch-up pull without 5s wait. */
        frc_ask_begin(&f.w);
        boot_fleet_board_fleet_test_tick(&f.w.svc, FBW_NOW);
        ASSERT_EQ(boot_fleet_board_fleet_test_catchup_due(), (size_t)0);
        ASSERT_EQ(frc_finish(&f.w, &f.w.b, &frames), (size_t)5);
        ASSERT_EQ(boot_fleet_board_fleet_test_catchup_due(), (size_t)0);
        /* Two answers queued in g_inbox flush cursors once per drain pass. */
        ASSERT(fbw_post(&f.w.a, FBR_MEMBER, FLEET_BOARD_SCOPE_FLEET,
                        "batch sync one", FBW_NOW + 10, FBC_TTL,
                        FBW_NOW + 10, &post));
        frc_ask_begin(&f.w);
        ASSERT(boot_fleet_board_fleet_test_pull_roster(&f.w.svc, f.w.f.resp_noise_pub));
        ASSERT_EQ(mesh_loop_pump(f.w.asker, f.w.ask_q, f.w.f.res_term, &f.w.mp,
                                 f.w.answerer), (size_t)1);
        boot_fleet_board_fleet_test_serve();
        boot_fleet_board_fleet_test_serve();
        ASSERT(mesh_loop_pump(f.w.answerer, f.w.answer_q, f.w.f.term_peer.ini,
                              &f.w.mp, f.w.asker) >= 1);
        /* Second answer queued before draining first. */
        frc_ask_begin(&f.w);
        ASSERT(boot_fleet_board_fleet_test_pull_roster(&f.w.svc, f.w.f.resp_noise_pub));
        ASSERT_EQ(mesh_loop_pump(f.w.asker, f.w.ask_q, f.w.f.res_term, &f.w.mp,
                                 f.w.answerer), (size_t)1);
        boot_fleet_board_fleet_test_serve();
        boot_fleet_board_fleet_test_serve();
        ASSERT(mesh_loop_pump(f.w.answerer, f.w.answer_q, f.w.f.term_peer.ini,
                              &f.w.mp, f.w.asker) >= 1);
        uint64_t flushes_before = boot_fleet_board_fleet_test_cursor_flushes();
        ASSERT_EQ(boot_fleet_board_fleet_test_drain_into(&f.w.b), (size_t)1);
        ASSERT_EQ(boot_fleet_board_fleet_test_cursor_flushes(), flushes_before + 1);
        PASS();
    } _test_next:;
    boot_fleet_board_fleet_test_cursor_dir(NULL);
    if (cursor_dir[0]) (void)test_rm_rf_recursive(cursor_dir);
    frc_burst_close(&f);
    return failures;
}

static int frc_push_queue_burst_case(void)
{
    int failures = 0;
    struct boot_fleet_board_fleet_counts before, after, overflow;
    uint8_t own[32], seed[32];
    TEST("push queue absorbs burst above 32 up to 128 without dropping") {
        board_push_forget();
        fb_test_identity(FBR_MEMBER, seed, own);
        memset(seed, 0, sizeof seed);
        boot_fleet_board_fleet_counts(&before);
        for (unsigned i = 0; i < FLEET_BOARD_PUSH_QUEUE_MAX; i++) {
            struct fleet_board_post post;
            memset(&post, 0, sizeof post);
            post.scope = FLEET_BOARD_SCOPE_FLEET;
            memcpy(post.host_pubkey, own, 32);
            post.id[0] = (uint8_t)(i + 1u);
            post.id[1] = 0x5A;
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&post, own, NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        boot_fleet_board_fleet_counts(&after);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(),
                  (size_t)FLEET_BOARD_PUSH_QUEUE_MAX);
        ASSERT(FLEET_BOARD_PUSH_QUEUE_MAX == 128u);
        ASSERT_EQ(after.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL],
                  before.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL]);
        /* 129th entry evicts the oldest once. */
        struct fleet_board_post extra;
        memset(&extra, 0, sizeof extra);
        extra.scope = FLEET_BOARD_SCOPE_FLEET;
        memcpy(extra.host_pubkey, own, 32);
        extra.id[0] = 0xFE;
        extra.id[1] = 0x5A;
        ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&extra, own, NULL),
                  FLEET_BOARD_PUSH_HINT_NONE);
        boot_fleet_board_fleet_counts(&overflow);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(),
                  (size_t)FLEET_BOARD_PUSH_QUEUE_MAX);
        ASSERT_EQ(overflow.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL],
                  before.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL] + 1);
        board_push_forget();
        PASS();
    } _test_next:;
    board_push_forget();
    return failures;
}

struct fbc_rpc_fixture {
    struct node_db db;
    struct db_service service;
    struct app_runtime_context runtime;
    struct boot_svc_ctx svc;
    struct rpc_table table;
    char dir[256];
    char warmup_status[256];
    bool was_warming_up;
};

static bool fbc_rpc_fixture_open(struct fbc_rpc_fixture *f, const char *tag)
{
    memset(f, 0, sizeof(*f));
    test_make_tmpdir(f->dir, sizeof(f->dir), "fleetboard", tag);
    f->service.node_db = &f->db;
    f->service.started = true;
    f->runtime.db_service = &f->service;
    f->svc.node_db = &f->db;
    f->svc.datadir = f->dir;
    if (!node_db_open(&f->db, ":memory:")) return false;
    boot_fleet_board_shutdown();
    boot_fleet_board_wire(&f->svc);
    app_runtime_set_current(&f->runtime);
    rpc_table_init(&f->table);
    boot_fleet_board_register_rpc(&f->table);
    boot_fleet_board_ingest_register_rpc(&f->table);
    f->was_warming_up =
        rpc_is_in_warmup(f->warmup_status, sizeof(f->warmup_status));
    set_rpc_warmup_finished();
    return true;
}

static void fbc_rpc_fixture_close(struct fbc_rpc_fixture *f)
{
    app_runtime_set_current(NULL);
    if (f->was_warming_up)
        set_rpc_warmup_started(f->warmup_status);
    boot_fleet_board_shutdown();
    node_db_close(&f->db);
}

static bool fbc_chain_status(struct fbc_rpc_fixture *f, struct json_value *out)
{
    struct json_value input, params;
    json_init(&input);
    json_set_object(&input);
    json_init(&params);
    json_set_array(&params);
    bool ok = json_push_kv_str(&input, "op", "status") &&
              json_push_back(&params, &input) &&
              rpc_table_execute(&f->table, "fleet_board", &params, out);
    json_free(&params);
    json_free(&input);
    return ok;
}

static bool fbc_ingest_quota_batch(struct node_db *db, const uint8_t seed[32],
                                   const uint8_t pk[32], uint8_t scope,
                                   const char *room, const char *prefix,
                                   const char *receipt, int count, int64_t start,
                                   int64_t step, uint32_t ttl)
{
    for (int i = 0; i < count; i++) {
        struct fleet_board_post p;
        char text[64];
        int64_t ts = start + (int64_t)i * step;
        (void)snprintf(text, sizeof(text), "%s-%d", prefix, i);
        fb_test_compose(&p, FLEET_BOARD_KIND_NOTE, "quota-recovery", text,
                        (uint64_t)ts, ttl);
        fb_test_scope(&p, scope, room);
        if (receipt && receipt[0])
            (void)snprintf(p.receipt, sizeof(p.receipt), "%s", receipt);
        if (fleet_board_post_sign(&p, seed, pk) != FLEET_BOARD_OK)
            return false;
        bool stored = false;
        if (db_fleet_board_post_ingest(db, &p, ts, &stored) != FLEET_BOARD_OK ||
            !stored)
            return false;
    }
    return true;
}

static bool fbc_explain_uses(sqlite3 *db, const char *sql, const char *needle)
{
    sqlite3_stmt *stmt = NULL;
    bool hit = false;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK)
        return false;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *detail = (const char *)sqlite3_column_text(stmt, 3);
        if (detail && strstr(detail, needle))
            hit = true;
    }
    sqlite3_finalize(stmt);
    return hit;
}

static int fbc_fair_ephemeral_window_case(void)
{
    int failures = 0;
    struct fbc_rpc_fixture f;
    struct json_value out;
    bool opened = false;
    json_init(&out);
    TEST("fleet board: 60 ephemeral FLEET notes cap ephemeral window while "
         "durable FLEET succeeds to 240 and PUBLIC stays 60") {
        ASSERT(fbc_rpc_fixture_open(&f, "fair-ephemeral-window"));
        opened = true;
        uint8_t seed[32], pk[32];
        char why[256];
        ASSERT_EQ(boot_fleet_board_identity_create_if_absent(f.dir, pk),
                  VCS_DHT_IDENTITY_CREATED);
        ASSERT(boot_fleet_board_identity(seed, pk, why, sizeof why));
        const int64_t now = platform_time_wall_unix();

        /* 60 ephemeral (ttl=900) FLEET notes fill the ephemeral window cap. */
        ASSERT(fbc_ingest_quota_batch(&f.db, seed, pk, FLEET_BOARD_SCOPE_FLEET,
                                      "", "eph-win", "z23.mail.v1",
                                      FLEET_BOARD_FLEET_EPHEMERAL_WINDOW_MAX,
                                      now - 120, 1,
                                      FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX));

        /* 61st ephemeral FLEET note refuses as ephemeral_window. */
        struct fleet_board_post eph61;
        fb_test_compose(&eph61, FLEET_BOARD_KIND_NOTE, "presence", "eph-win-61",
                        (uint64_t)now, FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX);
        fb_test_scope(&eph61, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&eph61, seed, pk), FLEET_BOARD_OK);
        bool stored = true;
        enum fleet_board_quota_cause cause = FLEET_BOARD_QUOTA_NONE;
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&f.db, &eph61, now, &stored,
                                                    &cause),
                  FLEET_BOARD_ERR_QUOTA);
        ASSERT(!stored);
        ASSERT_EQ(cause, FLEET_BOARD_QUOTA_EPHEMERAL_WINDOW);
        ASSERT_STR_EQ(fleet_board_quota_cause_name(cause), "ephemeral_window");

        /* Same key's 7-day durable FLEET messages succeed immediately for all
         * 180 reserved window slots (total 60 + 180 = 240). */
        const int reserved_win =
            FLEET_BOARD_FLEET_QUOTA_WINDOW_MAX -
            FLEET_BOARD_FLEET_EPHEMERAL_WINDOW_MAX;
        ASSERT_EQ(reserved_win, 180);
        ASSERT(fbc_ingest_quota_batch(&f.db, seed, pk, FLEET_BOARD_SCOPE_FLEET,
                                      "", "dur-win", "z23.mail.v1",
                                      reserved_win, now - 200, 1,
                                      7 * 24 * 60 * 60));

        /* 241st durable FLEET message refuses at the 240 FLEET window cap. */
        struct fleet_board_post dur241;
        fb_test_compose(&dur241, FLEET_BOARD_KIND_NOTE, "directive",
                        "dur-win-241", (uint64_t)now, 7 * 24 * 60 * 60);
        fb_test_scope(&dur241, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&dur241, seed, pk), FLEET_BOARD_OK);
        cause = FLEET_BOARD_QUOTA_NONE;
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&f.db, &dur241, now, &stored,
                                                    &cause),
                  FLEET_BOARD_ERR_QUOTA);
        ASSERT(!stored);
        ASSERT_EQ(cause, FLEET_BOARD_QUOTA_WINDOW);
        ASSERT_STR_EQ(fleet_board_quota_cause_name(cause), "window");

        /* PUBLIC stays strictly at 60/600s regardless of ttl. */
        ASSERT(fbc_ingest_quota_batch(&f.db, seed, pk, FLEET_BOARD_SCOPE_PUBLIC,
                                      "general", "pub-eph", "",
                                      FLEET_BOARD_PUBLIC_QUOTA_WINDOW_MAX,
                                      now - 120, 1,
                                      FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX));
        struct fleet_board_post pub61;
        fb_test_compose(&pub61, FLEET_BOARD_KIND_NOTE, "pub", "pub-dur-61",
                        (uint64_t)now, 7 * 24 * 60 * 60);
        fb_test_scope(&pub61, FLEET_BOARD_SCOPE_PUBLIC, "general");
        ASSERT_EQ(fleet_board_post_sign(&pub61, seed, pk), FLEET_BOARD_OK);
        cause = FLEET_BOARD_QUOTA_NONE;
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&f.db, &pub61, now, &stored,
                                                    &cause),
                  FLEET_BOARD_ERR_QUOTA);
        ASSERT(!stored);
        ASSERT_EQ(cause, FLEET_BOARD_QUOTA_WINDOW);

        /* Status reports the 240 fleet window ceiling. */
        ASSERT(fbc_chain_status(&f, &out));
        const struct json_value *quota = json_get(&out, "fleet_note_quota");
        ASSERT(quota);
        ASSERT_EQ(json_get_int(json_get(quota, "window_max")),
                  FLEET_BOARD_FLEET_QUOTA_WINDOW_MAX);
        json_free(&out); json_init(&out);
        PASS();
    } _test_next:;
    json_free(&out);
    if (opened) {
        fbc_rpc_fixture_close(&f);
        (void)test_rm_rf_recursive(f.dir);
    }
    return failures;
}

static int fbc_fair_ephemeral_stored_case(void)
{
    int failures = 0;
    struct node_db db;
    memset(&db, 0, sizeof(db));
    TEST("fleet board: 500 ephemeral FLEET notes cap ephemeral stored while "
         "durable FLEET succeeds to 2500 and PUBLIC stays 1000") {
        ASSERT(node_db_open(&db, ":memory:"));
        uint8_t seed[32], pk[32];
        fb_test_identity(43, seed, pk);
        const int64_t now = 600000;

        /* 500 ephemeral FLEET notes outside the 600s window hit ephemeral stored. */
        ASSERT(fbc_ingest_quota_batch(&db, seed, pk, FLEET_BOARD_SCOPE_FLEET,
                                      "", "eph-stored", "z23.mail.v1",
                                      FLEET_BOARD_FLEET_EPHEMERAL_STORED_MAX,
                                      now - 80000, 11,
                                      FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX));
        struct fleet_board_post eph501;
        fb_test_compose(&eph501, FLEET_BOARD_KIND_NOTE, "presence",
                        "eph-stored-501", (uint64_t)now,
                        FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX);
        fb_test_scope(&eph501, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&eph501, seed, pk), FLEET_BOARD_OK);
        bool stored = true;
        enum fleet_board_quota_cause cause = FLEET_BOARD_QUOTA_NONE;
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&db, &eph501, now, &stored,
                                                    &cause),
                  FLEET_BOARD_ERR_QUOTA);
        ASSERT(!stored);
        ASSERT_EQ(cause, FLEET_BOARD_QUOTA_EPHEMERAL_STORED);
        ASSERT_STR_EQ(fleet_board_quota_cause_name(cause), "ephemeral_stored");

        char msg_buf[512];
        const char *msg = boot_fleet_board_write_message_detail(
            FLEET_BOARD_ERR_QUOTA, cause, msg_buf, sizeof(msg_buf));
        ASSERT(strstr(msg, "ephemeral stored limit") != NULL);
        ASSERT(strstr(msg, "500") != NULL);

        /* 2000 durable 7-day FLEET notes from the same key still succeed up to 2500. */
        const int reserved_stored =
            FLEET_BOARD_FLEET_QUOTA_STORED_MAX -
            FLEET_BOARD_FLEET_EPHEMERAL_STORED_MAX;
        ASSERT_EQ(reserved_stored, 2000);
        ASSERT(fbc_ingest_quota_batch(&db, seed, pk, FLEET_BOARD_SCOPE_FLEET,
                                      "", "dur-stored", "z23.mail.v1",
                                      reserved_stored, now - 60000, 11,
                                      7 * 24 * 60 * 60));

        /* 2501st durable FLEET note refuses as stored_fleet. */
        struct fleet_board_post dur2501;
        fb_test_compose(&dur2501, FLEET_BOARD_KIND_NOTE, "directive",
                        "dur-stored-2501", (uint64_t)now, 7 * 24 * 60 * 60);
        fb_test_scope(&dur2501, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&dur2501, seed, pk), FLEET_BOARD_OK);
        cause = FLEET_BOARD_QUOTA_NONE;
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&db, &dur2501, now, &stored,
                                                    &cause),
                  FLEET_BOARD_ERR_QUOTA);
        ASSERT(!stored);
        ASSERT_EQ(cause, FLEET_BOARD_QUOTA_STORED_FLEET);

        /* PUBLIC stays strictly capped at 1000 regardless of ttl. */
        ASSERT(fbc_ingest_quota_batch(&db, seed, pk, FLEET_BOARD_SCOPE_PUBLIC,
                                      "general", "pub-eph-st", "",
                                      500, now - 90000, 11,
                                      FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX));
        ASSERT(fbc_ingest_quota_batch(&db, seed, pk, FLEET_BOARD_SCOPE_PUBLIC,
                                      "general", "pub-dur-st", "",
                                      500, now - 70000, 11,
                                      7 * 24 * 60 * 60));
        struct fleet_board_post pub1001;
        fb_test_compose(&pub1001, FLEET_BOARD_KIND_NOTE, "pub", "pub-1001-st",
                        (uint64_t)now, 7 * 24 * 60 * 60);
        fb_test_scope(&pub1001, FLEET_BOARD_SCOPE_PUBLIC, "general");
        ASSERT_EQ(fleet_board_post_sign(&pub1001, seed, pk), FLEET_BOARD_OK);
        cause = FLEET_BOARD_QUOTA_NONE;
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&db, &pub1001, now, &stored,
                                                    &cause),
                  FLEET_BOARD_ERR_QUOTA);
        ASSERT(!stored);
        ASSERT_EQ(cause, FLEET_BOARD_QUOTA_STORED_PUBLIC);
        node_db_close(&db);
        PASS();
    } _test_next:;
    if (db.open)
        node_db_close(&db);
    return failures;
}

static int fbc_hot_path_indexes_case(void)
{
    int failures = 0;
    struct node_db node = {0}, mesh = {0};
    char dir[256] = {0};
    TEST("fleet board: quota and reclaim indexes cover hot queries and upgrade "
         "existing mesh.db idempotently") {
        static const char k_quota_plan[] =
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FILTER (WHERE received_at>100),"
            "COUNT(*),COUNT(*) FILTER (WHERE received_at>100 AND kind=1 AND ttl<=900),"
            "COUNT(*) FILTER (WHERE kind=1 AND ttl<=900) "
            "FROM fleet_board_posts WHERE host_pubkey=zeroblob(32) "
            "AND scope=2 AND kind<>4";
        static const char k_reclaim_plan[] =
            "EXPLAIN QUERY PLAN SELECT COUNT(*) FROM fleet_board_posts "
            "WHERE expires_at<=1000 AND kind<>4 AND received_at<=400";

        ASSERT(node_db_open(&node, ":memory:"));
        ASSERT(fbc_explain_uses(node.db, k_quota_plan, "idx_fleet_board_quota"));
        ASSERT(fbc_explain_uses(node.db, k_reclaim_plan, "idx_fleet_board_reclaim"));
        node_db_close(&node);

        ASSERT(test_mkdtemp(dir, sizeof(dir), "fb_hot_indexes"));
        ASSERT(mesh_db_open(&mesh, dir));
        ASSERT(fbc_explain_uses(mesh.db, k_quota_plan, "idx_fleet_board_quota"));
        ASSERT(fbc_explain_uses(mesh.db, k_reclaim_plan, "idx_fleet_board_reclaim"));

        /* Simulate pre-Slice-43 mesh.db lacking the two new additive indexes;
         * reopening upgrades it seamlessly without losing schema enforcement. */
        ASSERT(node_db_exec(&mesh, "DROP INDEX idx_fleet_board_quota"));
        ASSERT(node_db_exec(&mesh, "DROP INDEX idx_fleet_board_reclaim"));
        mesh_db_close(&mesh);

        ASSERT(mesh_db_open(&mesh, dir));
        ASSERT(fbc_explain_uses(mesh.db, k_quota_plan, "idx_fleet_board_quota"));
        ASSERT(fbc_explain_uses(mesh.db, k_reclaim_plan, "idx_fleet_board_reclaim"));

        /* Dropping a core pre-existing index must still fail closed. */
        ASSERT(node_db_exec(&mesh, "DROP INDEX idx_fleet_board_arrival"));
        mesh_db_close(&mesh);
        ASSERT(!mesh_db_open(&mesh, dir));
        ASSERT(!mesh.open);
        PASS();
    } _test_next:;
    if (mesh.open) mesh_db_close(&mesh);
    if (node.open) node_db_close(&node);
    if (dir[0]) (void)test_rm_rf_recursive(dir);
    return failures;
}

static bool fbc_sign_presence(const uint8_t seed[32], const uint8_t pk[32],
                              const char *role, int64_t created_at,
                              struct fleet_board_post *out)
{
    char text[256];
    (void)snprintf(text, sizeof text,
                   "{\"seq\":1,\"ts\":\"2026-12-13T00:00:00Z\",\"from\":\"%s\","
                   "\"to\":\"*\",\"kind\":\"note\","
                   "\"body\":\"presence.v1; role=%s; phase=active\","
                   "\"ref\":\"presence-%s\"}",
                   role, role, role);
    fb_test_compose(out, FLEET_BOARD_KIND_NOTE, role, text,
                    (uint64_t)created_at, FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX);
    fb_test_scope(out, FLEET_BOARD_SCOPE_FLEET, "");
    return fleet_board_post_sign(out, seed, pk) == FLEET_BOARD_OK;
}

static int fbc_presence_authority_and_store_coalesce_case(void)
{
    int failures = 0;
    struct node_db db = {0};
    TEST("fleet board: non-presence messages are never coalesced or evicted "
         "and resident presence supersedence preserves sender authority & chain") {
        uint8_t seed_a[32], pk_a[32], seed_b[32], pk_b[32];
        fb_test_identity(71, seed_a, pk_a);
        fb_test_identity(72, seed_b, pk_b);

        /* Part A: Push queue authority & bounded presence cap.
         * 64 non-presence engineering rows (RESULT/PROBLEM/NEED/CLAIM/WIKI/
         * durable NOTE/reply NOTE) must NEVER be coalesced or evicted even
         * under a 200-row presence storm! */
        board_push_forget();
        uint64_t coal0 = boot_fleet_board_fleet_test_push_presence_coalesced();
        struct boot_fleet_board_fleet_counts c_before, c_mid, c_after;
        boot_fleet_board_fleet_counts(&c_before);
        static const uint8_t k_eng_kinds[] = {
            FLEET_BOARD_KIND_RESULT, FLEET_BOARD_KIND_PROBLEM,
            FLEET_BOARD_KIND_NEED, FLEET_BOARD_KIND_CLAIM,
            FLEET_BOARD_KIND_WIKI, FLEET_BOARD_KIND_NOTE,
        };
        for (unsigned i = 0; i < 64; i++) {
            struct fleet_board_post p;
            char text[128];
            uint8_t kind = k_eng_kinds[i % 6];
            (void)snprintf(text, sizeof text, "presence.v1; eng-not-pres-%u", i);
            fb_test_compose(&p, kind, "eng-agent", text, 2000 + i, 86400);
            fb_test_scope(&p, FLEET_BOARD_SCOPE_FLEET, "");
            if (kind == FLEET_BOARD_KIND_WIKI) {
                (void)snprintf(p.slug, sizeof p.slug, "eng-wiki-%u", i);
                (void)snprintf(p.title, sizeof p.title, "Wiki %u", i);
            }
            if (kind == FLEET_BOARD_KIND_NOTE)
                memset(p.ref, 0x33, 32); /* reply note: never presence! */
            ASSERT_EQ(fleet_board_post_sign(&p, seed_a, pk_a), FLEET_BOARD_OK);
            ASSERT(!fleet_board_post_presence_role(&p, NULL));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&p, pk_a, NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        /* Durable NOTE (ttl == 0 AND ttl == 604800, ref == 0) whose text
         * starts with "presence.v1;" MUST NEVER be classified as presence! */
        {
            struct fleet_board_post dur_zero, dur_week;
            fb_test_compose(&dur_zero, FLEET_BOARD_KIND_NOTE, "ops",
                            "presence.v1; maintenance reminder", 2600, 0);
            fb_test_scope(&dur_zero, FLEET_BOARD_SCOPE_FLEET, "");
            dur_zero.id[0] = 0xD0;
            memcpy(dur_zero.host_pubkey, pk_a, 32);
            ASSERT(!fleet_board_post_presence_role(&dur_zero, NULL));

            fb_test_compose(&dur_week, FLEET_BOARD_KIND_NOTE, "ops",
                            "presence.v1; maintenance reminder", 2601, 604800);
            fb_test_scope(&dur_week, FLEET_BOARD_SCOPE_FLEET, "");
            ASSERT_EQ(fleet_board_post_sign(&dur_week, seed_a, pk_a),
                      FLEET_BOARD_OK);
            ASSERT(!fleet_board_post_presence_role(&dur_week, NULL));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&dur_zero, pk_a,
                                                              NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&dur_week, pk_a,
                                                              NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(), (size_t)66);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_presence_queued(), (size_t)0);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_presence_coalesced(), coal0);

        /* Flood 200 presence rows (100 distinct roles x 2 heartbeats each). */
        for (unsigned i = 0; i < 100; i++) {
            char role[32];
            struct fleet_board_post p1, p2;
            (void)snprintf(role, sizeof role, "burst-ag-%03u", i);
            ASSERT(fbc_sign_presence(seed_a, pk_a, role, 2000 + i, &p1));
            ASSERT(fbc_sign_presence(seed_a, pk_a, role, 2200 + i, &p2));
            ASSERT(fleet_board_post_presence_role(&p1, NULL));
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&p1, pk_a, NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&p2, pk_a, NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        ASSERT_EQ(boot_fleet_board_fleet_test_push_presence_queued(),
                  (size_t)(FLEET_BOARD_PUSH_QUEUE_MAX - 66));
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(),
                  (size_t)FLEET_BOARD_PUSH_QUEUE_MAX);
        ASSERT(boot_fleet_board_fleet_test_push_presence_coalesced() >=
               coal0 + 100);
        boot_fleet_board_fleet_counts(&c_mid);

        /* 10 more engineering RESULT posts displace ONLY presence rows. */
        for (unsigned i = 0; i < 10; i++) {
            struct fleet_board_post res;
            char text[64];
            (void)snprintf(text, sizeof text, "urgent-result-%u", i);
            fb_test_compose(&res, FLEET_BOARD_KIND_RESULT, "eng-agent", text,
                            2500 + i, 86400);
            fb_test_scope(&res, FLEET_BOARD_SCOPE_FLEET, "");
            ASSERT_EQ(fleet_board_post_sign(&res, seed_a, pk_a), FLEET_BOARD_OK);
            ASSERT_EQ(boot_fleet_board_fleet_push_enqueue_all(&res, pk_a, NULL),
                      FLEET_BOARD_PUSH_HINT_NONE);
        }
        boot_fleet_board_fleet_counts(&c_after);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_queued(),
                  (size_t)FLEET_BOARD_PUSH_QUEUE_MAX);
        ASSERT_EQ(boot_fleet_board_fleet_test_push_presence_queued(),
                  (size_t)(FLEET_BOARD_PUSH_QUEUE_MAX - 66 - 10));
        ASSERT_EQ(c_after.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL],
                  c_mid.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL] + 10);
        ASSERT(c_mid.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL] >
               c_before.push_skipped[FLEET_BOARD_PUSH_SKIP_QUEUE_FULL]);
        board_push_forget();

        /* Part A2: Requeue preserves held engineering FIFO ahead of newer
         * arrivals, evicts queued presence before dropping held engineering,
         * and never lets an older equal-timestamp held presence overwrite a
         * newer queued presence for the same sender/role! */
        {
            struct push_queued *qbuf = zcl_calloc(
                FLEET_BOARD_PUSH_QUEUE_MAX, sizeof *qbuf, "fbc_requeue_test");
            struct push_queued held[4];
            ASSERT(qbuf != NULL);
            memset(held, 0, sizeof held);
            size_t qhead = 0, qlen = 0;
            uint64_t coalesced = 0;

            /* Newer arrivals already in queue: E_new + P_new (t=2000, seq=20). */
            struct push_queued e_new = {0}, p_new = {0};
            e_new.id[0] = 0xE3; e_new.enqueue_seq = 19; e_new.is_presence = false;
            p_new.id[0] = 0xB2; p_new.created_at = 2000; p_new.enqueue_seq = 20;
            p_new.is_presence = true; p_new.fanout = true;
            memcpy(p_new.host, pk_a, 32);
            (void)snprintf(p_new.presence_key, sizeof p_new.presence_key, "ag-tie");
            qbuf[qlen++] = e_new;
            qbuf[qlen++] = p_new;

            /* Held older rows: E_held_0, E_held_1, plus P_old (t=2000, seq=10). */
            held[0].id[0] = 0xE1; held[0].enqueue_seq = 1; held[0].is_presence = false;
            held[1].id[0] = 0xE2; held[1].enqueue_seq = 2; held[1].is_presence = false;
            held[2].id[0] = 0xB1; held[2].created_at = 2000; held[2].enqueue_seq = 10;
            held[2].is_presence = true; held[2].fanout = false;
            held[2].waiting = true; memcpy(held[2].waiting_peer, pk_b, 32);
            memcpy(held[2].host, pk_a, 32);
            (void)snprintf(held[2].presence_key, sizeof held[2].presence_key, "ag-tie");

            size_t dropped = board_push_requeue_locked(
                qbuf, &qhead, &qlen, held, 3, &coalesced);
            ASSERT_EQ(dropped, (size_t)0);
            ASSERT_EQ(coalesced, (uint64_t)1);
            ASSERT_EQ(qlen, (size_t)4);
            /* Exact FIFO: E_held_0, E_held_1, E_new, then P_new (NOT P_old)! */
            ASSERT_EQ(qbuf[(qhead + 0) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0xE1);
            ASSERT_EQ(qbuf[(qhead + 1) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0xE2);
            ASSERT_EQ(qbuf[(qhead + 2) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0xE3);
            ASSERT_EQ(qbuf[(qhead + 3) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0xB2);

            /* Full queue (64 eng + 64 pres): requeueing 2 held engineering rows
             * displaces 2 presence rows and keeps BOTH held engineering rows! */
            qhead = 0; qlen = 0;
            for (unsigned i = 0; i < 64; i++) {
                struct push_queued e = {0};
                e.id[0] = 0x40; e.id[1] = (uint8_t)i;
                qbuf[qlen++] = e;
            }
            for (unsigned i = 0; i < 64; i++) {
                struct push_queued pr = {0};
                pr.id[0] = 0x90; pr.id[1] = (uint8_t)i;
                pr.is_presence = true; pr.fanout = true;
                memcpy(pr.host, pk_a, 32);
                (void)snprintf(pr.presence_key, sizeof pr.presence_key, "p-%u", i);
                qbuf[qlen++] = pr;
            }
            dropped = board_push_requeue_locked(qbuf, &qhead, &qlen, held, 2,
                                                &coalesced);
            ASSERT_EQ(dropped, (size_t)2);
            ASSERT_EQ(qlen, (size_t)FLEET_BOARD_PUSH_QUEUE_MAX);
            ASSERT_EQ(board_push_queue_presence_count_locked(qbuf, qhead, qlen),
                      (size_t)62);
            ASSERT_EQ(qbuf[(qhead + 0) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0xE1);
            ASSERT_EQ(qbuf[(qhead + 1) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0xE2);

            /* Engineering-only queue with 1 free slot (127 eng, 0 pres)
             * requeuing 2 held eng rows [0xE1 (oldest), 0xE2 (younger)] MUST
             * retain 0xE1 (oldest) at front and drop 0xE2 (younger). */
            qhead = 0; qlen = 0;
            for (unsigned i = 0; i < FLEET_BOARD_PUSH_QUEUE_MAX - 1u; i++) {
                struct push_queued e = {0};
                e.id[0] = 0x50; e.id[1] = (uint8_t)i;
                qbuf[qlen++] = e;
            }
            dropped = board_push_requeue_locked(qbuf, &qhead, &qlen, held, 2,
                                                &coalesced);
            ASSERT_EQ(dropped, (size_t)1);
            ASSERT_EQ(qlen, (size_t)FLEET_BOARD_PUSH_QUEUE_MAX);
            ASSERT_EQ(qbuf[(qhead + 0) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0xE1);
            ASSERT_EQ(qbuf[(qhead + 1) % FLEET_BOARD_PUSH_QUEUE_MAX].id[0], 0x50);
            free(qbuf);
        }

        /* Part B: Resident store presence supersedence under ephemeral ceiling. */
        ASSERT(node_db_open(&db, ":memory:"));
        db_fleet_board_test_set_ephemeral_stored_max(4);
        const int64_t now = 600000;
        const int64_t old_t = now - 700; /* outside 600s rolling window */
        struct fleet_board_post a_res, a_dur, a_nonpres, a_r1_old, a_r1_mid,
            a_r2, b_r1, a_r1_new, a_r3_new;
        bool stored = false;
        enum fleet_board_quota_cause cause = FLEET_BOARD_QUOTA_NONE;

        /* Durable engineering rows for host A + presence row for host B. */
        fb_test_compose(&a_res, FLEET_BOARD_KIND_RESULT, "eng", "res-keep",
                        (uint64_t)old_t, 86400);
        fb_test_scope(&a_res, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&a_res, seed_a, pk_a), FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &a_res, old_t, &stored),
                  FLEET_BOARD_OK);

        fb_test_compose(&a_dur, FLEET_BOARD_KIND_NOTE, "eng", "durable-keep",
                        (uint64_t)old_t, 604800);
        fb_test_scope(&a_dur, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&a_dur, seed_a, pk_a), FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &a_dur, old_t, &stored),
                  FLEET_BOARD_OK);

        ASSERT(fbc_sign_presence(seed_b, pk_b, "role-1", old_t, &b_r1));
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &b_r1, old_t, &stored),
                  FLEET_BOARD_OK);

        /* Fill host A's 4 ephemeral slots: non-presence note + role-1 (t1,t2) + role-2. */
        fb_test_compose(&a_nonpres, FLEET_BOARD_KIND_NOTE, "app",
                        "ephemeral-non-presence", (uint64_t)old_t,
                        FLEET_BOARD_FLEET_EPHEMERAL_TTL_MAX);
        fb_test_scope(&a_nonpres, FLEET_BOARD_SCOPE_FLEET, "");
        ASSERT_EQ(fleet_board_post_sign(&a_nonpres, seed_a, pk_a),
                  FLEET_BOARD_OK);
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &a_nonpres, old_t, &stored),
                  FLEET_BOARD_OK);

        ASSERT(fbc_sign_presence(seed_a, pk_a, "role-1", old_t, &a_r1_old));
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &a_r1_old, old_t, &stored),
                  FLEET_BOARD_OK);
        ASSERT(fbc_sign_presence(seed_a, pk_a, "role-1", old_t + 5, &a_r1_mid));
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &a_r1_mid, old_t + 5, &stored),
                  FLEET_BOARD_OK);
        ASSERT(fbc_sign_presence(seed_a, pk_a, "role-2", old_t, &a_r2));
        ASSERT_EQ(db_fleet_board_post_ingest(&db, &a_r2, old_t, &stored),
                  FLEET_BOARD_OK);

        int64_t arrival_before = 0;
        ASSERT(db_fleet_board_head_arrival(&db, &arrival_before));

        /* Newer presence for (host A, role-1) supersedes a_r1_old atomically. */
        ASSERT(fbc_sign_presence(seed_a, pk_a, "role-1", now, &a_r1_new));
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&db, &a_r1_new, now,
                                                    &stored, &cause),
                  FLEET_BOARD_OK);
        ASSERT(stored);
        ASSERT(!db_fleet_board_have(&db, a_r1_old.id));
        ASSERT(db_fleet_board_have(&db, a_r1_mid.id));
        ASSERT(db_fleet_board_have(&db, a_r1_new.id));
        /* Every non-presence row, other role, and host B row stays 100% intact. */
        ASSERT(db_fleet_board_have(&db, a_res.id));
        ASSERT(db_fleet_board_have(&db, a_dur.id));
        ASSERT(db_fleet_board_have(&db, a_nonpres.id));
        ASSERT(db_fleet_board_have(&db, a_r2.id));
        ASSERT(db_fleet_board_have(&db, b_r1.id));

        /* Exact monotonic sequence, arrival, and hash chain invariants hold! */
        int64_t checked = 0, arrival_after = 0;
        ASSERT(db_fleet_board_chain_verify(&db, &checked));
        ASSERT_EQ(checked, (int64_t)7);
        ASSERT(db_fleet_board_head_arrival(&db, &arrival_after));
        ASSERT(arrival_after > arrival_before);

        /* Brand-new role-3 has NO older same-role row -> refuses quota cleanly,
         * never evicting role-1, role-2, non-presence, or host B! */
        ASSERT(fbc_sign_presence(seed_a, pk_a, "role-3", now, &a_r3_new));
        cause = FLEET_BOARD_QUOTA_NONE;
        ASSERT_EQ(db_fleet_board_post_ingest_detail(&db, &a_r3_new, now,
                                                    &stored, &cause),
                  FLEET_BOARD_ERR_QUOTA);
        ASSERT(!stored);
        ASSERT_EQ(cause, FLEET_BOARD_QUOTA_EPHEMERAL_STORED);
        ASSERT(db_fleet_board_have(&db, a_nonpres.id));
        ASSERT(db_fleet_board_have(&db, a_r2.id));
        ASSERT(db_fleet_board_have(&db, b_r1.id));

        db_fleet_board_test_set_ephemeral_stored_max(0);
        node_db_close(&db);
        PASS();
    } _test_next:;
    db_fleet_board_test_set_ephemeral_stored_max(0);
    board_push_forget();
    if (db.open)
        node_db_close(&db);
    return failures;
}

int test_fleet_board_carriage(void)
{
    int failures = fbc_record_case1() + fbc_record_case2() +
                  fbc_record_case3() + fbc_record_case4();
    failures += fbc_status_cases();
    failures += fbc_driven_cases();
    failures += fbc_disabled_pull();
    failures += fbc_disabled_roster_active();
    failures += fbc_disabled_roster_revoked();
    failures += frc_addressed_cases();
    failures += frc_burst_cases();
    failures += frc_inbox_case();
    failures += frc_cache_case();
    failures += frc_catchup_and_cursor_batch_case();
    failures += frc_push_queue_burst_case();
    failures += fbc_fair_ephemeral_window_case();
    failures += fbc_fair_ephemeral_stored_case();
    failures += fbc_hot_path_indexes_case();
    failures += fbc_presence_authority_and_store_coalesce_case();
    board_carriage_test_reset();
    return failures;
}
