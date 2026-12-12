/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_zcode_swarm_complete — COMPLETE immediately ANNOUNCEs the exact
 * package root to known peers that have not already been announced it.
 * Completing a fetch does not pin. The frozen v1 swarm wire is unchanged. */

#include "config/boot_zcode_swarm_dht.h"
#include "vcs/zcode_dht_service.h"
#include "test/accepted_work_fixture.h"
#include "test/test_core.h"

#include "vcs/blob_store.h"
#include "vcs/package_content.h"
#include "vcs/package_service.h"
#include "vcs/package_store.h"
#include "vcs/package_swarm_node.h"
#include "../../../contexts/commons/modules/vcs/src/package_swarm_priv.h"
#include "vcs/source_package_checkout.h"
#include "vcs/source_package_transport.h"
#include "vcs/vcs.h"
#include "vcs/zcode_publication.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SC_DAY 20500
#define SC_SCORE UINT64_C(100)

struct sc_node {
    char datadir[1024];
    char zcode_dir[1100];
    struct vcs_package_store *store;
    struct vcs_service_book *book;
    struct vcs_swarm_engine *engine;
};

static uint64_t sc_score(const uint8_t contributor[33], void *ctx)
{
    (void)contributor;
    (void)ctx;
    return SC_SCORE;
}

static bool sc_node_open(struct sc_node *n, const char *tag)
{
    memset(n, 0, sizeof(*n));
    test_make_tmpdir(n->datadir, sizeof(n->datadir), "zcode_swarm_complete",
                     tag);
    snprintf(n->zcode_dir, sizeof(n->zcode_dir), "%s/zcode", n->datadir);
    n->store = vcs_package_store_open(
        n->datadir, VCS_PACKAGE_STORE_DEFAULT_QUOTA_BYTES);
    n->book = vcs_service_book_load(n->zcode_dir);
    if (!n->store || !n->book)
        return false;
    n->engine = vcs_swarm_engine_create(n->store, n->book, n->zcode_dir,
                                        sc_score, NULL);
    return n->engine != NULL;
}

static void sc_node_close(struct sc_node *n)
{
    vcs_swarm_engine_free(n->engine);
    vcs_service_book_free(n->book);
    vcs_package_store_close(n->store);
    n->engine = NULL;
    n->book = NULL;
    n->store = NULL;
}

static void sc_key(uint8_t seed, uint8_t out[33])
{
    memset(out, 0, 33);
    out[0] = 0x02;
    out[32] = seed;
    out[1] = (uint8_t)(seed ^ 0x5a);
}

static bool sc_drain_announce(struct vcs_swarm_engine *engine, uint64_t peer,
                              const uint8_t root[32], size_t *announce_count)
{
    uint64_t target = 0;
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0;
    bool saw_root = false;
    while (vcs_swarm_engine_next_outbound(engine, peer, &target, frame,
                                          &frame_len)) {
        struct vcs_package_swarm_message msg;
        if (!vcs_package_swarm_parse(frame, frame_len, &msg))
            continue;
        if (msg.type != VCS_PACKAGE_SWARM_ANNOUNCE)
            continue;
        (*announce_count)++;
        if (memcmp(msg.body.announce.package_root, root, 32) == 0)
            saw_root = true;
    }
    return saw_root;
}

static bool sc_offered_lists_root(struct vcs_swarm_advertised *offered,
                                  size_t offered_n, const uint8_t root[32])
{
    bool saw_ad = false;
    for (size_t i = 0; i < offered_n; i++) {
        if (memcmp(offered[i].root, root, 32) == 0 &&
            offered[i].advertisers >= 1u)
            saw_ad = true;
    }
    return saw_ad;
}

static void sc_relay_leech_frames_to_seed(struct sc_node *leech,
                                          struct sc_node *seed,
                                          uint64_t peer_seed,
                                          uint64_t peer_leech, uint64_t seq, bool single)
{
    uint64_t target = 0;
    uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
    size_t frame_len = 0;
    while (vcs_swarm_engine_next_outbound(leech->engine, peer_seed, &target,
                                          frame, &frame_len)) {
        struct vcs_swarm_frame_result served = vcs_swarm_engine_handle_frame(
            seed->engine, peer_leech, frame, frame_len, SC_DAY, seq);
        if (served.reply && served.reply_len > 0) {
            struct vcs_swarm_frame_result got = vcs_swarm_engine_handle_frame(
                leech->engine, peer_seed, served.reply, served.reply_len,
                SC_DAY, seq);
            free(got.reply);
        }
        free(served.reply);
        if (single) break;
    }
}

static bool sc_download_complete(struct vcs_swarm_engine *engine,
                                 const uint8_t root[32])
{
    struct vcs_swarm_download_status ds;
    return vcs_swarm_engine_download_status(engine, root, &ds) &&
           ds.state == VCS_SWARM_DL_COMPLETE;
}

static int sc_t_announce_on_complete(void)
{
    int failures = 0;
    struct sc_node seed, leech;
    memset(&seed, 0, sizeof(seed));
    memset(&leech, 0, sizeof(leech));
    TEST("verified fetch COMPLETE immediately ANNOUNCEs the root to a "
         "peer that never received announce_to") {
        ASSERT(sc_node_open(&seed, "seed"));
        ASSERT(sc_node_open(&leech, "leech"));

        uint8_t blob[300];
        for (size_t i = 0; i < sizeof(blob); i++)
            blob[i] = (uint8_t)(i * 13u + 5u);
        uint8_t root[32];
        ASSERT(vcs_blob_put_to(seed.store, blob, sizeof(blob), root) ==
               VCS_BLOB_OK);

        const uint64_t peer_leech = 11;    /* seeder's handle for leecher */
        const uint64_t peer_seed = 13;     /* leecher's handle for seeder */
        const uint64_t peer_observer = 17; /* never received announce_to */
        uint8_t key_leech[33], key_seed[33], key_obs[33];
        sc_key(1, key_leech);
        sc_key(2, key_seed);
        sc_key(3, key_obs);
        ASSERT(vcs_swarm_engine_peer_add(seed.engine, peer_leech, key_leech));
        ASSERT(vcs_swarm_engine_peer_add(leech.engine, peer_seed, key_seed));
        ASSERT(vcs_swarm_engine_peer_add(leech.engine, peer_observer,
                                         key_obs));

        /* Observer is known but has never been announced_to. */
        size_t pre = 0;
        ASSERT(!sc_drain_announce(leech.engine, peer_observer, root, &pre));
        ASSERT_EQ(pre, 0u);

        /* Seeder advertises over the frozen ANNOUNCE frame. */
        ASSERT(vcs_blob_announce_via(seed.engine) >= 1);
        uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
        size_t frame_len = 0;
        uint64_t target = 0;
        while (vcs_swarm_engine_next_outbound(seed.engine, peer_leech,
                                              &target, frame, &frame_len)) {
            struct vcs_swarm_frame_result r = vcs_swarm_engine_handle_frame(
                leech.engine, peer_seed, frame, frame_len, SC_DAY, 1);
            free(r.reply);
        }

        struct vcs_swarm_advertised offered[8];
        size_t offered_n = vcs_swarm_engine_advertised(leech.engine, offered,
                                                       8);
        bool saw_ad = sc_offered_lists_root(offered, offered_n, root);
        ASSERT(offered_n >= 1u);
        ASSERT(saw_ad);

        ASSERT(vcs_blob_fetch_via(leech.engine, root, SC_DAY, 2) ==
               VCS_BLOB_OK);

        bool complete = false;
        for (int round = 0; round < 32 && !complete; round++) {
            vcs_swarm_engine_tick(leech.engine, SC_DAY,
                                  (uint64_t)(round + 3));
            sc_relay_leech_frames_to_seed(&leech, &seed, peer_seed,
                                          peer_leech, (uint64_t)(round + 3), false);
            if (sc_download_complete(leech.engine, root))
                complete = true;
        }
        ASSERT(complete);

        struct vcs_package_store_summary sums[8];
        size_t n = vcs_package_store_list_summaries(leech.store, true, sums,
                                                    8);
        bool listed = false;
        bool pinned = true;
        for (size_t i = 0; i < n; i++) {
            if (memcmp(sums[i].root, root, 32) != 0)
                continue;
            listed = true;
            pinned = sums[i].pinned;
            break;
        }
        ASSERT(listed);
        ASSERT(!pinned);

        /* No announce_to on the observer: COMPLETE itself queued ANNOUNCE. */
        size_t announces = 0;
        ASSERT(sc_drain_announce(leech.engine, peer_observer, root,
                                 &announces));
        ASSERT(announces >= 1u);
        PASS();
    } _test_next:;
    sc_node_close(&seed);
    sc_node_close(&leech);
    if (seed.datadir[0])
        test_rm_rf_recursive(seed.datadir);
    if (leech.datadir[0])
        test_rm_rf_recursive(leech.datadir);
    return failures;
}

#define SC_NOW INT64_C(1700000000)
#define SC_EVIDENCE_BYTES (VCS_ZCODE_PUBLICATION_WIRE_BYTES + VCS_ZCODE_REMOTE_RECEIPT_WIRE_BYTES)

static bool sc_connect(struct sc_node *client, struct sc_node *server, uint8_t id)
{
    uint8_t key[33], client_key[33];
    sc_key(id, key);
    sc_key(99, client_key);
    return vcs_swarm_engine_peer_add(client->engine, id, key) &&
           vcs_swarm_engine_peer_add(server->engine, 99, client_key);
}

static int sc_manifest_budget(bool churn)
{
    int failures = 0;
    struct sc_node c = {0}, seed = {0};
    TEST(churn ? "repeated manifest WANT disconnects exhaust reconnect retries" :
                 "manifest disconnects cost no attempts and each timeout costs exactly one") {
        ASSERT(sc_node_open(&c, "manifest-budget"));
        ASSERT(sc_node_open(&seed, "manifest-seed"));
        uint8_t root[32], blob[32] = {7}, frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
        ASSERT_EQ(vcs_blob_put_to(seed.store, blob, sizeof(blob), root), VCS_BLOB_OK);
        uint64_t id = 4, target, now = 1, previous = 0;
        size_t len;
        ASSERT(sc_connect(&c, &seed, 4));
        ASSERT_EQ(vcs_swarm_engine_fetch_from(c.engine, root, SC_DAY, now, &id, 1),
                  VCS_SWARM_FETCH_OK);
        unsigned drops = churn ? SWARM_MANIFEST_DISCONNECT_RETRIES + 1u :
                                 VCS_SWARM_MAX_CHUNK_ATTEMPTS;
        unsigned wants = drops + (churn ? 0u : VCS_SWARM_MAX_CHUNK_ATTEMPTS);
        for (unsigned i = 0; i < wants; i++) {
            vcs_swarm_engine_tick(c.engine, SC_DAY, now);
            ASSERT(vcs_swarm_engine_next_outbound(c.engine, id, &target, frame, &len));
            struct vcs_package_swarm_message msg;
            ASSERT(vcs_package_swarm_parse(frame, len, &msg));
            ASSERT(msg.type == VCS_PACKAGE_SWARM_WANT && msg.body.want.request_id != previous);
            ASSERT_EQ(msg.body.want.object_kind, VCS_PACKAGE_SWARM_OBJECT_MANIFEST);
            previous = msg.body.want.request_id;
            /* The seed accepts each WANT, but its DATA never reaches the client. */
            struct vcs_swarm_frame_result served = vcs_swarm_engine_handle_frame(
                seed.engine, 99, frame, len, SC_DAY, now);
            struct vcs_package_swarm_message reply;
            bool answered = served.reply &&
                vcs_package_swarm_parse(served.reply, served.reply_len, &reply) &&
                reply.type == VCS_PACKAGE_SWARM_DATA &&
                reply.body.data.object.request_id == previous;
            free(served.reply);
            ASSERT(answered && served.penalty == VCS_SWARM_PENALTY_NONE);
            if (i < drops) {
                vcs_swarm_engine_peer_drop(seed.engine, 99);
                vcs_swarm_engine_peer_drop(c.engine, id);
                ASSERT(sc_connect(&c, &seed, 4));
                now++;
            } else {
                now += VCS_SWARM_REQUEST_TIMEOUT_TICKS + 1;
            }
        }
        vcs_swarm_engine_tick(c.engine, SC_DAY, now);
        struct vcs_swarm_download_status st;
        ASSERT(vcs_swarm_engine_download_status(c.engine, root, &st));
        ASSERT(st.state == VCS_SWARM_DL_FAILED && st.rule);
        ASSERT(!strcmp(st.rule, churn ? "manifest-disconnects-exhausted" :
                                       "manifest-attempts-exhausted"));
        ASSERT_EQ(st.inflight, 0u);
        ASSERT(!vcs_swarm_engine_next_outbound(c.engine, id, &target, frame, &len));
        PASS();
    } _test_next:;
    sc_node_close(&seed);
    if (seed.datadir[0]) test_rm_rf_recursive(seed.datadir);
    sc_node_close(&c);
    if (c.datadir[0]) test_rm_rf_recursive(c.datadir);
    return failures;
}


struct sc_publication {
    struct vcs_zcode_accepted_work_v1 accepted;
    struct vcs_zcode_publication_v1 successor;
    uint8_t source[32], package[32], evidence[32], observer[32], other_task[32];
    uint8_t wire[SC_EVIDENCE_BYTES];
};

static bool sc_write(const char *dir, const char *name, const char *text)
{
    char path[1400];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    bool ok = fputs(text, file) >= 0;
    return fclose(file) == 0 && ok;
}

static bool sc_source_tree(const char *dir)
{
    const char *dirs[] = {"engine", "engine/entry", "vendor", "vendor/.cache"};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(*dirs); i++) {
        char path[1400];
        int n = snprintf(path, sizeof(path), "%s/%s", dir, dirs[i]);
        if (n <= 0 || (size_t)n >= sizeof(path) || mkdir(path, 0700) != 0)
            return false;
    }
    for (size_t i = 0; i < vcs_source_package_offline_input_count(); i++)
        if (!sc_write(dir, vcs_source_package_offline_input_path(i), "offline input\n"))
            return false;
    return sc_write(dir, "LICENSE", "                                 Apache License\n"
                    "                           Version 2.0, January 2004\n") &&
           sc_write(dir, "engine/entry/main.c", "int main(void) { return 0; }\n");
}

static bool sc_publish_source(struct sc_node *a, const char *dir,
                              struct sc_publication *p, struct test_accepted_work_fixture *work)
{
    struct vcs_source_package_transport t;
    vcs_source_package_transport_init(&t);
    bool ok = sc_source_tree(dir) && vcs_tree_capture_path(dir, p->source) == VCS_OK &&
        test_accepted_work_fixture_create(dir, p->source, SC_NOW, 71, work) &&
        vcs_source_package_transport_build_accepted(dir, p->source,
            work->accepted.accepted_work_root, SC_NOW, &t) &&
        vcs_package_store_put_manifest(a->store, t.manifest_wire, t.manifest_wire_len,
            p->package) == VCS_PACKAGE_STORE_OK && !memcmp(p->package, t.package_root, 32);
    for (size_t i = 0; ok && i < vcs_source_package_transport_file_count(&t); i++) {
        const char *path;
        const uint8_t *bytes;
        size_t len;
        ok = vcs_source_package_transport_file_at(&t, i, &path, &bytes, &len) &&
            vcs_package_content_put_file(a->store, p->package, path, bytes, len) ==
                VCS_PACKAGE_STORE_OK;
    }
    vcs_source_package_transport_free(&t);
    return ok && vcs_package_store_pin(a->store, p->package, true) == VCS_PACKAGE_STORE_OK;
}

/* Synthetic remote coordinates. Only canonical signed wires cross the swarm. */
static bool sc_publish(struct sc_node *a, const char *dir, struct sc_publication *p)
{
    struct test_accepted_work_fixture work;
    if (!sc_publish_source(a, dir, p, &work)) return false;
    p->accepted = work.accepted;
    struct vcs_zcode_publication_v1 intent = {
        .schema_version = VCS_ZCODE_DEV_VERSION,
        .git_object_format = VCS_ZCODE_PUBLICATION_GIT_OID_32,
        .target_ref = "refs/heads/main", .created_unix = SC_NOW,
        .expected_base = {1}, .head_commit = {2}, .target_identity_root = {3},
    };
    memcpy(intent.candidate_root, p->accepted.candidate_root, 32);
    memcpy(intent.proof_set_root, p->accepted.proof_set_root, 32);
    memcpy(intent.authority_root, p->accepted.accepted_work_root, 32);
    struct vcs_zcode_remote_receipt_v1 r = {
        .schema_version = VCS_ZCODE_DEV_VERSION, .git_object_format = intent.git_object_format,
        .observed_unix = SC_NOW + 1, .verified_ancestry_root = {4},
    };
    memcpy(r.target_ref, intent.target_ref, sizeof(r.target_ref));
    memcpy(r.target_identity_root, intent.target_identity_root, 32);
    memcpy(r.fetched_main_tip, intent.head_commit, 32);
    memcpy(r.fetched_main_source_root, p->source, 32);
    memcpy(r.evidence_root, p->package, 32);
    struct test_accepted_work_fixture observer;
    if (!test_accepted_work_fixture_create(dir, p->source, SC_NOW, 81, &observer))
        return false;
    memcpy(p->observer, observer.signer_pubkey, 32);
    memcpy(p->other_task, observer.accepted.task_root, 32);
    p->successor = intent;
    p->successor.created_unix += 2;
    p->successor.head_commit[0]++;
    return vcs_zcode_publication_seal(&p->successor, work.signer_secret,
               work.signer_pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_publication_seal(&intent, work.signer_secret,
               work.signer_pubkey) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_publication_root(&intent, r.publication_root) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_publication_serialize(&intent, p->wire) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_remote_receipt_seal(&r, observer.signer_secret, p->observer) == VCS_ZCODE_DEV_OK &&
        vcs_zcode_remote_receipt_serialize(&r, p->wire + VCS_ZCODE_PUBLICATION_WIRE_BYTES)
            == VCS_ZCODE_DEV_OK &&
        vcs_blob_put_to(a->store, p->wire, sizeof(p->wire), p->evidence) == VCS_BLOB_OK;
}

static bool sc_finish(struct sc_node *client, struct sc_node *server,
                      uint64_t id, const uint8_t root[32], uint64_t *now)
{
    for (int i = 0; i < 64; i++) {
        vcs_swarm_engine_tick(client->engine, SC_DAY, ++*now);
        sc_relay_leech_frames_to_seed(client, server, id, 99, *now, false);
        if (sc_download_complete(client->engine, root)) return true;
    }
    return false;
}

static bool sc_copy(struct sc_node *client, struct sc_node *server,
                    uint64_t id, const uint8_t root[32], uint64_t *now)
{
    return vcs_swarm_engine_fetch_from(client->engine, root, SC_DAY, ++*now,
               &id, 1) == VCS_SWARM_FETCH_OK && sc_finish(client, server, id, root, now);
}

static int sc_verify_recovery(struct sc_node *c, const struct sc_publication *p)
{
    int failures = 0;
    TEST("receiver reproduces the admitted source and rejects unbound publication evidence") {
        uint8_t wire[SC_EVIDENCE_BYTES], source[32], accepted[32];
        size_t len = 0;
        ASSERT_EQ(vcs_blob_get_from(c->store, p->evidence, wire, sizeof(wire), &len),
                  VCS_BLOB_OK);
        ASSERT(len == sizeof(wire) && !memcmp(wire, p->wire, len));
        struct vcs_zcode_publication_v1 intent;
        struct vcs_zcode_remote_receipt_v1 r;
        ASSERT_EQ(vcs_zcode_publication_parse(wire, VCS_ZCODE_PUBLICATION_WIRE_BYTES,
                                              &intent), VCS_ZCODE_DEV_OK);
        ASSERT_EQ(vcs_zcode_remote_receipt_parse(wire + VCS_ZCODE_PUBLICATION_WIRE_BYTES,
                  VCS_ZCODE_REMOTE_RECEIPT_WIRE_BYTES, &r), VCS_ZCODE_DEV_OK);
        const struct vcs_zcode_accepted_work_v1 *w = &p->accepted;
        struct vcs_source_package_checkout_metrics m;
        ASSERT_EQ(vcs_zcode_work_solution_admit_metrics(c->store, r.evidence_root,
                  w->task_root, source, accepted, &m), VCS_ZCODE_WORK_ADMIT_OK);
        ASSERT(!memcmp(r.evidence_root, p->package, 32));
        ASSERT(!memcmp(source, p->source, 32) && !memcmp(accepted, w->accepted_work_root, 32));
        ASSERT(!memcmp(intent.authority_root, accepted, 32));
        ASSERT(!memcmp(intent.proof_set_root, w->proof_set_root, 32));
        ASSERT(!memcmp(m.candidate_root, intent.candidate_root, 32));
        ASSERT(!memcmp(m.accepted_signer, w->expected_signer, 32));
        ASSERT(m.work_receipts > 0 && m.offline_input_files == vcs_source_package_offline_input_count());
        ASSERT(vcs_zcode_remote_receipt_candidate_matches(&r, &intent, &w->candidate,
                                                         m.accepted_signer, p->observer));
        /* Rotate the receiver's observer pin. The old signature is still
         * valid for its original signer but no longer authorized here. */
        ASSERT(!vcs_zcode_remote_receipt_candidate_matches(&r, &intent, &w->candidate,
                                                          m.accepted_signer, m.accepted_signer));
        ASSERT_EQ(vcs_zcode_publication_verify(&p->successor, m.accepted_signer), VCS_ZCODE_DEV_OK);
        ASSERT(!vcs_zcode_remote_receipt_candidate_matches(&r, &p->successor, &w->candidate,
                                                          m.accepted_signer, p->observer));
        r.fetched_main_source_root[0] ^= 1;
        ASSERT(vcs_zcode_remote_receipt_verify(&r, p->observer) != VCS_ZCODE_DEV_OK);
        r.fetched_main_source_root[0] ^= 1;
        memset(r.signature, 0, sizeof(r.signature));
        ASSERT(vcs_zcode_remote_receipt_verify(&r, p->observer) != VCS_ZCODE_DEV_OK);
        uint8_t again[32], proof[32];
        ASSERT_EQ(vcs_zcode_work_solution_admit(c->store, p->package, p->other_task,
                  NULL, again, proof), VCS_ZCODE_WORK_ADMIT_TASK_MISMATCH);
        ASSERT_EQ(vcs_source_package_reconstruct_verify(c->store, p->package, again,
                  proof, &m), VCS_SOURCE_PACKAGE_CHECKOUT_OK);
        ASSERT(!memcmp(again, source, 32) && !memcmp(proof, accepted, 32));
        PASS();
    } _test_next:;
    return failures;
}

static int sc_check_pruning(struct sc_node *c, const struct sc_publication *p,
                            size_t extra, uint64_t last_id)
{
    int failures = 0;
    TEST("worker drop preserves ordered replica requests and frees every slot") {
        struct vcs_package_swarm_message cancel = {
            .type = VCS_PACKAGE_SWARM_CANCEL,
            .body.cancel = {.package_root = {1}},
        };
        /* The tick may also assign source chunks to the replica. */
        struct swarm_outbound expected[VCS_SWARM_OUTBOUND_MAX];
        size_t kept = 0, before = c->engine->outq_count;
        for (size_t i = 0; i < before; i++) {
            const struct swarm_outbound *f = &c->engine->outq[i];
            if (f->peer == 2) expected[kept++] = *f;
            else ASSERT_EQ(f->peer, 3u);
        }
        ASSERT_EQ(kept, 2u + extra);
        ASSERT(before - kept >= 2u);
        vcs_swarm_engine_peer_drop(c->engine, 3);
        ASSERT_EQ(c->engine->outq_count, kept);
        /* Refill before inspecting survivors so overwrites also fail the test. */
        for (size_t i = kept; i < VCS_SWARM_OUTBOUND_MAX; i++) {
            cancel.body.cancel.request_id = 1000u + i;
            ASSERT(vcs_swarm_queue_frame(c->engine, 2, &cancel));
            ASSERT_EQ(c->engine->outq_count, i + 1u);
        }
        for (size_t i = 0; i < kept; i++) {
            const struct swarm_outbound *f = &c->engine->outq[i];
            ASSERT_EQ(f->peer, 2u);
            struct vcs_package_swarm_message msg;
            ASSERT(vcs_package_swarm_parse(f->bytes, f->len, &msg));
            if (!i) {
                ASSERT_EQ(msg.type, VCS_PACKAGE_SWARM_CANCEL);
                ASSERT_EQ(msg.body.cancel.request_id, 41u);
                ASSERT_EQ(f->want_id, 0u);
            } else {
                ASSERT_EQ(msg.type, VCS_PACKAGE_SWARM_WANT);
                ASSERT_EQ(msg.body.want.object_kind, i == 1u ?
                          VCS_PACKAGE_SWARM_OBJECT_MANIFEST : VCS_PACKAGE_SWARM_OBJECT_CHUNK);
                ASSERT(!memcmp(msg.body.want.package_root, i == 1u ? p->evidence : p->package, 32));
                ASSERT_EQ(msg.body.want.request_id, last_id + i);
                ASSERT_EQ(f->want_id, last_id + i);
            }
            ASSERT_EQ(f->want_id, expected[i].want_id);
            ASSERT_EQ(f->len, expected[i].len);
            ASSERT(!memcmp(f->bytes, expected[i].bytes, f->len));
        }
        PASS();
    } _test_next:;
    return failures;
}

static int sc_offline_recovery(void)
{
    int failures = 0;
    struct sc_node nodes[4] = {0};
    struct sc_node *a = &nodes[0], *b = &nodes[1], *worker = &nodes[2], *c = &nodes[3];
    char dir[1024] = {0};
    struct sc_publication p = {0};
    TEST("publisher offline and worker disconnected with outstanding source chunks") {
        test_make_tmpdir(dir, sizeof(dir), "zcode_swarm_complete", "source");
        ASSERT(sc_node_open(a, "publisher") && sc_node_open(b, "replica"));
        ASSERT(sc_publish(a, dir, &p));
        uint64_t now = 1;
        ASSERT(sc_connect(b, a, 1));
        ASSERT(sc_copy(b, a, 1, p.package, &now));
        ASSERT(sc_copy(b, a, 1, p.evidence, &now));
        ASSERT_EQ(vcs_package_store_pin(b->store, p.package, true), VCS_PACKAGE_STORE_OK);
        vcs_swarm_engine_peer_drop(b->engine, 1);
        sc_node_close(a);
        test_rm_rf_recursive(dir);
        dir[0] = 0;

        ASSERT(sc_node_open(worker, "worker") && sc_connect(worker, b, 2));
        ASSERT(sc_copy(worker, b, 2, p.package, &now));
        ASSERT_EQ(vcs_package_store_pin(worker->store, p.package, true), VCS_PACKAGE_STORE_OK);
        vcs_swarm_engine_peer_drop(b->engine, 99);
        ASSERT(sc_node_open(c, "receiver") && sc_connect(c, worker, 3));
        const uint64_t providers[] = {3, 2};
        ASSERT_EQ(vcs_swarm_engine_fetch_from(c->engine, p.package, SC_DAY, ++now,
                  providers, 2), VCS_SWARM_FETCH_OK);
        struct vcs_swarm_download_status status;
        for (int i = 0; i < 8; i++) {
            vcs_swarm_engine_tick(c->engine, SC_DAY, ++now);
            sc_relay_leech_frames_to_seed(c, worker, 3, 99, now, true);
            ASSERT(vcs_swarm_engine_download_status(c->engine, p.package, &status));
            if (status.present_chunks) break;
        }
        ASSERT(status.present_chunks > 0 && status.present_chunks < status.total_chunks);
        ASSERT(status.inflight > 0);
        size_t extra = status.total_chunks - status.present_chunks - status.inflight;
        if (extra > VCS_SWARM_PEER_INFLIGHT_MAX - 1u)
            extra = VCS_SWARM_PEER_INFLIGHT_MAX - 1u;
        uint64_t last_id = c->engine->next_request_id;
        /* Interleave survivor CANCEL, worker ANNOUNCE, survivor WANT,
         * worker CANCEL. The worker also has outstanding chunk requests. */
        ASSERT(sc_connect(c, b, 2));
        struct vcs_package_swarm_message cancel = {
            .type = VCS_PACKAGE_SWARM_CANCEL,
            .body.cancel = {.request_id = 41, .package_root = {1}},
        };
        ASSERT(vcs_swarm_queue_frame(c->engine, 2, &cancel));
        uint8_t local[32];
        ASSERT_EQ(vcs_blob_put_to(c->store, p.other_task, 32, local), VCS_BLOB_OK);
        ASSERT(vcs_swarm_engine_announce_to(c->engine, 3) > 0);
        ASSERT_EQ(vcs_swarm_engine_fetch_from(c->engine, p.evidence, SC_DAY, ++now,
                  &providers[1], 1), VCS_SWARM_FETCH_OK);
        vcs_swarm_engine_tick(c->engine, SC_DAY, ++now);
        ASSERT(vcs_swarm_engine_download_status(c->engine, p.evidence, &status));
        ASSERT_EQ(status.inflight, 1u);
        cancel.body.cancel.request_id++;
        ASSERT(vcs_swarm_queue_frame(c->engine, 3, &cancel));
        failures += sc_check_pruning(c, &p, extra, last_id);
        sc_node_close(worker);
        uint8_t frame[VCS_SWARM_OUTBOUND_FRAME_MAX];
        uint64_t peer;
        size_t len;
        ASSERT(!vcs_swarm_engine_next_outbound(c->engine, 3, &peer, frame, &len));
        /* Deliver the survivor's queued manifest before any retry tick. */
        sc_relay_leech_frames_to_seed(c, b, 2, 99, now, false);
        ASSERT(vcs_swarm_engine_download_status(c->engine, p.evidence, &status));
        ASSERT(status.total_chunks > 0);
        ASSERT(sc_finish(c, b, 2, p.package, &now));
        ASSERT(sc_finish(c, b, 2, p.evidence, &now));
        failures += sc_verify_recovery(c, &p);
        PASS();
    } _test_next:;
    if (dir[0]) test_rm_rf_recursive(dir);
    for (size_t i = 0; i < 4; i++) {
        sc_node_close(&nodes[i]);
        if (nodes[i].datadir[0]) test_rm_rf_recursive(nodes[i].datadir);
    }
    return failures;
}

/* Only the discovery service is scripted. No mirror is passed to fetch,
 * and no ANNOUNCE or external transport reaches the receiver. */
struct sc_lookup {
    const struct sc_publication *publication;
    unsigned begun, routed;
};

static bool sc_begin(void *ctx, const uint8_t root[32], uint64_t now,
                     uint64_t *id, uint64_t *generation)
{
    struct sc_lookup *lookup = ctx;
    if (memcmp(root, lookup->publication->package, 32) &&
        memcmp(root, lookup->publication->evidence, 32))
        return false;
    *id = ++lookup->begun;
    *generation = now;
    return true;
}

static int sc_poll(void *ctx, uint64_t id, uint64_t generation, uint64_t now)
{
    struct sc_lookup *lookup = ctx;
    return id && id <= lookup->begun && now == generation + 1
        ? VCS_ZCODE_DHT_RECORD_OPERATION_COMPLETE
        : VCS_ZCODE_DHT_RECORD_OPERATION_REJECTED;
}

static bool sc_route(void *ctx, const uint8_t root[32], uint64_t now,
                     uint64_t *ids, uint64_t *expiry, size_t max, size_t *count)
{
    struct sc_lookup *lookup = ctx;
    (void)root;
    if (max < 3) return false;
    ids[0] = 1; /* offline publisher */
    ids[1] = 3; /* disconnected worker */
    ids[2] = 2;
    expiry[0] = expiry[1] = expiry[2] = now + 120;
    *count = 3;
    lookup->routed++;
    return true;
}

static uint64_t sc_wall(void *ctx)
{
    (void)ctx;
    return SC_NOW;
}

static bool sc_replicate(struct sc_node *publisher, struct sc_node *mirror,
                         struct sc_publication *p, char *dir, uint64_t *now)
{
    if (!sc_node_open(publisher, "dht-publisher") ||
        !sc_node_open(mirror, "dht-mirror") || !sc_publish(publisher, dir, p) ||
        !sc_connect(mirror, publisher, 1) ||
        !sc_copy(mirror, publisher, 1, p->package, now) ||
        !sc_copy(mirror, publisher, 1, p->evidence, now))
        return false;
    vcs_swarm_engine_peer_drop(mirror->engine, 1);
    sc_node_close(publisher);
    test_rm_rf_recursive(dir);
    dir[0] = 0;
    return true;
}

static int sc_dht_recovery(void)
{
    int failures = 0;
    struct sc_node nodes[4] = {0};
    struct sc_node *mirror = &nodes[1], *worker = &nodes[2], *c = &nodes[3];
    char dir[1024] = {0};
    struct sc_publication p = {0};
    struct sc_lookup lookup = {.publication = &p};
    struct boot_zcode_swarm_dht_ops ops = {
        .ctx = &lookup, .begin = sc_begin, .poll = sc_poll, .route = sc_route,
        .wall_now = sc_wall, .poll_consumes = true,
    };
    TEST("two DHT ticks recover mirror routing for source and evidence after disconnect") {
        uint64_t now = SC_NOW;
        test_make_tmpdir(dir, sizeof(dir), "zcode_swarm_complete", "dht-source");
        ASSERT(sc_replicate(nodes, mirror, &p, dir, &now));
        ASSERT(sc_node_open(worker, "dht-worker") && sc_node_open(c, "dht-client"));
        ASSERT(sc_connect(c, worker, 3));
        ASSERT(vcs_swarm_engine_peer_offer(c->engine, 3, p.package, now + 60, now));
        ASSERT_EQ(vcs_swarm_engine_fetch(c->engine, p.package, SC_DAY, ++now),
                  VCS_SWARM_FETCH_OK);
        vcs_swarm_engine_tick(c->engine, SC_DAY, ++now);
        struct vcs_swarm_download_status st;
        ASSERT(vcs_swarm_engine_download_status(c->engine, p.package, &st));
        ASSERT_EQ(st.inflight, 1u);
        vcs_swarm_engine_peer_drop(c->engine, 3);
        sc_node_close(worker);
        ASSERT(sc_connect(c, mirror, 2));
        ASSERT_EQ(vcs_swarm_engine_fetch(c->engine, p.evidence, SC_DAY, ++now),
                  VCS_SWARM_FETCH_OK);
        vcs_swarm_engine_set_global(c->engine);
        boot_zcode_swarm_dht_test_install(&ops);
        uint64_t start = ++now;
        boot_zcode_swarm_discovery_tick(start);
        ASSERT_EQ(lookup.begun, 2u);
        ASSERT_EQ(lookup.routed, 0u);
        boot_zcode_swarm_discovery_tick(++now);
        ASSERT_EQ(lookup.routed, 2u);
        struct vcs_swarm_peer_info peers[3];
        ASSERT_EQ(vcs_swarm_engine_peers_for(c->engine, p.package, peers, 3), 1u);
        ASSERT_EQ(peers[0].peer, 2u);
        ASSERT_EQ(vcs_swarm_engine_peers_for(c->engine, p.evidence, peers, 3), 1u);
        ASSERT_EQ(peers[0].peer, 2u);
        ASSERT(sc_finish(c, mirror, 2, p.package, &now));
        ASSERT(sc_finish(c, mirror, 2, p.evidence, &now));
        ASSERT(now - start < 120);
        failures += sc_verify_recovery(c, &p);
        PASS();
    } _test_next:;
    boot_zcode_swarm_dht_test_install(NULL);
    vcs_swarm_engine_set_global(NULL);
    if (dir[0]) test_rm_rf_recursive(dir);
    for (size_t i = 0; i < 4; i++) {
        sc_node_close(&nodes[i]);
        if (nodes[i].datadir[0]) test_rm_rf_recursive(nodes[i].datadir);
    }
    return failures;
}

int test_zcode_swarm_complete(void)
{
    int failures = 0;
    failures += sc_t_announce_on_complete();
    failures += sc_offline_recovery();
    failures += sc_dht_recovery();
    failures += sc_manifest_budget(false);
    failures += sc_manifest_budget(true);
    return failures;
}
