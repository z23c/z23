/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Physics-aware, headroom-balanced, HRW-fanned P2P async work
 *          peer selection tests (boot_zcode_async_select.c). */

#include "test/test_core.h"

#include "base/hex.h"
#include "config/boot_zcode_async_select.h"
#include "crypto/ed25519.h"
#include "models/build_fabric.h"
#include "models/build_proof_event.h"
#include "vcs/zcode_work_node.h"

#include <stdio.h>
#include <string.h>

static void zas_fill32(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0; i < 32u; i++)
        out[i] = (uint8_t)(tag ^ (uint8_t)(i * 29u + 7u));
}

struct zas_phys_entry {
    uint64_t peer_id;
    struct boot_zcode_peer_physics phys;
};

struct zas_phys_table {
    struct zas_phys_entry rows[8];
    size_t count;
};

static bool zas_phys_lookup(uint64_t peer_id, void *ctx,
                            struct boot_zcode_peer_physics *out)
{
    const struct zas_phys_table *t = ctx;
    for (size_t i = 0; i < t->count; i++) {
        if (t->rows[i].peer_id == peer_id) {
            *out = t->rows[i].phys;
            return out->known;
        }
    }
    return false;
}

static bool zas_add_worker(struct vcs_zcode_work_node *req, uint64_t peer_id,
                           uint8_t key_tag, const uint8_t toolchain[32],
                           uint16_t slots, uint16_t headroom, int64_t now)
{
    struct vcs_zcode_work_node *w = vcs_zcode_work_node_create();
    if (!w)
        return false;
    uint8_t seed[32], sec[32], pub[32];
    zas_fill32(seed, key_tag);
    ed25519_keypair(pub, sec, seed);
    struct vcs_zcode_work_capability_v1 cap = { 0 };
    memcpy(cap.toolchain_capsule_root, toolchain, 32u);
    cap.work_kinds = (UINT32_C(1) << VCS_ZCODE_WORK_BUILD) |
                     (UINT32_C(1) << VCS_ZCODE_WORK_TEST);
    cap.target = VCS_ZCODE_WORK_TARGET_LINUX_X86_64_V3;
    cap.confinement = VCS_ZCODE_WORK_CONFINEMENT_V1_MASK;
    cap.max_cpu_seconds = 300;
    cap.max_memory_bytes = UINT64_C(2) * 1024u * 1024u * 1024u;
    cap.max_output_bytes = UINT64_C(64) * 1024u * 1024u;
    cap.max_lease_seconds = 600;
    cap.slots = slots;
    cap.queue_headroom = headroom;
    cap.expires_unix = now + 600;
    bool ok = vcs_zcode_work_capability_seal(&cap, sec, pub) &&
              vcs_zcode_work_node_set_local_signer(w, sec, pub) &&
              vcs_zcode_work_node_set_local_capability(w, &cap) &&
              vcs_zcode_work_node_peer_add(w, 1u) &&
              vcs_zcode_work_node_peer_add(req, peer_id);
    uint8_t frame[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES];
    size_t frame_len = 0;
    uint64_t dst = 0;
    ok = ok && vcs_zcode_work_node_next_outbound(w, 1u, &dst, frame, &frame_len) &&
         vcs_zcode_work_node_handle_frame(req, peer_id, frame, frame_len,
                                          now) == VCS_ZCODE_WORK_NODE_OK;
    vcs_zcode_work_node_free(w);
    return ok;
}

static void zas_init_job_event(const uint8_t toolchain[32],
                               const char *action_id,
                               struct db_build_job *job,
                               struct db_build_proof_event *ev)
{
    memset(job, 0, sizeof(*job));
    zcl_hex_encode(toolchain, 32u, job->toolchain_sha3);
    memset(ev, 0, sizeof(*ev));
    (void)snprintf(ev->action_id, sizeof(ev->action_id), "%s", action_id);
    (void)snprintf(ev->state, sizeof(ev->state), "QUEUED");
}

static int zas_case_transport_and_rtt(void)
{
    int failures = 0;
    TEST_CASE("zcode_async_select: direct Noise beats Tor and LAN beats WAN") {
        const int64_t now = 1796200000;
        uint8_t tc[32];
        zas_fill32(tc, 0xa1);
        struct vcs_zcode_work_node *req = vcs_zcode_work_node_create();
        ASSERT(req != NULL);
        /* Peer 10 (index 0): Tor peer advertising large headroom (64). */
        ASSERT(zas_add_worker(req, 10u, 0x10, tc, 64u, 64u, now));
        /* Peer 20: direct Noise/TCP WAN peer (48 ms). */
        ASSERT(zas_add_worker(req, 20u, 0x20, tc, 16u, 16u, now));
        /* Peer 30: direct Noise/TCP LAN peer (0.5 ms). */
        ASSERT(zas_add_worker(req, 30u, 0x30, tc, 4u, 2u, now));

        struct zas_phys_table phys = {
            .count = 3,
            .rows = {
                { 10u, { .known = true, .noise_established = true, .via_tor = true, .rtt_us = 220000 } },
                { 20u, { .known = true, .noise_established = true, .rtt_us = 48000 } },
                { 30u, { .known = true, .noise_established = true, .rtt_us = 500 } },
            },
        };
        struct db_build_job job;
        struct db_build_proof_event ev;
        zas_init_job_event(tc, "act-physics-1", &job, &ev);

        uint64_t chosen = 0;
        struct vcs_zcode_work_capability_v1 cap;
        ASSERT(boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_lookup, &phys, &chosen, &cap));
        ASSERT_EQ(chosen, 30u);

        /* Retry after peer 30 times out falls over to peer 20 (direct WAN),
         * still beating peer 10 (Tor). */
        ev.peer_id = 30u;
        ev.deadline_at = now - 1;
        ASSERT(boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_lookup, &phys, &chosen, &cap));
        ASSERT_EQ(chosen, 20u);

        vcs_zcode_work_node_free(req);
    } TEST_END
    return failures;
}

static int zas_case_headroom_and_clamp(void)
{
    int failures = 0;
    TEST_CASE("zcode_async_select: same 10ms bucket prefers higher bounded headroom") {
        const int64_t now = 1796200000;
        uint8_t tc[32];
        zas_fill32(tc, 0xb2);
        struct vcs_zcode_work_node *req = vcs_zcode_work_node_create();
        ASSERT(req != NULL);
        /* Peer 11 (index 0): LAN 0.3ms, nearly saturated (headroom=1). */
        ASSERT(zas_add_worker(req, 11u, 0x11, tc, 4u, 1u, now));
        /* Peer 12: LAN 0.9ms (same 10ms bucket!), wide open (headroom=16). */
        ASSERT(zas_add_worker(req, 12u, 0x12, tc, 16u, 16u, now));

        struct zas_phys_table phys = {
            .count = 2,
            .rows = {
                { 11u, { .known = true, .noise_established = true, .rtt_us = 300 } },
                { 12u, { .known = true, .noise_established = true, .rtt_us = 900 } },
            },
        };
        struct db_build_job job;
        struct db_build_proof_event ev;
        zas_init_job_event(tc, "act-headroom-1", &job, &ev);

        uint64_t chosen = 0;
        struct vcs_zcode_work_capability_v1 cap;
        ASSERT(boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_lookup, &phys, &chosen, &cap));
        ASSERT_EQ(chosen, 12u);

        vcs_zcode_work_node_free(req);
    } TEST_END
    return failures;
}

static int zas_case_hrw_fanout_and_order_invariance(void)
{
    int failures = 0;
    TEST_CASE("zcode_async_select: HRW fans out evenly and is peer-order invariant") {
        const int64_t now = 1796200000;
        uint8_t tc[32];
        zas_fill32(tc, 0xc3);
        struct vcs_zcode_work_node *fwd = vcs_zcode_work_node_create();
        struct vcs_zcode_work_node *rev = vcs_zcode_work_node_create();
        ASSERT(fwd != NULL && rev != NULL);
        const uint64_t ids[4] = { 101u, 102u, 103u, 104u };
        for (size_t i = 0; i < 4; i++) {
            ASSERT(zas_add_worker(fwd, ids[i], (uint8_t)(0x40 + i), tc, 8u, 8u,
                                  now));
            size_t r = 3u - i;
            ASSERT(zas_add_worker(rev, ids[r], (uint8_t)(0x40 + r), tc, 8u, 8u,
                                  now));
        }
        struct zas_phys_table phys = {
            .count = 4,
            .rows = {
                { 101u, { .known = true, .noise_established = true, .rtt_us = 400 } },
                { 102u, { .known = true, .noise_established = true, .rtt_us = 500 } },
                { 103u, { .known = true, .noise_established = true, .rtt_us = 600 } },
                { 104u, { .known = true, .noise_established = true, .rtt_us = 700 } },
            },
        };
        unsigned hits[4] = { 0 };
        for (unsigned a = 0; a < 32u; a++) {
            char aid[32];
            (void)snprintf(aid, sizeof(aid), "action-fanout-%02u", a);
            struct db_build_job job;
            struct db_build_proof_event ev;
            zas_init_job_event(tc, aid, &job, &ev);
            uint64_t pf = 0, pr = 0;
            struct vcs_zcode_work_capability_v1 cf, cr;
            ASSERT(boot_zcode_async_select_peer_scored(
                fwd, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
                zas_phys_lookup, &phys, &pf, &cf));
            ASSERT(boot_zcode_async_select_peer_scored(
                rev, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
                zas_phys_lookup, &phys, &pr, &cr));
            ASSERT_EQ(pf, pr);
            for (size_t i = 0; i < 4; i++)
                if (pf == ids[i]) hits[i]++;
        }
        /* All 4 idle peers must receive work (zero index-0 herding). */
        ASSERT(hits[0] > 0 && hits[1] > 0 && hits[2] > 0 && hits[3] > 0);
        vcs_zcode_work_node_free(fwd);
        vcs_zcode_work_node_free(rev);
    } TEST_END
    return failures;
}

static int zas_case_plaintext_refused(void)
{
    int failures = 0;
    TEST_CASE("zcode_async_select: unencrypted plaintext peers are refused fail-closed") {
        const int64_t now = 1796200000;
        uint8_t tc[32];
        zas_fill32(tc, 0xd4);
        struct vcs_zcode_work_node *req = vcs_zcode_work_node_create();
        ASSERT(req != NULL);
        /* Peer 50: fast LAN peer with huge headroom, but unencrypted plaintext. */
        ASSERT(zas_add_worker(req, 50u, 0x50, tc, 64u, 64u, now));
        struct zas_phys_table phys = {
            .count = 1,
            .rows = {
                { 50u, { .known = true, .noise_established = false, .rtt_us = 200 } },
            },
        };
        struct db_build_job job;
        struct db_build_proof_event ev;
        zas_init_job_event(tc, "act-encrypt-1", &job, &ev);

        uint64_t chosen = 0;
        struct vcs_zcode_work_capability_v1 cap;
        ASSERT(!boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_lookup, &phys, &chosen, &cap));

        /* Even if previously assigned, an unencrypted peer is refused. */
        ev.peer_id = 50u;
        ev.deadline_at = now + 300;
        ASSERT(!boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_lookup, &phys, &chosen, &cap));

        /* Adding an encrypted Noise XXhfs peer succeeds and skips plaintext. */
        ASSERT(zas_add_worker(req, 51u, 0x51, tc, 1u, 1u, now));
        phys.rows[1].peer_id = 51u;
        phys.rows[1].phys = (struct boot_zcode_peer_physics){
            .known = true, .noise_established = true, .via_tor = true,
            .rtt_us = 200000,
        };
        phys.count = 2;
        ASSERT(boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_lookup, &phys, &chosen, &cap));
        ASSERT_EQ(chosen, 51u);

        vcs_zcode_work_node_free(req);
    } TEST_END
    return failures;
}

static bool zas_phys_fail(uint64_t peer_id, void *ctx,
                          struct boot_zcode_peer_physics *out)
{
    (void)peer_id;
    (void)ctx;
    (void)out;
    return false;
}

static bool zas_phys_unknown(uint64_t peer_id, void *ctx,
                             struct boot_zcode_peer_physics *out)
{
    (void)peer_id;
    (void)ctx;
    memset(out, 0, sizeof(*out));
    out->known = false;
    out->noise_established = true;
    return true;
}

static int zas_case_fail_closed_and_clear(void)
{
    int failures = 0;
    TEST_CASE("zcode_async_select: missing/failed/unknown telemetry refuses and clears outputs") {
        const int64_t now = 1796200000;
        uint8_t tc[32];
        zas_fill32(tc, 0xe5);
        struct vcs_zcode_work_node *req = vcs_zcode_work_node_create();
        ASSERT(req != NULL);
        ASSERT(zas_add_worker(req, 60u, 0x60, tc, 16u, 16u, now));

        struct db_build_job job;
        struct db_build_proof_event ev;
        zas_init_job_event(tc, "act-failclosed-1", &job, &ev);
        ev.peer_id = 60u;
        ev.deadline_at = now + 300;

        struct vcs_zcode_work_capability_v1 cap, zero_cap;
        memset(&zero_cap, 0, sizeof(zero_cap));
        uint64_t chosen = 0xDEADBEEFULL;
        memset(&cap, 0xAA, sizeof(cap));
        ASSERT(!boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            NULL, NULL, &chosen, &cap));
        ASSERT_EQ(chosen, 0u);
        ASSERT(memcmp(&cap, &zero_cap, sizeof(cap)) == 0);

        chosen = 0xDEADBEEFULL;
        memset(&cap, 0xBB, sizeof(cap));
        ASSERT(!boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_fail, NULL, &chosen, &cap));
        ASSERT_EQ(chosen, 0u);
        ASSERT(memcmp(&cap, &zero_cap, sizeof(cap)) == 0);

        chosen = 0xDEADBEEFULL;
        memset(&cap, 0xCC, sizeof(cap));
        ASSERT(!boot_zcode_async_select_peer_scored(
            req, &ev, &job, VCS_ZCODE_WORK_BUILD, now,
            zas_phys_unknown, NULL, &chosen, &cap));
        ASSERT_EQ(chosen, 0u);
        ASSERT(memcmp(&cap, &zero_cap, sizeof(cap)) == 0);

        vcs_zcode_work_node_free(req);
    } TEST_END
    return failures;
}

int test_zcode_async_select_cases(void)
{
    int failures = 0;
    failures += zas_case_transport_and_rtt();
    failures += zas_case_headroom_and_clamp();
    failures += zas_case_hrw_fanout_and_order_invariance();
    failures += zas_case_plaintext_refused();
    failures += zas_case_fail_closed_and_clear();
    return failures;
}
