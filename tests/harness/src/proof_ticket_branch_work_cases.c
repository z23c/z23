/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Rebuild branch-work bounds for the proof_ticket_reuse group:
 *          keys anyone can mint cannot multiply the checkpoint branch
 *          search, broken-signature copies cannot enter it, and an
 *          untrusted issuer's forks are still detected under a policy. */

#include "test/test_core.h"

#include "base/cleanse.h"
#include "crypto/ed25519.h"
#include "test/proof_ticket_fixture.h"
#include "platform/time_compat.h"
#include "vcs/package_store.h"
#include "vcs/proof_signature.h"
#include "vcs/proof_ticket.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PBW_QUOTA (UINT64_C(64) * 1024 * 1024)
#define PBW_W VCS_PROOF_TICKET_WIRE_BYTES
#define PBW_FORKS 8u /* forked sequences: 2^8 = 256 branch states */
#define PBW_SIG_AT 296u /* first signature byte of a ticket wire */

static struct ptf g_w;

static bool pbw_fresh(void)
{
    ptf_free(&g_w);
    return ptf_init(&g_w);
}

static bool pbw_put(struct vcs_package_store *store, const uint8_t *wire,
                    size_t len)
{
    uint8_t root[32];
    return vcs_proof_ticket_store_put(store, wire, len, root);
}

/* One stranger key: PBW_FORKS forked sequences (two signed tickets each),
 * then `chain` single tickets, `junk` copies of its last ticket whose
 * signature is broken, and `cps` sibling checkpoints over the whole chain.
 * Each sibling re-walks all 256 branch states along the chain, so the key
 * asks for about 256 * chain * cps branch steps. */
struct pbw_shape {
    unsigned chain;
    unsigned junk;
    unsigned cps;
};

static bool pbw_body(uint32_t id, const char *side, unsigned seq,
                     struct vcs_proof_ticket_v1 *t)
{
    uint8_t scratch[PBW_W];
    struct vcs_component_proof_key_v1 k = g_w.base;
    char unit[64];
    snprintf(unit, sizeof(unit), "wide/%u/%s/%u", id, side, seq);
    ptf_root(VCS_CPK_UNIT_ID, unit, k.roots[VCS_CPK_UNIT_ID]);
    return ptf_emit(&g_w, PTF_STRANGER, &k, ptf_pass(), scratch, NULL) &&
           vcs_proof_ticket_decode(scratch, sizeof(scratch), t);
}

static bool pbw_chain(struct vcs_package_store *store, uint32_t id,
                      struct vcs_proof_ticket_v1 *a, unsigned total,
                      struct vcs_proof_issuer_log *la,
                      struct vcs_proof_issuer_log *lb)
{
    uint8_t wire[PBW_W];
    bool ok = la && lb;
    for (unsigned s = 0; ok && s < total; s++) {
        struct vcs_proof_ticket_v1 t;
        ok = pbw_body(id, "a", s, &a[s]);
        t = a[s];
        ok = ok && vcs_proof_issuer_log_append(la, &t, wire) &&
             pbw_put(store, wire, sizeof(wire));
        if (ok && s < PBW_FORKS)
            ok = pbw_body(id, "b", s, &t) &&
                 vcs_proof_issuer_log_append(lb, &t, wire) &&
                 pbw_put(store, wire, sizeof(wire));
    }
    return ok;
}

static bool pbw_junk(struct vcs_package_store *store, const uint8_t *last,
                     unsigned junk)
{
    bool ok = last != NULL;
    for (unsigned j = 0; ok && j < junk; j++) {
        uint8_t wire[PBW_W];
        memcpy(wire, last, sizeof(wire));
        wire[PBW_SIG_AT] ^= 0x5a;
        memcpy(wire + PBW_SIG_AT + 4u, &j, sizeof(j));
        ok = pbw_put(store, wire, sizeof(wire));
    }
    return ok;
}

static bool pbw_siblings(struct vcs_package_store *store,
                         const uint8_t seed[32],
                         const struct vcs_proof_ticket_v1 *a, unsigned total,
                         unsigned cps)
{
    bool ok = true;
    for (unsigned c = 0; ok && c < cps; c++) {
        struct vcs_proof_issuer_log *one = vcs_proof_issuer_log_new(seed);
        uint8_t wire[PBW_W];
        uint8_t cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ok = one != NULL;
        for (unsigned s = 0; ok && s < total; s++) {
            struct vcs_proof_ticket_v1 t = a[s];
            ok = vcs_proof_issuer_log_append(one, &t, wire);
        }
        ok = ok && vcs_proof_issuer_log_checkpoint(one, 5000u + c, cp) &&
             pbw_put(store, cp, sizeof(cp));
        vcs_proof_issuer_log_free(one);
    }
    return ok;
}

static bool pbw_stranger(struct vcs_package_store *store, uint32_t id,
                         const struct pbw_shape *shape, uint8_t pub[32])
{
    uint8_t seed[32] = {0xc5};
    memcpy(seed + 1, &id, sizeof(id));
    unsigned total = PBW_FORKS + shape->chain;
    struct vcs_proof_ticket_v1 *a = calloc(total, sizeof(*a));
    struct vcs_proof_issuer_log *la = vcs_proof_issuer_log_new(seed);
    struct vcs_proof_issuer_log *lb = vcs_proof_issuer_log_new(seed);
    bool durable = !vcs_package_store_deferred_sync_enabled();
    vcs_package_store_set_deferred_sync(true); /* a fixture, discarded whole */
    bool ok = a && pbw_chain(store, id, a, total, la, lb) &&
              pbw_junk(store, vcs_proof_issuer_log_ticket(la, total - 1u),
                       shape->junk) &&
              pbw_siblings(store, seed, a, total, shape->cps);
    if (ok) vcs_proof_issuer_log_pubkey(la, pub);
    vcs_package_store_set_deferred_sync(!durable);
    vcs_proof_issuer_log_free(la);
    vcs_proof_issuer_log_free(lb);
    free(a);
    return ok;
}

struct pbw_run {
    bool rebuilt;
    size_t rows;
    int replayed;     /* keys whose branches replayed: kept, not isolated */
    int forked;       /* keys still known to have signed a fork */
    uint64_t checks;  /* full Ed25519 verifications during the rebuild */
    const char *why;  /* the typed reason a refused rebuild left */
    int64_t ms;
};

static uint64_t pbw_checks(void)
{
    struct vcs_proof_signature_stats s;
    vcs_proof_signature_stats(&s);
    return s.verified + s.refused;
}

/* A new process rebuilds the store of `keys` strangers, under `trust` or,
 * when it is NULL, with no trust policy at all. */
static bool pbw_rebuild(struct vcs_package_store *store,
                        const uint8_t (*pubs)[32], int keys,
                        const struct vcs_proof_reuse_policy *trust,
                        struct pbw_run *run)
{
    uint64_t generation = 0;
    size_t tickets = 0, cps = 0, skipped = 0;
    struct vcs_proof_receiver *rx = vcs_proof_receiver_new();
    if (!rx ||
        vcs_package_store_catalog_rows(store, &run->rows, &generation) !=
            VCS_PACKAGE_STORE_PAGE_OK) {
        vcs_proof_receiver_free(rx);
        return false;
    }
    vcs_proof_signature_forget();
    uint64_t checks = pbw_checks();
    int64_t t0 = platform_time_monotonic_us();
    run->rebuilt = trust
        ? vcs_proof_receiver_rebuild_with_policy(
              rx, store, trust, NULL, 0, run->rows + 8u, &tickets, &cps,
              &skipped, &generation)
        : vcs_proof_receiver_rebuild_bounded(rx, store, run->rows + 8u,
                                             &tickets, &cps, &skipped);
    run->ms = (platform_time_monotonic_us() - t0) / 1000;
    run->checks = pbw_checks() - checks;
    run->why = vcs_proof_receiver_rebuild_refusal(rx);
    for (int k = 0; k < keys; k++) {
        bool forked = vcs_proof_receiver_issuer_equivocating(rx, pubs[k]);
        run->forked += forked ? 1 : 0;
        run->replayed +=
            forked && !vcs_proof_receiver_issuer_history_incomplete(rx, pubs[k])
                ? 1 : 0;
    }
    vcs_proof_receiver_free(rx);
    return true;
}

static void pbw_print(const char *label, int keys,
                      const struct pbw_shape *shape, const struct pbw_run *run)
{
    printf("\nproof_branch_work case=%s keys=%d asked_per_key=%llu rows=%zu "
           "rebuilt=%d replayed_keys=%d forked_keys=%d signature_checks=%llu "
           "rebuild_ms=%lld\n",
           label, keys,
           (unsigned long long)256u * shape->chain * shape->cps, run->rows,
           run->rebuilt ? 1 : 0, run->replayed, run->forked,
           (unsigned long long)run->checks, (long long)run->ms);
}

static bool pbw_store(const char *tag, int keys, const struct pbw_shape *shape,
                      char *dir, size_t dir_len, uint8_t (*pubs)[32],
                      struct vcs_package_store **out)
{
    test_make_tmpdir(dir, dir_len, "proof_branch_work", tag);
    *out = vcs_package_store_open(dir, PBW_QUOTA);
    bool ok = *out != NULL;
    for (int k = 0; ok && k < keys; k++)
        ok = pbw_stranger(*out, (uint32_t)k, shape, pubs[k]);
    return ok;
}

enum { PBW_KEYS = 3 };

/* Each key asks for about 410k branch steps, under the 1M cap on its own.
 * Two keys fit the cap together; a third cannot buy a fresh budget. */
static const struct pbw_shape pbw_wide = {.chain = 200u, .junk = 0u,
                                          .cps = 8u};

static int pbw_case_keys_share_one_budget(void)
{
    int failures = 0;
    TEST_CASE("REVIEW: stranger keys cannot multiply total branch work") {
        ASSERT(pbw_fresh());
        char dir[256];
        uint8_t pubs[PBW_KEYS][32];
        struct vcs_package_store *store = NULL;
        ASSERT(pbw_store("shared", 2, &pbw_wide, dir, sizeof(dir), pubs,
                         &store));
        struct pbw_run two = {0};
        ASSERT(pbw_rebuild(store, (const uint8_t (*)[32])pubs, 2, NULL, &two));
        pbw_print("two_keys", 2, &pbw_wide, &two);
        ASSERT(two.rebuilt);
        ASSERT(two.why == NULL);
        ASSERT_EQ(two.replayed, 2);
        ASSERT(pbw_stranger(store, 2u, &pbw_wide, pubs[2]));
        struct pbw_run three = {0};
        ASSERT(pbw_rebuild(store, (const uint8_t (*)[32])pubs, PBW_KEYS, NULL,
                           &three));
        pbw_print("three_keys", PBW_KEYS, &pbw_wide, &three);
        ASSERT(!three.rebuilt);
        ASSERT(three.why != NULL);
        ASSERT_STR_EQ(three.why, VCS_PROOF_REBUILD_WHY_BRANCH_WORK);
        vcs_package_store_close(store);
        test_rm_rf(dir);
    } TEST_END
    return failures;
}

/* Under a trust policy no stranger's branch search runs at all, so the
 * same keys cannot refuse the rebuild; broken-signature copies are
 * refused once each at scan instead of once per branch state. */
static const struct pbw_shape pbw_junky = {.chain = 200u, .junk = 2u,
                                           .cps = 8u};

static int pbw_case_policy_skips_stranger_branches(void)
{
    int failures = 0;
    TEST_CASE("proof_branch_work: a policy rebuild replays no stranger branch") {
        ASSERT(pbw_fresh());
        char dir[256];
        uint8_t pubs[PBW_KEYS][32];
        struct vcs_package_store *store = NULL;
        ASSERT(pbw_store("policy", PBW_KEYS, &pbw_junky, dir, sizeof(dir),
                         pubs, &store));
        struct pbw_run run = {0};
        ASSERT(pbw_rebuild(store, (const uint8_t (*)[32])pubs, PBW_KEYS,
                           &g_w.policy, &run));
        pbw_print("policy", PBW_KEYS, &pbw_junky, &run);
        ASSERT(run.rebuilt);
        ASSERT_EQ(run.forked, PBW_KEYS);
        ASSERT_EQ(run.replayed, 0);
        ASSERT(run.checks <= run.rows);
        vcs_package_store_close(store);
        test_rm_rf(dir);
    } TEST_END
    return failures;
}

static int pbw_case_pq_slhdsa_and_policy(void)
{
    int failures = 0;
    uint8_t sk[ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE] = {0};
    uint8_t ed_sk[32] = {0};
    TEST_CASE("proof_signature: pure SLH-DSA memoized verify and PQ-only ECC refusal") {
        uint8_t pk[ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE] = {0};
        uint8_t sig[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
        uint8_t bad_sig[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
        const uint8_t ctx[] = "zcl.proof_ticket.pq.v1";
        uint8_t bad_ctx[sizeof(ctx)];
        uint8_t msg[64], bad_msg[64], bad_pk[sizeof(pk)];
        memset(msg, 0x42, sizeof(msg));
        memcpy(bad_msg, msg, sizeof(msg));
        bad_msg[31] ^= 1u;
        memcpy(bad_ctx, ctx, sizeof(ctx));
        bad_ctx[0] ^= 1u;

        ASSERT(vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, pk, sizeof(pk), sk, sizeof(sk)));
        ASSERT(vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk, sizeof(sk), ctx, sizeof(ctx) - 1u,
            msg, sizeof(msg), sig, sizeof(sig)));
        memcpy(bad_sig, sig, sizeof(sig));
        bad_sig[17] ^= 1u;
        memcpy(bad_pk, pk, sizeof(pk));
        bad_pk[0] ^= 1u;

        vcs_proof_signature_policy_set(VCS_CRYPTO_POLICY_COMPAT);
        vcs_proof_signature_forget();
        struct vcs_proof_signature_stats base, now;
        vcs_proof_signature_stats(&base);
        ASSERT(vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig), ctx, sizeof(ctx) - 1u,
            msg, sizeof(msg), pk, sizeof(pk)));
        ASSERT(vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig), ctx, sizeof(ctx) - 1u,
            msg, sizeof(msg), pk, sizeof(pk)));
        vcs_proof_signature_stats(&now);
        ASSERT_EQ(now.verified - base.verified, (uint64_t)1);
        ASSERT_EQ(now.reused - base.reused, (uint64_t)1);
        ASSERT_EQ(now.refused - base.refused, (uint64_t)0);

        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, bad_sig, sizeof(bad_sig), ctx,
            sizeof(ctx) - 1u, msg, sizeof(msg), pk, sizeof(pk)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig), bad_ctx,
            sizeof(bad_ctx) - 1u, msg, sizeof(msg), pk, sizeof(pk)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig), ctx, sizeof(ctx) - 1u,
            bad_msg, sizeof(bad_msg), pk, sizeof(pk)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig), ctx, sizeof(ctx) - 1u,
            msg, sizeof(msg), bad_pk, sizeof(bad_pk)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_192S, sig, sizeof(sig), ctx, sizeof(ctx) - 1u,
            msg, sizeof(msg), pk, sizeof(pk)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig) - 1u, ctx,
            sizeof(ctx) - 1u, msg, sizeof(msg), pk, sizeof(pk)));

        /* Prime Ed25519 in memo under COMPAT, then switch explicitly to PQ_ONLY
         * and via invalid-enum clamping: both cached and uncached Ed25519 must
         * refuse fail-closed, SLH-DSA passes, and COMPAT recovers cleanly. */
        uint8_t ed_seed[32], ed_pk[32], ed_sig[64];
        memset(ed_seed, 0x2a, sizeof(ed_seed));
        ed25519_keypair(ed_pk, ed_sk, ed_seed);
        ed25519_sign(ed_sig, msg, sizeof(msg), ed_sk, ed_pk);
        ASSERT(vcs_proof_signature_verify(ed_sig, msg, sizeof(msg), ed_pk));

        vcs_proof_signature_policy_set(VCS_CRYPTO_POLICY_PQ_ONLY);
        ASSERT_EQ(vcs_proof_signature_policy_get(), VCS_CRYPTO_POLICY_PQ_ONLY);
        vcs_proof_signature_stats(&base);
        ASSERT(!vcs_proof_signature_verify(ed_sig, msg, sizeof(msg), ed_pk));
        ASSERT(vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig), ctx, sizeof(ctx) - 1u,
            msg, sizeof(msg), pk, sizeof(pk)));
        vcs_proof_signature_forget();
        ASSERT(!vcs_proof_signature_verify(ed_sig, msg, sizeof(msg), ed_pk));
        vcs_proof_signature_policy_set((enum vcs_crypto_policy)99);
        ASSERT_EQ(vcs_proof_signature_policy_get(), VCS_CRYPTO_POLICY_PQ_ONLY);
        ASSERT(vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig, sizeof(sig), ctx, sizeof(ctx) - 1u,
            msg, sizeof(msg), pk, sizeof(pk)));
        vcs_proof_signature_stats(&now);
        ASSERT_EQ(now.refused - base.refused, (uint64_t)2);
        ASSERT_EQ(now.reused - base.reused, (uint64_t)1);
        ASSERT_EQ(now.verified - base.verified, (uint64_t)1);

        vcs_proof_signature_policy_set(VCS_CRYPTO_POLICY_COMPAT);
        ASSERT(vcs_proof_signature_verify(ed_sig, msg, sizeof(msg), ed_pk));
    } TEST_END
    memory_cleanse(ed_sk, sizeof(ed_sk));
    memory_cleanse(sk, sizeof(sk));
    vcs_proof_signature_policy_set(VCS_CRYPTO_POLICY_COMPAT);
    return failures;
}

static int pbw_case_pq_slhdsa_192s_and_bounds(void)
{
    int failures = 0;
    uint8_t sk192[ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE] = {0};
    uint8_t sk128[ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE] = {0};
    TEST_CASE("proof_signature: SLH-DSA-192s, bounds, overlap safety, and ctx/msg separation") {
        uint8_t pk192[ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE] = {0};
        uint8_t sig192[ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE];
        uint8_t pk128[ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE] = {0};
        uint8_t sig128[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
        uint8_t over_ctx[ZCL_SLHDSA_MAX_CONTEXT_SIZE + 1u];
        memset(over_ctx, 0x77, sizeof(over_ctx));

        /* Full SHAKE-192s round-trip + memo reuse + tamper refusal */
        const uint8_t msg192[] = "pq-192s-platform-payload";
        const uint8_t ctx192[] = "zcl.proof.192s.v1";
        ASSERT(vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_192S, pk192, sizeof(pk192), sk192, sizeof(sk192)));
        ASSERT(vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_192S, sk192, sizeof(sk192), ctx192,
            sizeof(ctx192) - 1u, msg192, sizeof(msg192) - 1u,
            sig192, sizeof(sig192)));
        vcs_proof_signature_forget();
        struct vcs_proof_signature_stats base, now;
        vcs_proof_signature_stats(&base);
        ASSERT(vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_192S, sig192, sizeof(sig192), ctx192,
            sizeof(ctx192) - 1u, msg192, sizeof(msg192) - 1u,
            pk192, sizeof(pk192)));
        ASSERT(vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_192S, sig192, sizeof(sig192), ctx192,
            sizeof(ctx192) - 1u, msg192, sizeof(msg192) - 1u,
            pk192, sizeof(pk192)));
        vcs_proof_signature_stats(&now);
        ASSERT_EQ(now.verified - base.verified, (uint64_t)1);
        ASSERT_EQ(now.reused - base.reused, (uint64_t)1);

        /* Invalid params, key lengths, NULL/context bounds, and non-clobbering overlap checks */
        uint8_t guard[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
        uint8_t guard_ref[ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE];
        memset(guard, 0xa5, sizeof(guard));
        memset(guard_ref, 0xa5, sizeof(guard_ref));
        ASSERT(!vcs_proof_signature_keygen_slhdsa(
            (enum zcl_slhdsa_param)99, pk128, sizeof(pk128), sk128, sizeof(sk128)));
        ASSERT(!vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, pk128, sizeof(pk128) - 1u, sk128, sizeof(sk128)));
        ASSERT(!vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, pk128, sizeof(pk128), sk128, sizeof(sk128) - 1u));
        ASSERT(!vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, NULL, sizeof(pk128), sk128, sizeof(sk128)));
        ASSERT(!vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, pk128, sizeof(pk128), NULL, sizeof(sk128)));
        ASSERT(!vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, guard, sizeof(pk128), guard, sizeof(sk128)));
        ASSERT_EQ(memcmp(guard, guard_ref, sizeof(guard)), 0);

        ASSERT(vcs_proof_signature_keygen_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, pk128, sizeof(pk128), sk128, sizeof(sk128)));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            (enum zcl_slhdsa_param)99, sk128, sizeof(sk128), NULL, 0,
            msg192, 4, sig128, sizeof(sig128)));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk128, sizeof(sk128) - 1u, NULL, 0,
            msg192, 4, sig128, sizeof(sig128)));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk128, sizeof(sk128), NULL, 0,
            msg192, 4, sig128, sizeof(sig128) - 1u));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, NULL, sizeof(sk128), NULL, 0,
            msg192, 4, sig128, sizeof(sig128)));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk128, sizeof(sk128), NULL, 0,
            msg192, 4, NULL, sizeof(sig128)));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk128, sizeof(sk128), NULL, 1,
            msg192, 4, sig128, sizeof(sig128)));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk128, sizeof(sk128), NULL, 0,
            NULL, 1, sig128, sizeof(sig128)));
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, guard, sizeof(sk128), NULL, 0,
            msg192, 4, guard, sizeof(guard)));
        ASSERT_EQ(memcmp(guard, guard_ref, sizeof(guard)), 0);
        ASSERT(!vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk128, sizeof(sk128), over_ctx,
            sizeof(over_ctx), msg192, 4, sig128, sizeof(sig128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128), over_ctx,
            sizeof(over_ctx), msg192, 4, pk128, sizeof(pk128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, NULL, sizeof(sig128), NULL, 0,
            msg192, 4, pk128, sizeof(pk128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128), NULL, 0,
            msg192, 4, NULL, sizeof(pk128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128) - 1u, NULL, 0,
            msg192, 4, pk128, sizeof(pk128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128), NULL, 0,
            msg192, 4, pk128, sizeof(pk128) - 1u));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128), NULL, 1,
            msg192, 4, pk128, sizeof(pk128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128), NULL, 0,
            NULL, 1, pk128, sizeof(pk128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            (enum zcl_slhdsa_param)99, sig128, sizeof(sig128), NULL, 0,
            msg192, 4, pk128, sizeof(pk128)));

        /* Context/message boundary shift must not collide in memo or verify */
        const uint8_t c_ab[] = "ab", m_cd[] = "cd";
        const uint8_t c_a[] = "a", m_bcd[] = "bcd";
        ASSERT(vcs_proof_signature_sign_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sk128, sizeof(sk128), c_ab, 2,
            m_cd, 2, sig128, sizeof(sig128)));
        ASSERT(vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128), c_ab, 2,
            m_cd, 2, pk128, sizeof(pk128)));
        ASSERT(!vcs_proof_signature_verify_slhdsa(
            ZCL_SLHDSA_SHAKE_128S, sig128, sizeof(sig128), c_a, 1,
            m_bcd, 3, pk128, sizeof(pk128)));
    } TEST_END
    memory_cleanse(sk192, sizeof(sk192));
    memory_cleanse(sk128, sizeof(sk128));
    vcs_proof_signature_policy_set(VCS_CRYPTO_POLICY_COMPAT);
    return failures;
}

int ptf_branch_work_cases(void)
{
    int failures = 0;
    failures += pbw_case_keys_share_one_budget();
    failures += pbw_case_policy_skips_stranger_branches();
    failures += pbw_case_pq_slhdsa_and_policy();
    failures += pbw_case_pq_slhdsa_192s_and_bounds();
    ptf_free(&g_w);
    return failures;
}
