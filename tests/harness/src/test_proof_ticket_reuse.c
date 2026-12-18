/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: False-hit regressions for component proof keys, signed proof
 *          tickets, issuer checkpoints and the receiver reuse decision.
 *
 * Every case guards one way a reused proof could claim work it never
 * covered: one changed byte in any of the nineteen key fields, reordered
 * flags, an uncheckpointed or forged ticket, a candidate-domain or
 * same-uid signer, a reused (not executed) basis, a revoked verifier, an
 * equivocating issuer, a contradiction, a ticket whose key is not its
 * preimage, tampered artifact bytes, malformed wire, a policy change and a
 * one-signer quorum. The deterministic measurement lives in
 * test_proof_ticket_measure.c. */

#include "test/test_core.h"

#include "chain/mmr.h"
#include "test/proof_ticket_fixture.h"
#include "vcs/package_store.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"

#include <stdio.h>
#include <string.h>

static struct ptf g_f;

#define PTT_CLASS_CAP 16u

/* Emit from each listed signer and sync each of their logs. */
static bool ptt_emit_sync(const struct vcs_component_proof_key_v1 *key,
                          struct ptf_spec spec, const int *signers, size_t n)
{
    struct vcs_proof_sync_report rep;
    for (size_t i = 0; i < n; i++)
        if (!ptf_emit(&g_f, signers[i], key, spec, NULL, NULL) ||
            !ptf_sync(&g_f, signers[i], 0, &rep) ||
            rep.outcome != VCS_PROOF_SYNC_ADVANCED)
            return false;
    return true;
}

static bool ptt_fresh(void)
{
    ptf_free(&g_f);
    return ptf_init(&g_f);
}

static bool ptt_decide(const struct vcs_component_proof_key_v1 *key,
                       enum vcs_proof_action_class cls,
                       const struct vcs_proof_reuse_policy *policy,
                       struct vcs_proof_ticket_class *classes,
                       struct vcs_proof_reuse_decision *d)
{
    return ptf_decide(&g_f, key, cls, policy, classes, PTT_CLASS_CAP, d);
}

/* Index of the class whose producer is `signer`, or -1. */
static int ptt_class_of(const struct vcs_proof_ticket_class *c, uint32_t n,
                        int signer)
{
    for (uint32_t i = 0; i < n; i++)
        if (memcmp(c[i].producer_pubkey, g_f.pub[signer], 32) == 0)
            return (int)i;
    return -1;
}

static const char *ptt_reason_of(const struct vcs_proof_ticket_class *c,
                                 uint32_t n, int signer)
{
    int i = ptt_class_of(c, n, signer);
    return i < 0 ? "(absent)" : c[i].reason;
}

/* ── codecs ─────────────────────────────────────────────────────────── */

static int ptt_case_roundtrip(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: preimage, ticket, checkpoint round-trip") {
        ASSERT(ptt_fresh());
        uint8_t pre[VCS_CPK_WIRE_BYTES];
        struct vcs_component_proof_key_v1 back;
        ASSERT(vcs_component_proof_key_encode(&g_f.base, pre));
        ASSERT(vcs_component_proof_key_decode(pre, sizeof(pre), &back));
        ASSERT(memcmp(&back, &g_f.base, sizeof(back)) == 0);
        uint8_t wire[VCS_PROOF_TICKET_WIRE_BYTES], again[sizeof(wire)];
        ASSERT(ptf_emit(&g_f, PTF_A, &g_f.base, ptf_pass(), wire, NULL));
        struct vcs_proof_ticket_v1 t;
        ASSERT(vcs_proof_ticket_decode(wire, sizeof(wire), &t));
        ASSERT(vcs_proof_ticket_signature_valid(&t));
        ASSERT(vcs_proof_ticket_encode(&t, again));
        ASSERT(memcmp(wire, again, sizeof(wire)) == 0);
        uint8_t cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES], cp2[sizeof(cp)];
        struct vcs_proof_checkpoint_v1 c;
        ASSERT(vcs_proof_issuer_log_checkpoint(g_f.logs[PTF_A], 7, cp));
        ASSERT(vcs_proof_checkpoint_decode(cp, sizeof(cp), &c));
        ASSERT(vcs_proof_checkpoint_signature_valid(&c));
        ASSERT(vcs_proof_checkpoint_encode(&c, cp2));
        ASSERT(memcmp(cp, cp2, sizeof(cp)) == 0);
        ASSERT_EQ(c.leaf_count, (uint64_t)1);
    } TEST_END
    return failures;
}

static bool ptt_ticket_decodes(const uint8_t *wire, size_t len, size_t at,
                               uint8_t value)
{
    uint8_t m[VCS_PROOF_TICKET_WIRE_BYTES + 1] = {0};
    memcpy(m, wire, len < VCS_PROOF_TICKET_WIRE_BYTES ? len :
                                                        VCS_PROOF_TICKET_WIRE_BYTES);
    if (at < len) m[at] = value;
    struct vcs_proof_ticket_v1 t;
    return vcs_proof_ticket_decode(m, len, &t);
}

static int ptt_case_ticket_refusals(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: truncated/extended/non-canonical ticket refused") {
        ASSERT(ptt_fresh());
        uint8_t w[VCS_PROOF_TICKET_WIRE_BYTES];
        ASSERT(ptf_emit(&g_f, PTF_A, &g_f.base, ptf_pass(), w, NULL));
        size_t n = sizeof(w);
        ASSERT(ptt_ticket_decodes(w, n, SIZE_MAX, 0));
        ASSERT(!ptt_ticket_decodes(w, n - 1, SIZE_MAX, 0));
        ASSERT(!ptt_ticket_decodes(w, n + 1, SIZE_MAX, 0));
        ASSERT(!ptt_ticket_decodes(w, n, 0, 'X'));    /* magic */
        ASSERT(!ptt_ticket_decodes(w, n, 8, 2));      /* version */
        ASSERT(!ptt_ticket_decodes(w, n, 12, 3));     /* verdict */
        ASSERT(!ptt_ticket_decodes(w, n, 13, 3));     /* basis */
        ASSERT(!ptt_ticket_decodes(w, n, 13, 2));     /* REUSED, no ref */
        ASSERT(!ptt_ticket_decodes(w, n, 14, 1));     /* CHECK->BUILD, no art */
        ASSERT(!ptt_ticket_decodes(w, n, 15, 1));     /* reserved */
        ASSERT(!ptt_ticket_decodes(w, n, 112, 1));    /* CHECK with artifact */
        ASSERT(!ptt_ticket_decodes(w, n, 212, 3));    /* PASS 3/4 */
        ASSERT(!ptt_ticket_decodes(w, n, 208, 0));    /* zero checks */
    } TEST_END
    return failures;
}

static int ptt_case_other_refusals(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: preimage and checkpoint framing refused") {
        ASSERT(ptt_fresh());
        uint8_t pre[VCS_CPK_WIRE_BYTES + 1] = {0};
        struct vcs_component_proof_key_v1 k;
        ASSERT(vcs_component_proof_key_encode(&g_f.base, pre));
        ASSERT(!vcs_component_proof_key_decode(pre, sizeof(pre), &k));
        ASSERT(!vcs_component_proof_key_decode(pre, sizeof(pre) - 2, &k));
        pre[12] = 15; /* the old field count */
        ASSERT(!vcs_component_proof_key_decode(pre, VCS_CPK_WIRE_BYTES, &k));
        uint8_t cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES + 1] = {0};
        struct vcs_proof_checkpoint_v1 c;
        ASSERT(ptf_emit(&g_f, PTF_A, &g_f.base, ptf_pass(), NULL, NULL));
        ASSERT(vcs_proof_issuer_log_checkpoint(g_f.logs[PTF_A], 7, cp));
        ASSERT(!vcs_proof_checkpoint_decode(cp, sizeof(cp), &c));
        ASSERT(!vcs_proof_checkpoint_decode(cp, sizeof(cp) - 2, &c));
        cp[12] = 1;
        ASSERT(!vcs_proof_checkpoint_decode(cp, sizeof(cp) - 1, &c));
    } TEST_END
    return failures;
}

static int ptt_case_field_helpers(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: env, ordered, generated roots are canonical") {
        struct vcs_component_proof_env env[2] = {{"CC", "cc"}, {"LANG", "C"}};
        struct vcs_component_proof_env unset[2] = {{"CC", "cc"}, {"LANG", NULL}};
        struct vcs_component_proof_env unsorted[2] = {{"LANG", "C"}, {"CC", "cc"}};
        uint8_t a[32], b[32];
        ASSERT(vcs_component_proof_environment_root(env, 2, a));
        ASSERT(vcs_component_proof_environment_root(unset, 2, b));
        ASSERT(memcmp(a, b, 32) != 0);
        ASSERT(!vcs_component_proof_environment_root(unsorted, 2, b));
        const char *argv[3] = {"-O2", "-DNDEBUG", "-Wall"};
        const char *swapped[3] = {"-DNDEBUG", "-O2", "-Wall"};
        ASSERT(vcs_component_proof_ordered_root(VCS_CPK_FLAGS, argv, 3, a));
        ASSERT(vcs_component_proof_ordered_root(VCS_CPK_FLAGS, swapped, 3, b));
        ASSERT(memcmp(a, b, 32) != 0);
        struct vcs_component_proof_generated gen[2] = {
            {"b/gen.h", {1}, {2}}, {"a/gen.h", {3}, {4}}};
        ASSERT(!vcs_component_proof_generated_root(gen, 2, a));
        ASSERT(vcs_component_proof_generated_root(gen + 1, 1, a));
    } TEST_END
    return failures;
}

static int ptt_case_contract(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: contract and edge roots bind interface only") {
        const char *tokens[3] = {"int", "f", "(void);"};
        const char *syms[2] = {"f:v->i", "g:i->v"};
        const char *syms_rev[2] = {"g:i->v", "f:v->i"};
        const char *dup[2] = {"f:v->i", "f:v->i"};
        struct vcs_component_contract c = {"libA", tokens, 3, syms, 2, NULL, 0};
        uint8_t r1[32], r2[32], e1[32], e2[32];
        ASSERT(vcs_component_contract_root(&c, r1));
        c.symbols = syms_rev;
        ASSERT(vcs_component_contract_root(&c, r2));
        ASSERT(memcmp(r1, r2, 32) == 0); /* a set, not a list */
        c.symbols = dup;
        ASSERT(!vcs_component_contract_root(&c, r2));
        c.symbols = syms;
        c.header_token_count = 2;
        ASSERT(vcs_component_contract_root(&c, r2));
        ASSERT(memcmp(r1, r2, 32) != 0);
        struct vcs_component_edge edges[2] = {{"libB", {0}}, {"libA", {0}}};
        memcpy(edges[0].contract_root, r2, 32);
        memcpy(edges[1].contract_root, r1, 32);
        ASSERT(vcs_component_integration_edges_root(edges, 2, e1));
        struct vcs_component_edge rev[2] = {edges[1], edges[0]};
        ASSERT(vcs_component_integration_edges_root(rev, 2, e2));
        ASSERT(memcmp(e1, e2, 32) == 0);
        rev[1].callee_id = "libA";
        ASSERT(!vcs_component_integration_edges_root(rev, 2, e2));
    } TEST_END
    return failures;
}

/* ── decisions ──────────────────────────────────────────────────────── */

static const int PTT_AB[2] = {PTF_A, PTF_B};

static int ptt_case_baseline_hit(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: two checkpointed independent verifiers HIT") {
        ASSERT(ptt_fresh());
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), PTT_AB, 2));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_HIT_PASS);
        ASSERT_EQ(d.used_count, 2u);
        ASSERT_STR_EQ(cls[0].reason, VCS_PROOF_TICKET_ELIGIBLE);
    } TEST_END
    return failures;
}

/* One field, one flipped byte: the old quorum must not HIT. The HIT tickets
 * are made once per fixture; each field case reuses them. */
static int ptt_case_field(int f)
{
    int failures = 0;
    char name[128];
    snprintf(name, sizeof(name), "proof_ticket: one byte of %s -> MISS",
             vcs_component_proof_field_name((enum vcs_component_proof_field)f));
    TEST_CASE(name) {
        struct vcs_component_proof_key_v1 local = g_f.base;
        local.roots[f][31] ^= 0x01;
        ASSERT_EQ(vcs_component_proof_key_diff(&g_f.base, &local), 1u << f);
        struct vcs_proof_reuse_policy policy = g_f.policy;
        memcpy(policy.policy_root, local.roots[VCS_CPK_POLICY], 32);
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&local, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT_STR_EQ(d.reason, VCS_PROOF_REUSE_WHY_NONE);
    } TEST_END
    return failures;
}

static int ptt_case_flag_order(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: swapping two flags is another action -> MISS") {
        ASSERT(ptt_fresh());
        const char *argv[3] = {"-O2", "-DNDEBUG", "-Wall"};
        const char *swapped[3] = {"-DNDEBUG", "-O2", "-Wall"};
        struct vcs_component_proof_key_v1 k = g_f.base, s = g_f.base;
        ASSERT(vcs_component_proof_ordered_root(VCS_CPK_FLAGS, argv, 3,
                                                k.roots[VCS_CPK_FLAGS]));
        ASSERT(vcs_component_proof_ordered_root(VCS_CPK_FLAGS, swapped, 3,
                                                s.roots[VCS_CPK_FLAGS]));
        ASSERT(ptt_emit_sync(&k, ptf_pass(), PTT_AB, 2));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&k, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_HIT_PASS);
        ASSERT(ptt_decide(&s, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
    } TEST_END
    return failures;
}

static int ptt_case_uncheckpointed(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: uncheckpointed and forged tickets never count") {
        ASSERT(ptt_fresh());
        uint8_t wa[VCS_PROOF_TICKET_WIRE_BYTES], wb[sizeof(wa)];
        ASSERT(ptf_emit(&g_f, PTF_A, &g_f.base, ptf_pass(), wa, NULL));
        ASSERT(ptf_emit(&g_f, PTF_B, &g_f.base, ptf_pass(), wb, NULL));
        wb[300] ^= 0x40; /* forge B's signature */
        ASSERT(vcs_proof_receiver_add_ticket(g_f.rx, wa, sizeof(wa), NULL));
        ASSERT(vcs_proof_receiver_add_ticket(g_f.rx, wb, sizeof(wb), NULL));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT_STR_EQ(cls[0].reason, VCS_PROOF_TICKET_NOT_CHECKPOINTED);
        ASSERT_STR_EQ(cls[1].reason, VCS_PROOF_TICKET_SIGNATURE_INVALID);
        /* A relay that swaps in the forged bytes cannot extend coverage. */
        uint8_t cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ASSERT(vcs_proof_issuer_log_checkpoint(g_f.logs[PTF_B], 9, cp));
        const uint8_t *delta[1] = {wb};
        size_t lens[1] = {sizeof(wb)};
        struct vcs_proof_sync_report rep;
        ASSERT(vcs_proof_receiver_sync(g_f.rx, cp, sizeof(cp), delta, lens, 1,
                                       &rep));
        ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_REFUSED);
        ASSERT_STR_EQ(rep.reason, VCS_PROOF_SYNC_WHY_DELTA);
        ASSERT(!vcs_proof_receiver_issuer_equivocating(g_f.rx, g_f.pub[PTF_B]));
    } TEST_END
    return failures;
}

static int ptt_case_forged_ticket_under_signed_checkpoint(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: signed checkpoint cannot cover forged ticket") {
        ASSERT(ptt_fresh());
        uint8_t ticket[VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t root[32], checkpoint[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        ASSERT(ptf_emit(&g_f, PTF_A, &g_f.base, ptf_pass(), ticket, NULL));
        ticket[300] ^= 0x40; /* Keep the canonical body; break Ed25519. */
        ASSERT(vcs_proof_ticket_observation_root(ticket, sizeof(ticket), root));
        struct mmr log;
        mmr_init(&log);
        mmr_append(&log, root);
        struct vcs_proof_checkpoint_v1 cp = {0};
        cp.leaf_count = 1;
        cp.created_unix = 1790000001u;
        mmr_root(&log, cp.mmr_root);
        ASSERT(vcs_proof_checkpoint_peaks_root(&log, cp.peaks_root));
        ASSERT(vcs_proof_checkpoint_sign(&cp, g_f.seed[PTF_A]));
        ASSERT(vcs_proof_checkpoint_encode(&cp, checkpoint));
        ASSERT(vcs_proof_checkpoint_signature_valid(&cp));
        const uint8_t *delta[1] = {ticket};
        size_t lengths[1] = {sizeof(ticket)};
        struct vcs_proof_sync_report rep;
        ASSERT(vcs_proof_receiver_sync(g_f.rx, checkpoint, sizeof(checkpoint),
                                       delta, lengths, 1, &rep));
        ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_REFUSED);
        ASSERT_STR_EQ(rep.reason, VCS_PROOF_SYNC_WHY_DELTA);
        ASSERT_EQ(vcs_proof_receiver_issuer_leaves(g_f.rx, g_f.pub[PTF_A]),
                  (uint64_t)0);
        ASSERT_EQ(vcs_proof_receiver_issuer_checkpoints(g_f.rx, g_f.pub[PTF_A]),
                  (size_t)0);
    } TEST_END
    return failures;
}

static int ptt_case_forged_ticket_classification(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: classifier checks retained ticket signature") {
        ASSERT(ptt_fresh());
        uint8_t ticket[VCS_PROOF_TICKET_WIRE_BYTES];
        ASSERT(ptf_emit(&g_f, PTF_A, &g_f.base, ptf_pass(), ticket, NULL));
        ticket[300] ^= 0x40;
        ASSERT(vcs_proof_receiver_add_ticket(g_f.rx, ticket, sizeof(ticket),
                                             NULL));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT_EQ(d.tickets_seen, 1u);
        ASSERT_STR_EQ(cls[0].reason, VCS_PROOF_TICKET_SIGNATURE_INVALID);
    } TEST_END
    return failures;
}

/* A signer in the candidate domain is refused even when listed trusted. */
static int ptt_case_domain_signer(int who, const char *label)
{
    int failures = 0;
    char name[128];
    snprintf(name, sizeof(name), "proof_ticket: %s signer refused for reuse",
             label);
    TEST_CASE(name) {
        ASSERT(ptt_fresh());
        uint8_t verifiers[4][32];
        memcpy(verifiers, g_f.verifiers, sizeof(verifiers));
        memcpy(verifiers[3], g_f.pub[who], 32);
        struct vcs_proof_reuse_policy policy = g_f.policy;
        policy.verifiers = (const uint8_t (*)[32])verifiers;
        policy.verifier_count = 4;
        policy.quorum = 1;
        int signers[1] = {who};
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), signers, 1));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_STR_EQ(cls[0].reason, VCS_PROOF_TICKET_SIGNER_IN_DOMAIN);
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
    } TEST_END
    return failures;
}

static int ptt_case_stranger(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: untrusted checkpointed signer is ineligible") {
        ASSERT(ptt_fresh());
        int signers[1] = {PTF_STRANGER};
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), signers, 1));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_STR_EQ(cls[0].reason, VCS_PROOF_TICKET_SIGNER_UNTRUSTED);
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
    } TEST_END
    return failures;
}

static int ptt_case_reused_basis(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: 3 REUSED tickets over 1 execution miss quorum 2") {
        ASSERT(ptt_fresh());
        uint8_t root[32];
        struct vcs_proof_sync_report rep;
        ASSERT(ptf_emit(&g_f, PTF_A, &g_f.base, ptf_pass(), NULL, root));
        struct ptf_spec reused = ptf_pass();
        reused.basis = VCS_PROOF_BASIS_REUSED;
        reused.basis_ref = root;
        for (int s = PTF_A; s <= PTF_C; s++)
            ASSERT(ptf_emit(&g_f, s, &g_f.base, reused, NULL, NULL));
        for (int s = PTF_A; s <= PTF_C; s++)
            ASSERT(ptf_sync(&g_f, s, 0, &rep));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.tickets_seen, 4u);
        ASSERT_EQ(d.distinct_pass_signers, 1u);
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT_STR_EQ(d.reason, VCS_PROOF_REUSE_WHY_QUORUM);
        ASSERT_STR_EQ(cls[3].reason, VCS_PROOF_TICKET_REUSED);
    } TEST_END
    return failures;
}

static int ptt_case_conflict(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: eligible PASS+FAIL refuses, all roots retained") {
        ASSERT(ptt_fresh());
        int fail[1] = {PTF_C};
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), PTT_AB, 2));
        ASSERT(ptt_emit_sync(&g_f.base, ptf_fail(), fail, 1));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_REFUSE);
        ASSERT_STR_EQ(d.reason, VCS_PROOF_OBSERVATION_CONFLICT);
        ASSERT_EQ(d.used_count, 3u);
        ASSERT_EQ(vcs_proof_receiver_lookup(g_f.rx, d.input_key, NULL, 0),
                  (size_t)3);
    } TEST_END
    return failures;
}

static int ptt_case_known_fail(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: an eligible FAIL alone is HIT_FAIL") {
        ASSERT(ptt_fresh());
        int b[1] = {PTF_B};
        ASSERT(ptt_emit_sync(&g_f.base, ptf_fail(), b, 1));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_HIT_FAIL);
    } TEST_END
    return failures;
}

/* An issuer-signed ticket claiming the local key over another preimage or
 * another source identity. */
static int ptt_case_key_lies(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: ticket key/preimage/source must all match") {
        ASSERT(ptt_fresh());
        struct vcs_proof_ticket_v1 t[2];
        uint8_t w[VCS_PROOF_TICKET_WIRE_BYTES];
        struct vcs_component_proof_key_v1 other = g_f.base;
        other.roots[VCS_CPK_TARGET][0] ^= 0x80;
        for (int i = 0; i < 2; i++) {
            ASSERT(ptf_emit(&g_f, PTF_STRANGER, &g_f.base, ptf_pass(), w, NULL));
            ASSERT(vcs_proof_ticket_decode(w, sizeof(w), &t[i]));
        }
        ASSERT(vcs_component_proof_key_preimage_root(&other,
                                                     t[0].key_preimage_root));
        t[1].source_root[0] ^= 0x01;
        struct vcs_proof_issuer_log *log = g_f.logs[PTF_A];
        ASSERT(vcs_proof_issuer_log_append(log, &t[0], w));
        ASSERT(vcs_proof_issuer_log_append(log, &t[1], w));
        struct vcs_proof_sync_report rep;
        ASSERT(ptf_sync(&g_f, PTF_A, 0, &rep));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.tickets_seen, 2u);
        ASSERT_STR_EQ(cls[0].reason, VCS_PROOF_TICKET_PREIMAGE_MISMATCH);
        ASSERT_STR_EQ(cls[1].reason, VCS_PROOF_TICKET_SOURCE_MISMATCH);
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
    } TEST_END
    return failures;
}

/* The six inputs of one action. An unchanged key reuses the executed
 * quorum. Any one of source, dependencies, compiler, flags, harness, or
 * policy is a different action and must not ride along. */
static int ptt_case_input_closure(void)
{
    static const enum vcs_component_proof_field fields[] = {
        VCS_CPK_SOURCE_CLOSURE, VCS_CPK_DEPENDENCY_CLOSURE, VCS_CPK_TOOLCHAIN,
        VCS_CPK_FLAGS, VCS_CPK_HARNESS, VCS_CPK_POLICY,
    };
    int failures = 0;
    TEST_CASE("proof_ticket: matching input closure hits; each input misses") {
        ASSERT(ptt_fresh());
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), PTT_AB, 2));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_HIT_PASS);
        for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            struct vcs_component_proof_key_v1 local = g_f.base;
            local.roots[fields[i]][31] ^= 0x01;
            struct vcs_proof_reuse_policy policy = g_f.policy;
            memcpy(policy.policy_root, local.roots[VCS_CPK_POLICY], 32);
            ASSERT(ptt_decide(&local, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
            ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
            ASSERT_STR_EQ(d.reason, VCS_PROOF_REUSE_WHY_NONE);
        }
    } TEST_END
    return failures;
}

static int ptt_case_policy(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: policy change MISS; inconsistent policy refused") {
        ASSERT(ptt_fresh());
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), PTT_AB, 2));
        struct vcs_component_proof_key_v1 local = g_f.base;
        ptf_root(VCS_CPK_POLICY, "policy-v2", local.roots[VCS_CPK_POLICY]);
        struct vcs_proof_reuse_policy policy = g_f.policy;
        memcpy(policy.policy_root, local.roots[VCS_CPK_POLICY], 32);
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&local, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT(!ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_STR_EQ(d.reason, VCS_PROOF_REUSE_WHY_POLICY_ROOT);
        policy = g_f.policy;
        policy.quorum = 0;
        ASSERT(!ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_STR_EQ(d.reason, VCS_PROOF_REUSE_WHY_POLICY);
    } TEST_END
    return failures;
}

static int ptt_case_one_signer_twice(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: quorum 2 with one signer twice is not HIT") {
        ASSERT(ptt_fresh());
        struct ptf_spec later = ptf_pass();
        later.created = 1790000100u;
        int a[1] = {PTF_A};
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), a, 1));
        ASSERT(ptt_emit_sync(&g_f.base, later, a, 1));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT_EQ(d.distinct_pass_signers, 1u);
    } TEST_END
    return failures;
}

static int ptt_case_freshness(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: stale and future tickets ineligible") {
        ASSERT(ptt_fresh());
        struct ptf_spec old = ptf_pass(), future = ptf_pass();
        old.created = 1000;
        future.created = 1790009999u;
        int a[1] = {PTF_A}, b[1] = {PTF_B};
        ASSERT(ptt_emit_sync(&g_f.base, old, a, 1));
        ASSERT(ptt_emit_sync(&g_f.base, future, b, 1));
        struct vcs_proof_reuse_policy policy = g_f.policy;
        policy.now_unix = 1790000000u;
        policy.max_age_seconds = 86400u;
        policy.max_future_seconds = 300u;
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_STR_EQ(ptt_reason_of(cls, d.tickets_seen, PTF_A),
                      VCS_PROOF_TICKET_STALE);
        ASSERT_STR_EQ(ptt_reason_of(cls, d.tickets_seen, PTF_B),
                      VCS_PROOF_TICKET_FUTURE);
    } TEST_END
    return failures;
}

static int ptt_case_revocation(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: revoking a verifier after ingest takes effect") {
        ASSERT(ptt_fresh());
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), PTT_AB, 2));
        struct vcs_proof_ticket_class cls[PTT_CLASS_CAP];
        struct vcs_proof_reuse_decision d;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, NULL, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_HIT_PASS);
        struct vcs_proof_reuse_policy policy = g_f.policy;
        uint8_t revoked[1][32];
        memcpy(revoked[0], g_f.pub[PTF_B], 32);
        policy.revoked = (const uint8_t (*)[32])revoked;
        policy.revoked_count = 1;
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_EQ(d.outcome, VCS_PROOF_REUSE_MISS);
        ASSERT_STR_EQ(ptt_reason_of(cls, d.tickets_seen, PTF_B),
                      VCS_PROOF_TICKET_SIGNER_REVOKED);
        policy = g_f.policy;
        policy.verifier_count = 1; /* B dropped from the set */
        ASSERT(ptt_decide(&g_f.base, VCS_PROOF_ACTION_CHECK, &policy, cls, &d));
        ASSERT_STR_EQ(ptt_reason_of(cls, d.tickets_seen, PTF_B),
                      VCS_PROOF_TICKET_SIGNER_UNTRUSTED);
    } TEST_END
    return failures;
}

int test_proof_ticket_reuse(void);
static int ptt_case_pq(void);
static int ptt_case_batch_mixed(void);
static int ptt_case_batch_policy_refusal(void);
static int ptt_case_batch_bounds_and_aliases(void);


int test_proof_ticket_reuse(void)
{
    int failures = 0;
    /* The store-backed cases write thousands of throwaway CAS objects into
     * test-tmp stores that are discarded whole; the per-write fsync barrier
     * (8192 of them in the 4096-object page-conflict fixture alone) proves
     * nothing here, since no case simulates power loss. Content-address
     * verification and temp+rename are unchanged by deferred mode. */
    bool prior_sync = vcs_package_store_deferred_sync_enabled();
    vcs_package_store_set_deferred_sync(true);
    failures += ptt_case_roundtrip();
    failures += ptt_case_pq();
    failures += ptt_case_ticket_refusals();
    failures += ptt_case_other_refusals();
    failures += ptt_case_field_helpers();
    failures += ptt_case_contract();
    failures += ptt_case_baseline_hit();
    for (int f = 0; f < VCS_CPK_FIELD_COUNT; f++)
        failures += ptt_case_field(f);
    failures += ptt_case_flag_order();
    failures += ptt_case_uncheckpointed();
    failures += ptt_case_forged_ticket_under_signed_checkpoint();
    failures += ptt_case_forged_ticket_classification();
    failures += ptt_case_domain_signer(PTF_AUTHOR, "candidate author");
    failures += ptt_case_domain_signer(PTF_LOCAL, "same-uid local proof");
    failures += ptt_case_domain_signer(PTF_EXTRA, "candidate-domain extra");
    failures += ptt_case_stranger();
    failures += ptt_case_reused_basis();
    failures += ptt_case_conflict();
    failures += ptt_case_known_fail();
    failures += ptt_case_key_lies();
    failures += ptt_case_input_closure();
    failures += ptt_case_policy();
    failures += ptt_case_one_signer_twice();
    failures += ptt_case_freshness();
    failures += ptt_case_revocation();
    failures += ptt_case_batch_mixed();
    failures += ptt_case_batch_policy_refusal();
    failures += ptt_case_batch_bounds_and_aliases();
    failures += ptf_log_cases();
    failures += ptf_history_cases();
    failures += ptf_isolation_cases();
    failures += ptf_branch_work_cases();
    failures += ptf_equivocation_cases();
    vcs_package_store_set_deferred_sync(prior_sync);
    ptf_free(&g_f);
    return failures;
}

static bool ptt_pq_random(void *ctx, uint8_t *out, size_t len)
{
    uint8_t *counter = ctx;
    for (size_t i = 0; i < len; i++) out[i] = ++*counter;
    return true;
}

static bool ptt_pq_refusals(const struct vcs_proof_ticket_pq *t,
                            const uint8_t pk[48], const uint8_t sk[96])
{
    uint8_t wire[VCS_PROOF_TICKET_PQ_WIRE_BYTES + 1];
    memset(wire, 0xa5, sizeof(wire));
    size_t len = 999;
    struct vcs_proof_ticket_pq changed = *t;
    changed.ticket_flags = 2;
    if (vcs_proof_ticket_pq_sign(&changed, pk, sk, wire, sizeof(wire), &len))
        return false;
    changed = *t;
    changed.gate_name[63] = 'x';
    if (vcs_proof_ticket_pq_sign(&changed, pk, sk, wire, sizeof(wire), &len))
        return false;
    for (size_t i = 0; i < 4; i++) {
        changed = *t;
        uint8_t *fields[] = {changed.subject_root, changed.proof_root,
                             changed.policy_root, changed.issuer_pk};
        memset(fields[i], 0, i == 3 ? 48 : 32);
        if (vcs_proof_ticket_pq_sign(&changed, pk, sk, wire, sizeof(wire), &len))
            return false;
    }
    if (len != 999) return false;
    for (size_t i = 0; i < sizeof(wire); i++)
        if (wire[i] != 0xa5) return false;
    return true;
}

static bool ptt_pq_aliases(const struct vcs_proof_ticket_pq *t,
                           const uint8_t pk[48], const uint8_t sk[96])
{
    /* Every union can hold every argument: alias probes never advertise a
     * key or ticket extent larger than its actual backing allocation. */
    union ptt_pq_slot {
        max_align_t alignment;
        struct vcs_proof_ticket_pq ticket;
        size_t len;
        uint8_t bytes[VCS_PROOF_TICKET_PQ_WIRE_BYTES];
    } slots[5], before[5];
    bool ok = true;
    for (size_t a = 0; a < 5; a++) {
        for (size_t b = a + 1; b < 5; b++) {
            memset(slots, 0, sizeof(slots));
            slots[0].ticket = *t;
            memcpy(slots[1].bytes, pk, 48);
            memcpy(slots[2].bytes, sk, 96);
            slots[4].len = 77;
            void *args[5];
            for (size_t i = 0; i < 5; i++) args[i] = &slots[i];
            args[b] = args[a];
            memcpy(before, slots, sizeof(slots));
            if (vcs_proof_ticket_pq_sign(args[0], args[1], args[2], args[3],
                sizeof(slots[3].bytes), args[4])) ok = false;
            if (memcmp(before, slots, sizeof(slots))) ok = false;
            memory_cleanse(slots, sizeof(slots));
            memory_cleanse(before, sizeof(before));
        }
    }
    return ok;
}

static bool ptt_pq_verify_refusals(uint8_t *wire, size_t len, const uint8_t *sk)
{
    struct vcs_proof_ticket_pq out, sentinel;
    memset(&out, 0xa5, sizeof(out));
    sentinel = out;
    if (vcs_proof_ticket_pq_verify(wire, len - 1, 10, NULL, &out) ||
        vcs_proof_ticket_pq_verify(wire, len + 1, 10, NULL, &out) ||
        vcs_proof_ticket_pq_verify(wire, len, 9, NULL, &out) ||
        vcs_proof_ticket_pq_verify(wire, len, 21, NULL, &out) ||
        vcs_proof_ticket_pq_verify(wire, len, 10, sk, &out)) return false;
    if (memcmp(&out, &sentinel, sizeof(out))) return false;
    const size_t corrupt[] = {0, 8, 12, 16, 48, 80, 112, 160, 168, 176,
                              180, 243, 244, VCS_PROOF_TICKET_PQ_WIRE_BYTES - 1};
    for (size_t i = 0; i < sizeof(corrupt) / sizeof(corrupt[0]); i++) {
        wire[corrupt[i]] ^= 0x80;
        bool accepted = vcs_proof_ticket_pq_verify(wire, len, 10, NULL, &out);
        wire[corrupt[i]] ^= 0x80;
        if (accepted || memcmp(&out, &sentinel, sizeof(out))) return false;
    }
    return true;
}

static bool ptt_pq_success(uint8_t *wire, size_t len, const uint8_t *pk,
    const struct vcs_proof_ticket_pq *t)
{
    struct vcs_proof_ticket_pq out;
    if (zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.commons.other.v1", wire, VCS_PROOF_TICKET_PQ_BODY_BYTES, pk, 48,
        wire + VCS_PROOF_TICKET_PQ_BODY_BYTES,
        VCS_PROOF_TICKET_PQ_SIGNATURE_BYTES)) return false;
    if (!vcs_proof_ticket_pq_verify(wire, len, 10, pk, &out) ||
        !vcs_proof_ticket_pq_verify(wire, len, 20, NULL, &out)) return false;
    if (memcmp(t, &out, offsetof(struct vcs_proof_ticket_pq, gate_name) + 64))
        return false;
    if (!vcs_proof_ticket_pq_admits(&out, t->subject_root,
                                   t->policy_root, 15)) return false;
    if (vcs_proof_ticket_pq_admits(&out, t->subject_root, t->proof_root, 15))
        return false;
    if (vcs_proof_ticket_pq_admits(&out, t->subject_root, t->policy_root, 9))
        return false;
    return !vcs_proof_ticket_pq_admits(&out, t->proof_root,
                                      t->policy_root, 15) &&
        !vcs_proof_ticket_pq_admits(&out, t->subject_root,
                                   t->policy_root, 21);
}

static bool ptt_pq_keys(const struct vcs_proof_ticket_pq *t,
                       const uint8_t pk[48], const uint8_t sk[96])
{
    uint8_t changed_pk[48], changed_sk[96];
    uint8_t wire[VCS_PROOF_TICKET_PQ_WIRE_BYTES];
    memcpy(changed_pk, pk, 48);
    memcpy(changed_sk, sk, 96);
    memset(wire, 0xa5, sizeof(wire));
    size_t len = 77;
    changed_pk[0] ^= 1;
    bool ok = !vcs_proof_ticket_pq_sign(t, changed_pk, sk, wire, sizeof(wire), &len);
    changed_sk[48] ^= 1;
    ok &= !vcs_proof_ticket_pq_sign(t, pk, changed_sk, wire, sizeof(wire), &len);
    changed_sk[48] ^= 1;
    changed_sk[0] ^= 1;
    ok &= !vcs_proof_ticket_pq_sign(t, pk, changed_sk, wire, sizeof(wire), &len);
    memory_cleanse(changed_sk, sizeof(changed_sk));
    if (len != 77) return false;
    for (size_t i = 0; i < sizeof(wire); i++)
        if (wire[i] != 0xa5) return false;
    return ok;
}

static bool ptt_pq_gates(const struct vcs_proof_ticket_pq *t,
                        const uint8_t pk[48], const uint8_t sk[96])
{
    uint8_t wire[VCS_PROOF_TICKET_PQ_WIRE_BYTES];
    size_t len = 77;
    for (unsigned i = 0; i < 5; i++) {
        struct vcs_proof_ticket_pq bad = *t;
        switch (i) {
        case 0: memset(bad.gate_name, 0, 64); break;
        case 1: bad.gate_name[0] = 'A'; break;
        case 2: memset(bad.gate_name, 'a', 64); break;
        case 3: bad.gate_name[63] = 'a'; break;
        default: bad.issued_at_unix = 21; break;
        }
        if (vcs_proof_ticket_pq_sign(&bad, pk, sk, wire, sizeof(wire), &len))
            return false;
    }
    return len == 77;
}

static bool ptt_pq_tail_alias(const struct vcs_proof_ticket_pq *t,
                             const uint8_t pk[48], const uint8_t sk[96])
{
    struct {
        uint8_t wire[VCS_PROOF_TICKET_PQ_WIRE_BYTES];
        uint8_t key[96];
    } storage;
    memcpy(storage.key, sk, 96);
    size_t len = 77;
    bool ok = !vcs_proof_ticket_pq_sign(t, pk, storage.key, storage.wire,
                                       sizeof(storage), &len);
    memory_cleanse(&storage, sizeof(storage));
    return ok && len == 77;
}


static bool ptt_pq_verify_aliases(uint8_t *wire, size_t len)
{
    union {
        max_align_t alignment;
        struct vcs_proof_ticket_pq ticket;
        uint8_t bytes[VCS_PROOF_TICKET_PQ_WIRE_BYTES];
    } slot;
    uint8_t before[sizeof(slot)];
    memcpy(slot.bytes, wire, len);
    memcpy(before, &slot, sizeof(slot));
    if (vcs_proof_ticket_pq_verify(slot.bytes, len, 10, NULL, &slot.ticket))
        return false;
    if (memcmp(before, &slot, sizeof(slot))) return false;
    if (vcs_proof_ticket_pq_verify(wire, len, 10, slot.bytes, &slot.ticket))
        return false;
    return !memcmp(before, &slot, sizeof(slot));
}

static bool ptt_pq_wrong_domain(const struct vcs_proof_ticket_pq *t,
    const uint8_t pk[48], const uint8_t sk[96], uint8_t *wire, size_t len)
{
    size_t signature_len = 0;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.commons.other.v1", wire, VCS_PROOF_TICKET_PQ_BODY_BYTES,
        sk, 96, wire + VCS_PROOF_TICKET_PQ_BODY_BYTES,
        VCS_PROOF_TICKET_PQ_SIGNATURE_BYTES, &signature_len);
    if (!ok) return false;
    struct vcs_proof_ticket_pq out;
    memset(&out, 0xa5, sizeof(out));
    struct vcs_proof_ticket_pq before = out;
    if (vcs_proof_ticket_pq_verify(wire, len, 10, pk, &out)) return false;
    if (memcmp(&before, &out, sizeof(out))) return false;
    return vcs_proof_ticket_pq_sign(t, pk, sk, wire, len, &signature_len);
}

static bool ptt_pq_zero_time(struct vcs_proof_ticket_pq *t,
                            const uint8_t pk[48], const uint8_t sk[96])
{
    struct vcs_proof_ticket_pq singleton = *t, out;
    singleton.issued_at_unix = 0;
    singleton.expires_at_unix = 0;
    singleton.ticket_flags = 0;
    memset(singleton.gate_name, 'a', 63);
    memcpy(singleton.gate_name, "az09._-", 7);
    singleton.gate_name[63] = 0;
    uint8_t wire[VCS_PROOF_TICKET_PQ_WIRE_BYTES];
    size_t len = 0;
    if (!vcs_proof_ticket_pq_sign(&singleton, pk, sk, wire, sizeof(wire), &len))
        return false;
    if (!vcs_proof_ticket_pq_verify(wire, len, 0, wire + 112, &out)) return false;
    if (memcmp(&singleton, &out,
        offsetof(struct vcs_proof_ticket_pq, gate_name) + 64)) return false;
    return vcs_proof_ticket_pq_admits(&out, singleton.subject_root,
                                     singleton.policy_root, 0);
}

static bool ptt_pq_extra(struct vcs_proof_ticket_pq *t,
    const uint8_t pk[48], const uint8_t sk[96], uint8_t *wire, size_t len)
{
    if (!ptt_pq_verify_aliases(wire, len)) return false;
    if (!ptt_pq_wrong_domain(t, pk, sk, wire, len)) return false;
    return ptt_pq_zero_time(t, pk, sk);
}

static bool ptt_pq_preflight(const struct vcs_proof_ticket_pq *t,
                            const uint8_t pk[48], const uint8_t sk[96])
{
    return ptt_pq_refusals(t, pk, sk) && ptt_pq_aliases(t, pk, sk) &&
        ptt_pq_keys(t, pk, sk) && ptt_pq_gates(t, pk, sk) &&
        ptt_pq_tail_alias(t, pk, sk);
}


static bool ptt_pq_checks(uint8_t pk[48], uint8_t sk[96])
{
    struct vcs_proof_ticket_pq t = {.issued_at_unix = 10, .expires_at_unix = 20,
        .ticket_flags = VCS_PROOF_TICKET_PQ_FLAG_REPRODUCED, .gate_name = "lint-fast"};
    memset(t.subject_root, 1, 32);
    memset(t.proof_root, 2, 32);
    memset(t.policy_root, 3, 32);
    memcpy(t.issuer_pk, pk, 48);
    uint8_t wire[VCS_PROOF_TICKET_PQ_WIRE_BYTES + 1];
    size_t len = 0;
    if (!ptt_pq_preflight(&t, pk, sk)) return false;
    if (vcs_proof_ticket_pq_sign(&t, pk, sk, wire, 0, &len) ||
        vcs_proof_ticket_pq_sign(&t, pk, sk, NULL, sizeof(wire), &len) ||
        vcs_proof_ticket_pq_sign(&t, pk, sk, wire, sizeof(wire), NULL) ||
        vcs_proof_ticket_pq_sign(&t, pk, sk, wire, SIZE_MAX, &len)) return false;
    if (!vcs_proof_ticket_pq_sign(&t, pk, sk, wire, sizeof(wire), &len))
        return false;
    return ptt_pq_verify_refusals(wire, len, sk) &&
        ptt_pq_success(wire, len, pk, &t) && ptt_pq_extra(&t, pk, sk, wire, len);
}

static int ptt_case_pq(void)
{
    int failures = 0;
    uint8_t pk[48] = {0}, sk[96] = {0}, counter = 0;
    bool ok = zcl_slhdsa_keygen(ZCL_SLHDSA_SHAKE_192S, ptt_pq_random,
        &counter, pk, sizeof(pk), sk, sizeof(sk)) == ZCL_SLHDSA_OK;
    if (ok) ok = ptt_pq_checks(pk, sk);
    memory_cleanse(sk, sizeof(sk));
    TEST_CASE("proof_ticket: FIPS205 PQ ticket canonical fail-closed codec") {
        ASSERT(ok);
    } TEST_END
    return failures;
}

static bool ptt_decision_eq(const struct vcs_proof_reuse_decision *a,
                            const struct vcs_proof_reuse_decision *b)
{
    if (a->outcome != b->outcome || (a->reason == NULL) != (b->reason == NULL))
        return false;
    if (a->reason && strcmp(a->reason, b->reason) != 0) return false;
    if (memcmp(a->input_key, b->input_key, sizeof(a->input_key)) != 0 ||
        memcmp(a->artifact_root, b->artifact_root,
               sizeof(a->artifact_root)) != 0 ||
        memcmp(a->used, b->used, sizeof(a->used)) != 0)
        return false;
    bool counts = a->tickets_seen == b->tickets_seen &&
                  a->eligible_pass == b->eligible_pass &&
                  a->eligible_fail == b->eligible_fail;
    return counts && a->distinct_pass_signers == b->distinct_pass_signers &&
           a->false_hit_refused == b->false_hit_refused &&
           a->used_count == b->used_count;
}

static bool ptt_batch_setup_mixed(struct vcs_component_proof_key_v1 keys[7])
{
    for (int i = 0; i < 7; i++) {
        keys[i] = g_f.base;
        keys[i].roots[VCS_CPK_TARGET][0] ^= (uint8_t)(i + 1u);
    }
    keys[6].roots[VCS_CPK_POLICY][0] ^= 0x55u;
    struct ptf_spec build_ok = ptf_pass();
    build_ok.action_class = VCS_PROOF_ACTION_BUILD;
    struct ptf_spec build_bad = build_ok;
    build_bad.artifact_salt = 7;
    int fail_b[1] = {PTF_B}, fail_c[1] = {PTF_C};
    if (!ptt_emit_sync(&keys[0], ptf_pass(), PTT_AB, 2) ||
        !ptt_emit_sync(&keys[1], build_ok, PTT_AB, 2) ||
        !ptt_emit_sync(&keys[2], ptf_fail(), fail_b, 1) ||
        !ptt_emit_sync(&keys[4], ptf_pass(), PTT_AB, 2) ||
        !ptt_emit_sync(&keys[4], ptf_fail(), fail_c, 1) ||
        !ptt_emit_sync(&keys[5], build_bad, PTT_AB, 2))
        return false;
    /* Tamper only item 5's artifact root (last CAS artifact emitted). */
    g_f.tamper = true;
    memcpy(g_f.tamper_root, g_f.arts[g_f.art_count - 1].root, 32);
    return true;
}

static int ptt_case_batch_mixed(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: batch mixed outcomes match single-item 1-for-1") {
        ASSERT(ptt_fresh());
        struct vcs_component_proof_key_v1 keys[7];
        ASSERT(ptt_batch_setup_mixed(keys));
        struct vcs_proof_reuse_batch_item items[7] = {
            {&keys[0], VCS_PROOF_ACTION_CHECK},
            {&keys[1], VCS_PROOF_ACTION_BUILD},
            {&keys[2], VCS_PROOF_ACTION_CHECK},
            {&keys[3], VCS_PROOF_ACTION_CHECK},
            {&keys[4], VCS_PROOF_ACTION_CHECK},
            {&keys[5], VCS_PROOF_ACTION_BUILD},
            {&keys[6], VCS_PROOF_ACTION_CHECK},
        };
        struct vcs_proof_reuse_decision decs[7];
        struct vcs_proof_reuse_batch_stats stats;
        ASSERT(vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
                                            &g_f.source, items, 7, decs,
                                            &stats));
        ASSERT_EQ(stats.total, 7u);
        ASSERT_EQ(stats.hit_pass, 2u);
        ASSERT_EQ(stats.hit_fail, 1u);
        ASSERT_EQ(stats.miss, 2u);
        ASSERT_EQ(stats.refused, 2u);
        ASSERT_EQ(stats.hit_pass + stats.hit_fail + stats.miss + stats.refused,
                  stats.total);
        ASSERT_EQ(stats.conflict_refusals, 1u);
        ASSERT_EQ(stats.false_hit_refusals, 1u);
        ASSERT(!stats.policy_refused);
        ASSERT(decs[5].false_hit_refused);
        for (size_t i = 0; i < 7; i++) {
            struct vcs_proof_ticket_class cls[64];
            struct vcs_proof_reuse_decision single;
            (void)ptf_decide(&g_f, items[i].local, items[i].action_class,
                             &g_f.policy, cls, 64, &single);
            ASSERT(ptt_decision_eq(&decs[i], &single));
        }
    } TEST_END
    return failures;
}

static bool ptt_batch_stats_all_refused(
    const struct vcs_proof_reuse_batch_stats *stats, size_t n)
{
    if (!stats->policy_refused || stats->total != (uint32_t)n ||
        stats->refused != (uint32_t)n)
        return false;
    return stats->hit_pass == 0 && stats->hit_fail == 0 && stats->miss == 0 &&
           stats->conflict_refusals == 0 && stats->false_hit_refusals == 0;
}

static bool ptt_batch_check_refused_all(
    const struct vcs_proof_candidate_domain *domain,
    const struct vcs_proof_reuse_policy *policy,
    const struct vcs_proof_reuse_batch_item *items, size_t n,
    const char *expected_why, bool compare_single)
{
    struct vcs_proof_reuse_decision decs[3];
    struct vcs_proof_reuse_batch_stats stats;
    if (!vcs_proof_reuse_decide_batch(g_f.rx, domain, policy, &g_f.source,
                                      items, n, decs, &stats))
        return false;
    if (!ptt_batch_stats_all_refused(&stats, n)) return false;
    for (size_t i = 0; i < n; i++) {
        if (decs[i].outcome != VCS_PROOF_REUSE_REFUSE || !decs[i].reason ||
            strcmp(decs[i].reason, expected_why) != 0)
            return false;
        if (!compare_single) continue;
        struct vcs_proof_ticket_class cls[64];
        struct vcs_proof_reuse_decision single;
        struct vcs_proof_reuse_request req = {
            items[i].local, items[i].action_class, domain, policy, &g_f.source
        };
        if (vcs_proof_reuse_decide(g_f.rx, &req, cls, 64, &single) ||
            !ptt_decision_eq(&decs[i], &single))
            return false;
    }
    return true;
}

static int ptt_case_batch_policy_refusal(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: batch invalid/missing policy or domain refuses all") {
        ASSERT(ptt_fresh());
        ASSERT(ptt_emit_sync(&g_f.base, ptf_pass(), PTT_AB, 2));
        struct vcs_proof_reuse_batch_item items[3] = {
            {&g_f.base, VCS_PROOF_ACTION_CHECK},
            {&g_f.base, VCS_PROOF_ACTION_BUILD},
            {&g_f.base, VCS_PROOF_ACTION_CHECK},
        };
        struct vcs_proof_reuse_policy bad_pol = g_f.policy;
        bad_pol.quorum = 0;
        ASSERT(ptt_batch_check_refused_all(&g_f.domain, &bad_pol, items, 3,
                                           VCS_PROOF_REUSE_WHY_POLICY, true));
        struct vcs_proof_candidate_domain bad_dom = g_f.domain;
        memset(bad_dom.author_pubkey, 0, sizeof(bad_dom.author_pubkey));
        ASSERT(ptt_batch_check_refused_all(&bad_dom, &g_f.policy, items, 3,
                                           VCS_PROOF_REUSE_WHY_DOMAIN, true));
        ASSERT(ptt_batch_check_refused_all(&g_f.domain, NULL, items, 3,
                                           VCS_PROOF_REUSE_WHY_POLICY, false));
        ASSERT(ptt_batch_check_refused_all(NULL, &g_f.policy, items, 3,
                                           VCS_PROOF_REUSE_WHY_DOMAIN, false));
    } TEST_END
    return failures;
}

union ptt_batch_slot {
    max_align_t align;
    struct vcs_proof_reuse_decision dec;
    struct vcs_proof_reuse_batch_stats stats;
    struct vcs_proof_reuse_batch_item item;
    struct vcs_proof_candidate_domain dom;
    struct vcs_proof_reuse_policy pol;
    struct vcs_proof_artifact_source art;
    struct vcs_component_proof_key_v1 key;
    uint8_t keys[4][VCS_PROOF_PUBKEY_BYTES];
};

static bool ptt_batch_alias_core(void)
{
    union ptt_batch_slot a, b, before_a, before_b;
    memset(&a, 0xa5, sizeof(a));
    memset(&b, 0x5a, sizeof(b));
    a.item = (struct vcs_proof_reuse_batch_item){&g_f.base,
                                                 VCS_PROOF_ACTION_CHECK};
    before_a = a;
    before_b = b;
    /* decisions/stats vs each other and vs items */
    if (vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, &a.item, 1, &b.dec, &b.stats) ||
        vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, &a.item, 1, &a.dec, &b.stats) ||
        vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, &a.item, 1, &b.dec, &a.stats))
        return false;
    return memcmp(&a, &before_a, sizeof(a)) == 0 &&
           memcmp(&b, &before_b, sizeof(b)) == 0;
}

static bool ptt_batch_alias_inputs(void)
{
    union ptt_batch_slot a, b, before_a, before_b;
    memset(&a, 0xa5, sizeof(a));
    memset(&b, 0x5a, sizeof(b));
    a.dom = g_f.domain;
    b.pol = g_f.policy;
    before_a = a;
    before_b = b;
    struct vcs_proof_reuse_batch_item item = {&g_f.base, VCS_PROOF_ACTION_CHECK};
    if (vcs_proof_reuse_decide_batch(g_f.rx, &a.dom, &g_f.policy, &g_f.source,
            &item, 1, &a.dec, &b.stats) ||
        vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &b.pol, &g_f.source,
            &item, 1, &a.dec, &b.stats))
        return false;
    if (memcmp(&a, &before_a, sizeof(a)) != 0 ||
        memcmp(&b, &before_b, sizeof(b)) != 0)
        return false;
    a.art = g_f.source;
    before_a = a;
    if (vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy, &a.art,
            &item, 1, &a.dec, &b.stats))
        return false;
    return memcmp(&a, &before_a, sizeof(a)) == 0 &&
           memcmp(&b, &before_b, sizeof(b)) == 0;
}

static bool ptt_batch_alias_nested(void)
{
    union ptt_batch_slot a, b, before_a, before_b;
    memset(&a, 0xa5, sizeof(a));
    memset(&b, 0x5a, sizeof(b));
    a.key = g_f.base;
    memcpy(b.keys, g_f.verifiers, sizeof(g_f.verifiers));
    before_a = a;
    before_b = b;
    struct vcs_proof_reuse_batch_item item = {&a.key, VCS_PROOF_ACTION_CHECK};
    if (vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, &item, 1, &a.dec, &b.stats))
        return false;
    item.local = &g_f.base;
    struct vcs_proof_reuse_policy pol = g_f.policy;
    pol.verifiers = (const uint8_t (*)[VCS_PROOF_PUBKEY_BYTES])b.keys;
    if (vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &pol, &g_f.source,
            &item, 1, &a.dec, &b.stats))
        return false;
    return memcmp(&a, &before_a, sizeof(a)) == 0 &&
           memcmp(&b, &before_b, sizeof(b)) == 0;
}

static int ptt_case_batch_bounds_and_aliases(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: batch empty, overflow, NULL and alias guards") {
        ASSERT(ptt_fresh());
        struct vcs_proof_reuse_decision dec, dec_sentinel;
        struct vcs_proof_reuse_batch_stats stats, stats_sentinel;
        memset(&dec, 0xa5, sizeof(dec));
        memset(&stats, 0x5a, sizeof(stats));
        dec_sentinel = dec;
        stats_sentinel = stats;
        struct vcs_proof_reuse_batch_item item = {
            &g_f.base, VCS_PROOF_ACTION_CHECK
        };
        ASSERT(!vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, &item, VCS_PROOF_REUSE_BATCH_MAX + 1u, &dec, &stats));
        ASSERT(!vcs_proof_reuse_decide_batch(NULL, &g_f.domain, &g_f.policy,
            &g_f.source, &item, 1, &dec, &stats));
        ASSERT(!vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, &item, 1, &dec, NULL));
        ASSERT(!vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, NULL, 1, &dec, &stats));
        ASSERT(!vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, &item, 1, NULL, &stats));
        ASSERT(memcmp(&dec, &dec_sentinel, sizeof(dec)) == 0);
        ASSERT(memcmp(&stats, &stats_sentinel, sizeof(stats)) == 0);
        ASSERT(ptt_batch_alias_core());
        ASSERT(ptt_batch_alias_inputs());
        ASSERT(ptt_batch_alias_nested());
        ASSERT(vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, NULL, 0, NULL, &stats));
        ASSERT_EQ(stats.total, 0u);
        ASSERT_EQ(stats.refused, 0u);
        ASSERT(!stats.policy_refused);
        struct vcs_proof_reuse_batch_item dup[2] = {item, item};
        struct vcs_proof_reuse_decision dup_dec[2];
        ASSERT(vcs_proof_reuse_decide_batch(g_f.rx, &g_f.domain, &g_f.policy,
            &g_f.source, dup, 2, dup_dec, &stats));
        ASSERT_EQ(stats.total, 2u);
        ASSERT_EQ(stats.miss, 2u);
    } TEST_END
    return failures;
}
