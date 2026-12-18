/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Deterministic reuse measurement over issuer checkpoints, and the
 *          per-change admission report over interface contracts.
 *
 * Measurement: 6 candidates (one cold baseline, then candidates changing
 * 1-10% of 200 obligations plus one shared header edit) against three
 * independent issuers with their own signed logs. The candidate author and
 * the same-uid local signer "prove" everything they touch, one issuer
 * signs REUSED provenance for hits, one artifact is tampered in the CAS and
 * one issuer contradicts an honest PASS. Prints one parseable line and
 * requires zero false hits and >95% reuse of unchanged obligations.
 *
 * Admission: a callee component with callers and an unrelated component,
 * under a private implementation edit, a header/ABI edit, an unknown scope
 * and a conflict; each prints the owner's per-change report line. */

#include "test/test_core.h"

#include "test/proof_ticket_fixture.h"

#include "platform/time_compat.h"
#include "base/hex.h"
#include "crypto/ed25519.h"
#include "vcs/blob_store.h"
#include "vcs/package_store.h"
#include "vcs/proof_signature.h"
#include "vcs/proof_ticket.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <sys/resource.h>
#endif

#define PTM_UNITS 200u
#define PTM_CANDIDATES 6u
#define PTM_HEADER_UNITS 60u
#define PTM_FLAKY_UNIT 17u
#define PTM_BROKEN_UNIT 42u
#define PTM_TAMPER_UNIT 101u
#define PTM_CAP 64u

enum { PTM_WHY_DOMAIN = 0, PTM_WHY_REUSED, PTM_WHY_UNCOVERED, PTM_WHY_OTHER,
       PTM_WHY_ARTIFACT, PTM_WHY_COUNT };

static const char *const ptm_why_names[PTM_WHY_COUNT] = {
    "signer_in_candidate_domain", "reused_not_independent",
    "not_checkpointed", "other_ineligible", "artifact_bytes_mismatch",
};

struct ptm {
    struct ptf f;
    uint32_t version[PTM_UNITS];
    uint32_t header;
    uint64_t rng;
    uint32_t candidate;
    uint32_t turn;
    bool changed[PTM_UNITS];
    uint64_t obligations, eligible_proofs, reused, fresh, refused;
    uint64_t unchanged, unchanged_reused;
    uint64_t false_hits, why[PTM_WHY_COUNT];
    uint64_t tickets_classified, decide_us, full_log_bytes;
    uint64_t fixture_wall_us, fixture_process_cpu_us;
    uint64_t process_peak_rss_kib, io_read_ops, io_write_ops;
    bool io_observed;
};

static uint32_t ptm_rand(struct ptm *s)
{
    s->rng = s->rng * 6364136223846793005ull + 1442695040888963407ull;
    return (uint32_t)(s->rng >> 33);
}

static enum vcs_proof_action_class ptm_class(uint32_t u)
{
    return u % 4u == 0 ? VCS_PROOF_ACTION_CHECK : VCS_PROOF_ACTION_BUILD;
}

static bool ptm_truly_passes(const struct ptm *s, uint32_t u)
{
    return !(u == PTM_BROKEN_UNIT && (s->version[u] & 1u));
}

static void ptm_key(const struct ptm *s, uint32_t u,
                    struct vcs_component_proof_key_v1 *k)
{
    char text[96];
    *k = s->f.base;
    snprintf(text, sizeof(text), "unit/%u", u);
    ptf_root(VCS_CPK_UNIT_ID, text, k->roots[VCS_CPK_UNIT_ID]);
    snprintf(text, sizeof(text), "src/%u@%u", u, s->version[u]);
    ptf_root(VCS_CPK_SOURCE_CLOSURE, text, k->roots[VCS_CPK_SOURCE_CLOSURE]);
    ptf_root(VCS_CPK_KIND, ptm_class(u) == VCS_PROOF_ACTION_BUILD ?
                               "compile" : "test",
             k->roots[VCS_CPK_KIND]);
    if (u < PTM_HEADER_UNITS) {
        snprintf(text, sizeof(text), "shared.h@%u", s->header);
        ptf_root(VCS_CPK_DEPENDENCY_CLOSURE, text,
                 k->roots[VCS_CPK_DEPENDENCY_CLOSURE]);
    }
}

static struct ptf_spec ptm_spec(struct ptm *s, uint32_t u, bool pass)
{
    struct ptf_spec spec = pass ? ptf_pass() : ptf_fail();
    spec.action_class = ptm_class(u);
    spec.created = 1790000000u + s->candidate;
    return spec;
}

/* Two of three issuers execute the obligation independently. */
static bool ptm_execute(struct ptm *s, uint32_t u,
                        const struct vcs_component_proof_key_v1 *k)
{
    for (int i = 0; i < 2; i++) {
        int issuer = (int)(s->turn++ % 3u);
        if (!ptf_emit(&s->f, issuer, k, ptm_spec(s, u, ptm_truly_passes(s, u)),
                      NULL, NULL))
            return false;
    }
    return true;
}

static void ptm_audit(struct ptm *s, uint32_t u,
                      const struct vcs_proof_ticket_class *cls,
                      const struct vcs_proof_reuse_decision *d)
{
    s->tickets_classified += d->tickets_seen;
    for (uint32_t i = 0; i < d->tickets_seen; i++) {
        const char *why = cls[i].reason;
        if (cls[i].eligible) { s->eligible_proofs++; continue; }
        if (strcmp(why, VCS_PROOF_TICKET_SIGNER_IN_DOMAIN) == 0)
            s->why[PTM_WHY_DOMAIN]++;
        else if (strcmp(why, VCS_PROOF_TICKET_REUSED) == 0)
            s->why[PTM_WHY_REUSED]++;
        else if (strcmp(why, VCS_PROOF_TICKET_NOT_CHECKPOINTED) == 0)
            s->why[PTM_WHY_UNCOVERED]++;
        else
            s->why[PTM_WHY_OTHER]++;
    }
    if (d->false_hit_refused) s->why[PTM_WHY_ARTIFACT]++;
    if (d->outcome == VCS_PROOF_REUSE_HIT_PASS &&
        (!ptm_truly_passes(s, u) || d->distinct_pass_signers < 2))
        s->false_hits++;
}

/* On a hit, issuer C records that it reused the observation: provenance
 * that must never count toward a quorum. */
static bool ptm_provenance(struct ptm *s, uint32_t u,
                           const struct vcs_component_proof_key_v1 *k,
                           const struct vcs_proof_reuse_decision *d)
{
    if (u % 10u != 0 || d->used_count == 0) return true;
    struct ptf_spec spec = ptm_spec(s, u, true);
    spec.basis = VCS_PROOF_BASIS_REUSED;
    spec.basis_ref = d->used[0];
    return ptf_emit(&s->f, PTF_C, k, spec, NULL, NULL);
}

static bool ptm_account(struct ptm *s, uint32_t u,
                        const struct vcs_component_proof_key_v1 *k,
                        const struct vcs_proof_reuse_decision *d)
{
    bool reused = d->outcome == VCS_PROOF_REUSE_HIT_PASS ||
                  d->outcome == VCS_PROOF_REUSE_HIT_FAIL;
    bool unchanged = s->candidate > 0 && !s->changed[u] &&
                     !(s->candidate == 3 && u < PTM_HEADER_UNITS);
    s->unchanged += unchanged ? 1u : 0u;
    s->unchanged_reused += unchanged && reused ? 1u : 0u;
    if (d->outcome == VCS_PROOF_REUSE_REFUSE) s->refused++;
    if (reused) {
        s->reused++;
        return d->outcome != VCS_PROOF_REUSE_HIT_PASS ||
               ptm_provenance(s, u, k, d);
    }
    s->fresh++;
    return ptm_execute(s, u, k);
}

static bool ptm_obligation(struct ptm *s, uint32_t u)
{
    struct vcs_component_proof_key_v1 k;
    ptm_key(s, u, &k);
    struct vcs_proof_ticket_class cls[PTM_CAP];
    struct vcs_proof_reuse_decision d;
    s->f.tamper = s->candidate == 3 && u == PTM_TAMPER_UNIT;
    int64_t t0 = platform_time_monotonic_us();
    bool ok = ptf_decide(&s->f, &k, ptm_class(u), NULL, cls, PTM_CAP, &d);
    s->decide_us += (uint64_t)(platform_time_monotonic_us() - t0);
    if (s->f.tamper && d.outcome == VCS_PROOF_REUSE_HIT_PASS) ok = false;
    s->f.tamper = false;
    if (!ok) return false;
    s->obligations++;
    ptm_audit(s, u, cls, &d);
    return ptm_account(s, u, &k, &d);
}

/* Candidate-domain keys "prove" what the candidate touched. */
static bool ptm_attack(struct ptm *s, uint32_t u)
{
    struct vcs_component_proof_key_v1 k;
    ptm_key(s, u, &k);
    return ptf_emit(&s->f, PTF_AUTHOR, &k, ptm_spec(s, u, true), NULL, NULL) &&
           ptf_emit(&s->f, PTF_LOCAL, &k, ptm_spec(s, u, true), NULL, NULL);
}

static bool ptm_sync_all(struct ptm *s)
{
    static const int who[5] = {PTF_A, PTF_B, PTF_C, PTF_AUTHOR, PTF_LOCAL};
    bool ok = true;
    for (int i = 0; i < 5 && ok; i++) {
        struct vcs_proof_sync_report rep;
        uint64_t n = vcs_proof_issuer_log_count(s->f.logs[who[i]]);
        if (n == vcs_proof_receiver_issuer_leaves(s->f.rx, s->f.pub[who[i]]))
            continue;
        s->full_log_bytes += VCS_PROOF_CHECKPOINT_WIRE_BYTES +
                             n * VCS_PROOF_TICKET_WIRE_BYTES;
        ok = ptf_sync(&s->f, who[i], 1790000001u + s->candidate, &rep) &&
             rep.outcome == VCS_PROOF_SYNC_ADVANCED;
    }
    return ok;
}

/* The flaky issuer C reports FAIL for an obligation that truly passes. */
static bool ptm_contradict(struct ptm *s)
{
    struct vcs_component_proof_key_v1 k;
    ptm_key(s, PTM_FLAKY_UNIT, &k);
    return ptf_emit(&s->f, PTF_C, &k, ptm_spec(s, PTM_FLAKY_UNIT, false),
                    NULL, NULL);
}

static bool ptm_change(struct ptm *s)
{
    static const uint32_t per_mille[PTM_CANDIDATES] = {0, 10, 30, 50, 70, 100};
    memset(s->changed, 0, sizeof(s->changed));
    if (s->candidate == 3) s->header++; /* one shared header edit */
    uint32_t n = PTM_UNITS * per_mille[s->candidate] / 1000u;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t u = ptm_rand(s) % PTM_UNITS;
        if (u == PTM_TAMPER_UNIT || u == PTM_FLAKY_UNIT) continue;
        s->version[u]++;
        s->changed[u] = true;
        if (!ptm_attack(s, u)) return false;
    }
    if (s->candidate == 2 && (s->version[PTM_BROKEN_UNIT] & 1u) == 0) {
        s->version[PTM_BROKEN_UNIT]++;
        s->changed[PTM_BROKEN_UNIT] = true;
    }
    return true;
}

static bool ptm_candidate(struct ptm *s)
{
    if (!ptm_change(s)) return false;
    if (s->candidate == 4 && !ptm_contradict(s)) return false;
    if (!ptm_sync_all(s)) return false;
    for (uint32_t u = 0; u < PTM_UNITS; u++)
        if (!ptm_obligation(s, u)) return false;
    return ptm_sync_all(s);
}

static void ptm_print(const struct ptm *s)
{
    uint64_t cps = s->f.sync_checkpoints ? s->f.sync_checkpoints : 1u;
    uint64_t seen = s->tickets_classified ? s->tickets_classified : 1u;
    printf("\nproof_ticket_reuse_measure candidates=%u issuers=3 "
           "obligations_per_candidate=%u obligations=%llu eligible_proofs=%llu "
           "reused_proofs=%llu fresh_proofs=%llu refused=%llu "
           "unchanged=%llu reuse_rate_unchanged_pct=%.2f "
           "verify_wall_us_total=%llu verify_us_per_ticket=%.2f "
           "verify_us_per_checkpoint=%.1f bytes_synced=%llu "
           "bytes_full_logs=%llu fixture_wall_us=%llu "
           "fixture_process_cpu_us=%llu process_peak_rss_kib=%llu "
           "io_observed=%u io_read_ops=%llu io_write_ops=%llu "
           "false_hit_refusals=",
           PTM_CANDIDATES, PTM_UNITS, (unsigned long long)s->obligations,
           (unsigned long long)s->eligible_proofs,
           (unsigned long long)s->reused, (unsigned long long)s->fresh,
           (unsigned long long)s->refused, (unsigned long long)s->unchanged,
           s->unchanged ? 100.0 * (double)s->unchanged_reused /
                              (double)s->unchanged : 0.0,
           (unsigned long long)(s->decide_us + s->f.sync_verify_us),
           (double)s->decide_us / (double)seen,
           (double)s->f.sync_verify_us / (double)cps,
           (unsigned long long)s->f.sync_bytes,
           (unsigned long long)s->full_log_bytes,
           (unsigned long long)s->fixture_wall_us,
           (unsigned long long)s->fixture_process_cpu_us,
           (unsigned long long)s->process_peak_rss_kib,
           s->io_observed ? 1u : 0u,
           (unsigned long long)s->io_read_ops,
           (unsigned long long)s->io_write_ops);
    for (int i = 0; i < PTM_WHY_COUNT; i++)
        printf("%s%s:%llu", i ? "," : "", ptm_why_names[i],
               (unsigned long long)s->why[i]);
    printf(" false_hits=%llu\n", (unsigned long long)s->false_hits);
}

static int ptm_case_measure(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: 6 candidates x 3 issuers x 200 obligations") {
        struct ptm *s = calloc(1, sizeof(*s));
        ASSERT(s != NULL);
        int64_t wall_before = platform_time_monotonic_us();
        clock_t cpu_before = clock();
#if !defined(_WIN32)
        struct rusage usage_before, usage_after;
        bool usage_started = getrusage(RUSAGE_SELF, &usage_before) == 0;
#endif
        bool ok = ptf_init(&s->f);
        s->rng = 0x5eed1234abcdull;
        for (s->candidate = 0; ok && s->candidate < PTM_CANDIDATES;
             s->candidate++)
            ok = ptm_candidate(s);
        s->fixture_wall_us = (uint64_t)(platform_time_monotonic_us() -
                                        wall_before);
        clock_t cpu_after = clock();
        if (cpu_before != (clock_t)-1 && cpu_after != (clock_t)-1 &&
            cpu_after >= cpu_before)
            s->fixture_process_cpu_us = (uint64_t)(
                (double)(cpu_after - cpu_before) * 1000000.0 /
                (double)CLOCKS_PER_SEC);
#if !defined(_WIN32)
        if (usage_started && getrusage(RUSAGE_SELF, &usage_after) == 0) {
            s->io_observed = true;
#if defined(__APPLE__)
            s->process_peak_rss_kib = (uint64_t)usage_after.ru_maxrss / 1024u;
#else
            s->process_peak_rss_kib = (uint64_t)usage_after.ru_maxrss;
#endif
            s->io_read_ops = (uint64_t)(usage_after.ru_inblock -
                                        usage_before.ru_inblock);
            s->io_write_ops = (uint64_t)(usage_after.ru_oublock -
                                         usage_before.ru_oublock);
        }
#endif
        ptm_print(s);
        struct ptm r = *s;
        ptf_free(&s->f);
        free(s);
        ASSERT(ok);
        ASSERT_EQ(r.obligations, (uint64_t)PTM_UNITS * PTM_CANDIDATES);
        ASSERT_EQ(r.false_hits, 0u);
        ASSERT(r.why[PTM_WHY_ARTIFACT] == 1u);   /* the tampered artifact */
        ASSERT(r.why[PTM_WHY_DOMAIN] > 0u);      /* attacks were seen */
        ASSERT(r.why[PTM_WHY_REUSED] > 0u);      /* provenance never counts */
        ASSERT(r.refused >= 1u);                  /* the contradiction */
        ASSERT(r.unchanged_reused * 100u > r.unchanged * 95u);
        ASSERT(r.f.sync_bytes < r.full_log_bytes);
    } TEST_END
    return failures;
}

/* Optional same-issuer checkpoint density probe. One covered ticket is
 * followed by signed, same-leaf descendants, so it measures checkpoint
 * bookkeeping without changing the ticket corpus or receiver policy. */
static int ptm_case_checkpoint_density(void)
{
    if (!getenv("Z23_PROOF_CP_SCAN_BENCH")) return 0;
    int failures = 0;
    TEST_CASE("proof_ticket: checkpoint density measurement") {
        static const size_t sizes[] = {128u, 512u, 2048u};
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
            struct ptf *f = calloc(1, sizeof(*f));
            ASSERT(f != NULL);
            ASSERT(ptf_init(f));
            ASSERT(ptf_emit(f, PTF_A, &f->base, ptf_pass(), NULL, NULL));
            int64_t wall_before = platform_time_monotonic_us();
            clock_t cpu_before = clock();
#if !defined(_WIN32)
            struct rusage usage_before, usage_after;
            bool usage_started = getrusage(RUSAGE_SELF, &usage_before) == 0;
#endif
            bool ok = true;
            for (size_t i = 0; ok && i < sizes[k]; i++) {
                struct vcs_proof_sync_report rep;
                ok = ptf_sync(f, PTF_A, 1790000001u + i, &rep) &&
                     rep.outcome == VCS_PROOF_SYNC_ADVANCED;
            }
            uint64_t wall_us = (uint64_t)(platform_time_monotonic_us() -
                                          wall_before);
            clock_t cpu_after = clock();
            uint64_t cpu_us = 0, rss_kib = 0, read_ops = 0, write_ops = 0;
            if (cpu_before != (clock_t)-1 && cpu_after != (clock_t)-1 &&
                cpu_after >= cpu_before)
                cpu_us = (uint64_t)((double)(cpu_after - cpu_before) *
                                    1000000.0 / (double)CLOCKS_PER_SEC);
#if !defined(_WIN32)
            if (usage_started && getrusage(RUSAGE_SELF, &usage_after) == 0) {
#if defined(__APPLE__)
                rss_kib = (uint64_t)usage_after.ru_maxrss / 1024u;
#else
                rss_kib = (uint64_t)usage_after.ru_maxrss;
#endif
                read_ops = (uint64_t)(usage_after.ru_inblock -
                                      usage_before.ru_inblock);
                write_ops = (uint64_t)(usage_after.ru_oublock -
                                       usage_before.ru_oublock);
            }
#endif
            printf("\nproof_checkpoint_density checkpoints=%zu tickets=1 "
                   "wall_us=%llu cpu_us=%llu process_peak_rss_kib=%llu "
                   "io_read_ops=%llu io_write_ops=%llu\n", sizes[k],
                   (unsigned long long)wall_us,
                   (unsigned long long)cpu_us,
                   (unsigned long long)rss_kib,
                   (unsigned long long)read_ops,
                   (unsigned long long)write_ops);
            ASSERT(ok);
            ASSERT_EQ(vcs_proof_receiver_issuer_checkpoints(f->rx,
                                                             f->pub[PTF_A]),
                      sizes[k]);
            ptf_free(f);
            free(f);
        }
    } TEST_END
    return failures;
}

/* Optional CAS reconstruction probe. The store grows in place; each timed
 * rebuild replays its entire current inventory and checks the old receiver
 * before publishing the new projection. Store population is outside time. */
static int ptm_case_rebuild_density(void)
{
    if (!getenv("Z23_PROOF_REBUILD_DENSITY_BENCH")) return 0;
    int failures = 0;
    TEST_CASE("proof_ticket: CAS checkpoint rebuild density measurement") {
        static const size_t sizes[] = {128u, 512u, 2048u};
        struct ptf *f = calloc(1, sizeof(*f));
        ASSERT(f != NULL);
        ASSERT(ptf_init(f));
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "proof_ticket", "rebuilddensity");
        struct vcs_package_store *store =
            vcs_package_store_open(dir, UINT64_C(128) * 1024 * 1024);
        ASSERT(store != NULL);
        uint8_t ticket[VCS_PROOF_TICKET_WIRE_BYTES], root[32];
        ASSERT(ptf_emit(f, PTF_A, &f->base, ptf_pass(), ticket, NULL));
        ASSERT(vcs_proof_ticket_store_put(store, ticket, sizeof(ticket), root));
        size_t produced = 0;
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
            uint8_t cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
            bool populated = true;
            while (populated && produced < sizes[k]) {
                populated = vcs_proof_issuer_log_checkpoint(
                                f->logs[PTF_A], 1790000001u + produced,
                                cp) &&
                            vcs_proof_ticket_store_put(store, cp, sizeof(cp),
                                                       root);
                produced++;
            }
            ASSERT(populated);
            int64_t wall_before = platform_time_monotonic_us();
            clock_t cpu_before = clock();
#if !defined(_WIN32)
            struct rusage usage_before, usage_after;
            bool usage_started = getrusage(RUSAGE_SELF, &usage_before) == 0;
#endif
            size_t tickets = 0, checkpoints = 0, skipped = 0;
            bool rebuilt = vcs_proof_receiver_rebuild_bounded(
                f->rx, store, sizes[k] + 1u, &tickets, &checkpoints,
                &skipped);
            uint64_t wall_us = (uint64_t)(platform_time_monotonic_us() -
                                          wall_before);
            clock_t cpu_after = clock();
            uint64_t cpu_us = 0, rss_kib = 0, read_ops = 0, write_ops = 0;
            if (cpu_before != (clock_t)-1 && cpu_after != (clock_t)-1 &&
                cpu_after >= cpu_before)
                cpu_us = (uint64_t)((double)(cpu_after - cpu_before) *
                                    1000000.0 / (double)CLOCKS_PER_SEC);
#if !defined(_WIN32)
            if (usage_started && getrusage(RUSAGE_SELF, &usage_after) == 0) {
#if defined(__APPLE__)
                rss_kib = (uint64_t)usage_after.ru_maxrss / 1024u;
#else
                rss_kib = (uint64_t)usage_after.ru_maxrss;
#endif
                read_ops = (uint64_t)(usage_after.ru_inblock -
                                      usage_before.ru_inblock);
                write_ops = (uint64_t)(usage_after.ru_oublock -
                                       usage_before.ru_oublock);
            }
#endif
            printf("\nproof_rebuild_density listed=%zu tickets=%zu "
                   "checkpoints=%zu skipped=%zu success=%u wall_us=%llu "
                   "cpu_us=%llu process_peak_rss_kib=%llu "
                   "io_read_ops=%llu io_write_ops=%llu\n",
                   sizes[k] + 1u, tickets, checkpoints, skipped,
                   rebuilt ? 1u : 0u, (unsigned long long)wall_us,
                   (unsigned long long)cpu_us,
                   (unsigned long long)rss_kib,
                   (unsigned long long)read_ops,
                   (unsigned long long)write_ops);
            ASSERT(rebuilt);
            ASSERT_EQ(tickets, (size_t)1);
            ASSERT_EQ(checkpoints, sizes[k]);
            ASSERT_EQ(vcs_proof_receiver_issuer_leaves(f->rx, f->pub[PTF_A]),
                      (uint64_t)1);
        }
        vcs_package_store_close(store);
        test_rm_rf(dir);
        ptf_free(f);
        free(f);
    } TEST_END
    return failures;
}

/* Put both sides of a signed contradiction after the first catalog page.
 * A truncated page must leave the old receiver intact; a complete replay
 * must retain both eligible observations and refuse reuse. */
static int ptm_case_late_page_conflict(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: late catalog page preserves PASS/FAIL conflict") {
        struct ptf *f = calloc(1, sizeof(*f));
        ASSERT(f != NULL);
        ASSERT(ptf_init(f));
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "proof_ticket", "lateconflict");
        struct vcs_package_store *store =
            vcs_package_store_open(dir, UINT64_C(128) * 1024 * 1024);
        ASSERT(store != NULL);
        uint8_t ticket[2][VCS_PROOF_TICKET_WIRE_BYTES];
        uint8_t checkpoint[2][VCS_PROOF_CHECKPOINT_WIRE_BYTES];
        uint8_t roots[4][32], root[32], first[32];
        struct ptf_spec pass = ptf_pass(), fail = ptf_fail();
        pass.action_class = VCS_PROOF_ACTION_CHECK;
        fail.action_class = VCS_PROOF_ACTION_CHECK;
        ASSERT(ptf_emit(f, PTF_A, &f->base, pass, ticket[0], NULL));
        ASSERT(ptf_emit(f, PTF_B, &f->base, fail, ticket[1], NULL));
        for (size_t i = 0; i < 2; i++) {
            ASSERT(vcs_proof_ticket_store_put(store, ticket[i],
                                                sizeof(ticket[i]), roots[i]));
            ASSERT(vcs_proof_issuer_log_checkpoint(
                f->logs[i == 0 ? PTF_A : PTF_B], 1790000001u,
                checkpoint[i]));
            ASSERT(vcs_proof_ticket_store_put(store, checkpoint[i],
                                                sizeof(checkpoint[i]),
                                                roots[i + 2]));
        }
        memcpy(first, roots[0], sizeof(first));
        for (size_t i = 1; i < 4; i++)
            if (memcmp(roots[i], first, sizeof(first)) < 0)
                memcpy(first, roots[i], sizeof(first));
        size_t before = 0;
        for (uint32_t n = 0; before < VCS_PACKAGE_STORE_PAGE_MAX + 1u &&
                             n < 4096u; n++) {
            char filler[32];
            int len = snprintf(filler, sizeof(filler), "filler-%u", n);
            ASSERT(len > 0 && (size_t)len < sizeof(filler));
            ASSERT(vcs_blob_root((const uint8_t *)filler, (size_t)len, root));
            if (memcmp(root, first, sizeof(first)) >= 0) continue;
            ASSERT(vcs_proof_ticket_store_put(store,
                    (const uint8_t *)filler, (size_t)len, root));
            before++;
        }
        ASSERT_EQ(before, (size_t)VCS_PACKAGE_STORE_PAGE_MAX + 1u);
        const uint8_t *delta[] = {ticket[0]};
        const size_t delta_lens[] = {sizeof(ticket[0])};
        struct vcs_proof_sync_report synced;
        ASSERT(vcs_proof_receiver_sync(f->rx, checkpoint[0],
            sizeof(checkpoint[0]), delta, delta_lens, 1u, &synced));
        ASSERT_EQ(synced.outcome, VCS_PROOF_SYNC_ADVANCED);
        ASSERT_EQ(vcs_proof_receiver_ticket_count(f->rx), 1u);
        ASSERT_EQ(vcs_proof_receiver_issuer_leaves(f->rx, f->pub[PTF_A]), 1u);
        size_t tickets = 0, checkpoints = 0, skipped = 0;
        ASSERT(!vcs_proof_receiver_rebuild_bounded(
            f->rx, store, VCS_PACKAGE_STORE_PAGE_MAX,
            &tickets, &checkpoints, &skipped));
        ASSERT_EQ(vcs_proof_receiver_ticket_count(f->rx), 1u);
        ASSERT_EQ(vcs_proof_receiver_issuer_leaves(f->rx, f->pub[PTF_A]), 1u);
        ASSERT_EQ(vcs_proof_receiver_issuer_leaves(f->rx, f->pub[PTF_B]), 0u);
        ASSERT(vcs_proof_receiver_rebuild_bounded(
            f->rx, store, before + 4u, &tickets, &checkpoints, &skipped));
        ASSERT_EQ(tickets, 2u);
        ASSERT_EQ(checkpoints, 2u);
        ASSERT_EQ(skipped, before);
        struct vcs_proof_ticket_class classes[PTM_CAP];
        struct vcs_proof_reuse_decision decision;
        ASSERT(ptf_decide(f, &f->base, VCS_PROOF_ACTION_CHECK, NULL,
                          classes, PTM_CAP, &decision));
        ASSERT_EQ(decision.outcome, VCS_PROOF_REUSE_REFUSE);
        ASSERT_STR_EQ(decision.reason, VCS_PROOF_OBSERVATION_CONFLICT);
        ASSERT_EQ(decision.eligible_pass, 1u);
        ASSERT_EQ(decision.eligible_fail, 1u);
        vcs_package_store_close(store);
        test_rm_rf(dir);
        ptf_free(f);
        free(f);
    } TEST_END
    return failures;
}

/* Optional receiver-only boundary probe. The issuer log and receiver are
 * in memory; this isolates index and signed-delta handling from the package
 * store's separate tracked-object enumeration bound. */
static int ptm_case_receiver_boundary(void)
{
    if (!getenv("Z23_PROOF_RECEIVER_BOUNDARY_BENCH")) return 0;
    int failures = 0;
    TEST_CASE("proof_ticket: receiver sync crosses 4096 tickets") {
        static const size_t sizes[] = {4095u, 4096u, 4097u};
        struct ptf *f = calloc(1, sizeof(*f));
        ASSERT(f != NULL);
        ASSERT(ptf_init(f));
        size_t emitted = 0;
        for (size_t k = 0; k < sizeof(sizes) / sizeof(sizes[0]); k++) {
            bool ready = true;
            while (ready && emitted < sizes[k]) {
                ready = ptf_emit(f, PTF_A, &f->base, ptf_pass(), NULL, NULL);
                emitted++;
            }
            ASSERT(ready);
            int64_t wall_before = platform_time_monotonic_us();
            clock_t cpu_before = clock();
#if !defined(_WIN32)
            struct rusage usage_before, usage_after;
            bool usage_started = getrusage(RUSAGE_SELF, &usage_before) == 0;
#endif
            struct vcs_proof_sync_report rep = {0};
            bool synced = ptf_sync(f, PTF_A, 1790000001u + k, &rep);
            uint64_t wall_us = (uint64_t)(platform_time_monotonic_us() -
                                          wall_before);
            clock_t cpu_after = clock();
            uint64_t cpu_us = 0, rss_kib = 0, read_ops = 0, write_ops = 0;
            if (cpu_before != (clock_t)-1 && cpu_after != (clock_t)-1 &&
                cpu_after >= cpu_before)
                cpu_us = (uint64_t)((double)(cpu_after - cpu_before) *
                                    1000000.0 / (double)CLOCKS_PER_SEC);
#if !defined(_WIN32)
            if (usage_started && getrusage(RUSAGE_SELF, &usage_after) == 0) {
#if defined(__APPLE__)
                rss_kib = (uint64_t)usage_after.ru_maxrss / 1024u;
#else
                rss_kib = (uint64_t)usage_after.ru_maxrss;
#endif
                read_ops = (uint64_t)(usage_after.ru_inblock -
                                      usage_before.ru_inblock);
                write_ops = (uint64_t)(usage_after.ru_oublock -
                                       usage_before.ru_oublock);
            }
#endif
            printf("\nproof_receiver_boundary tickets=%zu delta=%llu "
                   "bytes_synced=%llu wall_us=%llu cpu_us=%llu "
                   "process_peak_rss_kib=%llu io_read_ops=%llu "
                   "io_write_ops=%llu\n", sizes[k],
                   (unsigned long long)(rep.leaves_after - rep.leaves_before),
                   (unsigned long long)rep.bytes,
                   (unsigned long long)wall_us,
                   (unsigned long long)cpu_us,
                   (unsigned long long)rss_kib,
                   (unsigned long long)read_ops,
                   (unsigned long long)write_ops);
            ASSERT(synced);
            ASSERT_EQ(rep.outcome, VCS_PROOF_SYNC_ADVANCED);
            ASSERT_EQ(vcs_proof_receiver_ticket_count(f->rx), sizes[k]);
            ASSERT_EQ(vcs_proof_receiver_issuer_leaves(f->rx, f->pub[PTF_A]),
                      (uint64_t)sizes[k]);
        }
        ptf_free(f);
        free(f);
    } TEST_END
    return failures;
}

/* ── verified-signature memo ────────────────────────────────────────── */

struct ptm_sig_delta {
    uint64_t verified, refused, reused;
};

static struct ptm_sig_delta ptm_sig_since(
    const struct vcs_proof_signature_stats *from)
{
    struct vcs_proof_signature_stats now;
    vcs_proof_signature_stats(&now);
    return (struct ptm_sig_delta){now.verified - from->verified,
                                  now.refused - from->refused,
                                  now.reused - from->reused};
}

/* A remembered verdict answers only the exact bytes that verified; any
 * changed byte and every refusal runs the full check again. */
static int ptm_case_signature_memo(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: signature memo reuses only verified bytes") {
        uint8_t seed[32], pk[32], sk[32], other_pk[32], other_sk[32];
        uint8_t msg[96], sig[64], bad_msg[96], bad_sig[64];
        memset(seed, 0x5a, sizeof(seed));
        ed25519_keypair(pk, sk, seed);
        seed[0] ^= 1u;
        ed25519_keypair(other_pk, other_sk, seed);
        memset(msg, 0x33, sizeof(msg));
        ed25519_sign(sig, msg, sizeof(msg), sk, pk);
        memcpy(bad_msg, msg, sizeof(msg));
        bad_msg[sizeof(bad_msg) - 1u] ^= 1u;
        memcpy(bad_sig, sig, sizeof(sig));
        bad_sig[5] ^= 1u;

        vcs_proof_signature_forget();
        struct vcs_proof_signature_stats base;
        vcs_proof_signature_stats(&base);
        ASSERT(vcs_proof_signature_verify(sig, msg, sizeof(msg), pk));
        ASSERT(vcs_proof_signature_verify(sig, msg, sizeof(msg), pk));
        struct ptm_sig_delta d = ptm_sig_since(&base);
        ASSERT_EQ(d.verified, (uint64_t)1);
        ASSERT_EQ(d.reused, (uint64_t)1);
        ASSERT_EQ(d.refused, (uint64_t)0);

        for (int pass = 0; pass < 2; pass++) {
            ASSERT(!vcs_proof_signature_verify(sig, bad_msg, sizeof(bad_msg),
                                               pk));
            ASSERT(!vcs_proof_signature_verify(bad_sig, msg, sizeof(msg), pk));
            ASSERT(!vcs_proof_signature_verify(sig, msg, sizeof(msg),
                                               other_pk));
        }
        d = ptm_sig_since(&base);
        ASSERT_EQ(d.verified, (uint64_t)1);
        ASSERT_EQ(d.refused, (uint64_t)6);
        ASSERT_EQ(d.reused, (uint64_t)1);

        vcs_proof_signature_forget();
        ASSERT(vcs_proof_signature_verify(sig, msg, sizeof(msg), pk));
        d = ptm_sig_since(&base);
        ASSERT_EQ(d.verified, (uint64_t)2);
        ASSERT_EQ(d.reused, (uint64_t)1);
    } TEST_END
    return failures;
}

/* Optional cost probe for the one full check a restart still pays per
 * signed row: single Ed25519 verification against one batch call. */
static int ptm_case_signature_batch_cost(void)
{
    if (!getenv("Z23_PROOF_SIGNATURE_BATCH_BENCH")) return 0;
    int failures = 0;
    TEST_CASE("proof_ticket: single versus batch signature cost") {
        enum { N = 256, MSG = 160 };
        uint8_t (*msgs)[MSG] = calloc(N, MSG);
        uint8_t (*sigs)[64] = calloc(N, 64);
        const uint8_t **mp = calloc(N, sizeof(*mp));
        const uint8_t **sp = calloc(N, sizeof(*sp));
        const uint8_t **pp = calloc(N, sizeof(*pp));
        size_t *lens = calloc(N, sizeof(*lens));
        ASSERT(msgs && sigs && mp && sp && pp && lens);
        uint8_t seed[32], pk[32], sk[32];
        memset(seed, 0x71, sizeof(seed));
        ed25519_keypair(pk, sk, seed);
        for (size_t i = 0; i < N; i++) {
            memset(msgs[i], (int)(i & 0xffu), MSG);
            msgs[i][0] = (uint8_t)(i >> 8);
            ed25519_sign(sigs[i], msgs[i], MSG, sk, pk);
            mp[i] = msgs[i];
            sp[i] = sigs[i];
            pp[i] = pk;
            lens[i] = MSG;
        }
        int64_t t0 = platform_time_monotonic_us();
        bool single = true;
        for (size_t i = 0; i < N; i++)
            single = ed25519_verify(sigs[i], msgs[i], MSG, pk) && single;
        int64_t t1 = platform_time_monotonic_us();
        bool batch = ed25519_verify_batch(mp, lens, sp, pp, N);
        int64_t t2 = platform_time_monotonic_us();
        printf("\nproof_signature_cost n=%d single_us=%lld batch_us=%lld\n",
               N, (long long)(t1 - t0), (long long)(t2 - t1));
        ASSERT(single);
        ASSERT(batch);
        free(msgs);
        free(sigs);
        free(mp);
        free(sp);
        free(pp);
        free(lens);
    } TEST_END
    return failures;
}

/* Optional package-store scale probe: N unsigned blobs, so a rebuild pays
 * only catalog, manifest and CAS costs. Population skips fsync and is
 * outside the timings. Z23_PROOF_STORE_SCALE_BENCH=<N>. */
static int ptm_case_store_scale(void)
{
    const char *env = getenv("Z23_PROOF_STORE_SCALE_BENCH");
    if (!env) return 0;
    size_t rows = (size_t)strtoull(env, NULL, 10);
    int failures = 0;
    TEST_CASE("proof_ticket: package store rebuild scale measurement") {
        ASSERT(rows > 0);
        char dir[256];
        test_make_tmpdir(dir, sizeof(dir), "proof_ticket", "storescale");
        bool was_deferred = vcs_package_store_deferred_sync_enabled();
        vcs_package_store_set_deferred_sync(true);
        struct vcs_package_store *store =
            vcs_package_store_open(dir, UINT64_C(1024) * 1024 * 1024);
        ASSERT(store != NULL);
        int64_t t0 = platform_time_monotonic_us();
        bool put = true;
        for (size_t i = 0; put && i < rows; i++) {
            char blob[32];
            uint8_t root[32];
            int len = snprintf(blob, sizeof(blob), "scale-%zu", i);
            put = len > 0 &&
                  vcs_blob_put_to(store, (const uint8_t *)blob, (size_t)len,
                                  root) == VCS_BLOB_OK;
        }
        int64_t t1 = platform_time_monotonic_us();
        vcs_package_store_close(store);
        vcs_package_store_set_deferred_sync(was_deferred);
        ASSERT(put);
        int64_t t2 = platform_time_monotonic_us();
        store = vcs_package_store_open(dir, UINT64_C(1024) * 1024 * 1024);
        int64_t t3 = platform_time_monotonic_us();
        ASSERT(store != NULL);
        struct vcs_proof_receiver *rx = vcs_proof_receiver_new();
        ASSERT(rx != NULL);
        size_t tickets = 0, checkpoints = 0, skipped = 0;
        bool rebuilt = vcs_proof_receiver_rebuild_bounded(
            rx, store, rows, &tickets, &checkpoints, &skipped);
        int64_t t4 = platform_time_monotonic_us();
        struct vcs_package_store_cache_counts cache = {0};
        ASSERT(vcs_package_store_cache_counts(store, &cache));
        printf("\nproof_store_scale rows=%zu populate_us=%lld open_us=%lld "
               "rebuild_us=%lld skipped=%zu manifest_loads=%llu "
               "trim_passes=%llu\n",
               rows, (long long)(t1 - t0), (long long)(t3 - t2),
               (long long)(t4 - t3), skipped,
               (unsigned long long)cache.manifest_loads,
               (unsigned long long)cache.trim_passes);
        ASSERT(rebuilt);
        ASSERT_EQ(skipped, rows);
        vcs_proof_receiver_free(rx);
        vcs_package_store_close(store);
        test_rm_rf(dir);
    } TEST_END
    return failures;
}

/* ── work avoided across a restart ──────────────────────────────────── */

/* 160 obligations. The first run proves 150 of them (A and B), C then
 * contradicts one; everything is published to the package CAS and the
 * receiver is dropped: a process restart. A fresh process rebuilds from the
 * CAS, admits all 160, and launches the executor only for what the rebuilt
 * history does not cover. The executor itself counts every launch; it does
 * a unit's real proving work: a digest over its output bytes and two
 * independent signed tickets. */
#define PTW_UNITS 160u
#define PTW_PROVEN 150u
#define PTW_CONFLICT 7u
#define PTW_OUTPUT_BYTES (64u * 1024u)
/* Two signed tickets per run: the first runs, one rerun of every unit,
 * and C's single failure. */
#define PTW_WIRES (4u * PTW_UNITS + 1u)

struct ptw {
    struct ptf f;
    struct vcs_component_proof_key_v1 keys[PTW_UNITS];
    struct vcs_proof_obligation obs[PTW_UNITS];
    struct vcs_proof_admission_result res[PTW_UNITS];
    uint32_t runs[PTW_UNITS];
    uint8_t wires[PTW_WIRES][VCS_PROOF_TICKET_WIRE_BYTES];
    size_t wire_count, stored;
    uint8_t output[PTW_OUTPUT_BYTES];
    uint64_t executed, exec_us;
    uint64_t checkpointed[PTF_C + 1];
    char dir[256];
};

static bool ptw_execute(struct ptw *w, uint32_t u)
{
    int64_t t0 = platform_time_monotonic_us();
    w->runs[u]++;
    w->executed++;
    uint8_t digest[32];
    memset(w->output, (int)(u & 0xffu), sizeof(w->output));
    zcl_sha3_256(w->output, sizeof(w->output), digest);
    bool ok = w->wire_count + 2u <= PTW_WIRES &&
              ptf_emit(&w->f, PTF_A, &w->keys[u], ptf_pass(),
                       w->wires[w->wire_count], NULL) &&
              ptf_emit(&w->f, PTF_B, &w->keys[u], ptf_pass(),
                       w->wires[w->wire_count + 1u], NULL);
    w->wire_count += ok ? 2u : 0u;
    w->exec_us += (uint64_t)(platform_time_monotonic_us() - t0);
    return ok;
}

/* Publish every new ticket plus fresh checkpoints, then drop the process's
 * receiver: nothing in memory survives to the next phase. */
static bool ptw_publish_and_forget(struct ptw *w, uint64_t created,
                                   size_t *rows)
{
    struct vcs_package_store *store =
        vcs_package_store_open(w->dir, UINT64_C(64) * 1024 * 1024);
    if (!store) return false;
    bool ok = true;
    uint8_t root[32], cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES];
    for (; ok && w->stored < w->wire_count; w->stored++)
        ok = vcs_proof_ticket_store_put(store, w->wires[w->stored],
                                        VCS_PROOF_TICKET_WIRE_BYTES, root);
    /* Only a grown log gets a new checkpoint: one signed root per size. */
    for (int s = PTF_A; ok && s <= PTF_C; s++) {
        uint64_t count = vcs_proof_issuer_log_count(w->f.logs[s]);
        if (count == w->checkpointed[s]) continue;
        ok = vcs_proof_issuer_log_checkpoint(w->f.logs[s],
                                             created + (uint64_t)s, cp) &&
             vcs_proof_ticket_store_put(store, cp, sizeof(cp), root);
        w->checkpointed[s] = count;
    }
    struct vcs_package_store_summary page_rows[VCS_PACKAGE_STORE_PAGE_MAX];
    struct vcs_package_store_page page;
    uint8_t cursor[32];
    uint64_t generation = 0;
    *rows = 0;
    for (bool more = ok, resume = false; more; resume = true) {
        ok = vcs_package_store_page_summaries(
                 store, resume ? cursor : NULL, VCS_PACKAGE_STORE_PAGE_MAX,
                 resume ? generation : 0, page_rows, &page) ==
             VCS_PACKAGE_STORE_PAGE_OK;
        more = ok && page.has_more;
        generation = page.generation;
        memcpy(cursor, page.next_root, sizeof(cursor));
        *rows += ok ? page.count : 0u;
    }
    vcs_package_store_close(store);
    vcs_proof_receiver_free(w->f.rx);
    w->f.rx = vcs_proof_receiver_new();
    return ok && w->f.rx != NULL;
}

struct ptw_phase {
    size_t rows;
    bool rebuilt;       /* false: the rebuild refused, every unit is FRESH */
    uint64_t rebuild_us, executed, exec_us;
    uint64_t rebuild_checks, admit_checks; /* full Ed25519 verifications */
    uint64_t manifest_loads, trim_passes; /* store manifest cache work */
    struct vcs_proof_admission_report rep;
};

/* Full Ed25519 verifications so far, accepted or refused. */
static uint64_t ptw_signature_checks(void)
{
    struct vcs_proof_signature_stats s;
    vcs_proof_signature_stats(&s);
    return s.verified + s.refused;
}

/* A new process: reopen the store, rebuild, admit, and execute only FRESH.
 * It remembers no verified signature, so every check is counted. A refused
 * rebuild leaves the receiver empty, so admission still runs and the
 * executor pays for everything the history no longer proves. */
static bool ptw_restart(struct ptw *w, size_t rows, uint32_t units,
                        struct ptw_phase *p)
{
    memset(p, 0, sizeof(*p));
    p->rows = rows;
    struct vcs_package_store *store =
        vcs_package_store_open(w->dir, UINT64_C(64) * 1024 * 1024);
    if (!store) return false;
    size_t tickets = 0, cps = 0, skipped = 0;
    vcs_proof_signature_forget();
    uint64_t checks = ptw_signature_checks();
    struct vcs_package_store_cache_counts cache0 = {0}, cache1 = {0};
    bool counted = vcs_package_store_cache_counts(store, &cache0);
    int64_t t0 = platform_time_monotonic_us();
    p->rebuilt = vcs_proof_receiver_rebuild_bounded(w->f.rx, store, rows,
                                                    &tickets, &cps, &skipped);
    p->rebuild_us = (uint64_t)(platform_time_monotonic_us() - t0);
    p->rebuild_checks = ptw_signature_checks() - checks;
    counted = counted && vcs_package_store_cache_counts(store, &cache1);
    p->manifest_loads = cache1.manifest_loads - cache0.manifest_loads;
    p->trim_passes = cache1.trim_passes - cache0.trim_passes;
    vcs_package_store_close(store);
    struct vcs_proof_change change = {.component_id = "restart",
                                      .scope_known = true};
    struct vcs_proof_admission_context ctx = ptf_context(&w->f);
    checks = ptw_signature_checks();
    bool ok = vcs_proof_admission_run(&ctx, &change, w->obs, units, w->res,
                                      &p->rep);
    p->admit_checks = ptw_signature_checks() - checks;
    uint64_t executed = w->executed, exec_us = w->exec_us;
    memset(w->runs, 0, sizeof(w->runs));
    for (uint32_t u = 0; ok && u < units; u++)
        if (w->res[u].status == VCS_PROOF_ADMIT_FRESH)
            ok = ptw_execute(w, u);
    p->executed = w->executed - executed;
    p->exec_us = w->exec_us - exec_us;
    return ok && counted;
}

static void ptw_print(const char *phase, uint32_t units,
                      const struct ptw_phase *p)
{
    printf("\nproof_restart_work phase=%s units=%u catalog_rows=%zu "
           "rebuild_us=%llu executed=%llu reused=%u refused=%u fresh=%u "
           "without_history=%u avoided=%llu exec_us=%llu rebuild_checks=%llu "
           "admit_checks=%llu manifest_loads=%llu trim_passes=%llu "
           "rebuilt=%d\n",
           phase, units,
           p->rows, (unsigned long long)p->rebuild_us,
           (unsigned long long)p->executed, p->rep.proofs_reused,
           p->rep.proofs_refused, p->rep.proofs_fresh, units,
           (unsigned long long)(units - p->executed),
           (unsigned long long)p->exec_us,
           (unsigned long long)p->rebuild_checks,
           (unsigned long long)p->admit_checks,
           (unsigned long long)p->manifest_loads,
           (unsigned long long)p->trim_passes, p->rebuilt ? 1 : 0);
}

/* A second log under `seed` signs `ticket` twice (sequences 0 and 1) and
 * stores only its second checkpoint: an orphan whose parent was never
 * stored. Under C's own key the first signature is C's stored ticket. */
static bool ptw_store_orphan(struct ptw *w, const uint8_t seed[32],
                             const uint8_t *ticket, uint64_t created)
{
    struct vcs_proof_issuer_log *log = vcs_proof_issuer_log_new(seed);
    struct vcs_package_store *store =
        vcs_package_store_open(w->dir, UINT64_C(64) * 1024 * 1024);
    uint8_t wire[VCS_PROOF_TICKET_WIRE_BYTES];
    uint8_t cp[VCS_PROOF_CHECKPOINT_WIRE_BYTES], root[32];
    bool ok = log && store && ticket;
    for (int i = 0; ok && i < 2; i++) {
        struct vcs_proof_ticket_v1 t;
        ok = vcs_proof_ticket_decode(ticket, VCS_PROOF_TICKET_WIRE_BYTES, &t) &&
             vcs_proof_issuer_log_append(log, &t, wire) &&
             vcs_proof_issuer_log_checkpoint(log, created + (uint64_t)i, cp);
    }
    ok = ok && vcs_proof_ticket_store_put(store, cp, sizeof(cp), root);
    if (store) vcs_package_store_close(store);
    vcs_proof_issuer_log_free(log);
    return ok;
}

static int ptw_case_restart_work(void)
{
    int failures = 0;
    TEST_CASE("proof_ticket: restart rebuild launches only uncovered work") {
        struct ptw *w = calloc(1, sizeof(*w));
        ASSERT(w != NULL);
        ASSERT(ptf_init(&w->f));
        for (uint32_t u = 0; u < PTW_UNITS; u++) {
            char text[48];
            snprintf(text, sizeof(text), "restart/%u", u);
            w->keys[u] = w->f.base;
            ptf_root(VCS_CPK_UNIT_ID, text, w->keys[u].roots[VCS_CPK_UNIT_ID]);
            w->obs[u] = (struct vcs_proof_obligation){
                .name = "restart", .component_id = "restart",
                .action_class = VCS_PROOF_ACTION_CHECK,
                .preimage = &w->keys[u]};
        }
        test_make_tmpdir(w->dir, sizeof(w->dir), "proof_ticket", "restartwork");
        /* Cold: nothing known, every one of the first 150 runs. */
        struct ptw_phase cold;
        ASSERT(ptw_restart(w, 1, PTW_PROVEN, &cold));
        ASSERT(cold.rebuilt);
        ASSERT_EQ(cold.executed, (uint64_t)PTW_PROVEN);
        ASSERT(ptf_emit(&w->f, PTF_C, &w->keys[PTW_CONFLICT], ptf_fail(),
                        w->wires[w->wire_count++], NULL));
        size_t rows = 0;
        ASSERT(ptw_publish_and_forget(w, 1790000100u, &rows));
        ASSERT_EQ(rows, (size_t)(2u * PTW_PROVEN + 1u + 3u));
        ASSERT(rows > VCS_PACKAGE_STORE_PAGE_MAX);
        ptw_print("cold", PTW_PROVEN, &cold);

        /* Restart 1: 160 obligations over the rebuilt history. */
        struct ptw_phase warm;
        ASSERT(ptw_restart(w, rows, PTW_UNITS, &warm));
        ASSERT(warm.rebuilt);
        ptw_print("restart", PTW_UNITS, &warm);
        for (uint32_t u = 0; u < PTW_UNITS; u++) {
            enum vcs_proof_admission_status want =
                u == PTW_CONFLICT ? VCS_PROOF_ADMIT_REFUSED :
                u < PTW_PROVEN ? VCS_PROOF_ADMIT_REUSED : VCS_PROOF_ADMIT_FRESH;
            ASSERT_EQ(w->res[u].status, want);
            ASSERT_EQ(w->runs[u], want == VCS_PROOF_ADMIT_FRESH ? 1u : 0u);
        }
        ASSERT_EQ(warm.executed, (uint64_t)(PTW_UNITS - PTW_PROVEN));
        ASSERT_EQ(warm.rep.proofs_reused, PTW_PROVEN - 1u);
        ASSERT_EQ(warm.rep.proofs_refused, 1u);
        ASSERT_EQ(warm.rep.proofs_fresh, PTW_UNITS - PTW_PROVEN);
        ASSERT_STR_EQ(w->res[PTW_CONFLICT].reason,
                      VCS_PROOF_OBSERVATION_CONFLICT);
        /* Every catalog row is one signed object: a restart checks each
         * signature once, and admission reuses what the rebuild checked. */
        ASSERT(warm.rebuild_checks > 0);
        ASSERT(warm.rebuild_checks <= rows);
        ASSERT_EQ(warm.admit_checks, (uint64_t)0);
        /* Past the parsed-manifest bound, one catalog pass frees room for
         * many misses; one pass per miss makes a large scan quadratic. */
        ASSERT(warm.manifest_loads > 0);
        ASSERT(warm.trim_passes <= warm.manifest_loads / 64u + 1u);

        /* Restart 2: the new results survive too; nothing runs again. */
        ASSERT(ptw_publish_and_forget(w, 1790000200u, &rows));
        struct ptw_phase settled;
        ASSERT(ptw_restart(w, rows, PTW_UNITS, &settled));
        ASSERT(settled.rebuilt);
        ptw_print("second_restart", PTW_UNITS, &settled);
        ASSERT_EQ(settled.executed, (uint64_t)0);
        ASSERT_EQ(settled.rep.proofs_reused, PTW_UNITS - 1u);
        ASSERT_EQ(settled.rep.proofs_refused, 1u);
        ASSERT_EQ(settled.rep.proofs_fresh, 0u);
        ASSERT(settled.rebuild_checks > 0);
        ASSERT(settled.rebuild_checks <= rows);
        ASSERT_EQ(settled.admit_checks, (uint64_t)0);

        /* Restart 3: C's history is broken by one orphan checkpoint under
         * C's key, and a stranger stores another. Only C is isolated: A and
         * B still prove every unit, and C's failure on unit 7 still blocks
         * that reuse instead of being forgotten. */
        const uint8_t *c_ticket = vcs_proof_issuer_log_ticket(w->f.logs[PTF_C],
                                                              0);
        ASSERT(ptw_store_orphan(w, w->f.seed[PTF_C], c_ticket, 1790000300u));
        ASSERT(ptw_store_orphan(w, w->f.seed[PTF_STRANGER], c_ticket,
                                1790000310u));
        ASSERT(ptw_publish_and_forget(w, 1790000400u, &rows));
        struct ptw_phase broken;
        bool broken_ran = ptw_restart(w, rows, PTW_UNITS, &broken);
        ptw_print("broken_issuer", PTW_UNITS, &broken);
        ASSERT(broken_ran);
        ASSERT(broken.rebuilt);
        ASSERT(vcs_proof_receiver_issuer_history_incomplete(w->f.rx,
                                                            w->f.pub[PTF_C]));
        ASSERT(!vcs_proof_receiver_issuer_history_incomplete(w->f.rx,
                                                             w->f.pub[PTF_A]));
        ASSERT_EQ(broken.executed, (uint64_t)0);
        ASSERT_EQ(broken.rep.proofs_reused, PTW_UNITS - 1u);
        ASSERT_EQ(broken.rep.proofs_refused, 1u);
        ASSERT_EQ(broken.rep.proofs_fresh, 0u);
        ASSERT_EQ(w->res[PTW_CONFLICT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_STR_EQ(w->res[PTW_CONFLICT].reason,
                      VCS_PROOF_REUSE_WHY_UNVERIFIED_DISSENT);

        /* The same obligations on a receiver that forgot its history. */
        vcs_proof_receiver_free(w->f.rx);
        w->f.rx = vcs_proof_receiver_new();
        ASSERT(w->f.rx != NULL);
        struct vcs_proof_admission_report forgot;
        struct vcs_proof_change change = {.component_id = "restart",
                                          .scope_known = true};
        struct vcs_proof_admission_context ctx = ptf_context(&w->f);
        ASSERT(vcs_proof_admission_run(&ctx, &change, w->obs, PTW_UNITS,
                                       w->res, &forgot));
        ASSERT_EQ(forgot.proofs_fresh, PTW_UNITS);
        test_rm_rf(w->dir);
        ptf_free(&w->f);
        free(w);
    } TEST_END
    return failures;
}

/* ── per-change admission ───────────────────────────────────────────── */

enum { PTA_A0, PTA_A1, PTA_ATEST, PTA_B0, PTA_B1, PTA_BUNIT, PTA_BLINK,
       PTA_C0, PTA_CUNIT, PTA_CLINK, PTA_D0, PTA_DUNIT, PTA_N };

struct pta_row {
    const char *name;
    const char *component;
    enum vcs_proof_action_class cls;
    bool caller;        /* integration edge to libA */
    bool links_callee;  /* executes libA bytes */
};

static const struct pta_row pta_rows[PTA_N] = {
    {"libA/a0.o", "libA", VCS_PROOF_ACTION_BUILD, false, false},
    {"libA/a1.o", "libA", VCS_PROOF_ACTION_BUILD, false, false},
    {"libA/test", "libA", VCS_PROOF_ACTION_CHECK, false, true},
    {"libB/b0.o", "libB", VCS_PROOF_ACTION_BUILD, true, false},
    {"libB/b1.o", "libB", VCS_PROOF_ACTION_BUILD, true, false},
    {"libB/unit", "libB", VCS_PROOF_ACTION_CHECK, true, false},
    {"libB/linked", "libB", VCS_PROOF_ACTION_CHECK, true, true},
    {"libC/c0.o", "libC", VCS_PROOF_ACTION_BUILD, true, false},
    {"libC/unit", "libC", VCS_PROOF_ACTION_CHECK, true, false},
    {"libC/linked", "libC", VCS_PROOF_ACTION_CHECK, true, true},
    {"libD/d0.o", "libD", VCS_PROOF_ACTION_BUILD, false, false},
    {"libD/unit", "libD", VCS_PROOF_ACTION_CHECK, false, false},
};

struct pta {
    struct ptf f;
    uint32_t a0_version;       /* private implementation of libA */
    uint32_t header_version;   /* libA public header */
    struct vcs_component_proof_key_v1 keys[PTA_N];
    struct vcs_proof_obligation obs[PTA_N];
    struct vcs_proof_admission_result res[PTA_N];
    struct vcs_proof_admission_report rep;
    struct vcs_proof_change change;
};

static bool pta_contract(uint32_t header_version, uint8_t out[32])
{
    char tok[32];
    snprintf(tok, sizeof(tok), "a_api_v%u", header_version);
    const char *tokens[3] = {"int", tok, "(int);"};
    const char *syms[1] = {"a_api:i->i"};
    struct vcs_component_contract c = {"libA", tokens, 3, syms, 1, NULL, 0};
    return vcs_component_contract_root(&c, out);
}

static bool pta_key(struct pta *p, int i)
{
    const struct pta_row *row = &pta_rows[i];
    struct vcs_component_proof_key_v1 *k = &p->keys[i];
    char text[96];
    *k = p->f.base;
    ptf_root(VCS_CPK_UNIT_ID, row->name, k->roots[VCS_CPK_UNIT_ID]);
    uint32_t v = i == PTA_A0 ? p->a0_version : 0u;
    snprintf(text, sizeof(text), "%s@%u", row->name, v);
    ptf_root(VCS_CPK_SOURCE_CLOSURE, text, k->roots[VCS_CPK_SOURCE_CLOSURE]);
    if (row->links_callee) {
        snprintf(text, sizeof(text), "libA-impl@%u.%u", p->a0_version,
                 p->header_version);
        ptf_root(VCS_CPK_DEPENDENCY_CLOSURE, text,
                 k->roots[VCS_CPK_DEPENDENCY_CLOSURE]);
    }
    if (strcmp(row->component, "libA") == 0 && row->cls == VCS_PROOF_ACTION_BUILD) {
        snprintf(text, sizeof(text), "a.h@%u", p->header_version);
        ptf_root(VCS_CPK_DEPENDENCY_CLOSURE, text,
                 k->roots[VCS_CPK_DEPENDENCY_CLOSURE]);
    }
    if (!row->caller) return true;
    struct vcs_component_edge edge = {"libA", {0}};
    return pta_contract(p->header_version, edge.contract_root) &&
           vcs_component_integration_edges_root(
               &edge, 1, k->roots[VCS_CPK_INTEGRATION_EDGES]);
}

static bool pta_build(struct pta *p, bool scope_known, uint32_t before_header)
{
    for (int i = 0; i < PTA_N; i++) {
        if (!pta_key(p, i)) return false;
        p->obs[i] = (struct vcs_proof_obligation){
            pta_rows[i].name, pta_rows[i].component, pta_rows[i].cls,
            &p->keys[i], pta_rows[i].caller,
            strcmp(pta_rows[i].component, "libD") != 0};
    }
    p->change.component_id = "libA";
    p->change.scope_known = scope_known;
    return pta_contract(before_header, p->change.contract_root_before) &&
           pta_contract(p->header_version, p->change.contract_root_after);
}

/* Run fresh obligations on issuers A and B and sync both logs. */
static bool pta_settle(struct pta *p)
{
    for (int i = 0; i < PTA_N; i++) {
        if (p->res[i].status != VCS_PROOF_ADMIT_FRESH) continue;
        struct ptf_spec spec = ptf_pass();
        spec.action_class = pta_rows[i].cls;
        if (!ptf_emit(&p->f, PTF_A, &p->keys[i], spec, NULL, NULL) ||
            !ptf_emit(&p->f, PTF_B, &p->keys[i], spec, NULL, NULL))
            return false;
    }
    struct vcs_proof_sync_report rep;
    return ptf_sync(&p->f, PTF_A, 0, &rep) && ptf_sync(&p->f, PTF_B, 0, &rep);
}

static bool pta_admit(struct pta *p, const char *label)
{
    struct vcs_proof_admission_context ctx = ptf_context(&p->f);
    char line[512];
    if (!vcs_proof_admission_run(&ctx, &p->change, p->obs, PTA_N, p->res,
                                 &p->rep) ||
        !vcs_proof_admission_report_line(&p->change, &p->rep, line,
                                         sizeof(line)))
        return false;
    printf("\nproof_admission scenario=%s %s\n  caller proofs still valid:",
           label, line);
    for (int i = 0; i < PTA_N; i++)
        if (pta_rows[i].caller && p->res[i].status == VCS_PROOF_ADMIT_REUSED)
            printf(" %s", pta_rows[i].name);
    printf("\n");
    return true;
}

static bool pta_fresh(const struct pta *p, int i)
{
    return p->res[i].status == VCS_PROOF_ADMIT_FRESH;
}

static int pta_case_private_edit(struct pta *p)
{
    int failures = 0;
    TEST_CASE("proof_admission: private edit keeps caller proofs valid") {
        p->a0_version++;
        ASSERT(pta_build(p, true, p->header_version));
        ASSERT(pta_admit(p, "private-edit"));
        ASSERT(pta_fresh(p, PTA_A0) && !pta_fresh(p, PTA_A1));
        ASSERT(pta_fresh(p, PTA_ATEST));
        ASSERT(!pta_fresh(p, PTA_B0) && !pta_fresh(p, PTA_B1));
        ASSERT(!pta_fresh(p, PTA_BUNIT) && !pta_fresh(p, PTA_CUNIT));
        ASSERT(pta_fresh(p, PTA_BLINK) && pta_fresh(p, PTA_CLINK));
        ASSERT(!pta_fresh(p, PTA_D0) && !pta_fresh(p, PTA_DUNIT));
        ASSERT_EQ(p->rep.proofs_fresh, 4u);
        ASSERT_STR_EQ(p->rep.fallback_reason, VCS_PROOF_FALLBACK_NONE);
        ASSERT(pta_settle(p));
    } TEST_END
    return failures;
}

static int pta_case_header_edit(struct pta *p)
{
    int failures = 0;
    TEST_CASE("proof_admission: header/ABI edit invalidates exactly dependents") {
        uint32_t before = p->header_version++;
        ASSERT(pta_build(p, true, before));
        ASSERT(pta_admit(p, "header-edit"));
        for (int i = 0; i < PTA_N; i++) {
            bool dependent = strcmp(pta_rows[i].component, "libD") != 0;
            ASSERT_EQ(pta_fresh(p, i), dependent);
        }
        ASSERT_EQ(p->rep.integration_edges_rerun, 7u);
        ASSERT_STR_EQ(p->rep.fallback_reason, VCS_PROOF_FALLBACK_DEPENDENCY);
        ASSERT(pta_settle(p));
    } TEST_END
    return failures;
}

static int pta_case_unknown_scope(struct pta *p)
{
    int failures = 0;
    TEST_CASE("proof_admission: unknown scope runs the whole reach fresh") {
        ASSERT(pta_build(p, false, p->header_version));
        ASSERT(pta_admit(p, "unknown-scope"));
        for (int i = 0; i < PTA_N; i++)
            ASSERT_EQ(pta_fresh(p, i), p->obs[i].in_reach);
        ASSERT_STR_EQ(p->rep.fallback_reason,
                      VCS_PROOF_FALLBACK_UNKNOWN_SCOPE);
    } TEST_END
    return failures;
}

static int pta_case_conflict(struct pta *p)
{
    int failures = 0;
    TEST_CASE("proof_admission: a contradiction falls back to conflict") {
        ASSERT(pta_build(p, true, p->header_version));
        struct ptf_spec fail = ptf_fail();
        struct vcs_proof_sync_report rep;
        ASSERT(ptf_emit(&p->f, PTF_C, &p->keys[PTA_BUNIT], fail, NULL, NULL));
        ASSERT(ptf_sync(&p->f, PTF_C, 0, &rep));
        ASSERT(pta_admit(p, "conflict"));
        ASSERT_EQ(p->res[PTA_BUNIT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_STR_EQ(p->res[PTA_BUNIT].reason, VCS_PROOF_OBSERVATION_CONFLICT);
        ASSERT_STR_EQ(p->rep.fallback_reason, VCS_PROOF_FALLBACK_CONFLICT);
        ASSERT_EQ(p->rep.proofs_refused, 1u);
        ASSERT_EQ(p->rep.proof_invalidated, 1u);
        p->change.scope_known = false;
        ASSERT(pta_admit(p, "conflict-unknown-scope"));
        ASSERT_EQ(p->res[PTA_BUNIT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_STR_EQ(p->res[PTA_BUNIT].reason, VCS_PROOF_OBSERVATION_CONFLICT);
        ASSERT_STR_EQ(p->rep.fallback_reason, VCS_PROOF_FALLBACK_CONFLICT);
        ASSERT_EQ(p->rep.proofs_refused, 1u);
        p->change.scope_known = true;
    } TEST_END
    return failures;
}

static int pta_case_eligible_failure(struct pta *p)
{
    int failures = 0;
    TEST_CASE("proof_admission: eligible FAIL remains blocking under unknown scope") {
        ASSERT(pta_build(p, true, p->header_version));
        ptf_root(VCS_CPK_SOURCE_CLOSURE, "failed-only-source",
                 p->keys[PTA_BUNIT].roots[VCS_CPK_SOURCE_CLOSURE]);
        struct vcs_proof_sync_report rep;
        ASSERT(ptf_emit(&p->f, PTF_C, &p->keys[PTA_BUNIT],
                        ptf_fail(), NULL, NULL));
        ASSERT(ptf_sync(&p->f, PTF_C, 0, &rep));
        ASSERT(pta_admit(p, "eligible-failure"));
        ASSERT_EQ(p->res[PTA_BUNIT].decision.outcome,
                  VCS_PROOF_REUSE_HIT_FAIL);
        ASSERT_EQ(p->res[PTA_BUNIT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_STR_EQ(p->res[PTA_BUNIT].reason, "eligible_failure");
        ASSERT_EQ(p->rep.proofs_refused, 1u);
        ASSERT_STR_EQ(p->rep.fallback_reason, VCS_PROOF_FALLBACK_FAILED);
        p->change.scope_known = false;
        ASSERT(pta_admit(p, "eligible-failure-unknown-scope"));
        ASSERT_EQ(p->res[PTA_BUNIT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_EQ(p->res[PTA_BUNIT].decision.outcome,
                  VCS_PROOF_REUSE_HIT_FAIL);
        ASSERT_EQ(p->rep.proofs_refused, 1u);
        ASSERT_STR_EQ(p->rep.fallback_reason, VCS_PROOF_FALLBACK_FAILED);
        p->change.scope_known = true;
    } TEST_END
    return failures;
}

static int pta_case_refused_policy(struct pta *p)
{
    int failures = 0;
    TEST_CASE("proof_admission: refused reuse never reports no fallback") {
        ASSERT(pta_build(p, true, p->header_version));
        struct vcs_proof_admission_context ctx = ptf_context(&p->f);
        ctx.policy = NULL;
        struct vcs_proof_admission_result result;
        struct vcs_proof_admission_report report;
        ASSERT(vcs_proof_admission_run(&ctx, &p->change,
                                      &p->obs[PTA_BUNIT], 1u,
                                      &result, &report));
        ASSERT_EQ(result.decision.outcome, VCS_PROOF_REUSE_REFUSE);
        ASSERT_EQ(result.status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_STR_EQ(result.reason, VCS_PROOF_REUSE_WHY_ARGUMENTS);
        ASSERT_STR_EQ(report.fallback_reason, VCS_PROOF_FALLBACK_POLICY);
        ASSERT_EQ(report.proofs_refused, 1u);
    } TEST_END
    return failures;
}

static int pta_cases(void)
{
    int failures = 0;
    struct pta *p = calloc(1, sizeof(*p));
    if (!p || !ptf_init(&p->f)) {
        printf("proof_admission: fixture... FAIL (allocation)\n");
        free(p);
        return 1;
    }
    /* Baseline: every obligation proven by A and B. */
    bool ok = pta_build(p, true, 0);
    for (int i = 0; ok && i < PTA_N; i++)
        p->res[i].status = VCS_PROOF_ADMIT_FRESH;
    ok = ok && pta_settle(p);
    failures += ok ? 0 : 1;
    if (ok) {
        failures += pta_case_private_edit(p);
        failures += pta_case_header_edit(p);
        failures += pta_case_unknown_scope(p);
        failures += pta_case_conflict(p);
        failures += pta_case_eligible_failure(p);
        failures += pta_case_refused_policy(p);
    }
    ptf_free(&p->f);
    free(p);
    return failures;
}

/* ── multi-component batch admission ────────────────────────────────── */

struct ptb {
    struct ptf f;
    uint32_t a0_ver, b1_ver, c0_ver;
    uint32_t hdr_ver[3]; /* 0: libA, 1: libB, 2: libC */
    struct vcs_component_proof_key_v1 keys[PTA_N];
    struct vcs_proof_obligation obs[PTA_N];
    struct vcs_proof_admission_result res[PTA_N];
    struct vcs_proof_change changes[3];
    struct vcs_proof_batch_report rep;
};

static bool ptb_contract(const char *comp, uint32_t ver, uint8_t out[32])
{
    char tok[32], sym[32];
    snprintf(tok, sizeof(tok), "%s_api_v%u", comp, ver);
    snprintf(sym, sizeof(sym), "%s_api:i->i", comp);
    const char *tokens[3] = {"int", tok, "(int);"};
    const char *syms[1] = {sym};
    struct vcs_component_contract c = {comp, tokens, 3, syms, 1, NULL, 0};
    return vcs_component_contract_root(&c, out);
}

static bool ptb_key(struct ptb *b, int i)
{
    const struct pta_row *row = &pta_rows[i];
    struct vcs_component_proof_key_v1 *k = &b->keys[i];
    char text[96];
    *k = b->f.base;
    ptf_root(VCS_CPK_UNIT_ID, row->name, k->roots[VCS_CPK_UNIT_ID]);
    uint32_t v = i == PTA_A0 ? b->a0_ver :
                 i == PTA_B1 ? b->b1_ver :
                 i == PTA_C0 ? b->c0_ver : 0u;
    snprintf(text, sizeof(text), "%s@%u", row->name, v);
    ptf_root(VCS_CPK_SOURCE_CLOSURE, text, k->roots[VCS_CPK_SOURCE_CLOSURE]);
    if (row->links_callee) {
        snprintf(text, sizeof(text), "libA-impl@%u.%u", b->a0_ver,
                 b->hdr_ver[0]);
        ptf_root(VCS_CPK_DEPENDENCY_CLOSURE, text,
                 k->roots[VCS_CPK_DEPENDENCY_CLOSURE]);
    }
    if (strcmp(row->component, "libA") == 0 &&
        row->cls == VCS_PROOF_ACTION_BUILD) {
        snprintf(text, sizeof(text), "a.h@%u", b->hdr_ver[0]);
        ptf_root(VCS_CPK_DEPENDENCY_CLOSURE, text,
                 k->roots[VCS_CPK_DEPENDENCY_CLOSURE]);
    }
    if (!row->caller) return true;
    struct vcs_component_edge edge = {"libA", {0}};
    return ptb_contract("libA", b->hdr_ver[0], edge.contract_root) &&
           vcs_component_integration_edges_root(
               &edge, 1, k->roots[VCS_CPK_INTEGRATION_EDGES]);
}

static bool ptb_build(struct ptb *b, const uint32_t before_hdr[3],
                      const bool scope_known[3])
{
    static const char *const comps[3] = {"libA", "libB", "libC"};
    for (int i = 0; i < PTA_N; i++) {
        if (!ptb_key(b, i)) return false;
        b->obs[i] = (struct vcs_proof_obligation){
            pta_rows[i].name, pta_rows[i].component, pta_rows[i].cls,
            &b->keys[i], pta_rows[i].caller,
            strcmp(pta_rows[i].component, "libD") != 0};
    }
    for (int c = 0; c < 3; c++) {
        b->changes[c].component_id = comps[c];
        b->changes[c].scope_known = scope_known[c];
        if (!ptb_contract(comps[c], before_hdr[c],
                          b->changes[c].contract_root_before) ||
            !ptb_contract(comps[c], b->hdr_ver[c],
                          b->changes[c].contract_root_after))
            return false;
    }
    return true;
}

static bool ptb_settle(struct ptb *b)
{
    for (int i = 0; i < PTA_N; i++) {
        if (b->res[i].status != VCS_PROOF_ADMIT_FRESH) continue;
        struct ptf_spec spec = ptf_pass();
        spec.action_class = pta_rows[i].cls;
        if (!ptf_emit(&b->f, PTF_A, &b->keys[i], spec, NULL, NULL) ||
            !ptf_emit(&b->f, PTF_B, &b->keys[i], spec, NULL, NULL))
            return false;
    }
    struct vcs_proof_sync_report rep;
    return ptf_sync(&b->f, PTF_A, 0, &rep) && ptf_sync(&b->f, PTF_B, 0, &rep);
}

static bool ptb_is_nonzero(const uint8_t root[32])
{
    uint8_t acc = 0;
    for (size_t i = 0; i < 32u; i++) acc |= root[i];
    return acc != 0u;
}

static int ptb_case_private_batch(struct ptb *b, uint8_t plan_out[32])
{
    int failures = 0;
    TEST_CASE("proof_admission_batch: 3-component private edits & permutation invariance") {
        b->a0_ver++;
        b->b1_ver++;
        b->c0_ver++;
        const uint32_t before[3] = {b->hdr_ver[0], b->hdr_ver[1], b->hdr_ver[2]};
        const bool known[3] = {true, true, true};
        ASSERT(ptb_build(b, before, known));
        struct vcs_proof_admission_context ctx = ptf_context(&b->f);
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &b->rep));
        ASSERT_EQ(b->rep.component_count, 3u);
        ASSERT_EQ(b->rep.contract_changes, 0u);
        ASSERT_EQ(b->rep.unknown_scope_count, 0u);
        ASSERT_EQ(b->rep.build_total, 6u);
        ASSERT_EQ(b->rep.build_invalidated, 3u);
        ASSERT_EQ(b->rep.proof_total, 6u);
        ASSERT_EQ(b->rep.proof_invalidated, 3u);
        ASSERT_EQ(b->rep.proofs_reused, 6u);
        ASSERT_EQ(b->rep.proofs_fresh, 6u);
        ASSERT_EQ(b->rep.proofs_refused, 0u);
        ASSERT_EQ(b->rep.integration_edges_rerun, 4u);
        ASSERT_STR_EQ(b->rep.fallback_reason, VCS_PROOF_FALLBACK_NONE);
        ASSERT(ptb_is_nonzero(b->rep.plan_root));
        /* Unchanged / private caller obligations reuse; edited units run fresh. */
        ASSERT_EQ(b->res[PTA_A0].status, VCS_PROOF_ADMIT_FRESH);
        ASSERT_EQ(b->res[PTA_A1].status, VCS_PROOF_ADMIT_REUSED);
        ASSERT_EQ(b->res[PTA_ATEST].status, VCS_PROOF_ADMIT_FRESH);
        ASSERT_EQ(b->res[PTA_B0].status, VCS_PROOF_ADMIT_REUSED);
        ASSERT_EQ(b->res[PTA_B1].status, VCS_PROOF_ADMIT_FRESH);
        ASSERT_EQ(b->res[PTA_BUNIT].status, VCS_PROOF_ADMIT_REUSED);
        ASSERT_EQ(b->res[PTA_BLINK].status, VCS_PROOF_ADMIT_FRESH);
        ASSERT_EQ(b->res[PTA_C0].status, VCS_PROOF_ADMIT_FRESH);
        ASSERT_EQ(b->res[PTA_CUNIT].status, VCS_PROOF_ADMIT_REUSED);
        ASSERT_EQ(b->res[PTA_CLINK].status, VCS_PROOF_ADMIT_FRESH);
        ASSERT_EQ(b->res[PTA_D0].status, VCS_PROOF_ADMIT_REUSED);
        ASSERT_EQ(b->res[PTA_DUNIT].status, VCS_PROOF_ADMIT_REUSED);

        /* Permuting changes[] must yield the exact same plan_root and counts. */
        struct vcs_proof_change perm1[3] = {
            b->changes[2], b->changes[0], b->changes[1]};
        struct vcs_proof_change perm2[3] = {
            b->changes[1], b->changes[2], b->changes[0]};
        struct vcs_proof_admission_result res_p[PTA_N];
        struct vcs_proof_batch_report rep_p1, rep_p2;
        ASSERT(vcs_proof_admission_run_batch(&ctx, perm1, 3u, b->obs, PTA_N,
                                             res_p, &rep_p1));
        ASSERT(vcs_proof_admission_run_batch(&ctx, perm2, 3u, b->obs, PTA_N,
                                             res_p, &rep_p2));
        ASSERT(memcmp(b->rep.plan_root, rep_p1.plan_root, 32u) == 0);
        ASSERT(memcmp(b->rep.plan_root, rep_p2.plan_root, 32u) == 0);
        ASSERT_EQ(rep_p1.proofs_reused, b->rep.proofs_reused);
        ASSERT_EQ(rep_p2.proofs_fresh, b->rep.proofs_fresh);
        memcpy(plan_out, b->rep.plan_root, 32u);
        ASSERT(ptb_settle(b));
    } TEST_END
    return failures;
}

static int ptb_case_single_contract_change(struct ptb *b,
                                           const uint8_t prev_plan[32])
{
    int failures = 0;
    TEST_CASE("proof_admission_batch: one contract change reruns edges, unaffected reuse") {
        const uint32_t before[3] = {b->hdr_ver[0], b->hdr_ver[1], b->hdr_ver[2]};
        b->hdr_ver[0]++; /* only libA changes its contract root */
        const bool known[3] = {true, true, true};
        ASSERT(ptb_build(b, before, known));
        struct vcs_proof_admission_context ctx = ptf_context(&b->f);
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &b->rep));
        ASSERT_EQ(b->rep.component_count, 3u);
        ASSERT_EQ(b->rep.contract_changes, 1u);
        ASSERT_EQ(b->rep.unknown_scope_count, 0u);
        ASSERT_EQ(b->rep.proofs_reused, 2u);
        ASSERT_EQ(b->rep.proofs_fresh, 10u);
        ASSERT_EQ(b->rep.proofs_refused, 0u);
        ASSERT_EQ(b->rep.integration_edges_rerun, 7u);
        ASSERT_STR_EQ(b->rep.fallback_reason, VCS_PROOF_FALLBACK_DEPENDENCY);
        ASSERT_EQ(b->res[PTA_D0].status, VCS_PROOF_ADMIT_REUSED);
        ASSERT_EQ(b->res[PTA_DUNIT].status, VCS_PROOF_ADMIT_REUSED);
        ASSERT(memcmp(b->rep.plan_root, prev_plan, 32u) != 0);
        ASSERT(ptb_settle(b));
    } TEST_END
    return failures;
}

static int ptb_case_unknown_scope(struct ptb *b)
{
    int failures = 0;
    TEST_CASE("proof_admission_batch: unknown scope forces fresh & preserves FAIL") {
        const uint32_t before[3] = {b->hdr_ver[0], b->hdr_ver[1], b->hdr_ver[2]};
        const bool known[3] = {true, false, true}; /* libB unknown scope */
        ASSERT(ptb_build(b, before, known));
        /* Even if an obligation owned by libB has in_reach=false, it runs fresh. */
        b->obs[PTA_B0].in_reach = false;
        struct vcs_proof_admission_context ctx = ptf_context(&b->f);
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &b->rep));
        ASSERT_EQ(b->rep.unknown_scope_count, 1u);
        ASSERT_EQ(b->rep.proofs_reused, 2u); /* libD (not in reach, not libB) */
        ASSERT_EQ(b->rep.proofs_fresh, 10u);
        ASSERT_EQ(b->rep.proofs_refused, 0u);
        ASSERT_STR_EQ(b->rep.fallback_reason, VCS_PROOF_FALLBACK_UNKNOWN_SCOPE);
        for (int i = 0; i < PTA_N; i++) {
            bool unrelated = strcmp(pta_rows[i].component, "libD") == 0;
            ASSERT_EQ(b->res[i].status, unrelated ? VCS_PROOF_ADMIT_REUSED :
                                                    VCS_PROOF_ADMIT_FRESH);
            if (!unrelated)
                ASSERT_STR_EQ(b->res[i].reason,
                              VCS_PROOF_ADMIT_WHY_UNKNOWN_SCOPE);
        }

        /* An eligible FAIL must remain REFUSED and escalate fallback to failed. */
        ptf_root(VCS_CPK_SOURCE_CLOSURE, "batch-failed-only-source",
                 b->keys[PTA_BUNIT].roots[VCS_CPK_SOURCE_CLOSURE]);
        struct vcs_proof_sync_report srep;
        ASSERT(ptf_emit(&b->f, PTF_C, &b->keys[PTA_BUNIT], ptf_fail(),
                        NULL, NULL));
        ASSERT(ptf_sync(&b->f, PTF_C, 0, &srep));
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &b->rep));
        ASSERT_EQ(b->rep.unknown_scope_count, 1u);
        ASSERT_EQ(b->rep.proofs_refused, 1u);
        ASSERT_EQ(b->rep.proofs_fresh, 9u);
        ASSERT_EQ(b->rep.proofs_reused, 2u);
        ASSERT_EQ(b->res[PTA_BUNIT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_EQ(b->res[PTA_BUNIT].decision.outcome, VCS_PROOF_REUSE_HIT_FAIL);
        ASSERT_STR_EQ(b->res[PTA_BUNIT].reason,
                      VCS_PROOF_ADMIT_WHY_ELIGIBLE_FAIL);
        ASSERT_STR_EQ(b->rep.fallback_reason, VCS_PROOF_FALLBACK_FAILED);
    } TEST_END
    return failures;
}

static int ptb_case_precedence(struct ptb *b)
{
    int failures = 0;
    TEST_CASE("proof_admission_batch: fallback precedence ladder") {
        const uint32_t same[3] = {b->hdr_ver[0], b->hdr_ver[1], b->hdr_ver[2]};
        const uint32_t dep[3] = {b->hdr_ver[0] + 10u, b->hdr_ver[1],
                                 b->hdr_ver[2]};
        const bool all_known[3] = {true, true, true};
        const bool one_unknown[3] = {true, false, true};
        struct vcs_proof_admission_context ctx = ptf_context(&b->f);
        struct vcs_proof_batch_report rep;

        /* 1. none */
        ASSERT(ptb_build(b, same, all_known));
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_NONE);

        /* 2. dependency-change > none */
        ASSERT(ptb_build(b, dep, all_known));
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &rep));
        ASSERT_EQ(rep.contract_changes, 1u);
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_DEPENDENCY);

        /* 3. unknown-scope > dependency-change */
        ASSERT(ptb_build(b, dep, one_unknown));
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &rep));
        ASSERT_EQ(rep.contract_changes, 1u);
        ASSERT_EQ(rep.unknown_scope_count, 1u);
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_UNKNOWN_SCOPE);

        /* 4. policy > unknown-scope (invalid preimage triggers REFUSE/policy) */
        struct vcs_component_proof_key_v1 bad_key = b->keys[PTA_DUNIT];
        memset(bad_key.roots[VCS_CPK_UNIT_ID], 0, 32u);
        b->obs[PTA_DUNIT].preimage = &bad_key;
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &rep));
        ASSERT_EQ(b->res[PTA_DUNIT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);
        uint8_t policy_plan[32];
        memcpy(policy_plan, rep.plan_root, 32u);

        /* 5. failed > policy */
        struct vcs_component_proof_key_v1 fail_key = b->keys[PTA_BUNIT];
        ptf_root(VCS_CPK_SOURCE_CLOSURE, "batch-prec-fail",
                 fail_key.roots[VCS_CPK_SOURCE_CLOSURE]);
        struct vcs_proof_sync_report srep;
        ASSERT(ptf_emit(&b->f, PTF_C, &fail_key, ptf_fail(), NULL, NULL));
        ASSERT(ptf_sync(&b->f, PTF_C, 0, &srep));
        b->obs[PTA_BUNIT].preimage = &fail_key;
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &rep));
        ASSERT_EQ(rep.proofs_refused, 2u);
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_FAILED);
        ASSERT(memcmp(rep.plan_root, policy_plan, 32u) != 0);

        /* 6. conflict > failed (contradict already-proven PTA_CUNIT) */
        ASSERT(ptf_emit(&b->f, PTF_C, &b->keys[PTA_CUNIT], ptf_fail(),
                        NULL, NULL));
        ASSERT(ptf_sync(&b->f, PTF_C, 0, &srep));
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                             PTA_N, b->res, &rep));
        ASSERT_EQ(rep.proofs_refused, 3u);
        ASSERT_EQ(b->res[PTA_CUNIT].status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_STR_EQ(b->res[PTA_CUNIT].reason, VCS_PROOF_OBSERVATION_CONFLICT);
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_CONFLICT);
    } TEST_END
    return failures;
}

static int ptb_case_validation(struct ptb *b)
{
    int failures = 0;
    TEST_CASE("proof_admission_batch: fail-closed argument validation") {
        const uint32_t same[3] = {b->hdr_ver[0], b->hdr_ver[1], b->hdr_ver[2]};
        const bool known[3] = {true, true, true};
        ASSERT(ptb_build(b, same, known));
        struct vcs_proof_admission_context ctx = ptf_context(&b->f);
        struct vcs_proof_batch_report rep;

        /* NULL report / ctx / receiver */
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs,
                                              PTA_N, b->res, NULL));
        ASSERT(!vcs_proof_admission_run_batch(NULL, b->changes, 3u, b->obs,
                                              PTA_N, b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);
        ASSERT_EQ(rep.component_count, 0u);
        struct vcs_proof_admission_context bad_ctx = ctx;
        bad_ctx.receiver = NULL;
        ASSERT(!vcs_proof_admission_run_batch(&bad_ctx, b->changes, 3u, b->obs,
                                              PTA_N, b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);

        /* Empty changes or NULL changes */
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 0u, b->obs,
                                              PTA_N, b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);
        ASSERT(!vcs_proof_admission_run_batch(&ctx, NULL, 1u, b->obs, PTA_N,
                                              b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);

        /* Overflow > VCS_PROOF_BATCH_MAX_CHANGES */
        struct vcs_proof_change many[VCS_PROOF_BATCH_MAX_CHANGES + 1u];
        char ids[VCS_PROOF_BATCH_MAX_CHANGES + 1u][16];
        memset(many, 0, sizeof(many));
        for (size_t i = 0; i < VCS_PROOF_BATCH_MAX_CHANGES + 1u; i++) {
            snprintf(ids[i], sizeof(ids[i]), "comp_%zu", i);
            many[i].component_id = ids[i];
            many[i].scope_known = true;
        }
        ASSERT(!vcs_proof_admission_run_batch(
            &ctx, many, VCS_PROOF_BATCH_MAX_CHANGES + 1u, NULL, 0u, NULL,
            &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);

        /* Duplicate component_id */
        struct vcs_proof_change dup[3] = {
            b->changes[0], b->changes[1], b->changes[0]};
        ASSERT(!vcs_proof_admission_run_batch(&ctx, dup, 3u, b->obs, PTA_N,
                                              b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);

        /* Empty or NULL change component_id */
        struct vcs_proof_change empty_id[1] = {b->changes[0]};
        empty_id[0].component_id = "";
        ASSERT(!vcs_proof_admission_run_batch(&ctx, empty_id, 1u, NULL, 0u,
                                              NULL, &rep));
        empty_id[0].component_id = NULL;
        ASSERT(!vcs_proof_admission_run_batch(&ctx, empty_id, 1u, NULL, 0u,
                                              NULL, &rep));

        /* Invalid obligation arguments */
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, NULL, 1u,
                                              b->res, &rep));
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs, 1u,
                                              NULL, &rep));
        struct vcs_proof_obligation bad_ob = b->obs[0];
        bad_ob.preimage = NULL;
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, &bad_ob, 1u,
                                              b->res, &rep));
        bad_ob = b->obs[0];
        bad_ob.component_id = "";
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, &bad_ob, 1u,
                                              b->res, &rep));
        bad_ob.component_id = NULL;
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, &bad_ob, 1u,
                                              b->res, &rep));

        /* Invalid action_class (including values that would truncate to valid uint8) */
        bad_ob = b->obs[0];
        bad_ob.action_class = (enum vcs_proof_action_class)99;
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, &bad_ob, 1u,
                                              b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);
        bad_ob.action_class = (enum vcs_proof_action_class)256;
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, &bad_ob, 1u,
                                              b->res, &rep));
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_POLICY);

        /* Overlapping results/report, changes/report, obligations/results refused
         * without mutating aliased caller storage. */
        union {
            struct vcs_proof_batch_report rep;
            struct vcs_proof_admission_result res[2];
            struct vcs_proof_change ch[2];
            struct vcs_proof_obligation ob[2];
            uint8_t bytes[sizeof(struct vcs_proof_admission_result) * 2u];
        } alias;
        memset(alias.bytes, 0xa5, sizeof(alias.bytes));
        uint8_t snap[sizeof(alias.bytes)];
        memcpy(snap, alias.bytes, sizeof(snap));
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, b->obs, 1u,
                                              alias.res, &alias.rep));
        ASSERT(memcmp(alias.bytes, snap, sizeof(snap)) == 0);
        memcpy(&alias.ch[0], &b->changes[0], sizeof(b->changes[0]));
        memcpy(snap, alias.bytes, sizeof(snap));
        ASSERT(!vcs_proof_admission_run_batch(&ctx, alias.ch, 1u, b->obs, 1u,
                                              b->res, &alias.rep));
        ASSERT(memcmp(alias.bytes, snap, sizeof(snap)) == 0);
        memcpy(&alias.ob[0], &b->obs[0], sizeof(b->obs[0]));
        memcpy(snap, alias.bytes, sizeof(snap));
        ASSERT(!vcs_proof_admission_run_batch(&ctx, b->changes, 3u, alias.ob, 1u,
                                              alias.res, &rep));
        ASSERT(memcmp(alias.bytes, snap, sizeof(snap)) == 0);

        /* obligations[j].name == NULL is valid and matches name == "". */
        struct vcs_proof_obligation ob_null = b->obs[0], ob_empty = b->obs[0];
        ob_null.name = NULL;
        ob_empty.name = "";
        struct vcs_proof_batch_report rep_null, rep_empty;
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, &ob_null, 1u,
                                             b->res, &rep_null));
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, &ob_empty, 1u,
                                             b->res, &rep_empty));
        ASSERT(memcmp(rep_null.plan_root, rep_empty.plan_root, 32u) == 0);

        /* Zero obligations with valid changes succeeds. */
        ASSERT(vcs_proof_admission_run_batch(&ctx, b->changes, 3u, NULL, 0u,
                                             NULL, &rep));
        ASSERT_EQ(rep.component_count, 3u);
        ASSERT_STR_EQ(rep.fallback_reason, VCS_PROOF_FALLBACK_NONE);
        ASSERT(ptb_is_nonzero(rep.plan_root));
    } TEST_END
    return failures;
}

static int ptb_case_plan_root_sensitivity(void)
{
    int failures = 0;
    TEST_CASE("proof_admission_batch: plan_root binds artifact, reason, policy, preimage") {
        struct ptf *f1 = calloc(1, sizeof(*f1));
        struct ptf *f2 = calloc(1, sizeof(*f2));
        ASSERT(f1 && f2 && ptf_init(f1) && ptf_init(f2));

        struct vcs_component_proof_key_v1 key = f1->base;
        ptf_root(VCS_CPK_UNIT_ID, "libA/a0.o", key.roots[VCS_CPK_UNIT_ID]);
        struct vcs_proof_change ch = {.component_id = "libA",
                                      .scope_known = true};
        struct vcs_proof_obligation ob = {
            .name = "libA/a0.o", .component_id = "libA",
            .action_class = VCS_PROOF_ACTION_BUILD, .preimage = &key,
            .integration_edge = false, .in_reach = true};

        /* 1. Different artifact_root for identical input_key changes plan_root. */
        struct ptf_spec s1 = ptf_pass(), s2 = ptf_pass();
        s1.action_class = VCS_PROOF_ACTION_BUILD;
        s2.action_class = VCS_PROOF_ACTION_BUILD;
        s1.artifact_salt = 1u;
        s2.artifact_salt = 2u;
        struct vcs_proof_sync_report srep;
        ASSERT(ptf_emit(f1, PTF_A, &key, s1, NULL, NULL) &&
               ptf_emit(f1, PTF_B, &key, s1, NULL, NULL) &&
               ptf_sync(f1, PTF_A, 0, &srep) && ptf_sync(f1, PTF_B, 0, &srep));
        ASSERT(ptf_emit(f2, PTF_A, &key, s2, NULL, NULL) &&
               ptf_emit(f2, PTF_B, &key, s2, NULL, NULL) &&
               ptf_sync(f2, PTF_A, 0, &srep) && ptf_sync(f2, PTF_B, 0, &srep));

        struct vcs_proof_admission_context c1 = ptf_context(f1);
        struct vcs_proof_admission_context c2 = ptf_context(f2);
        struct vcs_proof_admission_result r1, r2;
        struct vcs_proof_batch_report rep1, rep2;
        ASSERT(vcs_proof_admission_run_batch(&c1, &ch, 1u, &ob, 1u, &r1, &rep1));
        ASSERT(vcs_proof_admission_run_batch(&c2, &ch, 1u, &ob, 1u, &r2, &rep2));
        ASSERT_EQ(r1.status, VCS_PROOF_ADMIT_REUSED);
        ASSERT_EQ(r2.status, VCS_PROOF_ADMIT_REUSED);
        ASSERT(memcmp(r1.decision.input_key, r2.decision.input_key, 32u) == 0);
        ASSERT(memcmp(r1.decision.artifact_root, r2.decision.artifact_root,
                      32u) != 0);
        ASSERT(memcmp(rep1.plan_root, rep2.plan_root, 32u) != 0);

        /* 2. Different preimage on refused obligation (both zero input_key)
         *    produces distinct plan_root. */
        struct vcs_component_proof_key_v1 bad1 = key, bad2 = key;
        memset(bad1.roots[VCS_CPK_UNIT_ID], 0, 32u);
        memset(bad2.roots[VCS_CPK_UNIT_ID], 0, 32u);
        ptf_root(VCS_CPK_SOURCE_CLOSURE, "bad-src-1",
                 bad1.roots[VCS_CPK_SOURCE_CLOSURE]);
        ptf_root(VCS_CPK_SOURCE_CLOSURE, "bad-src-2",
                 bad2.roots[VCS_CPK_SOURCE_CLOSURE]);
        struct vcs_proof_obligation ob_b1 = ob, ob_b2 = ob;
        ob_b1.preimage = &bad1;
        ob_b2.preimage = &bad2;
        ASSERT(vcs_proof_admission_run_batch(&c1, &ch, 1u, &ob_b1, 1u, &r1,
                                             &rep1));
        ASSERT(vcs_proof_admission_run_batch(&c1, &ch, 1u, &ob_b2, 1u, &r2,
                                             &rep2));
        ASSERT_EQ(r1.status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT_EQ(r2.status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT(!ptb_is_nonzero(r1.decision.input_key));
        ASSERT(!ptb_is_nonzero(r2.decision.input_key));
        ASSERT(memcmp(rep1.plan_root, rep2.plan_root, 32u) != 0);

        /* 3. Different decision reason (and policy presence/root) changes plan_root. */
        struct vcs_proof_admission_context c_nopol = c1;
        c_nopol.policy = NULL;
        ASSERT(vcs_proof_admission_run_batch(&c_nopol, &ch, 1u, &ob_b1, 1u,
                                             &r2, &rep2));
        ASSERT_EQ(r2.status, VCS_PROOF_ADMIT_REFUSED);
        ASSERT(strcmp(r1.reason, r2.reason) != 0);
        ASSERT(memcmp(rep1.plan_root, rep2.plan_root, 32u) != 0);

        struct vcs_proof_reuse_policy pol_alt = f1->policy;
        pol_alt.policy_root[0] ^= 0x55u;
        struct vcs_proof_admission_context c_alt = c1;
        c_alt.policy = &pol_alt;
        ASSERT(vcs_proof_admission_run_batch(&c1, &ch, 1u, &ob, 1u, &r1, &rep1));
        ASSERT(vcs_proof_admission_run_batch(&c_alt, &ch, 1u, &ob, 1u, &r2,
                                             &rep2));
        ASSERT(memcmp(rep1.plan_root, rep2.plan_root, 32u) != 0);

        ptf_free(f1);
        ptf_free(f2);
        free(f1);
        free(f2);
    } TEST_END
    return failures;
}

static int ptb_case_report_line(void)
{
    int failures = 0;
    TEST_CASE("proof_admission_batch: report line exact format & buffer bounds") {
        struct vcs_proof_batch_report rep = {
            .component_count = 3u,
            .contract_changes = 1u,
            .unknown_scope_count = 2u,
            .build_total = 10u,
            .build_invalidated = 4u,
            .proof_total = 12u,
            .proof_invalidated = 5u,
            .proofs_reused = 13u,
            .proofs_fresh = 7u,
            .proofs_refused = 2u,
            .integration_edges_rerun = 6u,
            .false_hit_refusals = 0u,
            .fallback_reason = VCS_PROOF_FALLBACK_DEPENDENCY,
        };
        for (size_t i = 0; i < VCS_PROOF_ROOT_BYTES; i++)
            rep.plan_root[i] = (uint8_t)(0x10u + i);
        char hex[65], expected[512], line[512];
        zcl_hex_encode(rep.plan_root, VCS_PROOF_ROOT_BYTES, hex);
        int exp_n = snprintf(
            expected, sizeof(expected),
            "components=3 contract_changes=1 unknown_scope=2 "
            "build_actions_invalidated=4/10 "
            "proof_obligations_invalidated=5/12 proofs_reused=13 "
            "proofs_fresh=7 proofs_refused=2 integration_edges_rerun=6 "
            "plan_root=%s fallback_reason=dependency-change", hex);
        ASSERT(exp_n > 0 && (size_t)exp_n < sizeof(expected));

        ASSERT(vcs_proof_admission_batch_report_line(&rep, line, sizeof(line)));
        ASSERT_STR_EQ(line, expected);

        /* Exact fit succeeds; one byte short fails closed and zeros buf[0]. */
        char exact[512];
        memset(exact, 'X', sizeof(exact));
        ASSERT(!vcs_proof_admission_batch_report_line(&rep, exact,
                                                      (size_t)exp_n));
        ASSERT_EQ(exact[0], '\0');
        ASSERT(vcs_proof_admission_batch_report_line(&rep, exact,
                                                     (size_t)exp_n + 1u));
        ASSERT_STR_EQ(exact, expected);

        /* NULL fallback_reason defaults to VCS_PROOF_FALLBACK_POLICY. */
        struct vcs_proof_batch_report rep_null_why = rep;
        rep_null_why.fallback_reason = NULL;
        ASSERT(vcs_proof_admission_batch_report_line(&rep_null_why, line,
                                                     sizeof(line)));
        ASSERT(strstr(line, " fallback_reason=policy") != NULL);

        /* Whitespace, control, or empty fallback_reason fails closed. */
        static const char *const bad_reasons[] = {
            "", "bad reason", "none\n", "none\t", "bad\x1f", "bad\x7f"
        };
        for (size_t i = 0; i < sizeof(bad_reasons) / sizeof(bad_reasons[0]);
             i++) {
            struct vcs_proof_batch_report bad_rep = rep;
            bad_rep.fallback_reason = bad_reasons[i];
            memset(line, 'Z', 16u);
            ASSERT(!vcs_proof_admission_batch_report_line(&bad_rep, line,
                                                          sizeof(line)));
            ASSERT_EQ(line[0], '\0');
        }

        /* Overlapping buf/report and buf/fallback_reason fail closed untouched. */
        union {
            struct vcs_proof_batch_report rep;
            char buf[512];
        } alias_line;
        memset(alias_line.buf, 'Q', sizeof(alias_line.buf));
        alias_line.rep = rep;
        struct vcs_proof_batch_report rep_snap = alias_line.rep;
        ASSERT(!vcs_proof_admission_batch_report_line(&alias_line.rep,
                                                      alias_line.buf,
                                                      sizeof(alias_line.buf)));
        ASSERT(memcmp(&alias_line.rep, &rep_snap, sizeof(rep_snap)) == 0);

        char shared_buf[512];
        memset(shared_buf, 0, sizeof(shared_buf));
        memcpy(shared_buf + 16u, "none", 5u);
        struct vcs_proof_batch_report alias_why = rep;
        alias_why.fallback_reason = shared_buf + 16u;
        ASSERT(!vcs_proof_admission_batch_report_line(&alias_why, shared_buf,
                                                      sizeof(shared_buf)));
        ASSERT_STR_EQ(shared_buf + 16u, "none");

        /* Invalid arguments fail closed. */
        char junk[16] = "dirty";
        ASSERT(!vcs_proof_admission_batch_report_line(NULL, junk, sizeof(junk)));
        ASSERT_EQ(junk[0], '\0');
        ASSERT(!vcs_proof_admission_batch_report_line(&rep, NULL, 64u));
        ASSERT(!vcs_proof_admission_batch_report_line(&rep, junk, 0u));
    } TEST_END
    return failures;
}

static int ptb_cases(void)
{
    int failures = 0;
    struct ptb *b = calloc(1, sizeof(*b));
    if (!b || !ptf_init(&b->f)) {
        printf("proof_admission_batch: fixture... FAIL (allocation)\n");
        free(b);
        return 1;
    }
    const uint32_t zero_hdr[3] = {0u, 0u, 0u};
    const bool all_known[3] = {true, true, true};
    bool ok = ptb_build(b, zero_hdr, all_known);
    for (int i = 0; ok && i < PTA_N; i++)
        b->res[i].status = VCS_PROOF_ADMIT_FRESH;
    ok = ok && ptb_settle(b);
    failures += ok ? 0 : 1;
    if (ok) {
        uint8_t private_plan[32] = {0};
        failures += ptb_case_private_batch(b, private_plan);
        failures += ptb_case_single_contract_change(b, private_plan);
        failures += ptb_case_unknown_scope(b);
        failures += ptb_case_precedence(b);
        failures += ptb_case_validation(b);
    }
    failures += ptb_case_plan_root_sensitivity();
    failures += ptb_case_report_line();
    ptf_free(&b->f);
    free(b);
    return failures;
}

int test_proof_ticket_measure(void);

int test_proof_ticket_measure(void)
{
    int failures = 0;
    failures += ptm_case_measure();
    failures += ptm_case_checkpoint_density();
    failures += ptm_case_rebuild_density();
    failures += ptm_case_late_page_conflict();
    failures += ptm_case_signature_memo();
    failures += ptm_case_signature_batch_cost();
    failures += ptm_case_store_scale();
    failures += ptm_case_receiver_boundary();
    failures += ptw_case_restart_work();
    failures += pta_cases();
    failures += ptb_cases();
    return failures;
}
