/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: admit volunteer roles, evaluate a verification quorum, and
 * schedule the deterministic 5% canary. Pure C23, no heap, no VLAs. */
#include "command/native_contrib_role_market.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"
#include <string.h>
enum { RM_SKIP = 0, RM_PASS = 1, RM_FAIL = 2 };
struct rm_bundle {
    const char *author;
    const char *author_family;
    const char *base;
    const char *diff;
    const char *group;
};
struct rm_counts {
    uint32_t cpu;
    uint32_t build;
    int rejected;
};
struct rm_review_sum {
    int approve;
    int distinct;
    int rejected;
};
static int rm_hex_n(const char *s, size_t n)
{
    size_t i;
    if (!s)
        return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        int digit = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!digit)
            return 0;
    }
    return s[n] == '\0';
}
/* Printable ASCII token. empty_ok lets a driver family be blank. */
static int rm_span(const char *s, size_t cap, int empty_ok)
{
    size_t i;
    if (!s)
        return 0;
    if (s[0] == '\0')
        return empty_ok;
    for (i = 0; i < cap; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 0)
            return 1;
        if (c < 0x21 || c > 0x7e)
            return 0;
    }
    return 0;
}
static uint32_t rm_roles_none(const struct zcl_rm_host_caps *caps)
{
    uint32_t roles;
    if (!caps->has_c23_toolchain || caps->free_ram_mb < 4096u)
        return 0;
    if (!caps->has_os_sandbox)
        return ZCL_RM_ROLE_FUZZ_SHARD;
    roles = ZCL_RM_ROLE_VERIFY_ONLY | ZCL_RM_ROLE_FUZZ_SHARD;
    if (caps->has_win32_toolchain)
        roles |= ZCL_RM_ROLE_BUILD_VERIFY;
    return roles;
}
static uint32_t rm_roles_fast(const struct zcl_rm_host_caps *caps)
{
    uint32_t roles = ZCL_RM_ROLE_TRIAGE | ZCL_RM_ROLE_BRIEF_ENRICH
        | ZCL_RM_ROLE_FIRST_PASS_REVIEW | ZCL_RM_ROLE_PATCH_MICRO;
    int cpu = !caps->patch_only_offload && caps->has_c23_toolchain
        && caps->free_ram_mb >= 4096u && caps->has_os_sandbox;
    if (cpu)
        roles |= ZCL_RM_ROLE_VERIFY_ONLY | ZCL_RM_ROLE_FUZZ_SHARD;
    return roles;
}
static int rm_frontier_limited(const struct zcl_rm_host_caps *caps)
{
    return caps->patch_only_offload || caps->free_ram_mb < 8192u
        || !caps->has_c23_toolchain;
}
static uint32_t rm_roles_frontier_full(const struct zcl_rm_host_caps *caps)
{
    uint32_t roles = ZCL_RM_ROLE_PATCH_S | ZCL_RM_ROLE_PATCH_M
        | ZCL_RM_ROLE_PATCH_L | ZCL_RM_ROLE_PERF_BENCH
        | ZCL_RM_ROLE_FIRST_PASS_REVIEW;
    if (caps->has_win32_toolchain && caps->has_os_sandbox)
        roles |= ZCL_RM_ROLE_BUILD_VERIFY;
    return roles;
}
uint32_t zcl_rm_admitted_roles(const struct zcl_rm_host_caps *caps)
{
    if (!caps)
        return 0;
    if (caps->ai_tier == ZCL_RM_AI_NONE)
        return rm_roles_none(caps);
    if (caps->ai_tier == ZCL_RM_AI_FAST_LOCAL)
        return rm_roles_fast(caps);
    if (caps->ai_tier != ZCL_RM_AI_FRONTIER)
        return 0;
    if (rm_frontier_limited(caps))
        return ZCL_RM_ROLE_PATCH_S | ZCL_RM_ROLE_PATCH_M
            | ZCL_RM_ROLE_FIRST_PASS_REVIEW;
    return rm_roles_frontier_full(caps);
}
static int rm_bundle_ok(const struct rm_bundle *b)
{
    if (!rm_hex_n(b->author, 64) || !rm_hex_n(b->base, 40))
        return 0;
    if (!rm_hex_n(b->diff, 64) || !rm_span(b->group, 64, 0))
        return 0;
    return rm_span(b->author_family, 32, 1);
}
static int rm_verify_role(uint32_t role)
{
    if (role == ZCL_RM_ROLE_VERIFY_ONLY)
        return 1;
    if (role == ZCL_RM_ROLE_BUILD_VERIFY)
        return 1;
    return 0;
}
static int rm_verify_class(const struct rm_bundle *b,
                           const struct zcl_rm_verify_receipt *v)
{
    if (!v || v->verifier_quarantined)
        return RM_SKIP;
    if (!rm_hex_n(v->verifier_pubkey, 64))
        return RM_SKIP;
    if (!rm_hex_n(v->base_commit_oid, 40))
        return RM_SKIP;
    if (!rm_hex_n(v->diff_sha3_hex, 64))
        return RM_SKIP;
    if (!rm_span(v->net_prefix, 40, 0) || !rm_span(v->test_group, 64, 0))
        return RM_SKIP;
    if (strcmp(v->base_commit_oid, b->base) != 0)
        return RM_SKIP;
    if (strcmp(v->diff_sha3_hex, b->diff) != 0)
        return RM_SKIP;
    if (strcmp(v->test_group, b->group) != 0)
        return RM_SKIP;
    if (strcmp(v->verifier_pubkey, b->author) == 0)
        return RM_SKIP;
    if (!rm_verify_role(v->role_bit))
        return RM_SKIP;
    if (v->exit_code != 0)
        return RM_FAIL;
    return RM_PASS;
}
static int rm_seen_id(const struct rm_bundle *b,
                      const struct zcl_rm_verify_receipt *vs,
                      size_t i, uint32_t role)
{
    size_t j;
    for (j = 0; j < i; j++) {
        int same;
        if (rm_verify_class(b, &vs[j]) != RM_PASS)
            continue;
        if (vs[j].role_bit != role)
            continue;
        same = strcmp(vs[i].verifier_pubkey, vs[j].verifier_pubkey) == 0
            || strcmp(vs[i].net_prefix, vs[j].net_prefix) == 0;
        if (same)
            return 1;
    }
    return 0;
}
static void rm_add_pass(struct rm_counts *c, uint32_t role)
{
    if (role == ZCL_RM_ROLE_VERIFY_ONLY && c->cpu < UINT32_MAX)
        c->cpu++;
    else if (role == ZCL_RM_ROLE_BUILD_VERIFY && c->build < UINT32_MAX)
        c->build++;
}
static void rm_scan_verifies(const struct rm_bundle *b,
                             const struct zcl_rm_verify_receipt *vs,
                             size_t n, struct rm_counts *c)
{
    size_t i;
    c->cpu = 0;
    c->build = 0;
    c->rejected = 0;
    for (i = 0; i < n; i++) {
        int cls = rm_verify_class(b, &vs[i]);
        if (cls == RM_FAIL)
            c->rejected = 1;
        if (cls != RM_PASS)
            continue;
        if (rm_seen_id(b, vs, i, vs[i].role_bit))
            continue;
        rm_add_pass(c, vs[i].role_bit);
    }
}
static int rm_review_class(const struct rm_bundle *b,
                           const struct zcl_rm_review_receipt *r)
{
    if (!r)
        return RM_SKIP;
    if (!rm_hex_n(r->reviewer_pubkey, 64))
        return RM_SKIP;
    if (!rm_hex_n(r->diff_sha3_hex, 64))
        return RM_SKIP;
    if (!rm_span(r->driver_family, 32, 1))
        return RM_SKIP;
    if (strcmp(r->diff_sha3_hex, b->diff) != 0)
        return RM_SKIP;
    if (strcmp(r->reviewer_pubkey, b->author) == 0)
        return RM_SKIP;
    if (!r->approved)
        return RM_FAIL;
    return RM_PASS;
}
static void rm_scan_reviews(const struct rm_bundle *b,
                            const struct zcl_rm_review_receipt *rs,
                            size_t n, struct rm_review_sum *s)
{
    size_t i;
    s->approve = 0;
    s->distinct = 0;
    s->rejected = 0;
    for (i = 0; i < n; i++) {
        int cls = rm_review_class(b, &rs[i]);
        if (cls == RM_FAIL)
            s->rejected = 1;
        if (cls != RM_PASS)
            continue;
        s->approve = 1;
        if (rs[i].driver_family[0] != '\0'
            && strcmp(rs[i].driver_family, b->author_family) != 0)
            s->distinct = 1;
    }
}
static enum zcl_rm_candidate_stage rm_stage(const struct rm_counts *c,
                                            const struct rm_review_sum *r,
                                            bool need_win)
{
    int build_ok = !need_win || c->build >= 1u;
    if (c->rejected || r->rejected)
        return ZCL_RM_STAGE_REJECTED;
    if (c->cpu >= 2u && r->approve && build_ok)
        return ZCL_RM_STAGE_READY_TO_LAND;
    if (c->cpu >= 2u && r->approve)
        return ZCL_RM_STAGE_FIRST_PASS_REVIEWED;
    if (c->cpu >= 2u)
        return ZCL_RM_STAGE_CPU_VERIFIED;
    return ZCL_RM_STAGE_HARVESTED;
}
static const char *rm_reason(enum zcl_rm_candidate_stage st)
{
    if (st == ZCL_RM_STAGE_REJECTED)
        return "rejected by failing receipt";
    if (st == ZCL_RM_STAGE_READY_TO_LAND)
        return "quorum satisfied";
    if (st == ZCL_RM_STAGE_FIRST_PASS_REVIEWED)
        return "awaiting win32 build verify";
    if (st == ZCL_RM_STAGE_CPU_VERIFIED)
        return "awaiting non-author review";
    return "need two distinct cpu passes";
}
static void rm_set_reason(struct zcl_rm_quorum_eval *out, const char *why)
{
    size_t i = 0;
    while (why[i] != '\0' && i + 1 < sizeof out->reason) {
        out->reason[i] = why[i];
        i++;
    }
    out->reason[i] = '\0';
}
static int rm_args_ok(const struct rm_bundle *b,
                      const struct zcl_rm_verify_receipt *verifies,
                      size_t verify_count,
                      const struct zcl_rm_review_receipt *reviews,
                      size_t review_count)
{
    if (!rm_bundle_ok(b))
        return 0;
    if (verify_count > 0 && !verifies)
        return 0;
    if (review_count > 0 && !reviews)
        return 0;
    return 1;
}
bool zcl_rm_evaluate_quorum(const char *author_pubkey,
                            const char *author_driver_family,
                            const char *base_commit_oid,
                            const char *diff_sha3_hex,
                            const char *test_group,
                            bool needs_win32_build,
                            const struct zcl_rm_verify_receipt *verifies,
                            size_t verify_count,
                            const struct zcl_rm_review_receipt *reviews,
                            size_t review_count,
                            struct zcl_rm_quorum_eval *out)
{
    struct rm_bundle b;
    struct rm_counts vc;
    struct rm_review_sum rv;
    memset(&b, 0, sizeof b);
    memset(&vc, 0, sizeof vc);
    memset(&rv, 0, sizeof rv);
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    b.author = author_pubkey;
    b.author_family = author_driver_family;
    b.base = base_commit_oid;
    b.diff = diff_sha3_hex;
    b.group = test_group;
    if (!rm_args_ok(&b, verifies, verify_count, reviews, review_count)) {
        out->stage = ZCL_RM_STAGE_REJECTED;
        rm_set_reason(out, "invalid quorum input");
        return false;
    }
    rm_scan_verifies(&b, verifies, verify_count, &vc);
    rm_scan_reviews(&b, reviews, review_count, &rv);
    out->valid_cpu_pass_count = vc.cpu;
    out->valid_build_pass_count = vc.build;
    out->has_non_author_review_approve = rv.approve != 0;
    out->distinct_model_family = rv.distinct != 0;
    out->stage = rm_stage(&vc, &rv, needs_win32_build);
    rm_set_reason(out, rm_reason(out->stage));
    return true;
}
enum zcl_rm_canary_kind zcl_rm_canary_schedule(const char *verifier_pubkey,
                                              uint64_t dispatch_seq)
{
    uint8_t buf[72];
    unsigned char digest[SHA3_256_OUTPUT_SIZE];
    memset(buf, 0, sizeof buf);
    memset(digest, 0, sizeof digest);
    if (!rm_hex_n(verifier_pubkey, 64))
        return ZCL_RM_CANARY_NONE;
    memcpy(buf, verifier_pubkey, 64);
    zcl_write_u64_le(buf + 64, dispatch_seq);
    zcl_sha3_256(buf, 72, digest);
    if (((unsigned)digest[0] % 20u) != 0u)
        return ZCL_RM_CANARY_NONE;
    if ((digest[1] & 1u) == 0u)
        return ZCL_RM_CANARY_KNOWN_PASS;
    return ZCL_RM_CANARY_SEEDED_FAIL;
}
static int rm_canary_kind_ok(enum zcl_rm_canary_kind kind)
{
    if (kind == ZCL_RM_CANARY_NONE)
        return 1;
    if (kind == ZCL_RM_CANARY_KNOWN_PASS)
        return 1;
    if (kind == ZCL_RM_CANARY_SEEDED_FAIL)
        return 1;
    return 0;
}
static int rm_canary_mismatch(enum zcl_rm_canary_kind kind, int exit_code)
{
    if (kind == ZCL_RM_CANARY_SEEDED_FAIL && exit_code == 0)
        return 1;
    if (kind == ZCL_RM_CANARY_KNOWN_PASS && exit_code != 0)
        return 1;
    return 0;
}
bool zcl_rm_canary_audit_result(enum zcl_rm_canary_kind kind,
                                int observed_exit_code,
                                bool *should_quarantine_out)
{
    int known;
    if (!should_quarantine_out)
        return false;
    known = rm_canary_kind_ok(kind);
    if (!known)
        *should_quarantine_out = true;
    else
        *should_quarantine_out =
            rm_canary_mismatch(kind, observed_exit_code) != 0;
    return known != 0;
}
