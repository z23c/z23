/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Per-change admission of build actions and proof obligations over
 *          the proof reuse decision, with the one-line change report. */

#include "vcs/proof_admission.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

#define PAD_LOG "vcs.proof_admission"
#define PAD_CLASS_CAP 64u
#define PAD_BATCH_DOMAIN "z23.vcs.proof.admission.batch.v1"

static_assert(sizeof(PAD_BATCH_DOMAIN) == 33u, "batch digest domain length");

struct pad_flags {
    bool conflict;
    bool eligible_fail;
    bool policy;
};

static bool pad_is_policy(const char *why)
{
    return why && (strcmp(why, VCS_PROOF_REUSE_WHY_POLICY) == 0 ||
                   strcmp(why, VCS_PROOF_REUSE_WHY_POLICY_ROOT) == 0);
}

static void pad_decide(const struct vcs_proof_admission_context *ctx,
                       const struct vcs_proof_obligation *o,
                       struct vcs_proof_admission_result *res,
                       struct pad_flags *flags)
{
    struct vcs_proof_ticket_class classes[PAD_CLASS_CAP];
    struct vcs_proof_reuse_request req = {
        .local = o->preimage,
        .action_class = o->action_class,
        .domain = ctx->domain,
        .policy = ctx->policy,
        .artifacts = ctx->artifacts,
    };
    if (!vcs_proof_reuse_decide(ctx->receiver, &req, classes, PAD_CLASS_CAP,
                                &res->decision))
        LOG_WARN(PAD_LOG, "obligation %s refused: %s",
                 o->name ? o->name : "(unnamed)", res->decision.reason);
    const struct vcs_proof_reuse_decision *d = &res->decision;
    res->status = d->outcome == VCS_PROOF_REUSE_REFUSE ||
                  d->outcome == VCS_PROOF_REUSE_HIT_FAIL
        ? VCS_PROOF_ADMIT_REFUSED
        : d->outcome == VCS_PROOF_REUSE_HIT_PASS
            ? VCS_PROOF_ADMIT_REUSED : VCS_PROOF_ADMIT_FRESH;
    res->reason = d->outcome == VCS_PROOF_REUSE_HIT_FAIL
        ? VCS_PROOF_ADMIT_WHY_ELIGIBLE_FAIL : d->reason;
    if (d->outcome == VCS_PROOF_REUSE_HIT_FAIL)
        flags->eligible_fail = true;
    if (d->outcome == VCS_PROOF_REUSE_REFUSE) {
        if (d->reason &&
            strcmp(d->reason, VCS_PROOF_OBSERVATION_CONFLICT) == 0)
            flags->conflict = true;
        else
            flags->policy = true;
    }
    if (pad_is_policy(d->reason)) flags->policy = true;
}

static void pad_count(const struct vcs_proof_obligation *o,
                      const struct vcs_proof_admission_result *res,
                      struct vcs_proof_admission_report *rep)
{
    bool fresh = res->status == VCS_PROOF_ADMIT_FRESH;
    bool invalidated = res->status != VCS_PROOF_ADMIT_REUSED;
    if (o->action_class == VCS_PROOF_ACTION_BUILD) {
        rep->build_total++;
        rep->build_invalidated += invalidated ? 1u : 0u;
    } else {
        rep->proof_total++;
        rep->proof_invalidated += invalidated ? 1u : 0u;
    }
    if (fresh) rep->proofs_fresh++;
    else if (res->status == VCS_PROOF_ADMIT_REFUSED) rep->proofs_refused++;
    else rep->proofs_reused++;
    if (fresh && o->integration_edge) rep->integration_edges_rerun++;
    if (res->decision.false_hit_refused) rep->false_hit_refusals++;
}

static const char *pad_fallback(const struct vcs_proof_change *change,
                                const struct pad_flags *flags)
{
    if (flags->conflict) return VCS_PROOF_FALLBACK_CONFLICT;
    if (flags->eligible_fail) return VCS_PROOF_FALLBACK_FAILED;
    if (flags->policy) return VCS_PROOF_FALLBACK_POLICY;
    if (!change->scope_known) return VCS_PROOF_FALLBACK_UNKNOWN_SCOPE;
    if (memcmp(change->contract_root_before, change->contract_root_after,
               VCS_PROOF_ROOT_BYTES) != 0)
        return VCS_PROOF_FALLBACK_DEPENDENCY;
    return VCS_PROOF_FALLBACK_NONE;
}

static bool pad_valid(const struct vcs_proof_admission_context *ctx,
                      const struct vcs_proof_change *change,
                      const struct vcs_proof_obligation *obligations,
                      size_t count,
                      const struct vcs_proof_admission_result *results)
{
    if (!ctx || !ctx->receiver || !change || !change->component_id ||
        (count && (!obligations || !results)))
        return false;
    for (size_t i = 0; i < count; i++)
        if (!obligations[i].preimage || !obligations[i].component_id)
            return false;
    return true;
}

bool vcs_proof_admission_run(const struct vcs_proof_admission_context *ctx,
                             const struct vcs_proof_change *change,
                             const struct vcs_proof_obligation *obligations,
                             size_t count,
                             struct vcs_proof_admission_result *results,
                             struct vcs_proof_admission_report *report)
{
    if (!report) LOG_RETURN(false, PAD_LOG, "admission: no report buffer");
    memset(report, 0, sizeof(*report));
    report->fallback_reason = VCS_PROOF_FALLBACK_POLICY;
    if (!pad_valid(ctx, change, obligations, count, results))
        LOG_RETURN(false, PAD_LOG, "admission: arguments invalid (%zu)", count);
    struct pad_flags flags = {0};
    for (size_t i = 0; i < count; i++) {
        struct vcs_proof_admission_result *res = &results[i];
        memset(res, 0, sizeof(*res));
        pad_decide(ctx, &obligations[i], res, &flags);
        if (!change->scope_known && obligations[i].in_reach &&
            res->status != VCS_PROOF_ADMIT_REFUSED) {
            res->status = VCS_PROOF_ADMIT_FRESH;
            res->reason = VCS_PROOF_ADMIT_WHY_UNKNOWN_SCOPE;
        }
        pad_count(&obligations[i], res, report);
    }
    report->fallback_reason = pad_fallback(change, &flags);
    return true;
}

bool vcs_proof_admission_report_line(
    const struct vcs_proof_change *change,
    const struct vcs_proof_admission_report *report, char *buf, size_t cap)
{
    if (!change || !report || !buf || cap == 0 || !change->component_id)
        LOG_RETURN(false, PAD_LOG, "Cannot format the proof report: provide a change with a component name, a report and a nonempty output buffer.");
    char before[65], after[65];
    zcl_hex_encode(change->contract_root_before, 32, before);
    zcl_hex_encode(change->contract_root_after, 32, after);
    int n = snprintf(buf, cap,
                     "component=%s contract_root_before=%s "
                     "contract_root_after=%s build_actions_invalidated=%u/%u "
                     "proof_obligations_invalidated=%u/%u proofs_reused=%u "
                     "proofs_fresh=%u proofs_refused=%u "
                     "integration_edges_rerun=%u "
                     "fallback_reason=%s",
                     change->component_id, before, after,
                     report->build_invalidated, report->build_total,
                     report->proof_invalidated, report->proof_total,
                     report->proofs_reused, report->proofs_fresh,
                     report->proofs_refused,
                     report->integration_edges_rerun,
                     report->fallback_reason ? report->fallback_reason :
                                               VCS_PROOF_FALLBACK_POLICY);
    if (n < 0 || (size_t)n >= cap) {
        buf[0] = 0;
        LOG_RETURN(false, PAD_LOG, "Cannot format the proof report in %zu bytes; retry with a larger output buffer.", cap);
    }
    return true;
}

/* ── Multi-component batch admission ────────────────────────────────── */

static bool pad_action_class_valid(enum vcs_proof_action_class cls)
{
    return cls == VCS_PROOF_ACTION_BUILD || cls == VCS_PROOF_ACTION_CHECK;
}

static bool pad_overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    if (!a || !b || an == 0u || bn == 0u) return false;
    uintptr_t pa = (uintptr_t)a, pb = (uintptr_t)b;
    if (an > UINTPTR_MAX - pa || bn > UINTPTR_MAX - pb) return true;
    return pa <= pb ? (pb - pa) < an : (pa - pb) < bn;
}

static bool pad_range_free_of(const void *dst, size_t dn,
                              const struct vcs_proof_admission_context *ctx,
                              const struct vcs_proof_change *changes,
                              size_t cbytes,
                              const struct vcs_proof_obligation *obligations,
                              size_t obytes)
{
    if (pad_overlaps(dst, dn, changes, cbytes) ||
        pad_overlaps(dst, dn, obligations, obytes))
        return false;
    return !ctx || !pad_overlaps(dst, dn, ctx, sizeof(*ctx));
}

static bool pad_batch_buffers_disjoint(
    const struct vcs_proof_admission_context *ctx,
    const struct vcs_proof_change *changes, size_t change_count,
    const struct vcs_proof_obligation *obligations, size_t obligation_count,
    const struct vcs_proof_admission_result *results,
    const struct vcs_proof_batch_report *report)
{
    if (change_count > SIZE_MAX / sizeof(*changes) ||
        obligation_count > SIZE_MAX / sizeof(*obligations) ||
        obligation_count > SIZE_MAX / sizeof(*results))
        return false;
    size_t cbytes = change_count * sizeof(*changes);
    size_t obytes = obligation_count * sizeof(*obligations);
    size_t rbytes = obligation_count * sizeof(*results);
    if (pad_overlaps(report, sizeof(*report), results, rbytes)) return false;
    return pad_range_free_of(report, sizeof(*report), ctx, changes, cbytes,
                             obligations, obytes) &&
           pad_range_free_of(results, rbytes, ctx, changes, cbytes,
                             obligations, obytes);
}

static bool pad_batch_changes_valid(const struct vcs_proof_change *changes,
                                    size_t change_count)
{
    if (!changes || change_count == 0u ||
        change_count > VCS_PROOF_BATCH_MAX_CHANGES)
        return false;
    for (size_t i = 0; i < change_count; i++) {
        if (!changes[i].component_id || !changes[i].component_id[0])
            return false;
        for (size_t k = 0; k < i; k++)
            if (strcmp(changes[k].component_id, changes[i].component_id) == 0)
                return false;
    }
    return true;
}

static bool pad_batch_obligations_valid(
    const struct vcs_proof_obligation *obligations, size_t obligation_count,
    const struct vcs_proof_admission_result *results)
{
    if (obligation_count == 0u) return true;
    if (obligation_count > UINT32_MAX || !obligations || !results) return false;
    for (size_t j = 0; j < obligation_count; j++) {
        if (!obligations[j].preimage || !obligations[j].component_id ||
            !obligations[j].component_id[0] ||
            !pad_action_class_valid(obligations[j].action_class))
            return false;
    }
    return true;
}

static const struct vcs_proof_change *pad_find_change(
    const struct vcs_proof_change *changes, size_t change_count,
    const char *component_id)
{
    for (size_t i = 0; i < change_count; i++)
        if (strcmp(changes[i].component_id, component_id) == 0)
            return &changes[i];
    return NULL;
}

static void pad_batch_summarize_changes(const struct vcs_proof_change *changes,
                                        size_t change_count,
                                        struct vcs_proof_batch_report *report)
{
    report->component_count = (uint32_t)change_count;
    for (size_t i = 0; i < change_count; i++) {
        if (memcmp(changes[i].contract_root_before,
                   changes[i].contract_root_after,
                   VCS_PROOF_ROOT_BYTES) != 0)
            report->contract_changes++;
        if (!changes[i].scope_known) report->unknown_scope_count++;
    }
}

static void pad_batch_apply_scope(const struct vcs_proof_change *changes,
                                  size_t change_count, bool any_unknown,
                                  const struct vcs_proof_obligation *o,
                                  struct vcs_proof_admission_result *res)
{
    if (res->status == VCS_PROOF_ADMIT_REFUSED) return;
    const struct vcs_proof_change *matched =
        pad_find_change(changes, change_count, o->component_id);
    bool own_unknown = matched && !matched->scope_known;
    if (own_unknown || (any_unknown && o->in_reach)) {
        res->status = VCS_PROOF_ADMIT_FRESH;
        res->reason = VCS_PROOF_ADMIT_WHY_UNKNOWN_SCOPE;
    }
}

static void pad_batch_count(const struct vcs_proof_obligation *o,
                            const struct vcs_proof_admission_result *res,
                            struct vcs_proof_batch_report *rep)
{
    bool fresh = res->status == VCS_PROOF_ADMIT_FRESH;
    uint32_t invalidated = res->status != VCS_PROOF_ADMIT_REUSED ? 1u : 0u;
    if (o->action_class == VCS_PROOF_ACTION_BUILD) {
        rep->build_total++;
        rep->build_invalidated += invalidated;
    } else {
        rep->proof_total++;
        rep->proof_invalidated += invalidated;
    }
    if (fresh) rep->proofs_fresh++;
    else if (res->status == VCS_PROOF_ADMIT_REFUSED) rep->proofs_refused++;
    else rep->proofs_reused++;
    if (fresh && o->integration_edge) rep->integration_edges_rerun++;
    if (res->decision.false_hit_refused) rep->false_hit_refusals++;
}

static const char *pad_batch_fallback(const struct vcs_proof_batch_report *rep,
                                      const struct pad_flags *flags)
{
    if (flags->conflict) return VCS_PROOF_FALLBACK_CONFLICT;
    if (flags->eligible_fail) return VCS_PROOF_FALLBACK_FAILED;
    if (flags->policy) return VCS_PROOF_FALLBACK_POLICY;
    if (rep->unknown_scope_count > 0u) return VCS_PROOF_FALLBACK_UNKNOWN_SCOPE;
    if (rep->contract_changes > 0u) return VCS_PROOF_FALLBACK_DEPENDENCY;
    return VCS_PROOF_FALLBACK_NONE;
}

static void pad_hash_u32(struct sha3_256_ctx *h, uint32_t v)
{
    uint8_t le[4];
    zcl_write_u32_le(le, v);
    sha3_256_write(h, le, sizeof(le));
}

static void pad_hash_str(struct sha3_256_ctx *h, const char *s)
{
    const char *text = s ? s : "";
    size_t len = strlen(text);
    uint8_t le[8];
    zcl_write_u64_le(le, (uint64_t)len);
    sha3_256_write(h, le, sizeof(le));
    if (len > 0u) sha3_256_write(h, (const unsigned char *)text, len);
}

static void pad_sort_changes(const struct vcs_proof_change *changes, size_t n,
                             size_t order[VCS_PROOF_BATCH_MAX_CHANGES])
{
    for (size_t i = 0; i < n; i++) order[i] = i;
    for (size_t i = 1; i < n; i++) {
        size_t idx = order[i];
        size_t j = i;
        while (j > 0u && strcmp(changes[order[j - 1u]].component_id,
                                changes[idx].component_id) > 0) {
            order[j] = order[j - 1u];
            j--;
        }
        order[j] = idx;
    }
}

static void pad_hash_obligation(struct sha3_256_ctx *h,
                                const struct vcs_proof_obligation *o,
                                const struct vcs_proof_admission_result *res)
{
    uint8_t flags_b[5] = {
        o->integration_edge ? 1u : 0u, o->in_reach ? 1u : 0u,
        (uint8_t)res->status, (uint8_t)res->decision.outcome,
        res->decision.false_hit_refused ? 1u : 0u,
    };
    pad_hash_str(h, o->component_id);
    pad_hash_str(h, o->name);
    pad_hash_u32(h, (uint32_t)o->action_class);
    sha3_256_write(h, flags_b, sizeof(flags_b));
    sha3_256_write(h, &o->preimage->roots[0][0], sizeof(o->preimage->roots));
    sha3_256_write(h, res->decision.input_key, VCS_PROOF_ROOT_BYTES);
    sha3_256_write(h, res->decision.artifact_root, VCS_PROOF_ROOT_BYTES);
    pad_hash_str(h, res->reason);
}

static void pad_batch_plan_digest(
    const struct vcs_proof_reuse_policy *policy,
    const struct vcs_proof_change *changes, size_t change_count,
    const struct vcs_proof_obligation *obligations, size_t obligation_count,
    const struct vcs_proof_admission_result *results,
    const char *fallback_reason, uint8_t out[VCS_PROOF_ROOT_BYTES])
{
    static const char domain[] = PAD_BATCH_DOMAIN;
    size_t order[VCS_PROOF_BATCH_MAX_CHANGES];
    struct sha3_256_ctx h;
    sha3_256_init(&h);
    sha3_256_write(&h, (const unsigned char *)domain, sizeof(domain));
    uint8_t has_policy = policy ? 1u : 0u;
    sha3_256_write(&h, &has_policy, 1u);
    if (policy) sha3_256_write(&h, policy->policy_root, VCS_PROOF_ROOT_BYTES);
    pad_hash_u32(&h, (uint32_t)change_count);
    pad_sort_changes(changes, change_count, order);
    for (size_t i = 0; i < change_count; i++) {
        const struct vcs_proof_change *c = &changes[order[i]];
        uint8_t known = c->scope_known ? 1u : 0u;
        pad_hash_str(&h, c->component_id);
        sha3_256_write(&h, c->contract_root_before, VCS_PROOF_ROOT_BYTES);
        sha3_256_write(&h, c->contract_root_after, VCS_PROOF_ROOT_BYTES);
        sha3_256_write(&h, &known, 1u);
    }
    pad_hash_u32(&h, (uint32_t)obligation_count);
    for (size_t j = 0; j < obligation_count; j++)
        pad_hash_obligation(&h, &obligations[j], &results[j]);
    pad_hash_str(&h, fallback_reason);
    sha3_256_finalize(&h, out);
}

bool vcs_proof_admission_run_batch(
    const struct vcs_proof_admission_context *ctx,
    const struct vcs_proof_change *changes, size_t change_count,
    const struct vcs_proof_obligation *obligations, size_t obligation_count,
    struct vcs_proof_admission_result *results,
    struct vcs_proof_batch_report *report)
{
    if (!report) LOG_RETURN(false, PAD_LOG, "batch admission: no report buffer");
    if (!pad_batch_buffers_disjoint(ctx, changes, change_count, obligations,
                                    obligation_count, results, report))
        LOG_RETURN(false, PAD_LOG,
                   "batch admission: aliased or overflowing buffers");
    memset(report, 0, sizeof(*report));
    report->fallback_reason = VCS_PROOF_FALLBACK_POLICY;
    if (!ctx || !ctx->receiver ||
        !pad_batch_changes_valid(changes, change_count) ||
        !pad_batch_obligations_valid(obligations, obligation_count, results))
        LOG_RETURN(false, PAD_LOG,
                   "batch admission: arguments invalid (changes=%zu obs=%zu)",
                   change_count, obligation_count);
    pad_batch_summarize_changes(changes, change_count, report);
    bool any_unknown = report->unknown_scope_count > 0u;
    struct pad_flags flags = {0};
    for (size_t j = 0; j < obligation_count; j++) {
        struct vcs_proof_admission_result *res = &results[j];
        memset(res, 0, sizeof(*res));
        pad_decide(ctx, &obligations[j], res, &flags);
        pad_batch_apply_scope(changes, change_count, any_unknown,
                              &obligations[j], res);
        pad_batch_count(&obligations[j], res, report);
    }
    report->fallback_reason = pad_batch_fallback(report, &flags);
    pad_batch_plan_digest(ctx->policy, changes, change_count, obligations,
                          obligation_count, results, report->fallback_reason,
                          report->plan_root);
    return true;
}

static bool pad_fallback_token_valid(const char *s)
{
    if (!s[0]) return false;
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x21u || c > 0x7eu) return false;
    }
    return true;
}

bool vcs_proof_admission_batch_report_line(
    const struct vcs_proof_batch_report *report, char *buf, size_t cap)
{
    if (!buf || cap == 0u)
        LOG_RETURN(false, PAD_LOG, "Cannot format the batch proof report: provide a nonempty output buffer.");
    if (!report) {
        buf[0] = '\0';
        LOG_RETURN(false, PAD_LOG, "Cannot format the batch proof report: provide a report.");
    }
    const char *why = report->fallback_reason ? report->fallback_reason :
                                                VCS_PROOF_FALLBACK_POLICY;
    if (pad_overlaps(buf, cap, report, sizeof(*report)) ||
        pad_overlaps(buf, cap, why, strlen(why) + 1u))
        LOG_RETURN(false, PAD_LOG, "Cannot format the batch proof report: output buffer overlaps report storage.");
    buf[0] = '\0';
    if (report->fallback_reason && !pad_fallback_token_valid(why))
        LOG_RETURN(false, PAD_LOG, "Cannot format the batch proof report: invalid fallback_reason token.");
    char plan_hex[65];
    zcl_hex_encode(report->plan_root, VCS_PROOF_ROOT_BYTES, plan_hex);
    int n = snprintf(buf, cap,
                     "components=%u contract_changes=%u unknown_scope=%u "
                     "build_actions_invalidated=%u/%u "
                     "proof_obligations_invalidated=%u/%u proofs_reused=%u "
                     "proofs_fresh=%u proofs_refused=%u "
                     "integration_edges_rerun=%u plan_root=%s "
                     "fallback_reason=%s",
                     report->component_count, report->contract_changes,
                     report->unknown_scope_count,
                     report->build_invalidated, report->build_total,
                     report->proof_invalidated, report->proof_total,
                     report->proofs_reused, report->proofs_fresh,
                     report->proofs_refused,
                     report->integration_edges_rerun, plan_hex, why);
    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        LOG_RETURN(false, PAD_LOG, "Cannot format the batch proof report in %zu bytes; retry with a larger output buffer.", cap);
    }
    return true;
}
