/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure-integer passive advisory collective learning pilot measurement
 * engine (P5) with deterministic preregistered calibration/held-out split,
 * strict ex-ante & binding validation, and checked economics/generalization
 * folds. Zero floats, zero libm, zero money/tokens, zero model leaderboards. */
#include "vcs/zcode_forecast_market.h"

#include "base/bytes.h"
#include "base/checked.h"
#include "crypto/sha3.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

struct pilot_order_entry {
    size_t idx;
    uint8_t split_hash[32];
    uint8_t subject_root[32];
    uint8_t resolved_basis_root[32];
};

struct pilot_arm_eval {
    bool valid;
    uint16_t prob_bp;
    bool has_cost;
    uint64_t cost_micro_usd;
    bool has_invocations;
    uint32_t invocation_count;
    bool has_recomputation;
    uint32_t proof_reuse_count;
    uint32_t duplicate_actions;
};

static bool pilot_disjoint(const void *dst, size_t dst_len,
                           const void *src, size_t src_len)
{
    if (!dst || !src || dst_len == 0 || src_len == 0) return true;
    uintptr_t d0 = (uintptr_t)dst;
    uintptr_t s0 = (uintptr_t)src;
    if (d0 > UINTPTR_MAX - dst_len || s0 > UINTPTR_MAX - src_len) return false;
    return (d0 + dst_len <= s0) || (s0 + src_len <= d0);
}

static bool pilot_i64_add(int64_t a, int64_t b, int64_t *out)
{
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) {
        *out = 0;
        return false;
    }
    *out = a + b;
    return true;
}

static bool pilot_i64_sub(int64_t a, int64_t b, int64_t *out)
{
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) {
        *out = 0;
        return false;
    }
    *out = a - b;
    return true;
}

static void pilot_mul_u64(uint64_t a, uint64_t b,
                          uint64_t *hi_out, uint64_t *lo_out)
{
    uint64_t a_lo = a & 0xffffffffu;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xffffffffu;
    uint64_t b_hi = b >> 32;
    uint64_t p0 = a_lo * b_lo;
    uint64_t p1 = a_lo * b_hi;
    uint64_t p2 = a_hi * b_lo;
    uint64_t p3 = a_hi * b_hi;
    uint64_t mid = (p0 >> 32) + (p1 & 0xffffffffu) + (p2 & 0xffffffffu);
    *lo_out = (p0 & 0xffffffffu) | (mid << 32);
    *hi_out = p3 + (p1 >> 32) + (p2 >> 32) + (mid >> 32);
}

static bool pilot_signed_mul_div_round(int64_t num, uint64_t scale,
                                       uint64_t denom, int64_t *out)
{
    *out = 0;
    if (denom == 0) return false;
    bool neg = num < 0;
    uint64_t mag = neg ? (uint64_t)(-(num + 1)) + 1u : (uint64_t)num;
    uint64_t hi = 0;
    uint64_t lo = 0;
    pilot_mul_u64(mag, scale, &hi, &lo);
    uint64_t half = denom >> 1;
    uint64_t lo_rounded = lo + half;
    if (lo_rounded < lo) {
        if (hi == UINT64_MAX) return false;
        hi++;
    }
    lo = lo_rounded;
    if (hi >= denom) return false;
    uint64_t q = 0;
    uint64_t rem = hi;
    for (int bit = 63; bit >= 0; bit--) {
        bool carry = (rem >> 63) != 0;
        rem = (rem << 1) | ((lo >> bit) & 1u);
        if (carry || rem >= denom) {
            rem -= denom;
            q |= UINT64_C(1) << bit;
        }
    }
    if (!neg) {
        if (q > (uint64_t)INT64_MAX) return false;
        *out = (int64_t)q;
        return true;
    }
    if (q > (uint64_t)INT64_MAX + 1u) return false;
    *out = (q == (uint64_t)INT64_MAX + 1u) ? INT64_MIN : -(int64_t)q;
    return true;
}

static bool pilot_question_aliases_out(
    const struct vcs_zcode_forecast_pilot_question_v1 *q,
    const struct vcs_zcode_forecast_pilot_report_v1 *out)
{
    size_t h_bytes = 0;
    if (q->history && q->history_count > 0 &&
        (!zcl_size_mul(q->history_count, sizeof(*q->history), &h_bytes) ||
         !pilot_disjoint(out, sizeof(*out), q->history, h_bytes)))
        return true;
    for (size_t a = 0; a < VCS_ZCODE_FORECAST_PILOT_ARM_COUNT; a++) {
        const struct vcs_zcode_forecast_pilot_arm_input_v1 *arm = &q->arms[a];
        size_t f_bytes = 0;
        if (arm->forecasts && arm->forecast_count > 0 &&
            (!zcl_size_mul(arm->forecast_count, sizeof(*arm->forecasts),
                           &f_bytes) ||
             !pilot_disjoint(out, sizeof(*out), arm->forecasts, f_bytes)))
            return true;
        if (arm->usage.binding &&
            !pilot_disjoint(out, sizeof(*out), arm->usage.binding,
                            sizeof(*arm->usage.binding)))
            return true;
    }
    return false;
}

static bool pilot_input_aliases_out(
    const struct vcs_zcode_forecast_pilot_input_v1 *input,
    const struct vcs_zcode_forecast_pilot_report_v1 *out)
{
    if (!pilot_disjoint(out, sizeof(*out), input, sizeof(*input))) return true;
    if (!input->questions) return false;
    if (input->question_count == 0)
        return !pilot_disjoint(out, sizeof(*out), input->questions,
                               sizeof(*input->questions));
    size_t q_bytes = 0;
    if (!zcl_size_mul(input->question_count, sizeof(*input->questions),
                      &q_bytes) ||
        !pilot_disjoint(out, sizeof(*out), input->questions, q_bytes))
        return true;
    if (input->question_count > VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS)
        return false;
    for (size_t i = 0; i < input->question_count; i++) {
        if (pilot_question_aliases_out(&input->questions[i], out)) return true;
    }
    return false;
}

static enum vcs_zcode_forecast_error pilot_validate_forecast_item(
    const struct vcs_zcode_forecast_pilot_question_v1 *q,
    const struct vcs_zcode_forecast_ensemble_item_v1 *it)
{
    uint8_t froot[32];
    enum vcs_zcode_forecast_error err =
        vcs_zcode_forecast_root(&it->forecast, froot);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    if (memcmp(it->forecast.subject_root, q->subject_root, 32) != 0 ||
        memcmp(it->forecast.resolved_basis_root,
               q->resolved_basis_root, 32) != 0 ||
        memcmp(it->forecast.focus_root, q->focus_root, 32) != 0 ||
        memcmp(it->forecast.story_graph_root, q->story_graph_root, 32) != 0 ||
        memcmp(it->forecast.attention_bid_root,
               q->attention_bid_root, 32) != 0 ||
        it->evidence_count > VCS_ZCODE_FORECAST_MARKET_MAX_EVIDENCE_PER_ITEM)
        return VCS_ZCODE_FORECAST_BINDING;
    if (it->has_provenance) {
        err = vcs_zcode_forecast_provenance_validate(&it->provenance);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        if (memcmp(it->provenance.forecast_root, froot, 32) != 0)
            return VCS_ZCODE_FORECAST_BINDING;
    }
    return VCS_ZCODE_FORECAST_OK;
}

static enum vcs_zcode_forecast_error pilot_validate_arm_items(
    const struct vcs_zcode_forecast_pilot_question_v1 *q, size_t arm_idx)
{
    const struct vcs_zcode_forecast_pilot_arm_input_v1 *arm = &q->arms[arm_idx];
    if (!arm->present ||
        arm_idx == VCS_ZCODE_FORECAST_PILOT_ARM_DETERMINISTIC)
        return arm->forecast_count == 0 ? VCS_ZCODE_FORECAST_OK
                                        : VCS_ZCODE_FORECAST_BINDING;
    if (arm_idx == VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL) {
        if (arm->forecast_count == 0 ||
            arm->forecast_count > VCS_ZCODE_FORECAST_MARKET_MAX_ENSEMBLE ||
            !arm->forecasts)
            return VCS_ZCODE_FORECAST_BINDING;
    } else if (arm->forecast_count != 1u || !arm->forecasts) {
        return VCS_ZCODE_FORECAST_BINDING;
    }
    for (size_t k = 0; k < arm->forecast_count; k++) {
        enum vcs_zcode_forecast_error err =
            pilot_validate_forecast_item(q, &arm->forecasts[k]);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
    }
    return VCS_ZCODE_FORECAST_OK;
}

static enum vcs_zcode_forecast_error pilot_validate_question_roots(
    const struct vcs_zcode_forecast_pilot_input_v1 *input,
    const struct vcs_zcode_forecast_pilot_question_v1 *q)
{
    if (memcmp(q->preregistration_root, input->preregistration_root, 32) != 0)
        return VCS_ZCODE_FORECAST_BINDING;
    if (!zcl_bytes_any_set(q->subject_root, 32) ||
        !zcl_bytes_any_set(q->resolved_basis_root, 32) ||
        !zcl_bytes_any_set(q->focus_root, 32) ||
        !zcl_bytes_any_set(q->story_graph_root, 32) ||
        !zcl_bytes_any_set(q->attention_bid_root, 32) ||
        !zcl_bytes_any_set(q->receipt_root, 32))
        return VCS_ZCODE_FORECAST_ROOT_ZERO;
    if (memcmp(q->outcome.subject_root, q->subject_root, 32) != 0 ||
        memcmp(q->outcome.resolved_basis_root,
               q->resolved_basis_root, 32) != 0 ||
        memcmp(q->outcome.evidence_root, q->receipt_root, 32) != 0)
        return VCS_ZCODE_FORECAST_BINDING;
    return VCS_ZCODE_FORECAST_OK;
}

static enum vcs_zcode_forecast_error pilot_validate_question(
    const struct vcs_zcode_forecast_pilot_input_v1 *input,
    const struct vcs_zcode_forecast_pilot_question_v1 *q)
{
    enum vcs_zcode_forecast_error err = pilot_validate_question_roots(input, q);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    if (q->outcome.outcome != VCS_ZCODE_FORECAST_OUTCOME_TRUE &&
        q->outcome.outcome != VCS_ZCODE_FORECAST_OUTCOME_FALSE)
        return VCS_ZCODE_FORECAST_UNRESOLVED;
    if (q->outcome.resolved_unix <= 0 || q->event_start_unix < 0 ||
        q->h0_cutoff_unix < 0 ||
        (q->h0_cutoff_unix > 0 &&
         (q->h0_cutoff_unix > q->outcome.resolved_unix ||
          (q->event_start_unix > 0 &&
           q->h0_cutoff_unix > q->event_start_unix))))
        return VCS_ZCODE_FORECAST_TIMESTAMP;
    if (q->history_count > 0 && !q->history) return VCS_ZCODE_FORECAST_NULL;
    for (size_t a = 0; a < VCS_ZCODE_FORECAST_PILOT_ARM_COUNT; a++) {
        err = pilot_validate_arm_items(q, a);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
    }
    return VCS_ZCODE_FORECAST_OK;
}

static int pilot_cmp_order_entry(const void *lhs, const void *rhs)
{
    const struct pilot_order_entry *a = (const struct pilot_order_entry *)lhs;
    const struct pilot_order_entry *b = (const struct pilot_order_entry *)rhs;
    int c = memcmp(a->split_hash, b->split_hash, 32);
    if (c != 0) return c;
    c = memcmp(a->subject_root, b->subject_root, 32);
    if (c != 0) return c;
    return memcmp(a->resolved_basis_root, b->resolved_basis_root, 32);
}

static enum vcs_zcode_forecast_error pilot_build_canonical_split(
    const struct vcs_zcode_forecast_pilot_input_v1 *input,
    struct pilot_order_entry entries[VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS],
    uint8_t manifest_root[32])
{
    static const char split_domain[] = VCS_ZCODE_FORECAST_PILOT_SPLIT_DOMAIN;
    static const char man_domain[] = VCS_ZCODE_FORECAST_PILOT_MANIFEST_DOMAIN;
    size_t n = input->question_count;
    for (size_t i = 0; i < n; i++) {
        const struct vcs_zcode_forecast_pilot_question_v1 *q =
            &input->questions[i];
        entries[i].idx = i;
        memcpy(entries[i].subject_root, q->subject_root, 32);
        memcpy(entries[i].resolved_basis_root, q->resolved_basis_root, 32);
        struct sha3_256_ctx sha;
        sha3_256_init(&sha);
        sha3_256_write(&sha, (const uint8_t *)split_domain,
                       sizeof(split_domain));
        sha3_256_write(&sha, input->preregistration_root, 32);
        sha3_256_write(&sha, q->subject_root, 32);
        sha3_256_write(&sha, q->resolved_basis_root, 32);
        sha3_256_finalize(&sha, entries[i].split_hash);
    }
    qsort(entries, n, sizeof(entries[0]), pilot_cmp_order_entry);
    for (size_t i = 1; i < n; i++) {
        if (memcmp(entries[i - 1u].subject_root,
                   entries[i].subject_root, 32) == 0 &&
            memcmp(entries[i - 1u].resolved_basis_root,
                   entries[i].resolved_basis_root, 32) == 0)
            return VCS_ZCODE_FORECAST_BINDING;
    }
    size_t cal_n = n / 2u;
    struct sha3_256_ctx msha;
    sha3_256_init(&msha);
    sha3_256_write(&msha, (const uint8_t *)man_domain, sizeof(man_domain));
    sha3_256_write(&msha, input->preregistration_root, 32);
    for (size_t r = 0; r < n; r++) {
        uint8_t tag = (r >= cal_n) ? 1u : 0u;
        sha3_256_write(&msha, &tag, 1u);
        sha3_256_write(&msha, entries[r].subject_root, 32);
        sha3_256_write(&msha, entries[r].resolved_basis_root, 32);
    }
    sha3_256_finalize(&msha, manifest_root);
    return VCS_ZCODE_FORECAST_OK;
}

static bool pilot_usage_binding_ok(
    const struct vcs_zcode_forecast_pilot_usage_v1 *u)
{
    if (u->binding_ambiguous) return false;
    if (!u->binding) return true;
    return zcl_bytes_any_set(u->binding->task_root, 32) &&
        u->binding->attempt_id > 0 &&
        zcl_bytes_any_set(u->binding->fleet_cost_receipt_root, 32);
}

static void pilot_record_ex_ante_exclusion(
    enum vcs_zcode_forecast_error err,
    struct vcs_zcode_forecast_pilot_arm_report_v1 *arm_rep)
{
    if (err == VCS_ZCODE_FORECAST_POST_HOC)
        arm_rep->excluded_post_hoc_count++;
    else if (err == VCS_ZCODE_FORECAST_EXPIRED)
        arm_rep->excluded_expired_count++;
    else
        arm_rep->excluded_ineligible_count++;
}

static void pilot_eval_multi_model(
    const struct vcs_zcode_forecast_pilot_question_v1 *q,
    const struct vcs_zcode_forecast_pilot_arm_input_v1 *arm,
    struct vcs_zcode_forecast_pilot_arm_report_v1 *arm_rep,
    struct pilot_arm_eval *ev)
{
    for (size_t k = 0; k < arm->forecast_count; k++) {
        enum vcs_zcode_forecast_error err = vcs_zcode_forecast_check_ex_ante(
            &arm->forecasts[k].forecast, q->event_start_unix,
            q->outcome.resolved_unix);
        if (err != VCS_ZCODE_FORECAST_OK) {
            pilot_record_ex_ante_exclusion(err, arm_rep);
            return;
        }
    }
    struct vcs_zcode_forecast_ensemble_v1 ens;
    if (vcs_zcode_forecast_ensemble_compute(arm->forecasts, arm->forecast_count,
                                            &ens) != VCS_ZCODE_FORECAST_OK) {
        arm_rep->excluded_ineligible_count++;
        return;
    }
    if (arm_rep->min_cluster_count == 0 ||
        ens.cluster_count < arm_rep->min_cluster_count)
        arm_rep->min_cluster_count = ens.cluster_count;
    if (arm_rep->min_n_eff_bp == 0 || ens.n_eff_bp < arm_rep->min_n_eff_bp)
        arm_rep->min_n_eff_bp = ens.n_eff_bp;
    if (ens.raw_count < 2u || ens.cluster_count < 2u ||
        ens.unattested_count != 0 || ens.n_eff_bp <= 10000u) {
        arm_rep->excluded_echo_count++;
        return;
    }
    ev->valid = true;
    ev->prob_bp = ens.weighted_prob_bp;
}

static void pilot_eval_arm(
    const struct vcs_zcode_forecast_pilot_question_v1 *q, size_t arm_idx,
    const struct vcs_zcode_forecast_baseline_h0_v1 *h0,
    struct vcs_zcode_forecast_pilot_arm_report_v1 *arm_rep,
    struct pilot_arm_eval *ev)
{
    memset(ev, 0, sizeof(*ev));
    const struct vcs_zcode_forecast_pilot_arm_input_v1 *arm = &q->arms[arm_idx];
    bool u_ok = pilot_usage_binding_ok(&arm->usage);
    ev->has_cost = u_ok && arm->usage.has_cost;
    ev->cost_micro_usd = ev->has_cost ? arm->usage.cost_micro_usd : 0;
    ev->has_invocations = u_ok && arm->usage.has_invocations;
    ev->invocation_count = ev->has_invocations ? arm->usage.invocation_count : 0;
    ev->has_recomputation = arm->usage.has_recomputation;
    ev->proof_reuse_count = arm->usage.proof_reuse_count;
    ev->duplicate_actions = arm->usage.duplicate_actions;
    if (!arm->present) {
        arm_rep->excluded_ineligible_count++;
        return;
    }
    if (arm_idx == VCS_ZCODE_FORECAST_PILOT_ARM_DETERMINISTIC) {
        if (!h0->available) {
            arm_rep->excluded_ineligible_count++;
            return;
        }
        ev->valid = true;
        ev->prob_bp = h0->prob_bp;
        return;
    }
    if (arm_idx == VCS_ZCODE_FORECAST_PILOT_ARM_MULTI_MODEL) {
        pilot_eval_multi_model(q, arm, arm_rep, ev);
        return;
    }
    const struct vcs_zcode_forecast_v1 *fc = &arm->forecasts[0].forecast;
    enum vcs_zcode_forecast_error err = vcs_zcode_forecast_check_ex_ante(
        fc, q->event_start_unix, q->outcome.resolved_unix);
    if (err != VCS_ZCODE_FORECAST_OK) {
        pilot_record_ex_ante_exclusion(err, arm_rep);
        return;
    }
    if (arm_idx == VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL) {
        if (!arm->lesson_relevant) {
            arm_rep->excluded_ineligible_count++;
            return;
        }
        if (arm->evidence_receipt_unix <= 0 ||
            arm->evidence_receipt_unix >= fc->created_unix) {
            arm_rep->excluded_post_hoc_count++;
            return;
        }
    }
    ev->valid = true;
    ev->prob_bp = fc->prob_bp;
}

static enum vcs_zcode_forecast_error pilot_split_add(
    struct vcs_zcode_forecast_pilot_split_metrics_v1 *s,
    uint32_t h0_log, uint32_t arm_log,
    bool has_cost, uint64_t cost_micro_usd)
{
    int64_t delta = (int64_t)h0_log - (int64_t)arm_log;
    if (!zcl_u64_add(s->h0_sum_log_mnat, h0_log, &s->h0_sum_log_mnat) ||
        !zcl_u64_add(s->arm_sum_log_mnat, arm_log, &s->arm_sum_log_mnat) ||
        !pilot_i64_add(s->gain_mnat, delta, &s->gain_mnat))
        return VCS_ZCODE_FORECAST_OVERFLOW;
    s->scored_count++;
    if (has_cost) {
        if (!zcl_u64_add(s->cost_micro_usd, cost_micro_usd, &s->cost_micro_usd))
            return VCS_ZCODE_FORECAST_OVERFLOW;
        s->cost_known_count++;
    }
    return VCS_ZCODE_FORECAST_OK;
}

static enum vcs_zcode_forecast_error pilot_split_finalize(
    struct vcs_zcode_forecast_pilot_split_metrics_v1 *s)
{
    if (s->expected_count == 0 || s->scored_count != s->expected_count) {
        uint32_t exp = s->expected_count;
        uint32_t sc = s->scored_count;
        uint32_t ck = s->cost_known_count;
        memset(s, 0, sizeof(*s));
        s->expected_count = exp;
        s->scored_count = sc;
        s->cost_known_count = ck;
        return VCS_ZCODE_FORECAST_OK;
    }
    s->available = true;
    uint64_t m = s->scored_count;
    uint64_t half = m / 2u;
    s->h0_mean_log_mnat = (uint32_t)((s->h0_sum_log_mnat + half) / m);
    s->arm_mean_log_mnat = (uint32_t)((s->arm_sum_log_mnat + half) / m);
    if (!pilot_signed_mul_div_round(s->gain_mnat, 1u, m, &s->mean_gain_mnat))
        return VCS_ZCODE_FORECAST_OVERFLOW;
    if (s->cost_known_count == s->expected_count) {
        s->has_cost_total = true;
        if (s->cost_micro_usd > 0) {
            if (!pilot_signed_mul_div_round(
                    s->gain_mnat, VCS_ZCODE_FORECAST_PILOT_RATIO_SCALE,
                    s->cost_micro_usd, &s->gain_per_micro_usd_e6))
                return VCS_ZCODE_FORECAST_OVERFLOW;
            s->has_gain_per_micro_usd_e6 = true;
        }
    } else {
        s->cost_micro_usd = 0;
    }
    return VCS_ZCODE_FORECAST_OK;
}

struct pilot_elim_state {
    bool inv_complete;
    bool cost_complete;
    uint32_t elim_count;
    uint64_t elim_cost;
    bool recomp_complete;
    uint64_t proof_reuses;
    uint64_t dup_actions;
};

static enum vcs_zcode_forecast_error pilot_fold_elimination(
    const struct vcs_zcode_forecast_pilot_question_v1 *q,
    const struct pilot_arm_eval *ret_ev,
    const struct pilot_arm_eval *single_ev,
    struct pilot_elim_state *st)
{
    if (!ret_ev->valid || !ret_ev->has_recomputation) {
        st->recomp_complete = false;
    } else if (!zcl_u64_add(st->proof_reuses, ret_ev->proof_reuse_count,
                            &st->proof_reuses) ||
               !zcl_u64_add(st->dup_actions, ret_ev->duplicate_actions,
                            &st->dup_actions)) {
        return VCS_ZCODE_FORECAST_OVERFLOW;
    }
    if (!ret_ev->valid || !single_ev->valid ||
        !ret_ev->has_invocations || !single_ev->has_invocations) {
        st->inv_complete = false;
        st->cost_complete = false;
        return VCS_ZCODE_FORECAST_OK;
    }
    if (q->arms[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL].verified_reuse &&
        ret_ev->invocation_count == 0 && single_ev->invocation_count >= 1u) {
        st->elim_count++;
        if (!single_ev->has_cost) {
            st->cost_complete = false;
        } else if (!zcl_u64_add(st->elim_cost, single_ev->cost_micro_usd,
                                &st->elim_cost)) {
            return VCS_ZCODE_FORECAST_OVERFLOW;
        }
    }
    return VCS_ZCODE_FORECAST_OK;
}

static enum vcs_zcode_forecast_error pilot_fold_question(
    const struct vcs_zcode_forecast_pilot_input_v1 *input,
    const struct vcs_zcode_forecast_pilot_question_v1 *q,
    bool is_heldout,
    struct vcs_zcode_forecast_pilot_report_v1 *out,
    struct pilot_elim_state *elim)
{
    int64_t cutoff = q->h0_cutoff_unix > 0 ? q->h0_cutoff_unix
        : (q->event_start_unix > 0 ? q->event_start_unix
                                   : q->outcome.resolved_unix);
    struct vcs_zcode_forecast_baseline_h0_v1 h0;
    vcs_zcode_forecast_baseline_h0_compute(
        q->history, q->history_count, q->history_capped,
        q->history_omitted_rows, cutoff, input->h0_window_n,
        input->h0_min_samples, &h0);
    bool outcome_true = q->outcome.outcome == VCS_ZCODE_FORECAST_OUTCOME_TRUE;
    uint32_t h0_log = 0;
    if (!h0.available) {
        out->h0_unavailable_count++;
    } else if (vcs_zcode_forecast_log_loss_mnat(
                   h0.prob_bp, outcome_true, &h0_log) != VCS_ZCODE_FORECAST_OK) {
        return VCS_ZCODE_FORECAST_PROB_RANGE;
    }
    struct pilot_arm_eval evs[VCS_ZCODE_FORECAST_PILOT_ARM_COUNT];
    for (size_t a = 0; a < VCS_ZCODE_FORECAST_PILOT_ARM_COUNT; a++) {
        struct vcs_zcode_forecast_pilot_arm_report_v1 *ar = &out->arms[a];
        pilot_eval_arm(q, a, &h0, ar, &evs[a]);
        if (!evs[a].valid || !h0.available) {
            out->excluded_row_count++;
            continue;
        }
        uint32_t arm_log = 0;
        if (vcs_zcode_forecast_log_loss_mnat(
                evs[a].prob_bp, outcome_true, &arm_log) != VCS_ZCODE_FORECAST_OK)
            return VCS_ZCODE_FORECAST_PROB_RANGE;
        struct vcs_zcode_forecast_pilot_split_metrics_v1 *sp =
            is_heldout ? &ar->heldout : &ar->calibration;
        enum vcs_zcode_forecast_error err = pilot_split_add(
            &ar->total, h0_log, arm_log, evs[a].has_cost,
            evs[a].cost_micro_usd);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        err = pilot_split_add(sp, h0_log, arm_log, evs[a].has_cost,
                              evs[a].cost_micro_usd);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
    }
    return pilot_fold_elimination(
        q, &evs[VCS_ZCODE_FORECAST_PILOT_ARM_RETRIEVAL],
        &evs[VCS_ZCODE_FORECAST_PILOT_ARM_SINGLE_MODEL], elim);
}

static enum vcs_zcode_forecast_error pilot_finalize_arm(
    struct vcs_zcode_forecast_pilot_arm_report_v1 *ar)
{
    enum vcs_zcode_forecast_error err = pilot_split_finalize(&ar->total);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    err = pilot_split_finalize(&ar->calibration);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    err = pilot_split_finalize(&ar->heldout);
    if (err != VCS_ZCODE_FORECAST_OK) return err;
    ar->complete = ar->total.available &&
        ar->excluded_post_hoc_count == 0 &&
        ar->excluded_expired_count == 0 &&
        ar->excluded_echo_count == 0 &&
        ar->excluded_ineligible_count == 0;
    if (ar->calibration.available && ar->heldout.available) {
        if (!pilot_i64_sub(ar->calibration.mean_gain_mnat,
                           ar->heldout.mean_gain_mnat,
                           &ar->generalization_gap_mnat))
            return VCS_ZCODE_FORECAST_OVERFLOW;
        ar->has_generalization_gap = true;
    }
    return VCS_ZCODE_FORECAST_OK;
}

static enum vcs_zcode_forecast_error pilot_finalize_report(
    struct vcs_zcode_forecast_pilot_report_v1 *out,
    const struct pilot_elim_state *elim)
{
    bool all_complete = out->h0_unavailable_count == 0;
    for (size_t a = 0; a < VCS_ZCODE_FORECAST_PILOT_ARM_COUNT; a++) {
        enum vcs_zcode_forecast_error err = pilot_finalize_arm(&out->arms[a]);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
        if (!out->arms[a].complete) all_complete = false;
    }
    out->complete = all_complete;
    if (elim->inv_complete) {
        out->has_eliminated_inference = true;
        out->eliminated_inference_count = elim->elim_count;
        if (elim->cost_complete) {
            out->has_eliminated_inference_cost = true;
            out->eliminated_inference_micro_usd = elim->elim_cost;
        }
    }
    if (elim->recomp_complete) {
        out->has_avoided_recomputation = true;
        out->avoided_recomputation_count = elim->proof_reuses;
        out->duplicate_actions_count = elim->dup_actions;
    }
    return VCS_ZCODE_FORECAST_OK;
}

enum vcs_zcode_forecast_error vcs_zcode_forecast_pilot_measure(
    const struct vcs_zcode_forecast_pilot_input_v1 *input,
    struct vcs_zcode_forecast_pilot_report_v1 *out)
{
    if (!out) return VCS_ZCODE_FORECAST_NULL;
    if (!input) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_FORECAST_NULL;
    }
    if (pilot_input_aliases_out(input, out)) return VCS_ZCODE_FORECAST_ALIAS;
    memset(out, 0, sizeof(*out));

    if (!input->questions) return VCS_ZCODE_FORECAST_NULL;
    if (input->question_count == 0 ||
        input->question_count > VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS)
        return VCS_ZCODE_FORECAST_BINDING;
    if (!zcl_bytes_any_set(input->preregistration_root, 32))
        return VCS_ZCODE_FORECAST_ROOT_ZERO;

    for (size_t i = 0; i < input->question_count; i++) {
        enum vcs_zcode_forecast_error err =
            pilot_validate_question(input, &input->questions[i]);
        if (err != VCS_ZCODE_FORECAST_OK) return err;
    }

    struct pilot_order_entry order[VCS_ZCODE_FORECAST_PILOT_MAX_QUESTIONS];
    enum vcs_zcode_forecast_error err =
        pilot_build_canonical_split(input, order, out->split_manifest_root);
    if (err != VCS_ZCODE_FORECAST_OK) {
        memset(out, 0, sizeof(*out));
        return err;
    }

    out->advisory_only = true;
    out->question_count = (uint32_t)input->question_count;
    out->calibration_count = out->question_count / 2u;
    out->heldout_count = out->question_count - out->calibration_count;
    memcpy(out->preregistration_root, input->preregistration_root, 32);
    for (size_t a = 0; a < VCS_ZCODE_FORECAST_PILOT_ARM_COUNT; a++) {
        out->arms[a].arm_kind = (uint8_t)a;
        out->arms[a].total.expected_count = out->question_count;
        out->arms[a].calibration.expected_count = out->calibration_count;
        out->arms[a].heldout.expected_count = out->heldout_count;
    }

    struct pilot_elim_state elim = {
        .inv_complete = true,
        .cost_complete = true,
        .recomp_complete = true,
    };
    for (size_t r = 0; r < input->question_count; r++) {
        bool is_heldout = r >= out->calibration_count;
        err = pilot_fold_question(input, &input->questions[order[r].idx],
                                  is_heldout, out, &elim);
        if (err != VCS_ZCODE_FORECAST_OK) {
            memset(out, 0, sizeof(*out));
            return err;
        }
    }
    err = pilot_finalize_report(out, &elim);
    if (err != VCS_ZCODE_FORECAST_OK) {
        memset(out, 0, sizeof(*out));
        return err;
    }
    return VCS_ZCODE_FORECAST_OK;
}
