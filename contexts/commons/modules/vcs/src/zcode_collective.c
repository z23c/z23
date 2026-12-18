/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure integer C23 shared helpers and advisory BELIEF view
 * (zcl.collective.v1) over existing ZVCS forecasts. */
#include "zcode_collective_internal.h"

#include "base/bytes.h"
#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint8_t col_belief_magic[8] = {'Z','C','B','L','F','1','\r','\n'};
static const char col_belief_clusters_domain[] =
    "zcl.collective.v1:belief_clusters";

struct col_error_entry {
    enum vcs_zcode_collective_error error;
    const char *name;
};

static const struct col_error_entry col_error_table[] = {
    {VCS_ZCODE_COLLECTIVE_OK, "ok"},
    {VCS_ZCODE_COLLECTIVE_NULL, "null"},
    {VCS_ZCODE_COLLECTIVE_ALIAS, "alias"},
    {VCS_ZCODE_COLLECTIVE_WIRE_SIZE, "wire-size"},
    {VCS_ZCODE_COLLECTIVE_MAGIC, "magic"},
    {VCS_ZCODE_COLLECTIVE_VERSION_ERROR, "version"},
    {VCS_ZCODE_COLLECTIVE_RESERVED, "reserved"},
    {VCS_ZCODE_COLLECTIVE_AUTHORITY, "authority"},
    {VCS_ZCODE_COLLECTIVE_ROOT_ZERO, "root-zero"},
    {VCS_ZCODE_COLLECTIVE_SHAPE, "shape"},
    {VCS_ZCODE_COLLECTIVE_BINDING, "binding"},
    {VCS_ZCODE_COLLECTIVE_INCOMPLETE, "incomplete"},
    {VCS_ZCODE_COLLECTIVE_INSUFFICIENT, "insufficient"},
    {VCS_ZCODE_COLLECTIVE_CAPACITY, "capacity"},
    {VCS_ZCODE_COLLECTIVE_ORDER, "order"},
    {VCS_ZCODE_COLLECTIVE_RANGE, "range"},
};

const char *vcs_zcode_collective_error_string(
    enum vcs_zcode_collective_error error)
{
    for (size_t i = 0;
         i < sizeof(col_error_table) / sizeof(col_error_table[0]); i++) {
        if (col_error_table[i].error == error) return col_error_table[i].name;
    }
    return "unknown";
}

enum vcs_zcode_collective_error zcl_col_check_disjoint(
    const void *a, size_t a_len, const void *b, size_t b_len)
{
    if (!a || !b || a_len == 0 || b_len == 0) return VCS_ZCODE_COLLECTIVE_OK;
    uintptr_t aa = (uintptr_t)a;
    uintptr_t ba = (uintptr_t)b;
    if (aa > UINTPTR_MAX - a_len || ba > UINTPTR_MAX - b_len)
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (aa < ba + b_len && ba < aa + a_len)
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    return VCS_ZCODE_COLLECTIVE_OK;
}

bool zcl_col_root_nonzero(const uint8_t root[32])
{
    return root != NULL && zcl_bytes_any_set(root, 32);
}

bool zcl_col_all_roots_nonzero(const uint8_t *const *roots, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        if (!zcl_col_root_nonzero(roots[i])) return false;
    }
    return true;
}

bool zcl_col_advisory_ok(bool advisory_only, bool may_execute,
                         bool may_accept, bool may_schedule)
{
    unsigned bad = (unsigned)(!advisory_only) | (unsigned)may_execute |
        (unsigned)may_accept | (unsigned)may_schedule;
    return bad == 0u;
}

enum vcs_zcode_collective_error zcl_col_prep_serialize(
    const void *obj, size_t obj_sz, uint8_t *out, size_t wire_len)
{
    if (!out) return VCS_ZCODE_COLLECTIVE_NULL;
    if (!obj) {
        memset(out, 0, wire_len);
        return VCS_ZCODE_COLLECTIVE_NULL;
    }
    if (zcl_col_check_disjoint(obj, obj_sz, out, wire_len) !=
        VCS_ZCODE_COLLECTIVE_OK)
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    memset(out, 0, wire_len);
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error zcl_col_prep_parse(
    const uint8_t *wire, size_t wire_len, size_t expect_len,
    const uint8_t magic[8], size_t auth_off, void *out, size_t out_sz)
{
    if (!out) return VCS_ZCODE_COLLECTIVE_NULL;
    if (!wire) {
        memset(out, 0, out_sz);
        return VCS_ZCODE_COLLECTIVE_NULL;
    }
    if (zcl_col_check_disjoint(wire, wire_len, out, out_sz) !=
        VCS_ZCODE_COLLECTIVE_OK)
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (wire_len != expect_len) {
        memset(out, 0, out_sz);
        return VCS_ZCODE_COLLECTIVE_WIRE_SIZE;
    }
    memset(out, 0, out_sz);
    if (memcmp(wire, magic, 8) != 0) return VCS_ZCODE_COLLECTIVE_MAGIC;
    if (wire[auth_off] != VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY)
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error zcl_col_object_root(
    const void *obj, size_t obj_sz, zcl_col_ser_fn ser,
    const char *domain, uint8_t *wire_buf, size_t wire_len, uint8_t out[32])
{
    if (!out) return VCS_ZCODE_COLLECTIVE_NULL;
    if (!obj) {
        memset(out, 0, 32);
        return VCS_ZCODE_COLLECTIVE_NULL;
    }
    if (zcl_col_check_disjoint(obj, obj_sz, out, 32) != VCS_ZCODE_COLLECTIVE_OK)
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    memset(out, 0, 32);
    enum vcs_zcode_collective_error err = ser(obj, wire_buf);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)domain, strlen(domain) + 1u);
    sha3_256_write(&sha, wire_buf, wire_len);
    sha3_256_finalize(&sha, out);
    return VCS_ZCODE_COLLECTIVE_OK;
}

uint16_t zcl_col_sort_lower_median_u16(uint16_t *vals, size_t count)
{
    if (!vals || count == 0u) return 0u;
    for (size_t i = 1; i < count; i++) {
        uint16_t key = vals[i];
        size_t j = i;
        while (j > 0 && vals[j - 1u] > key) {
            vals[j] = vals[j - 1u];
            j--;
        }
        vals[j] = key;
    }
    return vals[(count - 1u) / 2u];
}

enum vcs_zcode_collective_error zcl_col_sort_unique_roots(
    uint8_t (*roots)[32], size_t count)
{
    for (size_t i = 1; i < count; i++) {
        uint8_t key[32];
        memcpy(key, roots[i], 32);
        size_t j = i;
        while (j > 0 && memcmp(roots[j - 1u], key, 32) > 0) {
            memcpy(roots[j], roots[j - 1u], 32);
            j--;
        }
        memcpy(roots[j], key, 32);
    }
    for (size_t i = 1; i < count; i++) {
        if (memcmp(roots[i - 1u], roots[i], 32) == 0)
            return VCS_ZCODE_COLLECTIVE_SHAPE;
    }
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error zcl_col_check_root_list_ordered(
    const uint8_t (*roots)[32], size_t count, size_t cap, bool strict)
{
    for (size_t i = 0; i < count; i++) {
        if (!zcl_col_root_nonzero(roots[i]))
            return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
        if (i > 0) {
            int cmp = memcmp(roots[i - 1u], roots[i], 32);
            if (strict ? (cmp >= 0) : (cmp > 0))
                return VCS_ZCODE_COLLECTIVE_ORDER;
        }
    }
    for (size_t i = count; i < cap; i++) {
        if (zcl_col_root_nonzero(roots[i]))
            return VCS_ZCODE_COLLECTIVE_RESERVED;
    }
    return VCS_ZCODE_COLLECTIVE_OK;
}

/* ── View 1: BELIEF ─────────────────────────────────────────────────────── */

void vcs_zcode_belief_init(struct vcs_zcode_belief_view_v1 *view)
{
    if (!view) return;
    *view = (struct vcs_zcode_belief_view_v1){
        .schema_version = VCS_ZCODE_COLLECTIVE_VERSION,
        .status = VCS_ZCODE_BELIEF_INCOMPLETE,
        .advisory_only = true,
    };
}

static bool col_belief_expected_correlation(
    const struct vcs_zcode_belief_view_v1 *view)
{
    if (view->cluster_count < view->forecast_count) return true;
    uint64_t full_bp = (uint64_t)view->forecast_count *
        VCS_ZCODE_BELIEF_BP_SCALE;
    return view->status == VCS_ZCODE_BELIEF_COMPLETE &&
        (uint64_t)view->n_eff_bp < full_bp;
}

static enum vcs_zcode_collective_error col_belief_validate_counts(
    const struct vcs_zcode_belief_view_v1 *v)
{
    if (v->status != VCS_ZCODE_BELIEF_COMPLETE &&
        v->status != VCS_ZCODE_BELIEF_INCOMPLETE)
        return VCS_ZCODE_COLLECTIVE_SHAPE;
    bool bad_cnt = (v->forecast_count == 0u) |
        (v->forecast_count > VCS_ZCODE_BELIEF_MAX_FORECASTS) |
        (v->cluster_count == 0u) | (v->cluster_count > v->forecast_count) |
        (v->unresolved_count > v->forecast_count);
    if (bad_cnt) return VCS_ZCODE_COLLECTIVE_SHAPE;
    bool bad_prob = (v->min_prob_bp > v->median_prob_bp) |
        (v->median_prob_bp > v->max_prob_bp) |
        (v->max_prob_bp > VCS_ZCODE_FORECAST_PROB_BP_MAX);
    if (bad_prob) return VCS_ZCODE_COLLECTIVE_RANGE;
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_belief_validate(
    const struct vcs_zcode_belief_view_v1 *v)
{
    if (!v) return VCS_ZCODE_COLLECTIVE_NULL;
    if (v->schema_version != VCS_ZCODE_COLLECTIVE_VERSION)
        return VCS_ZCODE_COLLECTIVE_VERSION_ERROR;
    if (!zcl_col_advisory_ok(v->advisory_only, v->may_execute,
                             v->may_accept, v->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    enum vcs_zcode_collective_error err = col_belief_validate_counts(v);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    if (v->status == VCS_ZCODE_BELIEF_INCOMPLETE &&
        (v->n_eff_bp != 0u || v->bss_bp != 0))
        return VCS_ZCODE_COLLECTIVE_INCOMPLETE;
    unsigned diff = (unsigned)v->max_prob_bp - (unsigned)v->min_prob_bp;
    uint8_t exp_dis = (uint8_t)(diff > VCS_ZCODE_BELIEF_DISSENT_BP ? 1u : 0u);
    uint8_t exp_cor = (uint8_t)(col_belief_expected_correlation(v) ? 1u : 0u);
    if (v->dissent != exp_dis || v->correlation_disclosed != exp_cor)
        return VCS_ZCODE_COLLECTIVE_SHAPE;
    const uint8_t *const roots[] = {
        v->focus_root, v->subject_root, v->clusters_root
    };
    return zcl_col_all_roots_nonzero(roots, 3) ? VCS_ZCODE_COLLECTIVE_OK
                                               : VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
}

enum vcs_zcode_collective_error vcs_zcode_belief_serialize(
    const struct vcs_zcode_belief_view_v1 *v,
    uint8_t out[VCS_ZCODE_BELIEF_WIRE_BYTES])
{
    enum vcs_zcode_collective_error err =
        zcl_col_prep_serialize(v, sizeof(*v), out, VCS_ZCODE_BELIEF_WIRE_BYTES);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = vcs_zcode_belief_validate(v);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    memcpy(out + 0, col_belief_magic, 8);
    zcl_write_u16_le(out + 8, v->schema_version);
    out[10] = v->status;
    out[11] = VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY;
    out[12] = v->dissent;
    out[13] = v->correlation_disclosed;
    zcl_write_u16_le(out + 14, 0u);
    zcl_write_u16_le(out + 16, v->forecast_count);
    zcl_write_u16_le(out + 18, v->cluster_count);
    zcl_write_u16_le(out + 20, v->unresolved_count);
    zcl_write_u16_le(out + 22, v->min_prob_bp);
    zcl_write_u16_le(out + 24, v->max_prob_bp);
    zcl_write_u16_le(out + 26, v->median_prob_bp);
    zcl_write_u32_le(out + 28, v->n_eff_bp);
    zcl_write_i32_le(out + 32, v->bss_bp);
    memcpy(out + 36, v->focus_root, 32);
    memcpy(out + 68, v->subject_root, 32);
    memcpy(out + 100, v->clusters_root, 32);
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_belief_parse(
    const uint8_t *wire, size_t wire_len, struct vcs_zcode_belief_view_v1 *out)
{
    enum vcs_zcode_collective_error err = zcl_col_prep_parse(
        wire, wire_len, VCS_ZCODE_BELIEF_WIRE_BYTES, col_belief_magic,
        VCS_ZCODE_BELIEF_WIRE_AUTH_OFFSET, out, sizeof(*out));
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    if (zcl_read_u16_le(wire + 14) != 0u) return VCS_ZCODE_COLLECTIVE_RESERVED;

    out->schema_version = zcl_read_u16_le(wire + 8);
    out->status = wire[10];
    out->advisory_only = true;
    out->dissent = wire[12];
    out->correlation_disclosed = wire[13];
    out->forecast_count = zcl_read_u16_le(wire + 16);
    out->cluster_count = zcl_read_u16_le(wire + 18);
    out->unresolved_count = zcl_read_u16_le(wire + 20);
    out->min_prob_bp = zcl_read_u16_le(wire + 22);
    out->max_prob_bp = zcl_read_u16_le(wire + 24);
    out->median_prob_bp = zcl_read_u16_le(wire + 26);
    out->n_eff_bp = zcl_read_u32_le(wire + 28);
    out->bss_bp = zcl_read_i32_le(wire + 32);
    memcpy(out->focus_root, wire + 36, 32);
    memcpy(out->subject_root, wire + 68, 32);
    memcpy(out->clusters_root, wire + 100, 32);

    err = vcs_zcode_belief_validate(out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) memset(out, 0, sizeof(*out));
    return err;
}

static enum vcs_zcode_collective_error col_belief_ser_cb(
    const void *obj, uint8_t *wire)
{
    return vcs_zcode_belief_serialize(
        (const struct vcs_zcode_belief_view_v1 *)obj, wire);
}

enum vcs_zcode_collective_error vcs_zcode_belief_root(
    const struct vcs_zcode_belief_view_v1 *view, uint8_t out[32])
{
    uint8_t wire[VCS_ZCODE_BELIEF_WIRE_BYTES];
    return zcl_col_object_root(view, sizeof(*view), col_belief_ser_cb,
                               VCS_ZCODE_COLLECTIVE_DOMAIN,
                               wire, sizeof(wire), out);
}

struct col_belief_cluster {
    uint8_t basis_root[32];
    uint16_t probs[VCS_ZCODE_BELIEF_MAX_FORECASTS];
    uint16_t member_count;
    uint16_t rep_prob_bp;
};

static enum vcs_zcode_collective_error col_belief_check_outcome(
    const struct vcs_zcode_forecast_v1 *f,
    const struct vcs_zcode_forecast_outcome_v1 *o,
    uint16_t *unresolved_count)
{
    if (!o || o->outcome == VCS_ZCODE_FORECAST_OUTCOME_UNRESOLVED) {
        (*unresolved_count)++;
        return VCS_ZCODE_COLLECTIVE_OK;
    }
    if (o->outcome != VCS_ZCODE_FORECAST_OUTCOME_FALSE &&
        o->outcome != VCS_ZCODE_FORECAST_OUTCOME_TRUE)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    if (memcmp(o->subject_root, f->subject_root, 32) != 0 ||
        memcmp(o->resolved_basis_root, f->resolved_basis_root, 32) != 0)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    if (!zcl_col_root_nonzero(o->evidence_root))
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    if (zcl_col_root_nonzero(o->forecast_root)) {
        uint8_t f_root[32];
        if (vcs_zcode_forecast_root(f, f_root) != VCS_ZCODE_FORECAST_OK ||
            memcmp(o->forecast_root, f_root, 32) != 0)
            return VCS_ZCODE_COLLECTIVE_BINDING;
    }
    return VCS_ZCODE_COLLECTIVE_OK;
}

static enum vcs_zcode_collective_error col_belief_add_forecast(
    const uint8_t focus_root[32], const uint8_t subject_root[32],
    const struct vcs_zcode_forecast_v1 *f,
    const struct vcs_zcode_forecast_outcome_v1 *o,
    struct col_belief_cluster *clusters, size_t *cluster_count,
    uint16_t *unresolved)
{
    if (!zcl_col_advisory_ok(f->advisory_only, f->may_execute,
                             f->may_accept, f->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    enum vcs_zcode_forecast_error ferr = vcs_zcode_forecast_validate(f);
    if (ferr == VCS_ZCODE_FORECAST_ROOT_ZERO)
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    if (ferr != VCS_ZCODE_FORECAST_OK) return VCS_ZCODE_COLLECTIVE_BINDING;
    if (memcmp(f->focus_root, focus_root, 32) != 0 ||
        memcmp(f->subject_root, subject_root, 32) != 0)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    enum vcs_zcode_collective_error oerr =
        col_belief_check_outcome(f, o, unresolved);
    if (oerr != VCS_ZCODE_COLLECTIVE_OK) return oerr;

    size_t cid = *cluster_count;
    for (size_t c = 0; c < *cluster_count; c++) {
        if (memcmp(clusters[c].basis_root, f->resolved_basis_root, 32) == 0) {
            cid = c;
            break;
        }
    }
    if (cid == *cluster_count) {
        memset(&clusters[cid], 0, sizeof(clusters[cid]));
        memcpy(clusters[cid].basis_root, f->resolved_basis_root, 32);
        (*cluster_count)++;
    }
    clusters[cid].probs[clusters[cid].member_count++] = f->prob_bp;
    return VCS_ZCODE_COLLECTIVE_OK;
}

static void col_belief_sort_and_hash_clusters(
    struct col_belief_cluster *clusters, size_t cluster_count,
    uint16_t rep_probs[VCS_ZCODE_BELIEF_MAX_FORECASTS],
    uint8_t clusters_root_out[32])
{
    for (size_t i = 1; i < cluster_count; i++) {
        struct col_belief_cluster key = clusters[i];
        size_t j = i;
        while (j > 0 &&
               memcmp(clusters[j - 1u].basis_root, key.basis_root, 32) > 0) {
            clusters[j] = clusters[j - 1u];
            j--;
        }
        clusters[j] = key;
    }
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)col_belief_clusters_domain,
                   sizeof(col_belief_clusters_domain));
    uint8_t u16buf[2];
    zcl_write_u16_le(u16buf, (uint16_t)cluster_count);
    sha3_256_write(&sha, u16buf, 2);
    for (size_t i = 0; i < cluster_count; i++) {
        clusters[i].rep_prob_bp = zcl_col_sort_lower_median_u16(
            clusters[i].probs, clusters[i].member_count);
        rep_probs[i] = clusters[i].rep_prob_bp;
        sha3_256_write(&sha, clusters[i].basis_root, 32);
        zcl_write_u16_le(u16buf, clusters[i].member_count);
        sha3_256_write(&sha, u16buf, 2);
        zcl_write_u16_le(u16buf, clusters[i].rep_prob_bp);
        sha3_256_write(&sha, u16buf, 2);
    }
    sha3_256_finalize(&sha, clusters_root_out);
}

static bool col_belief_has_fixed_alias(
    const struct vcs_zcode_belief_view_v1 *out,
    const uint8_t focus_root[32], const uint8_t subject_root[32],
    const struct vcs_zcode_belief_calibration_digest_v1 *digest)
{
    unsigned bad = 0u;
    if (focus_root) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            out, sizeof(*out), focus_root, 32) != VCS_ZCODE_COLLECTIVE_OK);
    }
    if (subject_root) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            out, sizeof(*out), subject_root, 32) != VCS_ZCODE_COLLECTIVE_OK);
    }
    if (digest) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            out, sizeof(*out), digest, sizeof(*digest)) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    return bad != 0u;
}

static bool col_belief_has_array_alias(
    const struct vcs_zcode_belief_view_v1 *out,
    const struct vcs_zcode_forecast_v1 *forecasts,
    const struct vcs_zcode_forecast_outcome_v1 *outcomes,
    size_t forecast_count)
{
    unsigned bad = 0u;
    if (forecast_count > 0 && forecasts) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            out, sizeof(*out), forecasts,
            forecast_count * sizeof(*forecasts)) != VCS_ZCODE_COLLECTIVE_OK);
    }
    if (forecast_count > 0 && outcomes) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            out, sizeof(*out), outcomes,
            forecast_count * sizeof(*outcomes)) != VCS_ZCODE_COLLECTIVE_OK);
    }
    return bad != 0u;
}

static enum vcs_zcode_collective_error col_belief_check_args(
    const uint8_t focus_root[32], const uint8_t subject_root[32],
    const struct vcs_zcode_forecast_v1 *forecasts,
    const struct vcs_zcode_forecast_outcome_v1 *outcomes,
    size_t forecast_count,
    const struct vcs_zcode_belief_calibration_digest_v1 *digest,
    struct vcs_zcode_belief_view_v1 *out)
{
    if (col_belief_has_fixed_alias(out, focus_root, subject_root, digest))
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (forecast_count > VCS_ZCODE_BELIEF_MAX_FORECASTS) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_COLLECTIVE_CAPACITY;
    }
    if (col_belief_has_array_alias(out, forecasts, outcomes, forecast_count))
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    memset(out, 0, sizeof(*out));
    if (!focus_root || !subject_root || (forecast_count > 0 && !forecasts))
        return VCS_ZCODE_COLLECTIVE_NULL;
    if (!zcl_col_root_nonzero(focus_root) ||
        !zcl_col_root_nonzero(subject_root))
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    if (forecast_count == 0) return VCS_ZCODE_COLLECTIVE_SHAPE;
    if (digest && (memcmp(digest->focus_root, focus_root, 32) != 0 ||
                   memcmp(digest->subject_root, subject_root, 32) != 0))
        return VCS_ZCODE_COLLECTIVE_BINDING;
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_belief_project(
    const uint8_t focus_root[32],
    const uint8_t subject_root[32],
    const struct vcs_zcode_forecast_v1 *forecasts,
    const struct vcs_zcode_forecast_outcome_v1 *outcomes,
    size_t forecast_count,
    const struct vcs_zcode_belief_calibration_digest_v1 *digest,
    struct vcs_zcode_belief_view_v1 *out)
{
    if (!out) return VCS_ZCODE_COLLECTIVE_NULL;
    enum vcs_zcode_collective_error err = col_belief_check_args(
        focus_root, subject_root, forecasts, outcomes, forecast_count,
        digest, out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    struct col_belief_cluster clusters[VCS_ZCODE_BELIEF_MAX_FORECASTS];
    size_t cluster_count = 0;
    uint16_t unresolved = 0;
    for (size_t i = 0; i < forecast_count; i++) {
        err = col_belief_add_forecast(
            focus_root, subject_root, &forecasts[i],
            outcomes ? &outcomes[i] : NULL, clusters, &cluster_count,
            &unresolved);
        if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    }

    uint16_t rep_probs[VCS_ZCODE_BELIEF_MAX_FORECASTS];
    uint8_t clusters_root[32];
    col_belief_sort_and_hash_clusters(clusters, cluster_count, rep_probs,
                                      clusters_root);
    uint16_t med_prob = zcl_col_sort_lower_median_u16(rep_probs, cluster_count);

    vcs_zcode_belief_init(out);
    out->status = digest ? VCS_ZCODE_BELIEF_COMPLETE
                         : VCS_ZCODE_BELIEF_INCOMPLETE;
    out->forecast_count = (uint16_t)forecast_count;
    out->cluster_count = (uint16_t)cluster_count;
    out->unresolved_count = unresolved;
    out->min_prob_bp = rep_probs[0];
    out->max_prob_bp = rep_probs[cluster_count - 1u];
    out->median_prob_bp = med_prob;
    out->n_eff_bp = digest ? digest->n_eff_bp : 0u;
    out->bss_bp = digest ? digest->bss_bp : 0;
    unsigned diff = (unsigned)out->max_prob_bp - (unsigned)out->min_prob_bp;
    out->dissent = (uint8_t)(diff > VCS_ZCODE_BELIEF_DISSENT_BP ? 1u : 0u);
    out->correlation_disclosed = (uint8_t)(
        col_belief_expected_correlation(out) ? 1u : 0u);
    memcpy(out->focus_root, focus_root, 32);
    memcpy(out->subject_root, subject_root, 32);
    memcpy(out->clusters_root, clusters_root, 32);
    return vcs_zcode_belief_validate(out);
}
