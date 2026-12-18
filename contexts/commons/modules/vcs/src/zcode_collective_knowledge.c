/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Pure integer C23 advisory KNOWLEDGE card and focus-scoped
 * reusable knowledge projection view (zcl.collective.v1). */
#include "zcode_collective_internal.h"

#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static const uint8_t col_kcard_magic[8] = {'Z','C','K','C','D','1','\r','\n'};
static const uint8_t col_kview_magic[8] = {'Z','C','K','N','W','1','\r','\n'};
static const char col_knowledge_cards_domain[] =
    "zcl.collective.v1:knowledge_cards";

void vcs_zcode_knowledge_card_init(struct vcs_zcode_knowledge_card_v1 *card)
{
    if (!card) return;
    *card = (struct vcs_zcode_knowledge_card_v1){
        .schema_version = VCS_ZCODE_COLLECTIVE_VERSION,
        .advisory_only = true,
    };
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_validate(
    const struct vcs_zcode_knowledge_card_v1 *c)
{
    if (!c) return VCS_ZCODE_COLLECTIVE_NULL;
    if (c->schema_version != VCS_ZCODE_COLLECTIVE_VERSION)
        return VCS_ZCODE_COLLECTIVE_VERSION_ERROR;
    if (!zcl_col_advisory_ok(c->advisory_only, c->may_execute,
                             c->may_accept, c->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    if (c->reusable && c->invalidated) return VCS_ZCODE_COLLECTIVE_SHAPE;
    if (c->reusable && !zcl_col_root_nonzero(c->applicability_root))
        return VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
    if (c->reusable && zcl_col_root_nonzero(c->invalidation_root))
        return VCS_ZCODE_COLLECTIVE_SHAPE;
    const uint8_t *const req[] = {
        c->derived_rule_root, c->expected_effect_root, c->evidence_root
    };
    return zcl_col_all_roots_nonzero(req, 3) ? VCS_ZCODE_COLLECTIVE_OK
                                             : VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_serialize(
    const struct vcs_zcode_knowledge_card_v1 *c,
    uint8_t out[VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES])
{
    enum vcs_zcode_collective_error err = zcl_col_prep_serialize(
        c, sizeof(*c), out, VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = vcs_zcode_knowledge_card_validate(c);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    uint8_t flags = (uint8_t)(
        (c->reusable ? VCS_ZCODE_KNOWLEDGE_CARD_FLAG_REUSABLE : 0u) |
        (c->invalidated ? VCS_ZCODE_KNOWLEDGE_CARD_FLAG_INVALIDATED : 0u));
    memcpy(out + 0, col_kcard_magic, 8);
    zcl_write_u16_le(out + 8, c->schema_version);
    out[10] = VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY;
    out[11] = flags;
    zcl_write_u32_le(out + 12, 0u);
    memcpy(out + 16, c->applicability_root, 32);
    memcpy(out + 48, c->derived_rule_root, 32);
    memcpy(out + 80, c->expected_effect_root, 32);
    memcpy(out + 112, c->evidence_root, 32);
    memcpy(out + 144, c->invalidation_root, 32);
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_knowledge_card_v1 *out)
{
    enum vcs_zcode_collective_error err = zcl_col_prep_parse(
        wire, wire_len, VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES, col_kcard_magic,
        VCS_ZCODE_KNOWLEDGE_CARD_WIRE_AUTH_OFFSET, out, sizeof(*out));
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    static const uint8_t known = VCS_ZCODE_KNOWLEDGE_CARD_FLAG_REUSABLE |
        VCS_ZCODE_KNOWLEDGE_CARD_FLAG_INVALIDATED;
    if ((wire[11] & ~known) != 0u || zcl_read_u32_le(wire + 12) != 0u)
        return VCS_ZCODE_COLLECTIVE_RESERVED;

    out->schema_version = zcl_read_u16_le(wire + 8);
    out->advisory_only = true;
    out->reusable = (wire[11] & VCS_ZCODE_KNOWLEDGE_CARD_FLAG_REUSABLE) != 0u;
    out->invalidated =
        (wire[11] & VCS_ZCODE_KNOWLEDGE_CARD_FLAG_INVALIDATED) != 0u;
    memcpy(out->applicability_root, wire + 16, 32);
    memcpy(out->derived_rule_root, wire + 48, 32);
    memcpy(out->expected_effect_root, wire + 80, 32);
    memcpy(out->evidence_root, wire + 112, 32);
    memcpy(out->invalidation_root, wire + 144, 32);

    err = vcs_zcode_knowledge_card_validate(out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) memset(out, 0, sizeof(*out));
    return err;
}

static enum vcs_zcode_collective_error col_kcard_ser_cb(
    const void *obj, uint8_t *wire)
{
    return vcs_zcode_knowledge_card_serialize(
        (const struct vcs_zcode_knowledge_card_v1 *)obj, wire);
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_card_root(
    const struct vcs_zcode_knowledge_card_v1 *card, uint8_t out[32])
{
    uint8_t wire[VCS_ZCODE_KNOWLEDGE_CARD_WIRE_BYTES];
    return zcl_col_object_root(card, sizeof(*card), col_kcard_ser_cb,
                               VCS_ZCODE_COLLECTIVE_DOMAIN,
                               wire, sizeof(wire), out);
}

void vcs_zcode_knowledge_view_init(struct vcs_zcode_knowledge_view_v1 *view)
{
    if (!view) return;
    *view = (struct vcs_zcode_knowledge_view_v1){
        .schema_version = VCS_ZCODE_COLLECTIVE_VERSION,
        .advisory_only = true,
    };
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_validate(
    const struct vcs_zcode_knowledge_view_v1 *v)
{
    if (!v) return VCS_ZCODE_COLLECTIVE_NULL;
    if (v->schema_version != VCS_ZCODE_COLLECTIVE_VERSION)
        return VCS_ZCODE_COLLECTIVE_VERSION_ERROR;
    if (!zcl_col_advisory_ok(v->advisory_only, v->may_execute,
                             v->may_accept, v->may_schedule))
        return VCS_ZCODE_COLLECTIVE_AUTHORITY;
    if (v->matched_count > VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES ||
        (uint32_t)v->reusable_count + (uint32_t)v->invalidated_count >
            v->matched_count)
        return VCS_ZCODE_COLLECTIVE_SHAPE;
    const uint8_t *const req[] = {
        v->focus_root, v->task_root, v->source_root, v->cards_root
    };
    return zcl_col_all_roots_nonzero(req, 4) ? VCS_ZCODE_COLLECTIVE_OK
                                             : VCS_ZCODE_COLLECTIVE_ROOT_ZERO;
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_serialize(
    const struct vcs_zcode_knowledge_view_v1 *v,
    uint8_t out[VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES])
{
    enum vcs_zcode_collective_error err = zcl_col_prep_serialize(
        v, sizeof(*v), out, VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    err = vcs_zcode_knowledge_view_validate(v);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    memcpy(out + 0, col_kview_magic, 8);
    zcl_write_u16_le(out + 8, v->schema_version);
    out[10] = VCS_ZCODE_COLLECTIVE_AUTH_ADVISORY_ONLY;
    out[11] = 0u;
    zcl_write_u16_le(out + 12, v->matched_count);
    zcl_write_u16_le(out + 14, v->reusable_count);
    zcl_write_u16_le(out + 16, v->invalidated_count);
    zcl_write_u16_le(out + 18, v->excluded_count);
    memcpy(out + 20, v->focus_root, 32);
    memcpy(out + 52, v->task_root, 32);
    memcpy(out + 84, v->source_root, 32);
    memcpy(out + 116, v->cards_root, 32);
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_knowledge_view_v1 *out)
{
    enum vcs_zcode_collective_error err = zcl_col_prep_parse(
        wire, wire_len, VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES, col_kview_magic,
        VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_AUTH_OFFSET, out, sizeof(*out));
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    if (wire[11] != 0u) return VCS_ZCODE_COLLECTIVE_RESERVED;

    out->schema_version = zcl_read_u16_le(wire + 8);
    out->advisory_only = true;
    out->matched_count = zcl_read_u16_le(wire + 12);
    out->reusable_count = zcl_read_u16_le(wire + 14);
    out->invalidated_count = zcl_read_u16_le(wire + 16);
    out->excluded_count = zcl_read_u16_le(wire + 18);
    memcpy(out->focus_root, wire + 20, 32);
    memcpy(out->task_root, wire + 52, 32);
    memcpy(out->source_root, wire + 84, 32);
    memcpy(out->cards_root, wire + 116, 32);

    err = vcs_zcode_knowledge_view_validate(out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) memset(out, 0, sizeof(*out));
    return err;
}

static enum vcs_zcode_collective_error col_kview_ser_cb(
    const void *obj, uint8_t *wire)
{
    return vcs_zcode_knowledge_view_serialize(
        (const struct vcs_zcode_knowledge_view_v1 *)obj, wire);
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_view_root(
    const struct vcs_zcode_knowledge_view_v1 *view, uint8_t out[32])
{
    uint8_t wire[VCS_ZCODE_KNOWLEDGE_VIEW_WIRE_BYTES];
    return zcl_col_object_root(view, sizeof(*view), col_kview_ser_cb,
                               VCS_ZCODE_COLLECTIVE_DOMAIN,
                               wire, sizeof(wire), out);
}

static void col_knowledge_pick_invalidation(
    const struct vcs_zcode_knowledge_record_v1 *rec,
    const uint8_t stmt_root[32], uint8_t out[32])
{
    if (zcl_col_root_nonzero(rec->invalidation_root)) {
        memcpy(out, rec->invalidation_root, 32);
        return;
    }
    if (rec->relations) {
        for (size_t k = 0; k < rec->relations->row_count; k++) {
            uint8_t rt = rec->relations->rows[k].type;
            if (rt == VCS_ZCODE_SCIENCE_RELATION_CONFLICT ||
                rt == VCS_ZCODE_SCIENCE_RELATION_RETRACTION) {
                memcpy(out, rec->relations->rows[k].statement_root, 32);
                return;
            }
        }
    }
    if (rec->statement->profile == VCS_ZCODE_SCIENCE_PROFILE_RETRACTION)
        memcpy(out, stmt_root, 32);
}

static enum vcs_zcode_collective_error col_knowledge_build_card(
    const struct vcs_zcode_knowledge_record_v1 *rec,
    struct vcs_zcode_knowledge_card_v1 *card_out)
{
    uint8_t stmt_root[32];
    if (vcs_zcode_science_statement_root(rec->statement, stmt_root) !=
        VCS_ZCODE_SCIENCE_OK)
        return VCS_ZCODE_COLLECTIVE_BINDING;

    uint8_t mask = rec->statement->relation_types;
    bool has_support = (mask & VCS_ZCODE_SCIENCE_RELATION_MASK(
        VCS_ZCODE_SCIENCE_RELATION_SUPPORT)) != 0u;
    bool has_conflict = (mask & VCS_ZCODE_SCIENCE_RELATION_MASK(
        VCS_ZCODE_SCIENCE_RELATION_CONFLICT)) != 0u;
    bool has_retraction = ((mask & VCS_ZCODE_SCIENCE_RELATION_MASK(
        VCS_ZCODE_SCIENCE_RELATION_RETRACTION)) != 0u) |
        (rec->statement->profile == VCS_ZCODE_SCIENCE_PROFILE_RETRACTION);
    bool is_retired =
        rec->lifecycle_status == VCS_ZCODE_HEURISTIC_LIFECYCLE_RETIRED;
    bool is_retained =
        rec->lifecycle_status == VCS_ZCODE_HEURISTIC_LIFECYCLE_RETAINED;
    bool invalidated = is_retired | has_conflict | has_retraction;
    bool reusable = (!invalidated) & rec->lesson_relevant & is_retained &
        rec->replication_qualified &
        zcl_col_root_nonzero(rec->heuristic->applicability_root) & has_support;

    vcs_zcode_knowledge_card_init(card_out);
    card_out->reusable = reusable;
    card_out->invalidated = invalidated;
    memcpy(card_out->applicability_root, rec->heuristic->applicability_root, 32);
    memcpy(card_out->derived_rule_root,
           zcl_col_root_nonzero(rec->derived_rule_root)
               ? rec->derived_rule_root : rec->heuristic->proposed_rule_root, 32);
    memcpy(card_out->expected_effect_root,
           zcl_col_root_nonzero(rec->expected_effect_root)
               ? rec->expected_effect_root
               : rec->heuristic->expected_effect_root, 32);
    memcpy(card_out->evidence_root,
           zcl_col_root_nonzero(rec->evidence_root)
               ? rec->evidence_root : stmt_root, 32);
    if (invalidated)
        col_knowledge_pick_invalidation(rec, stmt_root,
                                        card_out->invalidation_root);
    return vcs_zcode_knowledge_card_validate(card_out);
}

static enum vcs_zcode_collective_error col_knowledge_validate_record(
    const struct vcs_zcode_knowledge_record_v1 *r)
{
    if (!r->heuristic || !r->statement) return VCS_ZCODE_COLLECTIVE_NULL;
    if (r->lifecycle_status > VCS_ZCODE_HEURISTIC_LIFECYCLE_RETIRED)
        return VCS_ZCODE_COLLECTIVE_RANGE;
    if (vcs_zcode_heuristic_validate(r->heuristic) != VCS_ZCODE_ATTENTION_OK)
        return VCS_ZCODE_COLLECTIVE_BINDING;
    if (r->relations) {
        return vcs_zcode_science_statement_validate_relations(
                   r->statement, r->relations) == VCS_ZCODE_SCIENCE_OK
            ? VCS_ZCODE_COLLECTIVE_OK : VCS_ZCODE_COLLECTIVE_BINDING;
    }
    return vcs_zcode_science_statement_validate(r->statement) ==
            VCS_ZCODE_SCIENCE_OK
        ? VCS_ZCODE_COLLECTIVE_OK : VCS_ZCODE_COLLECTIVE_BINDING;
}

static bool col_knowledge_matches_focus(
    const struct vcs_zcode_focus_v1 *focus,
    const struct vcs_zcode_heuristic_v1 *h,
    const uint8_t applicability_filter_opt[32], bool has_filter)
{
    if (memcmp(h->task_root, focus->task_root, 32) != 0 ||
        memcmp(h->source_root, focus->source_universe_root, 32) != 0)
        return false;
    if (has_filter &&
        memcmp(h->applicability_root, applicability_filter_opt, 32) != 0)
        return false;
    return true;
}

static void col_knowledge_sort_and_hash(
    uint8_t (*croots)[32], struct vcs_zcode_knowledge_card_v1 *cbuf,
    size_t matched, struct vcs_zcode_knowledge_card_v1 *cards_out,
    uint8_t cards_root_out[32])
{
    for (size_t i = 1; i < matched; i++) {
        uint8_t rkey[32];
        struct vcs_zcode_knowledge_card_v1 ckey = cbuf[i];
        memcpy(rkey, croots[i], 32);
        size_t j = i;
        while (j > 0 && memcmp(croots[j - 1u], rkey, 32) > 0) {
            memcpy(croots[j], croots[j - 1u], 32);
            cbuf[j] = cbuf[j - 1u];
            j--;
        }
        memcpy(croots[j], rkey, 32);
        cbuf[j] = ckey;
    }
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)col_knowledge_cards_domain,
                   sizeof(col_knowledge_cards_domain));
    uint8_t u16buf[2];
    zcl_write_u16_le(u16buf, (uint16_t)matched);
    sha3_256_write(&sha, u16buf, 2);
    for (size_t i = 0; i < matched; i++) {
        sha3_256_write(&sha, croots[i], 32);
        if (cards_out) cards_out[i] = cbuf[i];
    }
    sha3_256_finalize(&sha, cards_root_out);
}

struct col_knowledge_acc {
    struct vcs_zcode_knowledge_card_v1 cbuf[VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES];
    uint8_t croots[VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES][32];
    size_t matched;
    uint16_t reusable;
    uint16_t invalidated;
    uint16_t excluded;
};

static enum vcs_zcode_collective_error col_knowledge_collect(
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t applicability_filter_opt[32],
    const struct vcs_zcode_knowledge_record_v1 *records, size_t record_count,
    struct col_knowledge_acc *acc)
{
    bool has_filter = zcl_col_root_nonzero(applicability_filter_opt);
    for (size_t i = 0; i < record_count; i++) {
        enum vcs_zcode_collective_error err =
            col_knowledge_validate_record(&records[i]);
        if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
        if (!col_knowledge_matches_focus(focus, records[i].heuristic,
                                         applicability_filter_opt, has_filter)) {
            acc->excluded++;
            continue;
        }
        err = col_knowledge_build_card(&records[i], &acc->cbuf[acc->matched]);
        if (err == VCS_ZCODE_COLLECTIVE_OK) {
            err = vcs_zcode_knowledge_card_root(&acc->cbuf[acc->matched],
                                                acc->croots[acc->matched]);
        }
        if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
        acc->reusable += (uint16_t)(acc->cbuf[acc->matched].reusable ? 1u : 0u);
        acc->invalidated +=
            (uint16_t)(acc->cbuf[acc->matched].invalidated ? 1u : 0u);
        acc->matched++;
    }
    return VCS_ZCODE_COLLECTIVE_OK;
}

static bool col_knowledge_has_fixed_alias(
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t applicability_filter_opt[32],
    const struct vcs_zcode_knowledge_view_v1 *view_out,
    const size_t *cards_count_out)
{
    unsigned bad = 0u;
    if (cards_count_out) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            view_out, sizeof(*view_out), cards_count_out,
            sizeof(*cards_count_out)) != VCS_ZCODE_COLLECTIVE_OK);
    }
    if (focus) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            view_out, sizeof(*view_out), focus, sizeof(*focus)) !=
            VCS_ZCODE_COLLECTIVE_OK);
        if (cards_count_out) {
            bad |= (unsigned)(zcl_col_check_disjoint(
                cards_count_out, sizeof(*cards_count_out), focus,
                sizeof(*focus)) != VCS_ZCODE_COLLECTIVE_OK);
        }
    }
    if (applicability_filter_opt) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            view_out, sizeof(*view_out), applicability_filter_opt, 32) !=
            VCS_ZCODE_COLLECTIVE_OK);
        if (cards_count_out) {
            bad |= (unsigned)(zcl_col_check_disjoint(
                cards_count_out, sizeof(*cards_count_out),
                applicability_filter_opt, 32) != VCS_ZCODE_COLLECTIVE_OK);
        }
    }
    return bad != 0u;
}

static bool col_knowledge_has_cards_alias(
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t applicability_filter_opt[32],
    const struct vcs_zcode_knowledge_view_v1 *view_out,
    const struct vcs_zcode_knowledge_card_v1 *cards_out, size_t cards_bytes,
    const size_t *cards_count_out)
{
    if (!cards_out || cards_bytes == 0u) return false;
    unsigned bad = 0u;
    bad |= (unsigned)(zcl_col_check_disjoint(
        cards_out, cards_bytes, view_out, sizeof(*view_out)) !=
        VCS_ZCODE_COLLECTIVE_OK);
    if (cards_count_out) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            cards_out, cards_bytes, cards_count_out,
            sizeof(*cards_count_out)) != VCS_ZCODE_COLLECTIVE_OK);
    }
    if (focus) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            cards_out, cards_bytes, focus, sizeof(*focus)) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    if (applicability_filter_opt) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            cards_out, cards_bytes, applicability_filter_opt, 32) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    return bad != 0u;
}

static bool col_knowledge_has_records_alias(
    const struct vcs_zcode_knowledge_record_v1 *records, size_t record_count,
    const struct vcs_zcode_knowledge_view_v1 *view_out,
    const struct vcs_zcode_knowledge_card_v1 *cards_out, size_t cards_bytes,
    const size_t *cards_count_out)
{
    size_t rec_bytes = record_count * sizeof(*records);
    unsigned bad = 0u;
    bad |= (unsigned)(zcl_col_check_disjoint(
        view_out, sizeof(*view_out), records, rec_bytes) !=
        VCS_ZCODE_COLLECTIVE_OK);
    if (cards_count_out) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            cards_count_out, sizeof(*cards_count_out), records, rec_bytes) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    if (cards_out && cards_bytes > 0u) {
        bad |= (unsigned)(zcl_col_check_disjoint(
            cards_out, cards_bytes, records, rec_bytes) !=
            VCS_ZCODE_COLLECTIVE_OK);
    }
    return bad != 0u;
}

static enum vcs_zcode_collective_error col_knowledge_check_args(
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t applicability_filter_opt[32],
    const struct vcs_zcode_knowledge_record_v1 *records, size_t record_count,
    struct vcs_zcode_knowledge_view_v1 *view_out,
    const struct vcs_zcode_knowledge_card_v1 *cards_out, size_t cards_cap,
    size_t *cards_count_out)
{
    if (col_knowledge_has_fixed_alias(focus, applicability_filter_opt,
                                      view_out, cards_count_out))
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (cards_out && cards_cap > SIZE_MAX / sizeof(*cards_out))
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    size_t cards_bytes = cards_out ? cards_cap * sizeof(*cards_out) : 0u;
    if (col_knowledge_has_cards_alias(focus, applicability_filter_opt,
                                      view_out, cards_out, cards_bytes,
                                      cards_count_out))
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (record_count > VCS_ZCODE_KNOWLEDGE_MAX_ENTRIES) {
        if (cards_count_out) *cards_count_out = 0;
        memset(view_out, 0, sizeof(*view_out));
        return VCS_ZCODE_COLLECTIVE_CAPACITY;
    }
    if (col_knowledge_has_records_alias(records, record_count, view_out,
                                        cards_out, cards_bytes,
                                        cards_count_out))
        return VCS_ZCODE_COLLECTIVE_ALIAS;
    if (cards_count_out) *cards_count_out = 0;
    memset(view_out, 0, sizeof(*view_out));
    if (!focus || (record_count > 0 && !records))
        return VCS_ZCODE_COLLECTIVE_NULL;
    return VCS_ZCODE_COLLECTIVE_OK;
}

enum vcs_zcode_collective_error vcs_zcode_knowledge_project(
    const struct vcs_zcode_focus_v1 *focus,
    const uint8_t applicability_filter_opt[32],
    const struct vcs_zcode_knowledge_record_v1 *records,
    size_t record_count,
    struct vcs_zcode_knowledge_view_v1 *view_out,
    struct vcs_zcode_knowledge_card_v1 *cards_out,
    size_t cards_cap,
    size_t *cards_count_out)
{
    if (!view_out) return VCS_ZCODE_COLLECTIVE_NULL;
    enum vcs_zcode_collective_error err = col_knowledge_check_args(
        focus, applicability_filter_opt, records, record_count, view_out,
        cards_out, cards_cap, cards_count_out);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;

    uint8_t focus_root[32];
    if (vcs_zcode_focus_root(focus, focus_root) != VCS_ZCODE_FOCUS_OK)
        return VCS_ZCODE_COLLECTIVE_BINDING;

    struct col_knowledge_acc acc;
    memset(&acc, 0, sizeof(acc));
    err = col_knowledge_collect(
        focus, applicability_filter_opt, records, record_count, &acc);
    if (err != VCS_ZCODE_COLLECTIVE_OK) return err;
    if (cards_out && cards_cap < acc.matched)
        return VCS_ZCODE_COLLECTIVE_CAPACITY;

    vcs_zcode_knowledge_view_init(view_out);
    view_out->matched_count = (uint16_t)acc.matched;
    view_out->reusable_count = acc.reusable;
    view_out->invalidated_count = acc.invalidated;
    view_out->excluded_count = acc.excluded;
    memcpy(view_out->focus_root, focus_root, 32);
    memcpy(view_out->task_root, focus->task_root, 32);
    memcpy(view_out->source_root, focus->source_universe_root, 32);
    col_knowledge_sort_and_hash(acc.croots, acc.cbuf, acc.matched, cards_out,
                                view_out->cards_root);
    if (cards_count_out) *cards_count_out = acc.matched;
    return vcs_zcode_knowledge_view_validate(view_out);
}
