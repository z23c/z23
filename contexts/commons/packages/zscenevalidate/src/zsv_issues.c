/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsv_internal.h"

#include <math.h>
#include <string.h>

static int zsv_u64_order(uint64_t a, uint64_t b)
{
    return (a > b) - (a < b);
}

static uint64_t zsv_double_bits(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof bits);
    return bits;
}

static int zsv_double_order(double a, double b)
{
    if (isnan(a) || isnan(b)) {
        if (isnan(a) && isnan(b))
            return zsv_u64_order(zsv_double_bits(a), zsv_double_bits(b));
        return isnan(a) ? 1 : -1;
    }
    if (a < b || a > b)
        return a < b ? -1 : 1;
    if (a == 0.0 && signbit(a) != signbit(b))
        return signbit(a) ? -1 : 1;
    return 0;
}

int zsv_issue_compare(const struct zsv_issue *a, const struct zsv_issue *b)
{
    if (a->rule_id != b->rule_id)
        return a->rule_id < b->rule_id ? -1 : 1;
    if (a->severity != b->severity)
        return a->severity < b->severity ? -1 : 1;
    int order = zsv_u64_order(a->primary_node, b->primary_node);
    if (order)
        return order;
    order = zsv_u64_order(a->secondary_node_or_asset,
                          b->secondary_node_or_asset);
    if (order)
        return order;
    return zsv_double_order(a->measured_value, b->measured_value);
}

enum zsv_severity zsv_rule_severity(enum zsv_rule_id rule)
{
    return rule == ZSV_FLOATING_PROP_WARNING ? ZSV_WARNING : ZSV_ERROR;
}

const char *zsv_rule_name(enum zsv_rule_id rule)
{
    static const char *const names[ZSV_RULE_COUNT] = {
        "NON_FINITE_TRANSFORM",
        "DEGENERATE_SCALE_OR_QUAT",
        "MISSING_ASSET_REF",
        "DANGLING_LINK",
        "EXCESSIVE_DEPTH",
        "OUT_OF_WORLD_BOUNDS",
        "SOLID_OVERLAP_ANOMALY",
        "FLOATING_PROP_WARNING"
    };
    if ((unsigned)rule >= ZSV_RULE_COUNT)
        return "UNKNOWN";
    return names[rule];
}

void zsv_emit(struct zsv_sink *sink, enum zsv_rule_id rule,
              zscene_node_t primary, uint64_t secondary, double measured)
{
    struct zsv_issue issue = {
        .rule_id = rule,
        .severity = zsv_rule_severity(rule),
        .primary_node = primary,
        .secondary_node_or_asset = secondary,
        .measured_value = measured
    };
    if (issue.severity == ZSV_ERROR)
        sink->errors++;
    else
        sink->warnings++;
    if (!sink->capacity)
        return;
    size_t pos;
    if (sink->count < sink->capacity) {
        pos = sink->count++;
    } else {
        if (zsv_issue_compare(&issue, &sink->issues[sink->capacity - 1]) >= 0)
            return;
        pos = sink->capacity - 1;
    }
    while (pos && zsv_issue_compare(&issue, &sink->issues[pos - 1]) < 0) {
        sink->issues[pos] = sink->issues[pos - 1];
        pos--;
    }
    sink->issues[pos] = issue;
}

static enum zcontract_err zsv_mix_u64(struct zcontract_digest *digest,
                                      uint64_t value)
{
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; i++)
        bytes[i] = (unsigned char)(value >> (i * 8));
    return zcontract_digest_update(digest, bytes, sizeof bytes);
}

static enum zcontract_err zsv_report_ok(const struct zsv_issue *issues,
                                        size_t count,
                                        const struct zsv_report *report)
{
    if (report->total_errors > UINT64_MAX - report->total_warnings ||
        report->total_issues != report->total_errors + report->total_warnings ||
        report->returned_issues != count || (count && !issues) ||
        report->valid != (report->total_errors == 0) ||
        report->truncated != (report->total_issues > count))
        return ZCONTRACT_INVALID_ARG;
    for (size_t i = 0; i < count; i++) {
        if ((unsigned)issues[i].rule_id >= ZSV_RULE_COUNT ||
            issues[i].severity != zsv_rule_severity(issues[i].rule_id) ||
            (i && zsv_issue_compare(&issues[i - 1], &issues[i]) > 0))
            return ZCONTRACT_INVALID_ARG;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zsv_digest(const struct zsv_issue *issues,
                              size_t issue_count,
                              const struct zsv_report *report,
                              uint64_t *digest_out)
{
    if (!report || !digest_out)
        return ZCONTRACT_INVALID_ARG;
    *digest_out = 0;
    enum zcontract_err err = zsv_report_ok(issues, issue_count, report);
    if (err != ZCONTRACT_OK)
        return err;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    const uint64_t header[] = {
        report->total_issues, report->total_errors, report->total_warnings,
        (uint64_t)issue_count, report->truncated, report->valid
    };
    for (size_t i = 0; i < sizeof header / sizeof header[0]; i++) {
        err = zsv_mix_u64(&digest, header[i]);
        if (err != ZCONTRACT_OK)
            return err;
    }
    for (size_t i = 0; i < issue_count; i++) {
        const uint64_t fields[] = {
            (uint64_t)issues[i].rule_id, (uint64_t)issues[i].severity,
            issues[i].primary_node, issues[i].secondary_node_or_asset,
            zsv_double_bits(issues[i].measured_value)
        };
        for (size_t j = 0; j < sizeof fields / sizeof fields[0]; j++) {
            err = zsv_mix_u64(&digest, fields[j]);
            if (err != ZCONTRACT_OK)
                return err;
        }
    }
    *digest_out = zcontract_digest_finish(&digest);
    return ZCONTRACT_OK;
}
