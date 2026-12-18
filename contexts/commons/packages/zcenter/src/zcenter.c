/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcenter/zcenter.h"

#include <locale.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static bool domain_ok(enum zct_domain domain)
{
    return domain >= ZCT_DOM_MATH && domain <= ZCT_DOM_AI;
}

static bool evidence_ok(enum zct_evidence_level evidence)
{
    return (unsigned)evidence <= (unsigned)ZCT_EV_REPRODUCED;
}

static bool clean_string(const char *text, size_t cap)
{
    for (size_t i = 0; i < cap; ++i) {
        unsigned char ch = (unsigned char)text[i];
        if (ch == 0)
            return true;
        if (ch < 0x20 || ch > 0x7e)
            return false;
    }
    return false;
}

static bool nonzero_root(const struct zct_ref_hash *root)
{
    uint8_t any = 0;
    for (size_t i = 0; i < sizeof root->sha3_256; ++i)
        any |= root->sha3_256[i];
    return any != 0;
}

static uint32_t knowledge_index(const struct zct_center *c, uint32_t id)
{
    for (uint32_t i = 0; i < c->item_count; ++i) {
        if (c->items[i].id == id)
            return i;
    }
    return c->item_count;
}

static const struct zct_exhibit *find_exhibit(const struct zct_center *c, uint32_t id)
{
    for (uint32_t i = 0; i < c->exhibit_count; ++i) {
        if (c->exhibits[i].id == id)
            return &c->exhibits[i];
    }
    return NULL;
}

static bool center_shell_ok(const struct zct_center *c)
{
    if (!c || c->center_id == 0 || !domain_ok(c->domain) ||
        !clean_string(c->name, sizeof c->name))
        return false;
    if ((c->item_count && !c->items) || (c->exhibit_count && !c->exhibits))
        return false;
    return isfinite(c->anchor_x_m) && isfinite(c->anchor_y_m) &&
           isfinite(c->anchor_z_m);
}

static bool knowledge_ok(const struct zct_center *c, const struct zct_knowledge *item)
{
    if (item->id == 0 || !domain_ok(item->domain) || !evidence_ok(item->evidence) ||
        !clean_string(item->title, sizeof item->title) ||
        !clean_string(item->summary, sizeof item->summary))
        return false;
    if (item->evidence == ZCT_EV_REPRODUCED && !nonzero_root(&item->pkg_root))
        return false;
    if (item->prereq_id == item->id)
        return false;
    return item->prereq_id == 0 || knowledge_index(c, item->prereq_id) < c->item_count;
}

static bool exhibit_numbers_ok(const struct zct_exhibit *exhibit)
{
    return isfinite(exhibit->world_x_m) && isfinite(exhibit->world_y_m) &&
           isfinite(exhibit->world_z_m) && isfinite(exhibit->param_a) &&
           isfinite(exhibit->param_b) && isfinite(exhibit->expected_val) &&
           isfinite(exhibit->abs_tol) && exhibit->abs_tol >= 0.0;
}

static bool knowledge_ids_unique(const struct zct_center *c)
{
    for (uint32_t i = 0; i < c->item_count; ++i) {
        for (uint32_t j = i + 1; j < c->item_count; ++j) {
            if (c->items[i].id == c->items[j].id)
                return false;
        }
    }
    return true;
}

static bool exhibit_ids_unique(const struct zct_center *c)
{
    for (uint32_t i = c->exhibit_count; i > 1; --i) {
        uint32_t id = c->exhibits[i - 1].id;
        for (uint32_t j = 0; j < i - 1; ++j) {
            if (c->exhibits[j].id == id)
                return false;
        }
    }
    return true;
}

static bool prereqs_acyclic(const struct zct_center *c)
{
    for (uint32_t i = 0; i < c->item_count; ++i) {
        const struct zct_knowledge *node = &c->items[i];
        for (uint32_t steps = 0; steps < c->item_count; ++steps) {
            if (node->prereq_id == 0)
                break;
            node = &c->items[knowledge_index(c, node->prereq_id)];
        }
        if (node->prereq_id != 0)
            return false;
    }
    return true;
}

bool zct_validate(const struct zct_center *c)
{
    if (!center_shell_ok(c))
        return false;
    for (uint32_t i = 0; i < c->item_count; ++i) {
        if (!knowledge_ok(c, &c->items[i]))
            return false;
    }
    for (uint32_t i = 0; i < c->exhibit_count; ++i) {
        const struct zct_exhibit *exhibit = &c->exhibits[i];
        if (exhibit->id == 0 || !exhibit_numbers_ok(exhibit) ||
            knowledge_index(c, exhibit->knowledge_id) == c->item_count)
            return false;
    }
    return knowledge_ids_unique(c) && exhibit_ids_unique(c) && prereqs_acyclic(c);
}

static void clear_ids(uint32_t *ids, uint32_t cap)
{
    if (!ids)
        return;
    for (uint32_t i = 0; i < cap; ++i)
        ids[i] = 0;
}

static void sort_ids(uint32_t *ids, uint32_t count)
{
    for (uint32_t i = 1; i < count; ++i) {
        uint32_t id = ids[i];
        uint32_t j = i;
        while (j > 0 && ids[j - 1] > id) {
            ids[j] = ids[j - 1];
            --j;
        }
        ids[j] = id;
    }
}

static bool count_domain_matches(const struct zct_center *centers, uint32_t center_count,
                                 enum zct_domain domain, enum zct_evidence_level min_ev,
                                 uint32_t *out_count)
{
    uint32_t matches = 0;
    for (uint32_t i = 0; i < center_count; ++i) {
        for (uint32_t j = 0; j < centers[i].item_count; ++j) {
            const struct zct_knowledge *item = &centers[i].items[j];
            if (item->domain == domain && item->evidence >= min_ev) {
                if (matches == UINT32_MAX)
                    return false;
                ++matches;
            }
        }
    }
    *out_count = matches;
    return true;
}

static void fill_domain_matches(const struct zct_center *centers, uint32_t center_count,
                                enum zct_domain domain, enum zct_evidence_level min_ev,
                                uint32_t *out_ids)
{
    uint32_t used = 0;
    for (uint32_t i = 0; i < center_count; ++i) {
        for (uint32_t j = 0; j < centers[i].item_count; ++j) {
            const struct zct_knowledge *item = &centers[i].items[j];
            if (item->domain == domain && item->evidence >= min_ev)
                out_ids[used++] = item->id;
        }
    }
}

bool zct_query_domain(const struct zct_center *centers, uint32_t center_count,
                      enum zct_domain domain, enum zct_evidence_level min_ev,
                      uint32_t *out_knowledge_ids, uint32_t out_cap,
                      uint32_t *out_count)
{
    clear_ids(out_knowledge_ids, out_cap);
    if (!out_count)
        return false;
    *out_count = 0;
    if ((center_count && !centers) || (out_cap && !out_knowledge_ids) ||
        !domain_ok(domain) || !evidence_ok(min_ev))
        return false;
    for (uint32_t i = 0; i < center_count; ++i) {
        if (!zct_validate(&centers[i]))
            return false;
    }
    uint32_t matches = 0;
    if (!count_domain_matches(centers, center_count, domain, min_ev, &matches))
        return false;
    if (matches > out_cap)
        return false;
    fill_domain_matches(centers, center_count, domain, min_ev, out_knowledge_ids);
    sort_ids(out_knowledge_ids, matches);
    *out_count = matches;
    return true;
}

bool zct_resolve_prereqs(const struct zct_center *c, uint32_t target_knowledge_id,
                         uint32_t *out_ordered_ids, uint32_t out_cap,
                         uint32_t *out_count)
{
    clear_ids(out_ordered_ids, out_cap);
    if (!out_count)
        return false;
    *out_count = 0;
    if ((out_cap && !out_ordered_ids) || !zct_validate(c) || target_knowledge_id == 0)
        return false;
    uint32_t index = knowledge_index(c, target_knowledge_id);
    if (index == c->item_count)
        return false;
    const struct zct_knowledge *target = &c->items[index];
    const struct zct_knowledge *node = target;
    uint32_t depth = 0;
    while (node) {
        ++depth;
        if (node->prereq_id == 0)
            break;
        node = &c->items[knowledge_index(c, node->prereq_id)];
    }
    if (depth > out_cap)
        return false;
    node = target;
    for (uint32_t i = depth; i > 0; --i) {
        out_ordered_ids[i - 1] = node->id;
        if (node->prereq_id != 0)
            node = &c->items[knowledge_index(c, node->prereq_id)];
    }
    *out_count = depth;
    return true;
}

bool zct_run_exhibit(const struct zct_center *c, uint32_t exhibit_id,
                     zct_exp_fn fn, void *ctx, struct zct_exp_result *out_res)
{
    if (!out_res)
        return false;
    *out_res = (struct zct_exp_result){0};
    if (!fn || !zct_validate(c))
        return false;
    const struct zct_exhibit *exhibit = find_exhibit(c, exhibit_id);
    if (!exhibit)
        return false;
    double observed = 0.0;
    if (!fn(exhibit->param_a, exhibit->param_b, &observed, ctx) || !isfinite(observed))
        return false;
    double error = fabs(observed - exhibit->expected_val);
    if (!isfinite(error))
        return false;
    *out_res = (struct zct_exp_result){
        .exhibit_id = exhibit_id,
        .observed_val = observed,
        .abs_err = error,
        .within_tol = error <= exhibit->abs_tol
    };
    return true;
}

struct zct_writer {
    char *buf;
    size_t cap;
    size_t len;
    bool ok;
};

static void write_bytes(struct zct_writer *w, const char *text, size_t len)
{
    if (!w->ok)
        return;
    if (w->len >= w->cap || len >= w->cap - w->len) {
        w->ok = false;
        return;
    }
    memcpy(w->buf + w->len, text, len);
    w->len += len;
    w->buf[w->len] = '\0';
}

static void write_text(struct zct_writer *w, const char *text)
{
    write_bytes(w, text, strlen(text));
}

static void write_char(struct zct_writer *w, char ch)
{
    write_bytes(w, &ch, 1);
}

static void write_u32(struct zct_writer *w, uint32_t value)
{
    char text[11];
    int len = snprintf(text, sizeof text, "%llu", (unsigned long long)value);
    if (len < 0 || (size_t)len >= sizeof text) {
        w->ok = false;
        return;
    }
    write_bytes(w, text, (size_t)len);
}

static void write_double(struct zct_writer *w, double value)
{
    char text[64];
    if (value == 0.0)
        value = 0.0;
    int len = snprintf(text, sizeof text, "%.17g", value);
    if (len < 0 || (size_t)len >= sizeof text) {
        w->ok = false;
        return;
    }
    const struct lconv *lc = localeconv();
    const char *dp = (lc && lc->decimal_point && lc->decimal_point[0] != '\0')
                         ? lc->decimal_point
                         : ".";
    size_t dplen = strlen(dp);
    if (dplen == 1u && dp[0] == '.') {
        write_bytes(w, text, (size_t)len);
        return;
    }
    for (size_t i = 0; i < (size_t)len;) {
        if (i + dplen <= (size_t)len && memcmp(text + i, dp, dplen) == 0) {
            write_char(w, '.');
            i += dplen;
        } else {
            write_char(w, text[i++]);
        }
    }
}

static void write_json_string(struct zct_writer *w, const char *text)
{
    write_char(w, '"');
    while (*text) {
        if (*text == '"' || *text == '\\')
            write_char(w, '\\');
        write_char(w, *text);
        ++text;
    }
    write_char(w, '"');
}

static const char *domain_name(enum zct_domain domain)
{
    static const char *const names[] = {
        "math", "cs", "aerospace", "auto", "electronics",
        "mech", "physics", "arch", "music", "ai"
    };
    if (!domain_ok(domain))
        return "";
    return names[(unsigned)domain - 1u];
}

static const char *evidence_name(enum zct_evidence_level evidence)
{
    switch (evidence) {
    case ZCT_EV_UNVERIFIED: return "unverified";
    case ZCT_EV_ANALYTICAL: return "analytical";
    case ZCT_EV_REPRODUCED: return "reproduced";
    }
    return "";
}

static void write_hash(struct zct_writer *w, const struct zct_ref_hash *root)
{
    static const char digits[] = "0123456789abcdef";
    char hex[64];
    for (size_t i = 0; i < sizeof root->sha3_256; ++i) {
        hex[i * 2] = digits[root->sha3_256[i] >> 4];
        hex[i * 2 + 1] = digits[root->sha3_256[i] & 15];
    }
    write_char(w, '"');
    write_bytes(w, hex, sizeof hex);
    write_char(w, '"');
}

static void write_knowledge(struct zct_writer *w, const struct zct_knowledge *item)
{
    write_text(w, "{\"id\":");
    write_u32(w, item->id);
    write_text(w, ",\"domain\":");
    write_json_string(w, domain_name(item->domain));
    write_text(w, ",\"evidence\":");
    write_json_string(w, evidence_name(item->evidence));
    write_text(w, ",\"prereq_id\":");
    write_u32(w, item->prereq_id);
    write_text(w, ",\"title\":");
    write_json_string(w, item->title);
    write_text(w, ",\"summary\":");
    write_json_string(w, item->summary);
    write_text(w, ",\"pkg_root\":");
    write_hash(w, &item->pkg_root);
    write_char(w, '}');
}

static void write_exhibit(struct zct_writer *w, const struct zct_exhibit *exhibit)
{
    write_text(w, "{\"id\":");
    write_u32(w, exhibit->id);
    write_text(w, ",\"knowledge_id\":");
    write_u32(w, exhibit->knowledge_id);
    write_text(w, ",\"world_x_m\":");
    write_double(w, exhibit->world_x_m);
    write_text(w, ",\"world_y_m\":");
    write_double(w, exhibit->world_y_m);
    write_text(w, ",\"world_z_m\":");
    write_double(w, exhibit->world_z_m);
    write_text(w, ",\"param_a\":");
    write_double(w, exhibit->param_a);
    write_text(w, ",\"param_b\":");
    write_double(w, exhibit->param_b);
    write_text(w, ",\"expected_val\":");
    write_double(w, exhibit->expected_val);
    write_text(w, ",\"abs_tol\":");
    write_double(w, exhibit->abs_tol);
    write_char(w, '}');
}

static void write_center(struct zct_writer *w, const struct zct_center *c)
{
    write_text(w, "{\"center_id\":");
    write_u32(w, c->center_id);
    write_text(w, ",\"domain\":");
    write_json_string(w, domain_name(c->domain));
    write_text(w, ",\"name\":");
    write_json_string(w, c->name);
    write_text(w, ",\"anchor_x_m\":");
    write_double(w, c->anchor_x_m);
    write_text(w, ",\"anchor_y_m\":");
    write_double(w, c->anchor_y_m);
    write_text(w, ",\"anchor_z_m\":");
    write_double(w, c->anchor_z_m);
    write_text(w, ",\"items\":[");
    for (uint32_t i = 0; i < c->item_count; ++i) {
        if (i)
            write_char(w, ',');
        write_knowledge(w, &c->items[i]);
    }
    write_text(w, "],\"exhibits\":[");
    for (uint32_t i = 0; i < c->exhibit_count; ++i) {
        if (i)
            write_char(w, ',');
        write_exhibit(w, &c->exhibits[i]);
    }
    write_text(w, "]}");
}

bool zct_export_manifest_json(const struct zct_center *c, char *out_buf,
                              size_t out_cap, size_t *out_len)
{
    if (out_buf && out_cap)
        memset(out_buf, 0, out_cap);
    if (!out_len)
        return false;
    *out_len = 0;
    if (!out_buf || out_cap == 0 || !zct_validate(c))
        return false;
    struct zct_writer writer = {out_buf, out_cap, 0, true};
    write_center(&writer, c);
    if (!writer.ok) {
        memset(out_buf, 0, out_cap);
        return false;
    }
    *out_len = writer.len;
    return true;
}
