/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: Human terminal balance sheet for `z23 supply` /
 * `z23 core chain supply` replies (data_schema zcl.chain_supply.v1).
 * Canonical JSON stays byte-identical: only this success shape renders,
 * and a machine caller or a short buffer returns 0 so the caller prints
 * the canonical JSON. Untrusted strings are sanitized to 0x20..0x7e.
 * Exactness outranks the terminal width: an amount row whose parenthetical
 * tail would overflow wraps onto a continuation line at the value column
 * instead of losing a zatoshi. This file allocates nothing.
 */

#include "command/cli_render_priv.h"

#include "command/cli_render.h"
#include "json/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Sanitized copy of at most `room` columns into dst, no ellipsis. */
static void supply_copy(char *dst, size_t cap, const char *src, size_t room)
{
    size_t i = 0;
    size_t n = 0;
    size_t limit;

    if (!dst || cap == 0)
        return;
    limit = room < cap - 1u ? room : cap - 1u;
    while (src && src[i] && n < limit) {
        unsigned char c = (unsigned char)src[i++];
        dst[n++] = (c >= 0x20 && c <= 0x7e) ? (char)c : '?';
    }
    dst[n] = '\0';
}

/* Sanitized copy that marks a cut value with a trailing "...". */
static void supply_clip(char *dst, size_t cap, const char *src, size_t room)
{
    size_t src_n = src ? strlen(src) : 0;
    size_t n;

    if (!dst || cap == 0)
        return;
    supply_copy(dst, cap, src, room);
    n = strlen(dst);
    if (src_n > n && n >= 3u)
        memcpy(dst + n - 3u, "...", 4u);
}

/* One ANSI-wrapped token: 1 bold, 32 green, 33 yellow; color 0 or ansi
 * off stays plain. */
static void supply_tag(struct buf *b, const struct zcl_cli_render_env *e,
                       int color, const char *s)
{
    if (color && e->ansi)
        buf_printf(b, "\033[%dm", color);
    buf_printf(b, "%s", s);
    if (color && e->ansi)
        buf_printf(b, "\033[0m");
}

static int supply_width(const struct zcl_cli_render_env *e)
{
    return e->width > 0 ? e->width : 80;
}

/* Header: "Supply Accounting (height N, conservation: VERIFIED|CHECK[ (mode)])". */
static void supply_head(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *d)
{
    char inner[72];
    char mode[24];
    const char *raw_mode = json_get_str(json_get(d, "conservation_mode"));

    snprintf(inner, sizeof(inner), " (height %" PRId64 ", conservation: ",
             json_get_int(json_get(d, "height")));
    supply_tag(b, e, 1, "Supply Accounting");
    buf_printf(b, "%s", inner);
    supply_tag(b, e, json_get_bool(json_get(d, "conservation_ok")) ? 32 : 33,
               json_get_bool(json_get(d, "conservation_ok")) ? "VERIFIED"
                                                             : "CHECK");
    if (raw_mode[0]) {
        supply_copy(mode, sizeof(mode), raw_mode, sizeof(mode) - 1u);
        buf_printf(b, " (%s)", mode);
    }
    buf_printf(b, ")\n");
}

/* Dim "  <label> <value>" line, the value clipped to the terminal. */
static void supply_hash_line(struct buf *b, const struct zcl_cli_render_env *e,
                             const char *label, const char *value)
{
    char shown[96];
    int room = supply_width(e) - (int)strlen(label) - 3;

    supply_clip(shown, sizeof(shown), value, room > 0 ? (size_t)room : 0u);
    if (e->ansi)
        buf_printf(b, "  \033[2m%s\033[0m %s\n", label, shown);
    else
        buf_printf(b, "  %s %s\n", label, shown);
}

static void supply_hash_lines(struct buf *b,
                              const struct zcl_cli_render_env *e,
                              const struct json_value *d)
{
    const char *block = json_get_str(json_get(d, "bestblock"));
    const char *sprout = json_get_str(json_get(d, "sprout_root"));
    const char *root = json_get_str(json_get(d, "sapling_root"));

    if (block[0])
        supply_hash_line(b, e, "bestblock:", block);
    if (sprout[0])
        supply_hash_line(b, e, "sprout root:", sprout);
    if (root[0])
        supply_hash_line(b, e, "sapling root:", root);
}

/* One "<base>_zcl"/"<base>_zat" pair: sanitized exact text plus int. */
static void supply_pair(const struct json_value *obj, const char *base,
                        char *zcl_out, size_t cap, int64_t *zat)
{
    char key[40];
    const char *s;

    snprintf(key, sizeof(key), "%s_zcl", base);
    s = json_get_str(json_get(obj, key));
    supply_copy(zcl_out, cap, s[0] ? s : "-", cap - 1u);
    snprintf(key, sizeof(key), "%s_zat", base);
    *zat = json_get_int(json_get(obj, key));
}

/* "  <label padded 19>  <zcl> ZCL (<zat> zat<tail>)", wrapping the
 * parenthetical onto a value-column continuation line when wide. */
static void supply_row(struct buf *b, const struct zcl_cli_render_env *e,
                       const char *label, const char *zcl, int64_t zat,
                       const char *tail)
{
    char left[72];
    char right[80];

    snprintf(left, sizeof(left), "  %-19s  %s ZCL", label, zcl);
    snprintf(right, sizeof(right), "(%" PRId64 " zat%s)", zat, tail ? tail : "");
    if ((int)(strlen(left) + 1u + strlen(right)) <= supply_width(e))
        buf_printf(b, "%s %s\n", left, right);
    else
        buf_printf(b, "%s\n%23s%s\n", left, "", right);
}

/* A shielded pool row: amounts when monitored, else "(unmonitored)". */
static void supply_pool_row(struct buf *b,
                            const struct zcl_cli_render_env *e,
                            const struct json_value *d, const char *label,
                            const char *base)
{
    char key[24];
    char zcl[32];
    int64_t zat = 0;

    snprintf(key, sizeof(key), "%s_monitored", base);
    if (!json_get_bool(json_get(d, key))) {
        buf_printf(b, "  %-19s  (unmonitored)\n", label);
        return;
    }
    supply_pair(d, base, zcl, sizeof(zcl), &zat);
    supply_row(b, e, label, zcl, zat, NULL);
}

static void supply_rows(struct buf *b, const struct zcl_cli_render_env *e,
                        const struct json_value *d)
{
    char zcl[32];
    char tail[24];
    int64_t zat = 0;

    supply_pair(d, "scheduled_subsidy", zcl, sizeof(zcl), &zat);
    supply_row(b, e, "Scheduled subsidy:", zcl, zat, NULL);
    supply_pair(d, "circulating", zcl, sizeof(zcl), &zat);
    supply_row(b, e, "Circulating supply:", zcl, zat, NULL);
    supply_pair(d, "transparent", zcl, sizeof(zcl), &zat);
    snprintf(tail, sizeof(tail), ", %" PRId64 " UTXOs",
             json_get_int(json_get(d, "utxo_count")));
    supply_row(b, e, "Transparent UTXOs:", zcl, zat, tail);
    supply_pool_row(b, e, d, "Sprout pool:", "sprout");
    supply_pool_row(b, e, d, "Sapling pool:", "sapling");
    supply_pair(d, "unclaimed_and_burned", zcl, sizeof(zcl), &zat);
    supply_row(b, e, "Unclaimed / burned:", zcl, zat, NULL);
    supply_pair(d, "overclaimed", zcl, sizeof(zcl), &zat);
    supply_row(b, e, "Overclaimed:", zcl, zat, NULL);
}

static void supply_audit_residual(struct buf *b, const struct json_value *ba)
{
    const char *res_note = json_get_str(json_get(ba, "residual_note"));
    char note[160];

    if (json_get(ba, "residual_zat"))
        buf_printf(b, "  %-19s  %" PRId64 " zat\n", "residual:",
                   json_get_int(json_get(ba, "residual_zat")));
    if (res_note[0]) {
        supply_copy(note, sizeof(note), res_note, sizeof(note) - 1u);
        buf_printf(b, "  %-19s  %s\n", "residual note:", note);
    }
}

/* The --audit_blocks=true provenance breakdown. Exact-provenance-only
 * fields (unclaimed coinbase, residual) render only when present. So do
 * the Phase 3 range and pinpoints: the audited height span (when both
 * endpoints are reported) and the max-shortfall / first-burn heights,
 * whose -1 sentinels never reach the JSON. Older replies without these
 * keys render exactly as they did before. */
static void supply_audit(struct buf *b, const struct zcl_cli_render_env *e,
                         const struct json_value *d)
{
    const struct json_value *ba = json_get(d, "block_audit");
    const struct json_value *span_start = json_get(ba, "audit_start_height");
    const struct json_value *span_end = json_get(ba, "audit_end_height");
    const struct json_value *pin_shortfall = json_get(ba,
                                                      "max_shortfall_height");
    const struct json_value *pin_burn = json_get(ba, "first_burn_height");
    const char *missing_note = json_get_str(json_get(ba, "bodies_missing_note"));
    char zcl[32];
    char tail[32];
    char note[160];
    int64_t zat = 0;

    if (!ba || ba->type != JSON_OBJ)
        return;
    buf_printf(b, "\n");
    supply_tag(b, e, 1, "Provenance Audit");
    buf_printf(b, "\n  %-19s  %" PRId64 " (%" PRId64 " missing), exact "
               "provenance: %s\n", "blocks audited:",
               json_get_int(json_get(ba, "blocks_audited")),
               json_get_int(json_get(ba, "blocks_missing")),
               json_get_bool(json_get(ba, "exact_provenance_complete"))
                   ? "complete" : "incomplete");
    if (missing_note[0]) {
        supply_copy(note, sizeof(note), missing_note, sizeof(note) - 1u);
        buf_printf(b, "  %-19s  %s\n", "bodies note:", note);
    }
    if (span_start && span_end)
        buf_printf(b, "  %-19s  %" PRId64 "..%" PRId64 "\n", "audit range:",
                   json_get_int(span_start), json_get_int(span_end));
    if (json_get(ba, "unclaimed_coinbase_zcl")) {
        supply_pair(ba, "unclaimed_coinbase", zcl, sizeof(zcl), &zat);
        supply_row(b, e, "unclaimed coinbase:", zcl, zat, NULL);
    }
    supply_pair(ba, "under_subsidy", zcl, sizeof(zcl), &zat);
    buf_printf(b, "  %-19s  %" PRId64 " blocks (%s ZCL)\n", "under subsidy:",
               json_get_int(json_get(ba, "under_subsidy_blocks")), zcl);
    if (pin_shortfall && json_get_int(pin_shortfall) >= 0) {
        supply_pair(ba, "max_shortfall", zcl, sizeof(zcl), &zat);
        snprintf(tail, sizeof(tail), " @ h=%" PRId64,
                 json_get_int(pin_shortfall));
        supply_row(b, e, "max shortfall:", zcl, zat, tail);
    }
    supply_pair(ba, "burned_unspendable", zcl, sizeof(zcl), &zat);
    supply_row(b, e, "burned unspendable:", zcl, zat, NULL);
    if (pin_burn && json_get_int(pin_burn) >= 0)
        buf_printf(b, "  %-19s  %" PRId64 "\n", "first burn height:",
                   json_get_int(pin_burn));
    buf_printf(b, "  %-19s  %" PRId64 " outputs\n", "op_return nonzero:",
               json_get_int(json_get(ba, "op_return_nonzero_outputs")));
    supply_audit_residual(b, ba);
}

size_t zcl_cli_render_supply(const struct json_value *root,
                             const struct zcl_cli_render_env *env,
                             char *out, size_t cap)
{
    struct buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    const struct json_value *data;
    const char *schema;

    if (!root || !env || !env->human || !out || cap == 0)
        return 0;
    if (root->type != JSON_OBJ)
        return 0;
    schema = json_get_str(json_get(root, "data_schema"));
    if (strcmp(schema, "zcl.chain_supply.v1") != 0)
        return 0;
    data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return 0;

    out[0] = '\0';
    supply_head(&b, env, data);
    supply_hash_lines(&b, env, data);
    supply_rows(&b, env, data);
    supply_audit(&b, env, data);
    if (b.overflow) {
        out[0] = '\0';
        return 0;
    }
    return b.len;
}
