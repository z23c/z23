/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: human card for zcl.contrib_autopilot.v1, the me live-status
 * line, the me drivers rollup, the init Windows-task and from-node
 * lines, and the init next_steps list. Untrusted strings go through
 * zcl_cli_ux_san. No filesystem, clock, or process reach.
 */

#include "command/cli_render_contrib_ux_extra.h"
#include "json/json.h"

#include <stdint.h>
#include <string.h>

static int ux_eq(const char *text, const char *want)
{
    return text && want && strcmp(text, want) == 0;
}

static int ux_dry(const struct json_value *d)
{
    if (json_get_bool(json_get(d, "dry_run")))
        return 1;
    /* The tick reply records a dry run in reason, not a copied flag. */
    return ux_eq(json_get_str(json_get(d, "reason")), "dry_run");
}

static int ux_hold(const struct json_value *d)
{
    if (json_get_bool(json_get(d, "paused")))
        return 1;
    return ux_eq(json_get_str(json_get(d, "outcome")), "paused");
}

static void ux_tag(struct buf *b, const struct json_value *d)
{
    buf_printf(b, "Z23 Volunteer Autopilot ");
    if (ux_dry(d)) {
        buf_printf(b, "[DRY RUN]\n");
        return;
    }
    if (ux_hold(d)) {
        buf_printf(b, "[PAUSED]\n");
        return;
    }
    buf_printf(b, "[");
    zcl_cli_ux_san(b, json_get_str(json_get(d, "outcome")), 0);
    buf_printf(b, "]\n");
}

static void ux_opt(struct buf *b, const char *label, const char *text)
{
    if (!text || !text[0])
        return;
    buf_printf(b, "%s", label);
    zcl_cli_ux_san(b, text, 0);
    buf_printf(b, "\n");
}

static const char *ux_first(const struct json_value *d, const char *a,
                            const char *b)
{
    const char *text = json_get_str(json_get(d, a));
    if (text[0])
        return text;
    return json_get_str(json_get(d, b));
}

static const char *ux_mode(const struct json_value *d)
{
    const char *mode = json_get_str(json_get(d, "mode"));
    if (mode[0])
        return mode;
    return json_get_str(json_get(d, "final_state"));
}

static void ux_sha16(struct buf *b, const char *sha)
{
    char tmp[17];
    size_t i = 0;
    if (!sha)
        return;
    while (i < 16 && sha[i]) {
        tmp[i] = sha[i];
        i++;
    }
    tmp[i] = '\0';
    zcl_cli_ux_san(b, tmp, 0);
}

static void ux_bundle(struct buf *b, const struct json_value *d)
{
    const char *path = json_get_str(json_get(d, "bundle_path"));
    const char *sha = json_get_str(json_get(d, "bundle_sha256"));
    if (!path[0] && !sha[0])
        return;
    buf_printf(b, "Bundle: ");
    if (path[0])
        zcl_cli_ux_san(b, path, 0);
    if (sha[0]) {
        if (path[0])
            buf_printf(b, " ");
        ux_sha16(b, sha);
    }
    buf_printf(b, "\n");
}

static void ux_piece(struct buf *b, const char *text, int *any)
{
    if (!text || !text[0])
        return;
    if (*any)
        buf_printf(b, ": ");
    zcl_cli_ux_san(b, text, 0);
    *any = 1;
}

static void ux_detail(struct buf *b, const struct json_value *d)
{
    const char *code = json_get_str(json_get(d, "error_code"));
    const char *msg = json_get_str(json_get(d, "error_message"));
    const char *err = json_get_str(json_get(d, "error"));
    const char *why = json_get_str(json_get(d, "reason"));
    int any = 0;
    if (!code[0] && !msg[0] && !err[0] && !why[0])
        return;
    buf_printf(b, "Detail: ");
    ux_piece(b, code, &any);
    if (msg[0])
        ux_piece(b, msg, &any);
    else if (err[0])
        ux_piece(b, err, &any);
    else
        ux_piece(b, why, &any);
    buf_printf(b, "\n");
}

void zcl_cli_ux_render_init_host(struct buf *b, const struct json_value *doc)
{
    const char *task = json_get_str(json_get(doc, "windows_task_xml_path"));
    if (task[0]) {
        buf_printf(b, "WinTask: ");
        zcl_cli_ux_san(b, task, 0);
        buf_printf(b, "\n");
    }
    if (json_get_bool(json_get(doc, "from_node")))
        buf_printf(b, "Source:  local node (--from_node=true)\n");
}

void zcl_cli_ux_render_init_next(struct buf *b, const struct json_value *doc)
{
    const struct json_value *steps = json_get(doc, "next_steps");
    size_t i;
    if (!steps || steps->type != JSON_ARR || steps->num_children == 0) {
        buf_printf(b, "Next: z23 contrib probe && z23 contrib me\n");
        return;
    }
    for (i = 0; i < steps->num_children; i++) {
        buf_printf(b, "Next: ");
        zcl_cli_ux_san(b, json_get_str(json_at(steps, i)), 0);
        buf_printf(b, "\n");
    }
}

static void ux_live_field(struct buf *b, int *seen, const char *key,
                          const char *text)
{
    if (!text[0])
        return;
    buf_printf(b, "%s%s=", *seen ? "  " : " ", key);
    zcl_cli_ux_san(b, text, 0);
    *seen = 1;
}

static void ux_live_count(struct buf *b, int *seen, const char *key,
                          int64_t val)
{
    if (val <= 0)
        return;
    buf_printf(b, "%s%s=%lld", *seen ? "  " : " ", key, (long long)val);
    *seen = 1;
}

static int ux_live_on(const struct json_value *d)
{
    if (json_get_str(json_get(d, "fsm_state"))[0])
        return 1;
    if (json_get_str(json_get(d, "driver"))[0])
        return 1;
    if (json_get_str(json_get(d, "compute_mode"))[0])
        return 1;
    if (json_get_str(json_get(d, "active_card_id"))[0])
        return 1;
    if (json_get_int(json_get(d, "preflight_caught_total")) > 0)
        return 1;
    return json_get_int(json_get(d, "consecutive_local_fails")) > 0;
}

void zcl_cli_ux_render_me_live(struct buf *b, const struct json_value *doc)
{
    int seen = 0;
    if (!ux_live_on(doc))
        return;
    buf_printf(b, "Live:");
    ux_live_field(b, &seen, "state",
                  json_get_str(json_get(doc, "fsm_state")));
    ux_live_field(b, &seen, "driver", json_get_str(json_get(doc, "driver")));
    ux_live_field(b, &seen, "mode",
                  json_get_str(json_get(doc, "compute_mode")));
    ux_live_field(b, &seen, "card",
                  json_get_str(json_get(doc, "active_card_id")));
    ux_live_count(b, &seen, "preflight",
                  json_get_int(json_get(doc, "preflight_caught_total")));
    ux_live_count(b, &seen, "fails",
                  json_get_int(json_get(doc, "consecutive_local_fails")));
    buf_printf(b, "\n");
}

/* Printable ASCII only. Control bytes and DEL never reach the card. */
static int ux_name_ok(const char *s)
{
    const unsigned char *p;
    if (!s || s[0] == '\0')
        return 0;
    for (p = (const unsigned char *)s; *p; ++p)
        if (*p < 0x20 || *p >= 0x7f)
            return 0;
    return 1;
}

static int ux_row_ok(const struct json_value *row)
{
    return ux_name_ok(json_get_str(json_get(row, "driver")));
}

static int ux_valid_n(const struct json_value *arr)
{
    size_t i;
    int n = 0;
    for (i = 0; i < arr->num_children; i++)
        if (ux_row_ok(json_at(arr, i)))
            n++;
    return n;
}

static void ux_tok(struct buf *b, int64_t n)
{
    if (n >= 1000) {
        buf_printf(b, ", %lldk tok", (long long)(n / 1000));
        return;
    }
    if (n > 0)
        buf_printf(b, ", %lld tok", (long long)n);
}

static void ux_entry(struct buf *b, const struct json_value *row, int gap)
{
    if (gap)
        buf_printf(b, "  ");
    zcl_cli_ux_san(b, json_get_str(json_get(row, "driver")), 0);
    buf_printf(b, " %lld (%lld ok",
               (long long)json_get_int(json_get(row, "runs")),
               (long long)json_get_int(json_get(row, "succeeded")));
    ux_tok(b, json_get_int(json_get(row, "tokens")));
    buf_printf(b, ")");
}

void zcl_cli_ux_render_me_drivers(struct buf *b, const struct json_value *doc)
{
    const struct json_value *arr;
    size_t i;
    int shown = 0;
    int valid;
    if (!doc)
        return;
    arr = json_get(doc, "drivers");
    if (!arr || arr->type != JSON_ARR || arr->num_children == 0)
        return;
    valid = ux_valid_n(arr);
    if (valid == 0)
        return;
    buf_printf(b, "Drivers: ");
    for (i = 0; i < arr->num_children && shown < 4; i++) {
        const struct json_value *row = json_at(arr, i);
        if (!ux_row_ok(row))
            continue;
        ux_entry(b, row, shown > 0);
        shown++;
    }
    if (valid > 4)
        buf_printf(b, "  +%d more", valid - 4);
    buf_printf(b, "\n");
}

void zcl_cli_ux_render_autopilot(struct buf *b, const struct json_value *doc)
{
    ux_tag(b, doc);
    buf_printf(b, "Ticks: %lld\n",
               (long long)json_get_int(json_get(doc, "ticks_run")));
    ux_opt(b, "Card: ", json_get_str(json_get(doc, "card_id")));
    ux_opt(b, "Driver: ", ux_first(doc, "driver", "driver_used"));
    ux_opt(b, "Mode: ", ux_mode(doc));
    ux_bundle(b, doc);
    ux_detail(b, doc);
    buf_printf(b,
               "Tip: z23 contrib me | z23 contrib pause | "
               "z23 contrib stats\n");
}
