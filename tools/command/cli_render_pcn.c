/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_pcn - bounded ASCII presentation of Z23 Personal Compute
 * Network machine vitals, connection diagnostics and job placement.
 * Canonical JSON is computed first and remains unchanged. Unrecognized or
 * oversized output returns 0 so the caller prints that JSON. */

#include "command/cli_render.h"
#include "json/json.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define PCN_ROWS_MAX 16u
#define PCN_VITALS_COLS 8u
#define PCN_CELL_CAP 96u

struct pcn_buf {
    char *p;
    size_t cap;
    size_t len;
    bool overflow;
};

static void pcn_printf(struct pcn_buf *b, const char *fmt, ...)
{
    if (!b || !fmt || b->overflow)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->p + b->len, b->cap - b->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->len) {
        b->overflow = true;
        b->p[b->len] = '\0';
        return;
    }
    b->len += (size_t)n;
}

static void pcn_puts(struct pcn_buf *b, const char *s)
{
    if (s)
        pcn_printf(b, "%s", s);
}

static void pcn_linef(struct pcn_buf *b, size_t width, const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n < 0 || width == 0)
        return;
    size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1;
    if (len > width)
        pcn_printf(b, "%.*s~\n", (int)(width - 1), line);
    else
        pcn_printf(b, "%.*s\n", (int)len, line);
}

static void pcn_clean(char *out, size_t cap, const char *s)
{
    size_t n = 0;
    if (cap == 0)
        return;
    for (; s && *s && n + 1 < cap; ++s) {
        unsigned char c = (unsigned char)*s;
        out[n++] = c >= 0x20 && c <= 0x7e ? (char)c : '?';
    }
    out[n] = '\0';
}

static const char *pcn_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_STR)
        return NULL;
    return json_get_str(v);
}

static bool pcn_int(const struct json_value *obj, const char *key, int64_t *out)
{
    const struct json_value *v = json_get(obj, key);
    if (v && v->type == JSON_INT) {
        *out = json_get_int(v);
        return true;
    }
    return false;
}

static void pcn_int_text(char *out, size_t cap, const struct json_value *obj,
                         const char *key)
{
    int64_t value;
    if (pcn_int(obj, key, &value))
        (void)snprintf(out, cap, "%lld", (long long)value);
    else
        (void)snprintf(out, cap, "-");
}

static void pcn_centi(char *out, size_t cap, int64_t value)
{
    uint64_t magnitude = value < 0 ? (uint64_t)0 - (uint64_t)value
                                   : (uint64_t)value;
    (void)snprintf(out, cap, "%s%llu.%02llu", value < 0 ? "-" : "",
                   (unsigned long long)(magnitude / 100),
                   (unsigned long long)(magnitude % 100));
}

static void pcn_status(char *out, size_t cap, const struct json_value *row)
{
    const char *source = pcn_str(row, "source");
    const char *error = pcn_str(row, "error");
    const char *health = pcn_str(row, "link_health");
    char transport[PCN_CELL_CAP];
    pcn_clean(transport, sizeof(transport), pcn_str(row, "transport"));
    const char *status = "degraded";
    if ((source && strcmp(source, "no_route") == 0) ||
        (error && strcmp(error, "NO_ROUTE") == 0))
        status = "no_route";
    else if (!json_get_bool(json_get(row, "reachable")))
        status = "offline";
    else if (!health || strcmp(health, "fast") == 0 || strcmp(health, "local") == 0)
        status = "ok";
    (void)snprintf(out, cap, "%s %s", status, transport[0] ? transport : "-");
}

static void pcn_gpu(char *out, size_t cap, const struct json_value *row)
{
    int64_t count = 0, avail_i = 0, vram = 0;
    const struct json_value *available_value = json_get(row, "gpu_available");
    bool available = available_value && available_value->type == JSON_BOOL
                         ? json_get_bool(available_value)
                         : pcn_int(row, "gpu_available", &avail_i) && avail_i > 0;
    char vendor[PCN_CELL_CAP];
    pcn_clean(vendor, sizeof(vendor), pcn_str(row, "gpu_vendor"));
    (void)pcn_int(row, "gpu_count", &count);
    (void)pcn_int(row, "gpu_vram_mb", &vram);
    if (!available || count <= 0 || !vendor[0] || strcmp(vendor, "none") == 0) {
        (void)snprintf(out, cap, "-");
        return;
    }
    if (vram > 0)
        (void)snprintf(out, cap, "%s %lldM", vendor, (long long)vram);
    else
        (void)snprintf(out, cap, "%lldx %s", (long long)count, vendor);
}

/* dev.fleet.job place summaries carry gpu_count, the boolean gpu_available
 * and gpu_vram_mb, but never gpu_vendor: describe the GPU without one.
 * A false gpu_available, a missing or zero gpu_count, or an absent,
 * null or zero gpu_vram_mb each degrade to the shortest honest text. */
static void pcn_place_gpu(char *out, size_t cap, const struct json_value *row)
{
    int64_t count = 0, avail_i = 0, vram = 0;
    const struct json_value *available_value = json_get(row, "gpu_available");
    bool available = available_value && available_value->type == JSON_BOOL
                         ? json_get_bool(available_value)
                         : pcn_int(row, "gpu_available", &avail_i) && avail_i > 0;
    (void)pcn_int(row, "gpu_count", &count);
    (void)pcn_int(row, "gpu_vram_mb", &vram);
    if (!available || count <= 0) {
        (void)snprintf(out, cap, "-");
        return;
    }
    if (vram > 0)
        (void)snprintf(out, cap, "%lldx %lldM", (long long)count,
                       (long long)vram);
    else
        (void)snprintf(out, cap, "%lldx gpu", (long long)count);
}

static void pcn_vitals_row(char cells[PCN_VITALS_COLS][PCN_CELL_CAP],
                           const struct json_value *row)
{
    int64_t spare, running, queued, memory = -1;
    pcn_clean(cells[0], PCN_CELL_CAP, pcn_str(row, "label"));
    if (!cells[0][0])
        (void)snprintf(cells[0], PCN_CELL_CAP, "?");
    pcn_status(cells[1], PCN_CELL_CAP, row);
    if (pcn_int(row, "spare_cores_centi", &spare))
        pcn_centi(cells[2], PCN_CELL_CAP, spare);
    else
        (void)snprintf(cells[2], PCN_CELL_CAP, "-");
    if (!pcn_int(row, "mem_avail_mib", &memory))
        (void)pcn_int(row, "mem_free_mib", &memory);
    if (memory >= 0)
        (void)snprintf(cells[3], PCN_CELL_CAP, "%lld", (long long)memory);
    else
        (void)snprintf(cells[3], PCN_CELL_CAP, "-");
    pcn_gpu(cells[4], PCN_CELL_CAP, row);
    if (pcn_int(row, "jobs_running", &running) && pcn_int(row, "jobs_queued", &queued))
        (void)snprintf(cells[5], PCN_CELL_CAP, "%lld/%lld",
                       (long long)running, (long long)queued);
    else
        (void)snprintf(cells[5], PCN_CELL_CAP, "-");
    pcn_int_text(cells[6], PCN_CELL_CAP, row, "rtt_ms");
    const char *detail = json_get_bool(json_get(row, "reachable"))
                             ? pcn_str(row, "slow_reason") : pcn_str(row, "error");
    if (!detail || !detail[0])
        detail = pcn_str(row, "slow_reason");
    pcn_clean(cells[7], PCN_CELL_CAP, detail && detail[0] ? detail : "-");
}

static size_t pcn_table_width(const size_t *widths, size_t cols)
{
    size_t total = 2 + 2 * (cols - 1);
    for (size_t c = 0; c < cols; ++c)
        total += widths[c];
    return total;
}

static void pcn_fit_widths(size_t *widths, size_t cols, size_t terminal)
{
    while (pcn_table_width(widths, cols) > terminal) {
        size_t widest = 0;
        for (size_t c = 1; c < cols; ++c)
            if (widths[c] > widths[widest])
                widest = c;
        if (widths[widest] <= 1)
            break;
        --widths[widest];
    }
}

static void pcn_cell(struct pcn_buf *b, const char *text, size_t width,
                     bool last)
{
    size_t len = strlen(text);
    size_t shown = len < width ? len : width;
    if (len > width && width > 0) {
        pcn_printf(b, "%.*s~", (int)(width - 1), text);
        shown = width;
    } else {
        pcn_printf(b, "%.*s", (int)shown, text);
    }
    if (!last) {
        for (size_t i = shown; i < width + 2; ++i)
            pcn_puts(b, " ");
    }
}

static void pcn_table(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                      size_t cols, const char *const *headers,
                      char cells[PCN_ROWS_MAX][PCN_VITALS_COLS][PCN_CELL_CAP],
                      size_t rows)
{
    size_t widths[PCN_VITALS_COLS] = {0};
    for (size_t c = 0; c < cols; ++c) {
        widths[c] = strlen(headers[c]);
        for (size_t r = 0; r < rows; ++r)
            if (strlen(cells[r][c]) > widths[c])
                widths[c] = strlen(cells[r][c]);
    }
    pcn_fit_widths(widths, cols, (size_t)env->width);
    pcn_puts(b, "  ");
    for (size_t c = 0; c < cols; ++c)
        pcn_cell(b, headers[c], widths[c], c + 1 == cols);
    pcn_puts(b, "\n");
    for (size_t r = 0; r < rows; ++r) {
        pcn_puts(b, "  ");
        for (size_t c = 0; c < cols; ++c)
            pcn_cell(b, cells[r][c], widths[c], c + 1 == cols);
        pcn_puts(b, "\n");
    }
}

static void pcn_wrapped(struct pcn_buf *b, const char *prefix, const char *text,
                        size_t width)
{
    char clean[512];
    pcn_clean(clean, sizeof(clean), text);
    size_t room = width > strlen(prefix) ? width - strlen(prefix) : 1;
    if (room >= sizeof(clean))
        room = sizeof(clean) - 1;
    const char *p = clean;
    do {
        size_t take = strlen(p);
        if (take > room) {
            take = room;
            while (take > 0 && p[take] != ' ')
                --take;
            if (take == 0)
                take = room;
        }
        pcn_printf(b, "%s%.*s\n", prefix, (int)take, p);
        prefix = "  ";
        for (p += take; *p == ' '; ++p)
            ;
    } while (*p);
}

static void pcn_vitals(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                       const struct json_value *data)
{
    static const char *const headers[PCN_VITALS_COLS] = {
        "MACHINE", "STATUS/LINK", "CPU", "RAM_MIB", "GPU", "RUN/Q", "RTT_MS", "DETAIL"
    };
    const struct json_value *rows = json_get(data, "rows");
    size_t total = rows && rows->type == JSON_ARR ? rows->num_children : 0;
    size_t shown = total < env->max_rows ? total : env->max_rows;
    if (shown > PCN_ROWS_MAX)
        shown = PCN_ROWS_MAX;
    char cells[PCN_ROWS_MAX][PCN_VITALS_COLS][PCN_CELL_CAP];
    size_t reachable = 0;
    for (size_t r = 0; r < total; ++r) {
        const struct json_value *row = json_at(rows, r);
        if (json_get_bool(json_get(row, "reachable")))
            ++reachable;
        if (r < shown)
            pcn_vitals_row(cells[r], row);
    }
    pcn_linef(b, (size_t)env->width, "Z23 Personal Compute Network machines");
    pcn_puts(b, "\n");
    pcn_table(b, env, PCN_VITALS_COLS, headers, cells, shown);
    if (total > shown)
        pcn_linef(b, (size_t)env->width, "... (%zu more, use --json for all)",
                  total - shown);
    pcn_linef(b, (size_t)env->width, "machines: %zu reachable / %zu total",
              reachable, total);
    const char *note = pcn_str(data, "note");
    if (note && note[0])
        pcn_wrapped(b, "note: ", note, (size_t)env->width);
}

static void pcn_link_rtt(char *out, size_t cap, const struct json_value *data)
{
    int64_t us, ms;
    if (pcn_int(data, "rtt_us", &us))
        (void)snprintf(out, cap, "%.2f ms", (double)us / 1000.0);
    else if (pcn_int(data, "rtt_ms", &ms))
        (void)snprintf(out, cap, "%lld ms", (long long)ms);
    else
        (void)snprintf(out, cap, "-");
}

static void pcn_link(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                     const struct json_value *data)
{
    char rtt[48], loss[48], clean[256];
    int64_t loss_x100, backoff;
    size_t width = (size_t)env->width;
    const char *peer = pcn_str(data, "peer");
    pcn_linef(b, width, "Z23 Personal Compute Network connection diagnostics");
    pcn_puts(b, "\n");
    if (peer && peer[0]) {
        pcn_clean(clean, sizeof(clean), peer);
        pcn_linef(b, width, "peer: %s", clean);
    } else {
        pcn_clean(clean, sizeof(clean), pcn_str(data, "mode"));
        pcn_linef(b, width, "mode: %s", clean[0] ? clean : "-");
    }
    pcn_clean(clean, sizeof(clean), pcn_str(data, "transport"));
    pcn_linef(b, width, "transport: %s", clean[0] ? clean : "-");
    pcn_clean(clean, sizeof(clean), pcn_str(data, "link_health"));
    pcn_linef(b, width, "link health: %s", clean[0] ? clean : "-");
    pcn_link_rtt(rtt, sizeof(rtt), data);
    pcn_linef(b, width, "rtt: %s", rtt);
    if (pcn_int(data, "loss_pct_x100", &loss_x100))
        (void)snprintf(loss, sizeof(loss), "%.2f%%", (double)loss_x100 / 100.0);
    else
        (void)snprintf(loss, sizeof(loss), "-");
    pcn_linef(b, width, "packet loss: %s", loss);
    const char *reason = pcn_str(data, "slow_reason");
    if (reason && reason[0]) {
        pcn_clean(clean, sizeof(clean), reason);
        pcn_linef(b, width, "slow reason: %s", clean);
    }
    if (pcn_int(data, "recommended_backoff_ms", &backoff) && backoff > 0)
        pcn_linef(b, width, "recommended backoff: %lld ms", (long long)backoff);
}

static void pcn_route(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                      const struct json_value *data)
{
    char clean[256];
    int64_t next = 0;
    size_t width = (size_t)env->width;
    bool has_route = json_get_bool(json_get(data, "has_route"));
    pcn_linef(b, width, "Z23 Personal Compute Network route");
    pcn_clean(clean, sizeof(clean), pcn_str(data, "selected"));
    pcn_linef(b, width, "selected: %s",
              has_route && clean[0] ? clean : "none");
    pcn_clean(clean, sizeof(clean), pcn_str(data, "reason"));
    pcn_linef(b, width, "reason: %s", clean[0] ? clean : "-");
    if (json_get_bool(json_get(data, "onion_only_enforced"))) {
        pcn_clean(clean, sizeof(clean), pcn_str(data, "policy_refusal"));
        pcn_linef(b, width, "policy: onion_only (%s)",
                  clean[0] ? clean : "refusal");
    } else {
        pcn_linef(b, width, "policy: direct_allowed");
    }
    (void)pcn_int(data, "next_probe_at_ms", &next);
    if (json_get_bool(json_get(data, "probe_due"))) {
        pcn_clean(clean, sizeof(clean), pcn_str(data, "probe_transport"));
        pcn_linef(b, width, "probe: due (%s)", clean[0] ? clean : "-");
    } else {
        pcn_linef(b, width, "probe: idle");
    }
    if (next > 0)
        pcn_linef(b, width, "next_probe_at_ms: %lld", (long long)next);
}

static void pcn_place(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                      const struct json_value *data)
{
    static const char *const headers[4] = {"MACHINE", "ELIGIBILITY", "GPU", "SCORE"};
    const struct json_value *ranking = json_get(data, "ranking");
    const struct json_value *selected = json_get(data, "selected");
    size_t total = ranking->num_children;
    size_t shown = total < env->max_rows ? total : env->max_rows;
    if (shown > PCN_ROWS_MAX)
        shown = PCN_ROWS_MAX;
    char cells[PCN_ROWS_MAX][PCN_VITALS_COLS][PCN_CELL_CAP] = {{{0}}};
    pcn_linef(b, (size_t)env->width, "Z23 Personal Compute Network job placement");
    pcn_puts(b, "\n");
    if (selected && selected->type == JSON_OBJ) {
        char peer[PCN_CELL_CAP], score[PCN_CELL_CAP];
        pcn_clean(peer, sizeof(peer), pcn_str(selected, "peer"));
        pcn_int_text(score, sizeof(score), selected, "score");
        pcn_linef(b, (size_t)env->width, "selected: %s (score=%s)",
                  peer[0] ? peer : "?", score);
    } else {
        pcn_linef(b, (size_t)env->width, "selected: none");
    }
    /* The live producer answers an empty-eligible place with selected:
     * null plus one advice line; require_gpu and min_vram_mb are request
     * keys that never appear on a place reply. */
    const char *advice = pcn_str(data, "advice");
    if (advice && advice[0]) {
        char clean[256];
        pcn_clean(clean, sizeof(clean), advice);
        pcn_linef(b, (size_t)env->width, "advice: %s", clean);
    }
    pcn_puts(b, "\n");
    for (size_t r = 0; r < shown; ++r) {
        const struct json_value *row = json_at(ranking, r);
        pcn_clean(cells[r][0], PCN_CELL_CAP, pcn_str(row, "peer"));
        const char *reason = json_get_bool(json_get(row, "eligible"))
                                 ? "eligible" : pcn_str(row, "exclude_reason");
        pcn_clean(cells[r][1], PCN_CELL_CAP, reason ? reason : "excluded");
        pcn_place_gpu(cells[r][2], PCN_CELL_CAP, row);
        pcn_int_text(cells[r][3], PCN_CELL_CAP, row, "score");
    }
    pcn_table(b, env, 4, headers, cells, shown);
    if (total > shown)
        pcn_linef(b, (size_t)env->width, "... (%zu more, use --json for all)",
                  total - shown);
}

static bool pcn_args_valid(const struct json_value *root,
                           const struct zcl_cli_render_env *env,
                           const char *out, size_t cap)
{
    return root && env && env->human && out && cap > 0;
}

size_t zcl_cli_render_pcn(const struct json_value *root,
                          const struct zcl_cli_render_env *env, char *out,
                          size_t cap)
{
    if (!pcn_args_valid(root, env, out, cap))
        return 0;
    const struct json_value *data = json_get(root, "data");
    if (!data || data->type != JSON_OBJ)
        return 0;
    const char *schema = pcn_str(root, "data_schema");
    if (!schema)
        schema = pcn_str(data, "schema");
    if (!schema)
        return 0;
    struct pcn_buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    out[0] = '\0';
    if (strcmp(schema, "zcl.fleet_vitals_table.v1") == 0) {
        const struct json_value *rows = json_get(data, "rows");
        if (!rows || rows->type != JSON_ARR)
            return 0;
        pcn_vitals(&b, env, data);
    } else if (strcmp(schema, "zcl.fleet_link_probe.v1") == 0) {
        pcn_link(&b, env, data);
    } else if (strcmp(schema, "zcl.fleet_link_route.v1") == 0) {
        pcn_route(&b, env, data);
    } else if (strcmp(schema, "zcl.dev_job.v1") == 0 &&
               json_get(data, "ranking") &&
               json_get(data, "ranking")->type == JSON_ARR) {
        pcn_place(&b, env, data);
    } else {
        return 0;
    }
    return b.overflow ? 0 : b.len;
}
