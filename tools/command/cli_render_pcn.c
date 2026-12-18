/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render_pcn - bounded ASCII presentation of Z23 Personal Compute
 * Network machine vitals, paired fleet state, one-box vitals, fleet doctor,
 * connection diagnostics, machine pairing and job placement.
 * Canonical JSON is computed first and remains unchanged. Unrecognized or
 * oversized output returns 0 so the caller prints that JSON. */

#include "command/cli_render.h"
#include "json/json.h"
#include "models/mesh_pairing.h"
#include "platform/clock.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define PCN_ROWS_MAX 16u
#define PCN_VITALS_COLS 8u
#define PCN_SPARE_COL 2u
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

/* Magnitude goes through uint64_t. Negating INT64_MIN as int64_t is
 * undefined, and (uint64_t)0 - (uint64_t)value is defined for it. */
static void pcn_centi(char *out, size_t cap, int64_t value)
{
    uint64_t magnitude = value < 0 ? (uint64_t)0 - (uint64_t)value
                                   : (uint64_t)value;
    (void)snprintf(out, cap, "%s%llu.%02llu", value < 0 ? "-" : "",
                   (unsigned long long)(magnitude / 100),
                   (unsigned long long)(magnitude % 100));
}

/* spare_cores_centi is cpus minus load1. A negative value is overload. */
static void pcn_spare_cell(char *out, size_t cap, int64_t spare)
{
    char number[48];
    pcn_centi(number, sizeof(number), spare);
    if (spare < 0)
        (void)snprintf(out, cap, "busy(%s)", number);
    else
        (void)snprintf(out, cap, "%s", number);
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
        pcn_spare_cell(cells[2], PCN_CELL_CAP, spare);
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

static void pcn_fit_open(size_t *widths, size_t cols, size_t terminal)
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

/* Hold the spare column until every other column is one character wide,
 * so SPARE and busy(-N.NN) stay readable at 40 and 80 columns. */
static void pcn_fit_widths(size_t *widths, size_t cols, size_t terminal,
                           size_t protect)
{
    if (protect >= cols) {
        pcn_fit_open(widths, cols, terminal);
        return;
    }
    while (pcn_table_width(widths, cols) > terminal) {
        size_t widest = cols;
        for (size_t c = 0; c < cols; ++c) {
            if (c == protect || widths[c] <= 1u)
                continue;
            if (widest == cols || widths[c] > widths[widest])
                widest = c;
        }
        if (widest >= cols && widths[protect] > 1u)
            widest = protect;
        if (widest >= cols || widths[widest] <= 1u)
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
                      size_t rows, size_t protect)
{
    size_t widths[PCN_VITALS_COLS] = {0};
    for (size_t c = 0; c < cols; ++c) {
        widths[c] = strlen(headers[c]);
        for (size_t r = 0; r < rows; ++r)
            if (strlen(cells[r][c]) > widths[c])
                widths[c] = strlen(cells[r][c]);
    }
    pcn_fit_widths(widths, cols, (size_t)env->width, protect);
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

static void pcn_vitals_gpu_summary(struct pcn_buf *b, size_t width,
                                   const struct json_value *data)
{
    int64_t machines = 0, total = 0, vram = 0;
    if (!pcn_int(data, "gpu_machines_available", &machines) || machines < 0 ||
        !pcn_int(data, "gpu_total_count", &total) || total < 0)
        return;
    (void)pcn_int(data, "gpu_max_vram_mb", &vram);
    if (machines > 0 && total > 0 && vram > 0)
        pcn_linef(b, width, "gpus: %lld across %lld machine%s (max %lldM)",
                  (long long)total, (long long)machines, machines != 1 ? "s" : "",
                  (long long)vram);
    else if (machines > 0 && total > 0)
        pcn_linef(b, width, "gpus: %lld across %lld machine%s",
                  (long long)total, (long long)machines, machines != 1 ? "s" : "");
    else
        pcn_linef(b, width, "gpus: none available");
}

static bool pcn_line_is_next(const char *text)
{
    return text && strncmp(text, "next:", 5) == 0;
}

static bool pcn_has_next_line(const char *text)
{
    if (pcn_line_is_next(text))
        return true;
    while (text && (text = strchr(text, '\n')) != NULL) {
        ++text;
        if (pcn_line_is_next(text))
            return true;
    }
    return false;
}

static const char pcn_roster_hint[] =
    "next: z23 fleet vitals table --machines=roster";
static const char pcn_roster_hint_head[] = "next: z23 fleet vitals table";
static const char pcn_roster_hint_tail[] = "  --machines=roster";

/* One machine and no next-line yet: name the roster command. The one-line
 * form is 46 columns. A narrower terminal gets the flag on its own indented
 * line. A terminal too narrow for either piece gets no hint, so a clipped
 * half-command is never printed. */
static void pcn_vitals_roster_hint(struct pcn_buf *b, size_t width, size_t rows)
{
    if (rows != 1u || pcn_has_next_line(b->p))
        return;
    if (width >= sizeof(pcn_roster_hint) - 1u) {
        pcn_linef(b, width, "%s", pcn_roster_hint);
        return;
    }
    if (width >= sizeof(pcn_roster_hint_head) - 1u &&
        width >= sizeof(pcn_roster_hint_tail) - 1u) {
        pcn_linef(b, width, "%s", pcn_roster_hint_head);
        pcn_linef(b, width, "%s", pcn_roster_hint_tail);
    }
}

/* A payload that already carries next text is printed first. The roster
 * hint then sees that line and stays silent. */
static void pcn_vitals_payload_next(struct pcn_buf *b, size_t width,
                                    const struct json_value *data)
{
    const char *next = pcn_str(data, "next");
    char clean[512];
    if (!next || !next[0])
        return;
    pcn_clean(clean, sizeof(clean), next);
    if (clean[0])
        pcn_wrapped(b, "next: ", clean, width);
}

static void pcn_vitals(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                       const struct json_value *data)
{
    static const char *const headers[PCN_VITALS_COLS] = {
        "MACHINE", "STATUS/LINK", "SPARE", "RAM_MIB", "GPU", "RUN/Q", "RTT_MS", "DETAIL"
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
    pcn_table(b, env, PCN_VITALS_COLS, headers, cells, shown, PCN_SPARE_COL);
    if (total > shown)
        pcn_linef(b, (size_t)env->width, "... (%zu more, use --json for all)",
                  total - shown);
    pcn_linef(b, (size_t)env->width, "machines: %zu reachable / %zu total",
              reachable, total);
    pcn_vitals_gpu_summary(b, (size_t)env->width, data);
    const char *note = pcn_str(data, "note");
    if (note && note[0])
        pcn_wrapped(b, "note: ", note, (size_t)env->width);
    pcn_vitals_payload_next(b, (size_t)env->width, data);
    pcn_vitals_roster_hint(b, (size_t)env->width, total);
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

static bool pcn_place_has_arch(const struct json_value *ranking, size_t shown)
{
    for (size_t r = 0; r < shown; ++r) {
        const char *arch = pcn_str(json_at(ranking, r), "arch");
        if (arch && arch[0])
            return true;
    }
    return false;
}

static void pcn_place_selected(struct pcn_buf *b, size_t width,
                               const struct json_value *selected)
{
    char peer[PCN_CELL_CAP], arch[PCN_CELL_CAP], score[PCN_CELL_CAP];
    if (!selected || selected->type != JSON_OBJ) {
        pcn_linef(b, width, "selected: none");
        return;
    }
    pcn_clean(peer, sizeof(peer), pcn_str(selected, "peer"));
    pcn_clean(arch, sizeof(arch), pcn_str(selected, "arch"));
    pcn_int_text(score, sizeof(score), selected, "score");
    if (arch[0])
        pcn_linef(b, width, "selected: %s (%s, score=%s)",
                  peer[0] ? peer : "?", arch, score);
    else
        pcn_linef(b, width, "selected: %s (score=%s)",
                  peer[0] ? peer : "?", score);
}

static void pcn_place_advice(struct pcn_buf *b, size_t width,
                             const struct json_value *data)
{
    const char *advice = pcn_str(data, "advice");
    char clean[256];
    if (!advice || !advice[0])
        return;
    pcn_clean(clean, sizeof(clean), advice);
    pcn_linef(b, width, "advice: %s", clean);
}

static void pcn_place_fill(
    char cells[PCN_ROWS_MAX][PCN_VITALS_COLS][PCN_CELL_CAP],
    const struct json_value *ranking, size_t shown, bool has_arch)
{
    size_t score_col = has_arch ? 4 : 3;
    for (size_t r = 0; r < shown; ++r) {
        const struct json_value *row = json_at(ranking, r);
        pcn_clean(cells[r][0], PCN_CELL_CAP, pcn_str(row, "peer"));
        const char *reason = json_get_bool(json_get(row, "eligible"))
                                 ? "eligible" : pcn_str(row, "exclude_reason");
        pcn_clean(cells[r][1], PCN_CELL_CAP, reason ? reason : "excluded");
        pcn_place_gpu(cells[r][2], PCN_CELL_CAP, row);
        if (has_arch) {
            pcn_clean(cells[r][3], PCN_CELL_CAP, pcn_str(row, "arch"));
            if (!cells[r][3][0])
                (void)snprintf(cells[r][3], PCN_CELL_CAP, "-");
        }
        pcn_int_text(cells[r][score_col], PCN_CELL_CAP, row, "score");
    }
}

static void pcn_place(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                      const struct json_value *data)
{
    static const char *const headers4[4] = {
        "MACHINE", "ELIGIBILITY", "GPU", "SCORE"
    };
    static const char *const headers5[5] = {
        "MACHINE", "ELIGIBILITY", "GPU", "ARCH", "SCORE"
    };
    const struct json_value *ranking = json_get(data, "ranking");
    size_t total = ranking->num_children;
    size_t shown = total < env->max_rows ? total : env->max_rows;
    if (shown > PCN_ROWS_MAX)
        shown = PCN_ROWS_MAX;
    bool has_arch = pcn_place_has_arch(ranking, shown);
    char cells[PCN_ROWS_MAX][PCN_VITALS_COLS][PCN_CELL_CAP] = {{{0}}};
    pcn_linef(b, (size_t)env->width, "Z23 Personal Compute Network job placement");
    pcn_puts(b, "\n");
    pcn_place_selected(b, (size_t)env->width, json_get(data, "selected"));
    pcn_place_advice(b, (size_t)env->width, data);
    pcn_puts(b, "\n");
    pcn_place_fill(cells, ranking, shown, has_arch);
    size_t place_cols = has_arch ? 5u : 4u;
    pcn_table(b, env, place_cols, has_arch ? headers5 : headers4,
              cells, shown, place_cols);
    if (total > shown)
        pcn_linef(b, (size_t)env->width, "... (%zu more, use --json for all)",
                  total - shown);
}

static void pcn_text_cell(char *out, size_t cap, const char *text)
{
    if (text && text[0])
        pcn_clean(out, cap, text);
    else
        (void)snprintf(out, cap, "-");
}

static void pcn_labeled(struct pcn_buf *b, size_t width, const char *label,
                        const char *text)
{
    char clean[PCN_CELL_CAP];
    pcn_text_cell(clean, sizeof(clean), text);
    pcn_linef(b, width, "%s: %s", label, clean);
}

static void pcn_opt_line(struct pcn_buf *b, size_t width, const char *label,
                         const char *text)
{
    char clean[PCN_CELL_CAP];
    if (!text || !text[0])
        return;
    pcn_clean(clean, sizeof(clean), text);
    if (clean[0])
        pcn_linef(b, width, "%s: %s", label, clean);
}

static void pcn_pct_text(char *out, size_t cap, const struct json_value *obj,
                         const char *key)
{
    int64_t value;
    if (pcn_int(obj, key, &value))
        (void)snprintf(out, cap, "%lld%%", (long long)value);
    else
        (void)snprintf(out, cap, "-");
}

static void pcn_load_text(char *out, size_t cap, const struct json_value *obj,
                          const char *key)
{
    int64_t value;
    if (pcn_int(obj, key, &value))
        pcn_centi(out, cap, value);
    else
        (void)snprintf(out, cap, "-");
}

static void pcn_load_line(char *out, size_t cap, const struct json_value *data)
{
    char a[24], b[24], c[24];
    pcn_load_text(a, sizeof(a), data, "load1_centi");
    pcn_load_text(b, sizeof(b), data, "load5_centi");
    pcn_load_text(c, sizeof(c), data, "load15_centi");
    (void)snprintf(out, cap, "%s / %s / %s", a, b, c);
}

static void pcn_cpu_line(struct pcn_buf *b, size_t width,
                         const struct json_value *data)
{
    char busy[32], cores[32], load[80];
    pcn_pct_text(busy, sizeof(busy), data, "cpu_busy_pct");
    pcn_int_text(cores, sizeof(cores), data, "cpus");
    pcn_load_line(load, sizeof(load), data);
    pcn_linef(b, width, "cpu: %s busy, %s cores, load %s", busy, cores, load);
}

static void pcn_pair_text(char *out, size_t cap, const struct json_value *obj,
                          const char *left, const char *right)
{
    char a[32], c[32];
    pcn_int_text(a, sizeof(a), obj, left);
    pcn_int_text(c, sizeof(c), obj, right);
    (void)snprintf(out, cap, "%s / %s", a, c);
}

/* zcl.fleet_vitals_read.v1 keys are the ones the producer writes: host,
 * cpus, load1_centi, load5_centi, load15_centi, cpu_busy_pct,
 * mem_avail_mib, mem_total_mib, disk_free_mib, disk_total_mib, and the
 * gpu_* object fields. arch is shown only when present as a non-empty
 * string. GPU text is pcn_gpu, shared with the vitals table. */
static void pcn_vitals_read(struct pcn_buf *b,
                            const struct zcl_cli_render_env *env,
                            const struct json_value *data)
{
    char mem[64], disk[64], gpu[PCN_CELL_CAP];
    size_t width = (size_t)env->width;
    pcn_linef(b, width, "Z23 Personal Compute Network vitals");
    pcn_puts(b, "\n");
    pcn_labeled(b, width, "host", pcn_str(data, "host"));
    pcn_opt_line(b, width, "arch", pcn_str(data, "arch"));
    pcn_cpu_line(b, width, data);
    pcn_pair_text(mem, sizeof(mem), data, "mem_avail_mib", "mem_total_mib");
    pcn_linef(b, width, "memory: %s MiB avail/total", mem);
    pcn_pair_text(disk, sizeof(disk), data, "disk_free_mib", "disk_total_mib");
    pcn_linef(b, width, "disk: %s MiB free/total", disk);
    pcn_gpu(gpu, sizeof(gpu), data);
    pcn_linef(b, width, "gpu: %s", gpu);
}

static const char *pcn_first_text(const struct json_value *obj, const char *a,
                                  const char *b, const char *c)
{
    const char *v = pcn_str(obj, a);
    if (v && v[0])
        return v;
    v = pcn_str(obj, b);
    if (v && v[0])
        return v;
    v = pcn_str(obj, c);
    return (v && v[0]) ? v : NULL;
}

static bool pcn_doctor_gpu_fields(char *out, size_t cap,
                                  const struct json_value *data,
                                  const char *available_key,
                                  const char *count_key, const char *vram_key)
{
    const struct json_value *available = json_get(data, available_key);
    int64_t enabled = 0, count = 0, vram = 0;
    if (!available || (available->type != JSON_BOOL &&
                       !pcn_int(data, available_key, &enabled)))
        return false;
    bool present = available->type == JSON_BOOL
                       ? json_get_bool(available) : enabled > 0;
    (void)pcn_int(data, count_key, &count);
    (void)pcn_int(data, vram_key, &vram);
    if (!present)
        (void)snprintf(out, cap, "gpu unavailable");
    else if (count > 0 && vram > 0)
        (void)snprintf(out, cap, "gpu %lldx %lld MiB", (long long)count,
                       (long long)vram);
    else if (count > 0)
        (void)snprintf(out, cap, "gpu %lldx", (long long)count);
    else
        (void)snprintf(out, cap, "gpu available");
    return true;
}

static void pcn_doctor_compute(struct pcn_buf *b, size_t width,
                               const struct json_value *data)
{
    const struct json_value *nested = json_get(data, "pcn_compute");
    char arch[PCN_CELL_CAP], gpu[PCN_CELL_CAP] = "";
    if (nested && nested->type == JSON_OBJ) {
        pcn_clean(arch, sizeof(arch), pcn_str(nested, "arch"));
        (void)pcn_doctor_gpu_fields(gpu, sizeof(gpu), nested, "gpu_available",
                                    "gpu_count", "gpu_vram_mb");
    } else {
        pcn_clean(arch, sizeof(arch), pcn_str(data, "local_arch"));
        (void)pcn_doctor_gpu_fields(gpu, sizeof(gpu), data,
                                    "local_gpu_available", "local_gpu_count",
                                    "local_gpu_vram_mb");
    }
    if (arch[0] && gpu[0])
        pcn_linef(b, width, "compute: %s  %s", arch, gpu);
    else if (arch[0])
        pcn_linef(b, width, "compute: %s", arch);
    else if (gpu[0])
        pcn_linef(b, width, "compute: %s", gpu);
}

static void pcn_doctor_open_next(struct pcn_buf *b, size_t width, bool *open)
{
    if (*open)
        return;
    pcn_puts(b, "\n");
    pcn_linef(b, width, "next:");
    *open = true;
}

static bool pcn_doctor_hint_seen(const struct json_value *data,
                                 const struct json_value *checks, size_t row,
                                 const char *hint)
{
    char previous[512];
    pcn_clean(previous, sizeof(previous), pcn_str(data, "next"));
    if (previous[0] && strcmp(previous, hint) == 0)
        return true;
    for (size_t r = 0; r < row; ++r) {
        pcn_clean(previous, sizeof(previous), pcn_str(json_at(checks, r), "next"));
        if (previous[0] && strcmp(previous, hint) == 0)
            return true;
    }
    return false;
}

static void pcn_doctor_one_hint(struct pcn_buf *b, size_t width,
                                const struct json_value *data,
                                const struct json_value *checks, size_t row,
                                bool *open)
{
    const struct json_value *check = json_at(checks, row);
    const char *next = pcn_str(check, "next");
    char name[PCN_CELL_CAP], hint[512], labeled[1024];
    if (!next || !next[0])
        return;
    pcn_clean(name, sizeof(name), pcn_str(check, "name"));
    pcn_clean(hint, sizeof(hint), next);
    if (!hint[0] || pcn_doctor_hint_seen(data, checks, row, hint))
        return;
    pcn_doctor_open_next(b, width, open);
    (void)snprintf(labeled, sizeof(labeled), "%s: %s",
                   name[0] ? name : "-", hint);
    pcn_wrapped(b, "  ", labeled, width);
}

static void pcn_doctor_hints(struct pcn_buf *b, size_t width,
                             const struct json_value *data,
                             const struct json_value *checks, size_t shown,
                             bool *open)
{
    if (!checks || checks->type != JSON_ARR)
        return;
    for (size_t r = 0; r < shown; ++r)
        pcn_doctor_one_hint(b, width, data, checks, r, open);
}

static size_t pcn_arr_len(const struct json_value *arr)
{
    if (arr && arr->type == JSON_ARR)
        return arr->num_children;
    return 0;
}

static size_t pcn_cap_rows(size_t total, size_t max_rows)
{
    size_t shown = total < max_rows ? total : max_rows;
    if (shown > PCN_ROWS_MAX)
        shown = PCN_ROWS_MAX;
    return shown;
}

static void pcn_doctor_wrap(struct pcn_buf *b, const char *prefix,
                            const char *continuation, const char *text,
                            size_t width)
{
    char clean[512];
    pcn_clean(clean, sizeof(clean), text && text[0] ? text : "-");
    const char *p = clean;
    do {
        size_t room = width > strlen(prefix) ? width - strlen(prefix) : 1;
        if (room >= sizeof(clean))
            room = sizeof(clean) - 1;
        size_t take = strlen(p);
        if (take > room) {
            take = room;
            while (take > 0 && p[take] != ' ')
                --take;
            if (take == 0)
                take = room;
        }
        pcn_printf(b, "%s%.*s\n", prefix, (int)take, p);
        prefix = continuation;
        for (p += take; *p == ' '; ++p)
            ;
    } while (*p);
}

static void pcn_doctor_counts(struct pcn_buf *b, size_t width,
                              const struct json_value *data)
{
    int64_t peers = 0, hybrid = 0, machines = 0, pairings = 0, wiki = 0;
    char counts[256];
    (void)pcn_int(data, "connected_peers", &peers);
    (void)pcn_int(data, "hybrid_peers", &hybrid);
    (void)pcn_int(data, "machines_total", &machines);
    (void)pcn_int(data, "pairings_total", &pairings);
    (void)pcn_int(data, "wiki_pages", &wiki);
    (void)snprintf(counts, sizeof(counts),
                   "peers: %lld (%lld hybrid)  machines: %lld  "
                   "pairings: %lld  wiki: %lld",
                   (long long)peers, (long long)hybrid, (long long)machines,
                   (long long)pairings, (long long)wiki);
    pcn_wrapped(b, "", counts, width);
}

static void pcn_doctor_summary_next(struct pcn_buf *b, size_t width,
                                    const struct json_value *data)
{
    const char *next = pcn_str(data, "next");
    if (next && next[0])
        pcn_doctor_wrap(b, "next: ", "      ", next, width);
}

static void pcn_doctor_check(struct pcn_buf *b, size_t width,
                             const struct json_value *row)
{
    char name[PCN_CELL_CAP], state[PCN_CELL_CAP];
    const char *warning = pcn_str(row, "warning");
    pcn_text_cell(name, sizeof(name), pcn_str(row, "name"));
    pcn_text_cell(state, sizeof(state), pcn_str(row, "state"));
    pcn_linef(b, width, "  %s  %s%s", name, state,
              json_get_bool(json_get(row, "informational")) ? " [info]" : "");
    pcn_doctor_wrap(b, "    ", "    ", pcn_str(row, "detail"), width);
    if (warning && warning[0])
        pcn_doctor_wrap(b, "    warning: ", "      ", warning, width);
}

static void pcn_doctor_checks(struct pcn_buf *b, size_t width,
                              const struct json_value *checks, size_t shown)
{
    for (size_t r = 0; r < shown; ++r) {
        const struct json_value *row = json_at(checks, r);
        if (row && row->type == JSON_OBJ)
            pcn_doctor_check(b, width, row);
    }
}

/* zcl.fleet_doctor.v1. The producer stores the overall status in state.
 * overall and verdict are accepted when state is absent. */
static void pcn_doctor(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                       const struct json_value *data)
{
    const struct json_value *checks = json_get(data, "checks");
    char state[PCN_CELL_CAP];
    size_t width = (size_t)env->width;
    size_t total = pcn_arr_len(checks);
    size_t shown = pcn_cap_rows(total, env->max_rows);
    bool open = false;
    pcn_text_cell(state, sizeof(state),
                  pcn_first_text(data, "state", "overall", "verdict"));
    pcn_linef(b, width, "fleet doctor");
    pcn_linef(b, width, "state: %s", state);
    pcn_doctor_summary_next(b, width, data);
    pcn_doctor_counts(b, width, data);
    pcn_doctor_compute(b, width, data);
    pcn_puts(b, "\nchecks:\n");
    pcn_doctor_checks(b, width, checks, shown);
    if (total > shown)
        pcn_linef(b, width, "... (%zu more, use --json for all)",
                  total - shown);
    pcn_doctor_hints(b, width, data, checks, shown, &open);
}

static bool pcn_vitals_table(struct pcn_buf *b,
                             const struct zcl_cli_render_env *env,
                             const struct json_value *data)
{
    const struct json_value *rows = json_get(data, "rows");
    if (!rows || rows->type != JSON_ARR)
        return false;
    pcn_vitals(b, env, data);
    return true;
}

static bool pcn_place_schema(struct pcn_buf *b,
                             const struct zcl_cli_render_env *env,
                             const struct json_value *data, const char *schema)
{
    const struct json_value *ranking = json_get(data, "ranking");
    if (strcmp(schema, "zcl.dev_job.v1") != 0 || !ranking ||
        ranking->type != JSON_ARR)
        return false;
    pcn_place(b, env, data);
    return true;
}

static const char pcn_pair_empty[] =
    "No paired machines yet -- run z23 ops mesh pair plan";

static void pcn_pair_hint(struct pcn_buf *b, size_t width, const char *text)
{
    /* Leave room for pcn_wrapped's continuation indent. */
    pcn_wrapped(b, "", text, width - 2);
}

static const char *pcn_pair_hex(const struct json_value *obj, const char *key,
                                size_t length)
{
    const char *value = pcn_str(obj, key);
    return value && strlen(value) == length &&
           strspn(value, "0123456789abcdef") == length ? value : NULL;
}

static const struct json_value *pcn_pair_array(const struct json_value *obj,
                                               const char *key)
{
    const struct json_value *value = json_get(obj, key);
    return value && value->type == JSON_ARR ? value : NULL;
}

static bool pcn_pair_bool(const struct json_value *obj, const char *key,
                          bool *out)
{
    const struct json_value *value = json_get(obj, key);
    if (!value || value->type != JSON_BOOL)
        return false;
    *out = json_get_bool(value);
    return true;
}

static bool pcn_pair_state(const char *state)
{
    return state && (strcmp(state, "active") == 0 ||
                     strcmp(state, "expired") == 0 ||
                     strcmp(state, "revoked") == 0);
}

/* Keep identifiers contiguous at 80 columns, and preserve every byte at
 * narrower widths. Reject text that could inject terminal control bytes. */
static bool pcn_pair_value(struct pcn_buf *b, size_t width, const char *label,
                           const char *value)
{
    if (!value)
        return false;
    size_t length = strlen(value);
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)value[i];
        if (c < 0x20 || c > 0x7e)
            return false;
    }
    if (strlen(label) + 1 + length <= width) {
        pcn_printf(b, "%s %s\n", label, value);
        return true;
    }
    pcn_printf(b, "%s\n", label);
    while (length && !b->overflow) {
        size_t take = length < width ? length : width;
        pcn_printf(b, "%.*s\n", (int)take, value);
        value += take;
        length -= take;
    }
    return true;
}

static bool pcn_pair_scope(struct pcn_buf *b, const struct json_value *record)
{
    /* Wire capability bits from models/mesh_pairing.h. */
    const int64_t status_read = 1, terminal_exec = 2, guest_channel = 8;
    int64_t mask;
    if (!pcn_int(record, "capability_mask", &mask) || mask <= 0 ||
        (mask & ~(status_read | terminal_exec | guest_channel)) != 0)
        return false;
    if (mask & status_read)
        pcn_puts(b, "  Scope: Read status\n");
    if (mask & terminal_exec)
        pcn_puts(b, "  Scope: Confined terminal\n");
    if (mask & guest_channel)
        pcn_puts(b, "  Scope: Guest channel\n");
    return true;
}

static bool pcn_pair_record(struct pcn_buf *b, size_t width,
                            const struct json_value *record,
                            const char *group_master)
{
    const char *master = group_master ? group_master :
        pcn_pair_hex(record, "peer_master_fingerprint", 64);
    const char *noise = pcn_pair_hex(record, "peer_noise_fingerprint", 64);
    const char *id = pcn_pair_hex(record, "pairing_id", 64);
    const char *state = pcn_str(record, "state");
    int64_t expiry;
    if (!master || !noise || !id || !pcn_pair_state(state) ||
        !pcn_int(record, "expires_at", &expiry) || expiry <= 0)
        return false;
    if (!group_master)
        (void)pcn_pair_value(b, width, "Master ID:", master);
    (void)pcn_pair_value(b, width, "Noise ID:", noise);
    (void)pcn_pair_value(b, width, "Pairing ID:", id);
    pcn_printf(b, "  State: %s\n", state);
    pcn_printf(b, "  Expires (Unix): %lld\n", (long long)expiry);
    return pcn_pair_scope(b, record);
}

static bool pcn_pair_records(struct pcn_buf *b, size_t width,
                             const struct json_value *records,
                             const char *group_master)
{
    for (size_t i = 0; i < json_size(records); ++i) {
        if (b->overflow ||
            !pcn_pair_record(b, width, json_at(records, i), group_master))
            return false;
    }
    return true;
}

static bool pcn_pair_machine(struct pcn_buf *b, size_t width,
                             const struct json_value *row, size_t *remaining)
{
    const char *master = pcn_pair_hex(row, "peer_master_fingerprint", 64);
    const struct json_value *records = pcn_pair_array(row, "pairings");
    size_t count = json_size(records);
    if (!master || !records || count == 0 || count > *remaining)
        return false;
    *remaining -= count;
    pcn_puts(b, "\n");
    (void)pcn_pair_value(b, width, "Master ID:", master);
    return pcn_pair_records(b, width, records, master);
}

static bool pcn_pair_nodes(struct pcn_buf *b, size_t width,
                           const struct json_value *data)
{
    const struct json_value *rows = pcn_pair_array(data, "rows");
    int64_t nodes, count;
    if (!rows || !pcn_int(data, "node_count", &nodes) ||
        !pcn_int(data, "pairing_count", &count) ||
        nodes < 0 || count < nodes || count > 64 ||
        (size_t)nodes != json_size(rows))
        return false;
    pcn_puts(b, "Paired machines\n");
    pcn_printf(b, "Machines: %lld   Pairings: %lld\n",
               (long long)nodes, (long long)count);
    if (count == 0)
        pcn_pair_hint(b, width, pcn_pair_empty);
    size_t remaining = (size_t)count;
    for (size_t i = 0; i < json_size(rows); ++i) {
        if (!pcn_pair_machine(b, width, json_at(rows, i), &remaining))
            return false;
    }
    return remaining == 0;
}

static bool pcn_pair_list(struct pcn_buf *b, size_t width,
                          const struct json_value *data)
{
    const struct json_value *records = pcn_pair_array(data, "pairings");
    int64_t total;
    bool truncated;
    if (!records || !pcn_int(data, "total", &total) || total < 0 ||
        !pcn_pair_bool(data, "truncated", &truncated))
        return false;
    size_t shown = json_size(records);
    if (shown > 64 || (int64_t)shown > total ||
        truncated != ((int64_t)shown < total))
        return false;
    pcn_printf(b, "Machine pairings: %lld\n", (long long)total);
    if (total == 0)
        pcn_pair_hint(b, width, pcn_pair_empty);
    else if (truncated)
        pcn_printf(b, "Showing %zu recorded pairings\n", shown);
    return pcn_pair_records(b, width, records, NULL);
}

static bool pcn_pair_plan(struct pcn_buf *b, size_t width,
                          const struct json_value *data)
{
    const char *addr = pcn_str(data, "peer_addr");
    const char *noise = pcn_pair_hex(data, "peer_noise_fingerprint_sha3", 64);
    const char *master = pcn_pair_hex(data, "peer_master_pubkey", 64);
    const char *id = pcn_pair_hex(data, "pairing_id", 64);
    const struct json_value *existing = json_get(data, "existing_state");
    const char *state = pcn_str(data, "existing_state");
    int64_t expiry;
    if (!addr || !*addr || !noise || !master || !id ||
        (existing && !pcn_pair_state(state)) ||
        !pcn_int(data, "would_expire_at", &expiry) || expiry <= 0)
        return false;
    pcn_puts(b, "Pairing preview\n");
    if (!pcn_pair_value(b, width, "Peer:", addr))
        return false;
    (void)pcn_pair_value(b, width, "Noise ID:", noise);
    (void)pcn_pair_value(b, width, "Master key:", master);
    (void)pcn_pair_value(b, width, "Pairing ID:", id);
    pcn_printf(b, "Current state: %s\n", state ? state : "new pairing");
    pcn_printf(b, "Would expire (Unix): %lld\n", (long long)expiry);
    return pcn_pair_scope(b, data);
}

static bool pcn_pair_preview(struct pcn_buf *b, size_t width,
                             const struct json_value *data)
{
    if (!pcn_pair_plan(b, width, data))
        return false;
    const char *role = pcn_pair_hex(data, "peer_online_key_role_fp", 64);
    if (json_get(data, "peer_online_key_role_fp") && !role)
        return false;
    if (role)
        (void)pcn_pair_value(b, width, "Online role ID:", role);
    const char *state = pcn_str(data, "existing_state");
    if (state && strcmp(state, "revoked") == 0) {
        pcn_puts(b, "This pairing ID stays revoked.\n");
        return true;
    }
    pcn_pair_hint(b, width, "On the other machine, run z23 ops mesh identity.");
    pcn_pair_hint(b, width, "Compare the full Noise IDs out of band.");
    pcn_pair_hint(b, width, "If they match, run z23 ops mesh pair commit "
                  "with --peer and --fingerprint set to the Noise ID above.");
    return true;
}

static bool pcn_pair_commit(struct pcn_buf *b, size_t width,
                            const struct json_value *data)
{
    const struct json_value *record = json_get(data, "pairing");
    pcn_puts(b, "Pairing saved\n");
    if (record) {
        if (!pcn_pair_record(b, width, record, NULL))
            return false;
    } else {
        const char *id = pcn_pair_hex(data, "pairing_id", 64);
        if (!pcn_pair_value(b, width, "Pairing ID:", id))
            return false;
        pcn_puts(b, "Saved record details unavailable.\n");
    }
    pcn_puts(b, "Next: z23 ops mesh pair list\n");
    return true;
}

static bool pcn_pair_revoke(struct pcn_buf *b, size_t width,
                            const struct json_value *data)
{
    const char *status = pcn_str(data, "status");
    const char *state = pcn_str(data, "state");
    const char *id = pcn_pair_hex(data, "pairing_id", 64);
    const char *token = pcn_pair_hex(data, "confirmation", 112);
    if (!status || !state || !id || !token)
        return false;
    if (strcmp(status, "revoked") == 0 && strcmp(state, "revoked") == 0) {
        pcn_puts(b, "Pairing revoked\n");
        (void)pcn_pair_value(b, width, "Pairing ID:", id);
        pcn_puts(b, "Next: z23 ops mesh pair list\n");
        return true;
    }
    int64_t expiry;
    if (strcmp(status, "planned") != 0 || strcmp(state, "active") != 0 ||
        !pcn_int(data, "expires_at", &expiry) || expiry <= 0)
        return false;
    pcn_puts(b, "Revoke pairing preview\nState: active\n");
    (void)pcn_pair_value(b, width, "Pairing ID:", id);
    pcn_printf(b, "Confirm by (Unix): %lld\n", (long long)expiry);
    (void)pcn_pair_value(b, width, "Confirmation:", token);
    pcn_pair_hint(b, width, "To revoke, run z23 ops mesh pair revoke with "
                  "--pairing-id and --confirm set to the values above.");
    return true;
}

static bool pcn_pair_join(struct pcn_buf *b, size_t width,
                          const struct json_value *data)
{
    const char *endpoint = pcn_str(data, "endpoint");
    const char *state = pcn_str(data, "state");
    bool peered;
    if (!endpoint || !state || !pcn_pair_bool(data, "peered", &peered))
        return false;
    pcn_puts(b, peered ? "Peer handshake complete\n" : "Peer handshake pending\n");
    if (*endpoint && !pcn_pair_value(b, width, "Peer:", endpoint))
        return false;
    if (*state && !pcn_pair_value(b, width, "Connection state:", state))
        return false;
    if (peered)
        pcn_puts(b, "Next: z23 ops mesh pair plan\n");
    else
        pcn_pair_hint(b, width, "Check the peer is online, then run "
                      "z23 ops mesh join_status.");
    return true;
}

static bool pcn_dispatch_legacy(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                         const struct json_value *data, const char *schema)
{
    if (strcmp(schema, "zcl.fleet_vitals_table.v1") == 0)
        return pcn_vitals_table(b, env, data);
    if (strcmp(schema, "zcl.fleet_vitals_read.v1") == 0) {
        pcn_vitals_read(b, env, data);
        return true;
    }
    if (strcmp(schema, "zcl.fleet_link_probe.v1") == 0) {
        pcn_link(b, env, data);
        return true;
    }
    if (strcmp(schema, "zcl.fleet_link_route.v1") == 0) {
        pcn_route(b, env, data);
        return true;
    }
    if (strcmp(schema, "zcl.fleet_doctor.v1") == 0) {
        pcn_doctor(b, env, data);
        return true;
    }
    return pcn_place_schema(b, env, data, schema);
}

static const char *pcn_invite_permission(const char *capability)
{
    static const char *const grants[][2] = {
        {"status_read", "Read machine status"},
        {"compile", "Run confined C23 compiles"},
        {"status_read+compile", "Read machine status + run confined C23 compiles"},
        {"status_read+tunnel+compile",
         "Read machine status + run confined C23 compiles + forward allowed ports"},
        {"status_read+compile+private_object",
         "Read machine status + run confined C23 compiles + receive verified private objects"},
        {"status_read+tunnel+compile+private_object",
         "Read machine status + run confined C23 compiles + forward allowed ports + receive verified private objects"},
    };
    for (size_t i = 0; capability && i < sizeof(grants) / sizeof(grants[0]); i++)
        if (strcmp(capability, grants[i][0]) == 0)
            return grants[i][1];
    return NULL;
}

static bool pcn_invite_command(struct pcn_buf *b, const struct json_value *data)
{
    const char *token = pcn_str(data, "invite_token");
    /* Numeric and onion endpoints, including bracketed IPv6, fit this
     * alphabet. Reject quotes and controls before emitting shell input. */
    if (!token || strncmp(token, "z23pair1:", 9) != 0 ||
        token[strspn(token, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789:.[]")] != '\0')
        return false;
    pcn_puts(b, "On the other machine, run:\n");
    pcn_printf(b, "z23 pair join --token '%s' --name laptop\n", token);
    return true;
}

static bool pcn_pair_invitation(struct pcn_buf *b, size_t width,
                                const struct json_value *data, bool issued)
{
    const char *capability = pcn_str(data, "capability");
    const char *permission = pcn_invite_permission(capability);
    int64_t expires;
    if (!permission ||
        !pcn_int(data, "expires_at", &expires) || expires <= 0)
        return false;
    pcn_puts(b, issued ? "Machine pairing invite\n" : "Machine paired\n");
    pcn_doctor_wrap(b, "  Grant: ", "         ", permission, width);
    int64_t now = clock_now_wall_ms() / 1000;
    bool expired = now > 0 && expires <= now;
    if (expired)
        pcn_pair_hint(b, width, "Expired. On the sharing machine, run z23 pair invite again.");
    else if (now > 0)
        pcn_printf(b, "  Expires in %llds\n", (long long)(expires - now));
    int64_t remote_mask = 0;
    if (!issued && pcn_int(data, "remote_capability_mask", &remote_mask) &&
        remote_mask > 0 && (remote_mask & MESH_PAIRING_CAP_COMPILE))
        pcn_pair_hint(b, width, "The inviting machine grants confined C23 compiles.");
    pcn_pair_hint(b, width, "No shell access or fabric signer approval.");
    if (!issued) {
        pcn_puts(b, "Next: z23 machines\n");
        return pcn_pair_value(b, width, "Pairing ID:",
                              pcn_pair_hex(data, "pairing_id", 64));
    }
    if (expired)
        return true;
    pcn_pair_hint(b, width, "Share this single-use token privately.");
    pcn_pair_hint(b, width, "If offline, check both nodes and the network before retrying.");
    return pcn_invite_command(b, data);
}

static bool pcn_machine_onion(const char *text)
{
    static const char needle[] = ".onion";
    for (size_t i = 0; text && text[i]; i++) {
        size_t j = 0;
        for (; j < sizeof(needle) - 1; j++) {
            char c = text[i + j];
            if (c >= 'A' && c <= 'Z')
                c = (char)(c + 'a' - 'A');
            if (c != needle[j])
                break;
        }
        if (j == sizeof(needle) - 1)
            return true;
    }
    return false;
}

static bool pcn_machine_name(char *out, size_t cap,
                             const struct json_value *row)
{
    const char *label = pcn_str(row, "label");
    size_t length = label ? strlen(label) : 0;
    bool raw_key = length == 64 &&
        strspn(label, "0123456789abcdefABCDEF") == 64;
    if (length > 0 && length <= 64 && !raw_key && !pcn_machine_onion(label)) {
        pcn_clean(out, cap, label);
        if (out[0])
            return true;
    }
    const char *id = pcn_pair_hex(row, "pairing_id", 64);
    if (!id)
        return false;
    (void)snprintf(out, cap, "pair %.12s", id);
    return true;
}

static const char *pcn_machine_auth(const struct json_value *row)
{
    const char *auth = pcn_str(row, "auth_mode");
    if (auth && (strcmp(auth, "owner_key") == 0 ||
                 strcmp(auth, "zid_chain") == 0))
        return auth;
    return NULL;
}

static const char *pcn_machine_refusal(char *out, size_t cap, const char *detail)
{
    static const char *const refusals[][2] = {
        {"unreachable", "offline: unreachable. Check both nodes and the network, then retry z23 machines."},
        {"offline", "Machine offline. Check both nodes and the network, then retry z23 machines."},
        {"timeout", "offline: timeout. Check both nodes and the network, then retry z23 machines."},
        {"expired", "Pairing expired. On the sharing machine, run z23 pair invite."},
        {"revoked", "Pairing revoked. On the sharing machine, run z23 pair invite."},
        {"capability", "Compile permission denied. Ask the sharing machine's owner to run z23 pair invite --allow=compile."},
        {"capability-unavailable", "The peer denied the status check. Ask its owner for a fresh z23 pair invite (--allow=compile for compute)."},
        {"permission", "Permission denied. Ask the sharing machine's owner to run z23 pair invite --allow=compile if you need compute."},
        {"not-paired", "The peer has no active pairing. Ask its owner to run z23 pair invite."},
        {"toolchain", "The peer's C23 toolchain is unavailable. Check its toolchain, then retry."},
        {"busy", "The peer is busy. Wait a moment, then retry z23 machines."},
        {"route-identity-mismatch", "Peer identity did not match. Verify the machine with its owner before pairing again."},
        {"route-plaintext-downgrade", "The route did not offer a secure connection. Check the peer's Noise transport before retrying."},
        {"session-mismatch", "The peer rejected this session. Reconnect securely, then retry z23 machines."},
        {"authority-changed", "Pairing authority changed. Verify the peer with its owner and request a new invite."},
        {"delegation-invalid", "The peer rejected the saved pairing grant. Verify the peer with its owner and request a new invite."},
        {"bad-request", "The peer rejected the status request. Check that both nodes run compatible Z23 versions."},
        {"internal", "The peer could not complete the status check. Check the peer node and retry z23 machines."},
    };
    for (size_t i = 0; i < sizeof(refusals) / sizeof(refusals[0]); i++)
        if (strcmp(detail, refusals[i][0]) == 0)
            return refusals[i][1];
    char clean[PCN_CELL_CAP];
    pcn_clean(clean, sizeof(clean), detail);
    (void)snprintf(out, cap, "Peer refused (%s). Check both nodes and retry z23 machines.", clean);
    return out;
}

static const char *pcn_machine_live(char *out, size_t cap, const struct json_value *row)
{
    static const char *const verdicts[][2] = {
        {"online", "live online"},
        {"unreachable", "offline: unreachable. Check both nodes and the network, then retry z23 machines."},
        {"offline", "Machine offline. Check both nodes and the network, then retry z23 machines."},
        {"timeout", "offline: timeout. Check both nodes and the network, then retry z23 machines."},
        {"unknown", "live unknown"},
        {"expired", "Pairing expired. On the sharing machine, run z23 pair invite."},
        {"revoked", "Pairing revoked. On the sharing machine, run z23 pair invite."},
    };
    const char *live = pcn_str(row, "live_reachability");
    if (!live) {
        const char *state = pcn_str(row, "pairing_state");
        if (state && strcmp(state, "active") != 0)
            live = state;
    }
    if (!live)
        return "live not checked";
    if (strncmp(live, "refused:", 8) == 0)
        return pcn_machine_refusal(out, cap, live + 8);
    for (size_t i = 0; i < sizeof(verdicts) / sizeof(verdicts[0]); i++)
        if (strcmp(live, verdicts[i][0]) == 0)
            return verdicts[i][1];
    return NULL;
}

static bool pcn_machine_receipt(char *out, size_t cap,
                                const struct json_value *data,
                                const struct json_value *row)
{
    const char *state = pcn_str(row, "observation_state");
    const char *live = pcn_str(row, "live_reachability");
    if (state && strcmp(state, "unknown") == 0) {
        (void)snprintf(out, cap, "%s", live && strcmp(live, "online") == 0
                                      ? "receipt not recorded"
                                      : "waiting for first check");
        return true;
    }
    if (!state || (strcmp(state, "fresh") != 0 && strcmp(state, "stale") != 0))
        return false;
    int64_t now, observed;
    if (pcn_int(data, "observed_at", &now) &&
        pcn_int(row, "observed_unix", &observed) && observed >= 0 &&
        now >= observed)
        (void)snprintf(out, cap, "receipt %s, observed %llds ago", state,
                       (long long)(now - observed));
    else
        (void)snprintf(out, cap, "receipt %s", state);
    return true;
}

static const struct json_value *pcn_machine_value(const struct json_value *row,
                                                  const char *key)
{
    const struct json_value *value = json_get(row, key);
    if (value)
        return value;
    return json_get(json_get(row, "capsule"), key);
}

static bool pcn_machine_tip(const struct json_value *row, int64_t *tip)
{
    const struct json_value *value = pcn_machine_value(row, "tip_height");
    if (!value) {
        const struct json_value *capsule = json_get(row, "capsule");
        value = json_get(json_get(capsule, "chain"), "tip_height");
    }
    if (!value || value->type != JSON_INT || json_get_int(value) < 0)
        return false;
    *tip = json_get_int(value);
    return true;
}

static bool pcn_machine_peers(const struct json_value *row, int64_t *peers)
{
    const struct json_value *value = pcn_machine_value(row, "peers");
    if (!value)
        value = pcn_machine_value(row, "peer_count");
    if (!value || value->type != JSON_INT || json_get_int(value) < 0)
        return false;
    *peers = json_get_int(value);
    return true;
}

static const char *pcn_machine_tor(const struct json_value *row)
{
    static const char *const states[] = {
        "connected", "disconnected", "ready", "unavailable", "enabled",
        "disabled", "starting", "running", "stopped", "unknown"
    };
    const struct json_value *value = pcn_machine_value(row, "tor_state");
    if (!value) {
        const struct json_value *tor = pcn_machine_value(row, "tor");
        value = json_get(tor, "state");
    }
    const char *state = value && value->type == JSON_STR
                            ? json_get_str(value) : NULL;
    for (size_t i = 0; state && i < sizeof(states) / sizeof(states[0]); i++)
        if (strcmp(state, states[i]) == 0)
            return state;
    return NULL;
}

static void pcn_machine_fact(char *out, size_t cap, const char *fact)
{
    size_t used = strlen(out);
    if (fact[0])
        (void)snprintf(out + used, cap - used, "%s%s", used ? " | " : "", fact);
}

static void pcn_machine_facts(char *out, size_t cap,
                              const struct json_value *row)
{
    int64_t value;
    char fact[64];
    out[0] = '\0';
    if (pcn_machine_tip(row, &value)) {
        (void)snprintf(fact, sizeof(fact), "tip %lld", (long long)value);
        pcn_machine_fact(out, cap, fact);
    }
    if (pcn_machine_peers(row, &value)) {
        (void)snprintf(fact, sizeof(fact), "peers %lld", (long long)value);
        pcn_machine_fact(out, cap, fact);
    }
    const char *tor = pcn_machine_tor(row);
    if (tor) {
        (void)snprintf(fact, sizeof(fact), "Tor %s", tor);
        pcn_machine_fact(out, cap, fact);
    }
}

/* Append one compute fact (comma-separated) to the line under construction. */
static void pcn_compute_fact(char *out, size_t cap, const char *fact)
{
    size_t used = strlen(out);
    if (fact[0])
        (void)snprintf(out + used, cap - used, "%s%s",
                       used ? ", " : "", fact);
}

/* Sanitized AI driver names, comma-separated; 0 when there are none. */
static size_t pcn_compute_ai(const struct json_value *compute, char *out,
                             size_t cap)
{
    const struct json_value *drivers = json_get(compute, "ai_drivers");
    if (!drivers || drivers->type != JSON_ARR || cap == 0)
        return 0;
    out[0] = '\0';
    size_t used = 0, shown = 0;
    for (size_t i = 0; i < json_size(drivers) && shown < 8; i++) {
        const struct json_value *entry = json_at(drivers, i);
        const char *text = entry && entry->type == JSON_STR
                               ? json_get_str(entry) : NULL;
        char clean[PCN_CELL_CAP];
        pcn_clean(clean, sizeof(clean), text);
        if (!clean[0])
            continue;
        int n = snprintf(out + used, cap - used, "%s%s",
                         shown ? ", " : "", clean);
        if (n < 0 || (size_t)n >= cap - used)
            break;
        used += (size_t)n;
        shown++;
    }
    return shown ? used : 0;
}

/* One machine's advertised compute summary: a concise pure-ASCII line
 * ("32 cores (28.5 free), 79 GiB RAM free, C23 ready, AI: opencode"), a
 * fact at a time, omitted entirely when the row carries no compute member
 * or nothing renderable. Untrusted text is sanitized before printing. */
static bool pcn_machine_c23_ready(const struct json_value *row)
{
    const struct json_value *compute = json_get(row, "compute");
    return json_get_bool(json_get(compute, "c23_ready"));
}

static bool pcn_machine_online_compute(const struct json_value *row)
{
    const char *state = pcn_str(row, "pairing_state");
    const char *live = pcn_str(row, "live_reachability");
    return state && strcmp(state, "active") == 0 &&
           live && strcmp(live, "online") == 0 && pcn_machine_c23_ready(row);
}

static void pcn_machine_compute(struct pcn_buf *b, size_t width,
                                const struct json_value *row)
{
    const struct json_value *compute = json_get(row, "compute");
    if (!compute || compute->type != JSON_OBJ) {
        pcn_doctor_wrap(b, "   ", "   ", "Status only (no compute advertised)", width);
        return;
    }
    char facts[384], fact[192], ai[192];
    facts[0] = '\0';
    int64_t cores = 0, spare = 0, ram = 0;
    if (pcn_int(compute, "cpu_cores", &cores) && cores > 0) {
        if (pcn_int(compute, "spare_cores_centi", &spare) && spare >= 0) {
            char number[48];
            pcn_centi(number, sizeof(number), spare);
            (void)snprintf(fact, sizeof(fact), "%lld cores (%s free)",
                           (long long)cores, number);
        } else {
            (void)snprintf(fact, sizeof(fact), "%lld cores",
                           (long long)cores);
        }
        pcn_compute_fact(facts, sizeof(facts), fact);
    }
    if (pcn_int(compute, "ram_avail_mib", &ram) && ram >= 0) {
        if (ram >= 1024)
            (void)snprintf(fact, sizeof(fact), "%lld GiB RAM free",
                           (long long)(ram / 1024 + (ram % 1024 >= 512)));
        else
            (void)snprintf(fact, sizeof(fact), "%lld MiB RAM free",
                           (long long)ram);
        pcn_compute_fact(facts, sizeof(facts), fact);
    }
    pcn_compute_fact(facts, sizeof(facts),
                     pcn_machine_c23_ready(row) ? "C23 ready" : "Status only (C23 unavailable)");
    if (pcn_compute_ai(compute, ai, sizeof(ai)) > 0) {
        (void)snprintf(fact, sizeof(fact), "AI: %s", ai);
        pcn_compute_fact(facts, sizeof(facts), fact);
    }
    pcn_doctor_wrap(b, "  compute   ", "            ", facts, width);
}

static bool pcn_machine_row(struct pcn_buf *b, size_t width, size_t index,
                            const struct json_value *data,
                            const struct json_value *row)
{
    char name[PCN_CELL_CAP], receipt[128], line[384], facts[192], refusal[192];
    const char *auth = pcn_machine_auth(row);
    const char *state = pcn_str(row, "pairing_state");
    const char *live = pcn_machine_live(refusal, sizeof(refusal), row);
    if (!pcn_machine_name(name, sizeof(name), row) || !auth ||
        !pcn_pair_state(state) || !live ||
        !pcn_machine_receipt(receipt, sizeof(receipt), data, row))
        return false;
    pcn_puts(b, "\n");
    (void)snprintf(line, sizeof(line), "%zu. %s", index + 1, name);
    pcn_doctor_wrap(b, "", "  ", line, width);
    (void)snprintf(line, sizeof(line), "auth %s | pairing %s", auth, state);
    pcn_doctor_wrap(b, "   ", "   ", line, width);
    pcn_doctor_wrap(b, "   ", "   ", live, width);
    pcn_doctor_wrap(b, "   ", "   ", receipt, width);
    pcn_machine_facts(facts, sizeof(facts), row);
    if (facts[0])
        pcn_doctor_wrap(b, "   ", "   ", facts, width);
    pcn_machine_compute(b, width, row);
    return !b->overflow;
}

static bool pcn_machines_bounds(const struct zcl_cli_render_env *env,
                                const struct json_value *data,
                                const struct json_value **rows,
                                size_t *total, size_t *shown)
{
    int64_t all, returned;
    bool truncated;
    *rows = pcn_pair_array(data, "machines");
    if (!*rows || !pcn_int(data, "total", &all) ||
        !pcn_int(data, "returned", &returned) || all < 0 || returned < 0 ||
        returned > all || (uint64_t)all > SIZE_MAX ||
        (uint64_t)returned != json_size(*rows) ||
        !pcn_pair_bool(data, "truncated", &truncated))
        return false;
    *total = (size_t)all;
    *shown = pcn_cap_rows(json_size(*rows), env->max_rows);
    return true;
}

static void pcn_machines_empty(struct pcn_buf *b)
{
    pcn_puts(b, "Z23 machines\n\n");
    pcn_puts(b, "No machines are paired yet.\n");
    pcn_puts(b, "Pair your first machine in two steps:\n\n");
    pcn_puts(b, "On the machine to share:\n");
    pcn_puts(b, "  z23 pair\n\n");
    pcn_puts(b, "On this machine:\n");
    pcn_puts(b, "  z23 pair join --token <token>\n\n");
    pcn_puts(b, "Share the single-use token privately.\n");
}

static bool pcn_machines(struct pcn_buf *b,
                         const struct zcl_cli_render_env *env,
                         const struct json_value *data)
{
    const struct json_value *rows;
    size_t total, shown;
    size_t width = (size_t)env->width;
    char line[96];
    if (!pcn_machines_bounds(env, data, &rows, &total, &shown))
        return false;
    if (total == 0) {
        pcn_machines_empty(b);
        return !b->overflow;
    }
    (void)snprintf(line, sizeof(line), "Z23 machines (%zu paired)", total);
    pcn_doctor_wrap(b, "", "", line, width);
    bool online_compute = false;
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        if (i < shown && !pcn_machine_row(b, width, i, data, row))
            return false;
        online_compute |= pcn_machine_online_compute(row);
    }
    if (total > shown) {
        (void)snprintf(line, sizeof(line), "... (%zu more, use --json for all)",
                       total - shown);
        pcn_doctor_wrap(b, "", "", line, width);
    }
    pcn_puts(b, "\nnext: z23 pair\n");
    if (online_compute) {
        pcn_pair_hint(b, width, "Try a C23 offload with a compile grant. Replace hello.c with your source:");
        pcn_puts(b, "ZCL_DISTCC=1 ZCL_DISTCC_VERBOSE=1 zcc cc -std=c23 -c hello.c\n");
    }
    return !b->overflow;
}

static bool pcn_dispatch(struct pcn_buf *b, const struct zcl_cli_render_env *env,
                         const struct json_value *data, const char *schema)
{
    if (!schema) {
        const char *legacy = pcn_str(data, "schema");
        return legacy && pcn_dispatch_legacy(b, env, data, legacy);
    }
    size_t width = env->width >= 40 ? (size_t)env->width : 40u;
    if (strcmp(schema, "zcl.mesh.machines.v1") == 0)
        return pcn_machines(b, env, data);
    if (strcmp(schema, "zcl.fleet_nodes_table.v1") == 0)
        return pcn_pair_nodes(b, width, data);
    if (strcmp(schema, "zcl.mesh.pairing.invite.v1") == 0)
        return pcn_pair_invitation(b, width, data, true);
    if (strcmp(schema, "zcl.mesh.pairing.join.v1") == 0)
        return pcn_pair_invitation(b, width, data, false);
    if (strcmp(schema, "zcl.mesh.pairing.plan.v1") == 0)
        return pcn_pair_preview(b, width, data);
    if (strcmp(schema, "zcl.mesh.pairing.commit.v1") == 0)
        return pcn_pair_commit(b, width, data);
    if (strcmp(schema, "zcl.mesh.pairing.list.v1") == 0)
        return pcn_pair_list(b, width, data);
    if (strcmp(schema, "zcl.mesh.pairing.revoke.v1") == 0)
        return pcn_pair_revoke(b, width, data);
    if (strcmp(schema, "zcl.ops_mesh_join_status.v1") == 0)
        return pcn_pair_join(b, width, data);
    return pcn_dispatch_legacy(b, env, data, schema);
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
    struct pcn_buf b = {.p = out, .cap = cap, .len = 0, .overflow = false};
    out[0] = '\0';
    if (!pcn_dispatch(&b, env, data, schema))
        return 0;
    return b.overflow ? 0 : b.len;
}
