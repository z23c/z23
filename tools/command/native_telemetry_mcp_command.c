/* Copyright 2026 Rhett Creighton
 *
 * Native handlers for `ops.telemetry.mcp.{summary,calls}`.
 *
 * Both are thin over the reader in tools/mcp/mcp_telemetry.c: a handler
 * reads the caller's window or page, points the reader at the datadir this
 * process is bound to, and pushes what the reader computed. A record's field
 * names live only in the writer — `calls` returns each record exactly as the
 * server wrote it, plus its `line` — and a summary field is named only here.
 * The next[] rule from the agents file applies: each leaf points at its
 * sibling and never at itself. */

#include "command/native_command.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "config/cli_lane_defaults.h"
#include "json/json.h"
#include "mcp/mcp_telemetry.h"
#include "platform/time_compat.h"

#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define TMC_TAG "native.ops.telemetry.mcp"
/* Days one summary may fold; the window is inclusive. */
#define TMC_RANGE_MAX 31
/* What the envelope (schema, ok, status, next[], timing) needs around
 * `data`. The kernel drops an over-budget document whole, so a page stops
 * short of this reserve rather than discovering the ceiling. */
#define TMC_ENVELOPE_RESERVE ((size_t)1536)
#define TMC_RAW_MAX 4096

/* NULL when the caller left the key out; the kernel has already typed a
 * present key, so a non-string here is not this leaf's to describe. */
static const char *tmc_input_str(const struct json_value *input,
                                 const char *key)
{
    const struct json_value *v = json_get(input, key);
    if (!v || v->type != JSON_STR)
        return NULL;
    return v->val.s;
}

/* A fault of this leaf rather than a bad request: the reply says what, the
 * log says where. Validation refusals (BAD_DAY, BAD_RANGE) stay unlogged —
 * the caller's own reply is the whole story. */
static void tmc_fault(struct zcl_command_reply *reply, const char *code,
                      const char *phase, const char *message,
                      const char *evidence)
{
    LOG_ERROR(TMC_TAG, "%s: %s (%s)", code, message, evidence ? evidence : "");
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, phase, false, false,
                           message, evidence);
}

/* The datadir `z23 mcp serve` writes under: the one this process is bound
 * to, else the HOME-derived lane default the server resolves the same way.
 * *code names the refusal when false. */
static bool tmc_dir(char *out, size_t cap, const char **code)
{
    const char *dd = zcl_native_command_datadir();
    char lane[512];
    if ((!dd || !dd[0]) &&
        !zcl_cli_lane_default_datadir(lane, sizeof lane, getenv("HOME"))) {
        *code = "MISSING_DATADIR";
        return false;
    }
    if (!mcp_telemetry_dir(dd && dd[0] ? dd : lane, out, cap)) {
        *code = "DATADIR_TOO_LONG";
        return false;
    }
    return true;
}

static bool tmc_push_keys(struct json_value *out, const char *name,
                          const struct mcp_telemetry_key_count *keys,
                          size_t n, long other)
{
    struct json_value map;
    json_init(&map);
    json_set_object(&map);
    bool ok = true;
    for (size_t i = 0; ok && i < n; i++)
        ok = json_push_kv_int(&map, keys[i].key, keys[i].count);
    ok = ok && (!other || json_push_kv_int(&map, "(other)", other)) &&
         json_push_kv(out, name, &map);
    json_free(&map);
    return ok;
}

/* ── summary: one window of days folded ───────────────────────────────── */

/* The day asked for `key`, today when absent, into day; false when it is not
 * a YYYY-MM-DD day, with *asked still naming what was asked. */
static bool tmc_day_input(const struct json_value *input, const char *key,
                          const char *today, const char **asked, char day[11])
{
    *asked = tmc_input_str(input, key);
    if (!*asked)
        *asked = today;
    if (!mcp_telemetry_day_valid(*asked))
        return false;
    snprintf(day, 11, "%s", *asked);
    return true;
}

/* from and to (default today), the window as evidence, and the day numbers
 * they span. false has already failed the reply by name: BAD_DAY for a day
 * that is not one, BAD_RANGE when to precedes from or the window is longer
 * than TMC_RANGE_MAX days. */
static bool tmc_summary_window(const struct zcl_command_request *request,
                               struct zcl_command_reply *reply,
                               const char *today, char from[11], char to[11],
                               char window[64], long *first, long *last)
{
    const char *asked = NULL;
    if (!tmc_day_input(request->input, "from", today, &asked, from) ||
        !tmc_day_input(request->input, "to", today, &asked, to)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "BAD_DAY", "validate",
                               false, false, "Enter from and to as dates in YYYY-MM-DD format, such as 2026-12-04.",
                               asked);
        return false;
    }
    *first = mcp_telemetry_day_number(from);
    *last = mcp_telemetry_day_number(to);
    snprintf(window, 64, "%s..%s", from, to);
    if (*last < *first || *last - *first >= TMC_RANGE_MAX) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "BAD_RANGE", "validate",
                               false, false,
                               "Choose to on or after from, with "
                               "at most 31 days including both dates.",
                               window);
        return false;
    }
    return true;
}

/* Fold every day of the window into *t. false names in window the day whose
 * file could not be read; *oom says the tally itself ran out of memory. */
static bool tmc_summary_fold(long first, long last, const char *dir,
                             struct mcp_telemetry_tally *t, char window[64],
                             bool *oom)
{
    bool ok = true;
    for (long n = first; ok && n <= last; n++) {
        char day[11] = "";
        ok = mcp_telemetry_day_from_number(n, day) &&
             mcp_telemetry_tally_day(t, dir, day);
        if (!ok)
            snprintf(window, 64, "%s", day);
    }
    *oom = ok && t->oom;
    return ok;
}

/* The scalar fields: the window, the counts, and writer_failures as the
 * larger of the count mirrored into the directory and this process's own. */
static bool tmc_push_counts(struct json_value *out, const char *from,
                            const char *to,
                            const struct mcp_telemetry_tally *t,
                            int64_t failures)
{
    return json_push_kv_str(out, "from", from) &&
           json_push_kv_str(out, "to", to) &&
           json_push_kv_int(out, "days", t->days) &&
           json_push_kv_int(out, "calls", t->calls) &&
           json_push_kv_int(out, "errors", t->errors) &&
           json_push_kv_int(out, "refusals", t->refusals) &&
           json_push_kv_int(out, "truncations", t->truncations) &&
           json_push_kv_int(out, "unreadable", t->unreadable) &&
           json_push_kv_int(out, "writer_failures", failures);
}

/* elapsed_us: the nearest-rank p50/p95/max, or three nulls for a window
 * without a record to rank. */
static bool tmc_push_elapsed(struct json_value *elapsed,
                             const struct mcp_telemetry_tally *t)
{
    int64_t p[3];
    if (mcp_telemetry_tally_elapsed(t, p))
        return json_push_kv_int(elapsed, "p50", p[0]) &&
               json_push_kv_int(elapsed, "p95", p[1]) &&
               json_push_kv_int(elapsed, "max", p[2]);
    return json_push_kv_int_or_null(elapsed, "p50", false, 0) &&
           json_push_kv_int_or_null(elapsed, "p95", false, 0) &&
           json_push_kv_int_or_null(elapsed, "max", false, 0);
}

static bool tmc_push_code_costs(struct json_value *out,
                                const struct mcp_telemetry_tally *t)
{
    struct json_value map = {0};
    json_set_object(&map);
    bool ok = true;
    for (unsigned i = 1; ok && i < MCP_TELEMETRY_CODE_SLOTS; i++) {
        const struct mcp_telemetry_cost *c = &t->code_subs[i];
        if (!c->calls)
            continue;
        struct json_value cost = {0};
        json_set_object(&cost);
        ok = json_push_kv_int(&cost, "calls", c->calls) &&
             json_push_kv_int(&cost, "errors", c->errors) &&
             json_push_kv_int(&cost, "elapsed_us", c->elapsed_us) &&
             json_push_kv_int(&cost, "reply_bytes", c->reply_bytes) &&
             json_push_kv(&map, mcp_telemetry_code_names[i], &cost);
        json_free(&cost);
    }
    ok = ok && json_push_kv(out, "code_subs", &map);
    json_free(&map);
    return ok;
}

static bool tmc_push_objects(struct json_value *out,
                             const struct mcp_telemetry_tally *t)
{
    struct json_value elapsed, bytes;
    json_init(&elapsed);
    json_set_object(&elapsed);
    json_init(&bytes);
    json_set_object(&bytes);
    bool built = tmc_push_elapsed(&elapsed, t) &&
                 json_push_kv_int(&bytes, "total", t->reply_bytes_total) &&
                 json_push_kv_int(&bytes, "max", t->reply_bytes_max) &&
                 json_push_kv(out, "elapsed_us", &elapsed) &&
                 json_push_kv(out, "reply_bytes", &bytes) &&
                 tmc_push_keys(out, "tools", t->tools, t->tools_n,
                               t->tools_other) &&
                 tmc_push_keys(out, "methods", t->methods, t->methods_n,
                               t->methods_other) &&
                 tmc_push_keys(out, "refusal_codes", t->refusal_codes,
                               t->refusal_codes_n, t->refusal_codes_other) &&
                 tmc_push_code_costs(out, t);
    json_free(&elapsed);
    json_free(&bytes);
    return built;
}

void zcl_native_handle_ops_telemetry_mcp_summary(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    char today[11], from[11], to[11], dir[PATH_MAX], window[64];
    const char *code = NULL;
    long first, last;
    bool oom = false;
    mcp_telemetry_day_of(clock_now_wall_ms() / 1000, today);
    if (!tmc_summary_window(request, reply, today, from, to, window, &first,
                            &last))
        return;
    if (!tmc_dir(dir, sizeof dir, &code)) {
        tmc_fault(reply, code, "normalize", "the telemetry directory does not "
                 "resolve under this process's datadir", window);
        return;
    }

    struct mcp_telemetry_tally t;
    mcp_telemetry_tally_init(&t);
    if (!tmc_summary_fold(first, last, dir, &t, window, &oom)) {
        mcp_telemetry_tally_free(&t);
        tmc_fault(reply, "READ_FAILED", "execute",
                  "a day file exists and could not be read", window);
        return;
    }
    if (oom) {
        mcp_telemetry_tally_free(&t);
        tmc_fault(reply, "TALLY_MEMORY", "execute",
                  "the summary ran out of memory folding the day files", window);
        return;
    }

    long stored = mcp_telemetry_stored_writer_failures(dir);
    unsigned live = mcp_telemetry_writer_failures();
    int64_t failures = stored > (long)live ? stored : (int64_t)live;
    struct json_value *out = &reply->data;
    bool built = tmc_push_counts(out, from, to, &t, failures) &&
                 tmc_push_objects(out, &t);
    mcp_telemetry_tally_free(&t);
    if (!built) {
        tmc_fault(reply, "REPLY_BUILD_FAILED", "serialize",
                  "the summary document could not be built", window);
        return;
    }
    (void)zcl_command_reply_add_next(reply, "ops.telemetry.mcp.calls", "{}",
                                      "read the newest records themselves");
}

/* ── calls: the newest matching lines of one day, in a ring of `limit` ── */

struct tmc_tail {
    long before_line; /* 0 = no cursor */
    const char *tool; /* NULL = any */
    int ok;           /* -1 = any, else the value `ok` must equal */
    size_t cap, n, head;
    long *lines;
    char (*raw)[TMC_RAW_MAX];
    long matching;
};

static bool tmc_on_record(const struct mcp_telemetry_record *r,
                          const char *line, size_t len, void *ctx)
{
    (void)len;
    struct tmc_tail *w = ctx;
    if ((w->before_line && r->line >= w->before_line) ||
        (w->tool && (!r->has_tool || strcmp(r->tool, w->tool) != 0)) ||
        (w->ok >= 0 && (int)r->ok != w->ok))
        return true;
    w->matching++;
    size_t slot;
    if (w->n < w->cap) {
        slot = (w->head + w->n) % w->cap;
        w->n++;
    } else {
        slot = w->head;
        w->head = (w->head + 1) % w->cap;
    }
    snprintf(w->raw[slot], TMC_RAW_MAX, "%s", line);
    w->lines[slot] = r->line;
    return true;
}

/* limit, 1..MCP_TELEMETRY_CALLS_MAX, default MCP_TELEMETRY_CALLS_DEFAULT. */
static int64_t tmc_calls_limit(const struct json_value *input)
{
    const struct json_value *v = json_get(input, "limit");
    int64_t limit = v && v->type == JSON_INT ? json_get_int(v)
                                             : MCP_TELEMETRY_CALLS_DEFAULT;
    if (limit < 1)
        limit = 1;
    if (limit > MCP_TELEMETRY_CALLS_MAX)
        limit = MCP_TELEMETRY_CALLS_MAX;
    return limit;
}

/* The ring of the `cap` newest matching lines, with the filters the request
 * asks for; false when the ring could not be allocated (close it all the
 * same). */
static bool tmc_tail_open(struct tmc_tail *w, const struct json_value *input,
                          size_t cap)
{
    memset(w, 0, sizeof *w);
    const struct json_value *v = json_get(input, "before_line");
    w->before_line =
        v && v->type == JSON_INT && json_get_int(v) > 0 ? json_get_int(v) : 0;
    w->tool = tmc_input_str(input, "tool");
    v = json_get(input, "ok");
    w->ok = v && v->type == JSON_BOOL ? (int)json_get_bool(v) : -1;
    w->cap = cap;
    w->lines = zcl_calloc(cap, sizeof *w->lines, "telemetry-mcp/calls-lines");
    w->raw = zcl_calloc(cap, sizeof *w->raw, "telemetry-mcp/calls-raw");
    return w->lines && w->raw;
}

static void tmc_tail_close(struct tmc_tail *w)
{
    free(w->lines);
    free(w->raw);
    w->lines = NULL;
    w->raw = NULL;
}

/* Newest first: the ring's last slot is the newest matching line. A record
 * is added only while the page still fits `fits` bytes; *returned counts
 * what was. */
static void tmc_push_page(struct json_value *records, const struct tmc_tail *w,
                          size_t fits, size_t *returned)
{
    size_t used = 0;
    *returned = 0;
    for (size_t i = w->n; i > 0; i--) {
        size_t slot = (w->head + i - 1) % w->cap;
        struct json_value rec;
        json_init(&rec);
        if (!json_read(&rec, w->raw[slot], strlen(w->raw[slot])) ||
            rec.type != JSON_OBJ) {
            json_free(&rec);
            continue;
        }
        size_t size = json_write(&rec, NULL, 0);
        /* 32 covers the `,"line":N` the page appends and the comma before
         * every record but the first. */
        if (used + size + 32 > fits) {
            json_free(&rec);
            break;
        }
        bool pushed = json_push_kv_int(&rec, "line", w->lines[slot]) &&
                      json_push_back(records, &rec);
        json_free(&rec);
        if (!pushed)
            break;
        used += size + 32;
        (*returned)++;
    }
}

/* The page's envelope: which day, how many came back of how many matched,
 * and what was left out. */
static bool tmc_push_envelope(struct json_value *out, const char *day,
                              const struct tmc_tail *w, size_t returned,
                              long unreadable, struct json_value *records)
{
    long remaining = w->matching - (long)returned;
    return json_push_kv_str(out, "day", day) &&
           json_push_kv_int(out, "returned", (int64_t)returned) &&
           json_push_kv_int(out, "matching", w->matching) &&
           json_push_kv_bool(out, "truncated", remaining > 0) &&
           json_push_kv_int(out, "remaining", remaining) &&
           json_push_kv_int(out, "unreadable", unreadable) &&
           json_push_kv(out, "records", records);
}

void zcl_native_handle_ops_telemetry_mcp_calls(
    const struct zcl_command_request *request,
    struct zcl_command_reply *reply)
{
    if (!request || !reply)
        return;
    char today[11], day[11], dir[PATH_MAX];
    const char *code = NULL, *asked = NULL;
    mcp_telemetry_day_of(clock_now_wall_ms() / 1000, today);
    if (!tmc_day_input(request->input, "day", today, &asked, day)) {
        zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                               ZCL_COMMAND_EXIT_INVALID, "BAD_DAY", "validate",
                               false, false, "day must be a YYYY-MM-DD day",
                               asked);
        return;
    }
    if (!tmc_dir(dir, sizeof dir, &code)) {
        tmc_fault(reply, code, "normalize", "the telemetry directory does not "
                 "resolve under this process's datadir", day);
        return;
    }

    struct tmc_tail w;
    if (!tmc_tail_open(&w, request->input, (size_t)tmc_calls_limit(request->input))) {
        tmc_tail_close(&w);
        tmc_fault(reply, "ALLOC", "execute",
                  "the record page could not be allocated", day);
        return;
    }
    long lines = 0, unreadable = 0;
    bool scanned = mcp_telemetry_scan_day(dir, day, tmc_on_record, &w, &lines,
                                          &unreadable);
    if (!scanned) {
        tmc_tail_close(&w);
        tmc_fault(reply, "READ_FAILED", "execute",
                  "the day file exists and could not be read", day);
        return;
    }

    struct json_value records;
    json_init(&records);
    json_set_array(&records);
    size_t returned = 0;
    tmc_push_page(&records, &w,
                  (size_t)ZCL_COMMAND_LIST_BUDGET - TMC_ENVELOPE_RESERVE,
                  &returned);
    tmc_tail_close(&w);
    bool built = tmc_push_envelope(&reply->data, day, &w, returned, unreadable,
                                   &records);
    json_free(&records);
    if (!built) {
        tmc_fault(reply, "REPLY_BUILD_FAILED", "serialize",
                  "the record page could not be built", day);
        return;
    }
    (void)zcl_command_reply_add_next(reply, "ops.telemetry.mcp.summary", "{}",
                                      "fold this day into counts and latency");
}
