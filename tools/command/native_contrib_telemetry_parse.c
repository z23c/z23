/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed reader for zcl.contrib_telemetry_event.v1 JSONL. */
#include "command/native_contrib_telemetry_priv.h"

#include "platform/private_file.h"

#include <stdio.h>
#include <string.h>

static bool take_lit(const char **p, const char *lit)
{
    size_t n = strlen(lit);
    if (strncmp(*p, lit, n) != 0)
        return false;
    *p += n;
    return true;
}

static bool take_str(const char **p, char *dst, size_t cap)
{
    size_t n = 0;
    if (**p != '"')
        return false;
    *p += 1;
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)**p;
        if (c == '\\') {
            *p += 1;
            c = (unsigned char)**p;
            if (c != '"' && c != '\\')
                return false;
        }
        if (c < 0x20 || c > 0x7e || n + 1 >= cap)
            return false;
        dst[n++] = (char)c;
        if (**p == '\0')
            return false;
        *p += 1;
    }
    if (**p != '"')
        return false;
    *p += 1;
    dst[n] = '\0';
    return true;
}

static bool take_i64(const char **p, int64_t *out)
{
    uint64_t v = 0;
    int neg = 0;
    if (**p == '-') {
        neg = 1;
        *p += 1;
    }
    if (**p < '0' || **p > '9')
        return false;
    while (**p >= '0' && **p <= '9') {
        int d = **p - '0';
        if (v > (uint64_t)INT64_MAX / 10)
            return false;
        v = v * 10u + (uint64_t)d;
        if (v > (uint64_t)INT64_MAX)
            return false;
        *p += 1;
    }
    if (neg && v != 0)
        return false;
    *out = (int64_t)v;
    return true;
}

static bool need_key(const char **p, const char *key, int comma)
{
    char lit[80];
    int n = snprintf(lit, sizeof lit, "%s\"%s\":", comma ? "," : "", key);
    if (n < 0 || (size_t)n >= sizeof lit)
        return false;
    return take_lit(p, lit);
}

static bool need_str(const char **p, const char *key, char *dst, size_t cap, int comma)
{
    if (!need_key(p, key, comma))
        return false;
    return take_str(p, dst, cap);
}

static bool need_i64(const char **p, const char *key, int64_t *out, int comma)
{
    if (!need_key(p, key, comma))
        return false;
    return take_i64(p, out);
}

static bool state_from(const char *s, enum zcl_contrib_fsm_state *out)
{
    int i;
    for (i = 0; i < (int)ZCL_CFSM_COUNT; i++) {
        enum zcl_contrib_fsm_state st = (enum zcl_contrib_fsm_state)i;
        if (strcmp(s, zcl_contrib_fsm_name(st)) == 0) {
            *out = st;
            return true;
        }
    }
    return false;
}

static bool parse_head(const char **p, struct zcl_contrib_telemetry_event *ev)
{
    char schema[64], state[32];
    if (!take_lit(p, "{"))
        return false;
    if (!need_str(p, "schema", schema, sizeof schema, 0))
        return false;
    if (strcmp(schema, "zcl.contrib_telemetry_event.v1") != 0)
        return false;
    if (!need_i64(p, "ts_unix", &ev->ts_unix, 1))
        return false;
    if (!need_str(p, "state", state, sizeof state, 1))
        return false;
    if (!state_from(state, &ev->state))
        return false;
    if (!need_str(p, "outcome", ev->outcome, sizeof ev->outcome, 1))
        return false;
    return zcl_contrib_telemetry_outcome_kind(ev->outcome) != 0;
}

static bool parse_tail(const char **p, struct zcl_contrib_telemetry_event *ev)
{
    if (!need_str(p, "card_id", ev->card_id, sizeof ev->card_id, 1))
        return false;
    if (!need_str(p, "area", ev->area, sizeof ev->area, 1))
        return false;
    if (!need_str(p, "driver", ev->driver, sizeof ev->driver, 1))
        return false;
    if (!need_i64(p, "turnaround_s", &ev->turnaround_s, 1))
        return false;
    if (!need_i64(p, "tokens_used", &ev->tokens_used, 1))
        return false;
    if (!need_i64(p, "elapsed_s", &ev->elapsed_s, 1))
        return false;
    if (!need_str(p, "landed_commit", ev->landed_commit, sizeof ev->landed_commit, 1))
        return false;
    if (!need_str(p, "reason", ev->reason, sizeof ev->reason, 1))
        return false;
    return take_lit(p, "}") && **p == '\0' && ctel_event_ok(ev);
}

static bool parse_event(const char *line, struct zcl_contrib_telemetry_event *ev)
{
    const char *p = line;
    memset(ev, 0, sizeof *ev);
    if (!parse_head(&p, ev))
        return false;
    return parse_tail(&p, ev);
}

static void ring_push(struct zcl_contrib_telemetry_event *out, size_t max,
                      size_t *n, const struct zcl_contrib_telemetry_event *ev)
{
    if (max == 0)
        return;
    if (*n == max)
        memmove(out, out + 1, (max - 1) * sizeof *out);
    else
        *n += 1;
    out[*n - 1] = *ev;
}

static bool feed_byte(struct zcl_contrib_telemetry_event *out, size_t max,
                      size_t *count, char *carry, size_t *cn, unsigned char c)
{
    struct zcl_contrib_telemetry_event ev;
    if (c == 0)
        return false;
    if (c != '\n') {
        if (*cn + 1 >= CTEL_LINE)
            return false;
        carry[(*cn)++] = (char)c;
        return true;
    }
    carry[*cn] = '\0';
    if (*cn == 0)
        return true;
    *cn = 0;
    if (!parse_event(carry, &ev))
        return false;
    ring_push(out, max, count, &ev);
    return true;
}

static bool ctel_scan(struct platform_private_file *file, uint64_t size,
                      struct zcl_contrib_telemetry_event *out, size_t max,
                      size_t *count)
{
    uint64_t off = 0;
    char carry[CTEL_LINE];
    size_t cn = 0;
    while (off < size) {
        char chunk[2048];
        size_t want = sizeof chunk;
        size_t i;
        if ((uint64_t)want > size - off)
            want = (size_t)(size - off);
        if (!platform_private_file_read_at(file, chunk, want, off))
            return false;
        for (i = 0; i < want; i++)
            if (!feed_byte(out, max, count, carry, &cn, (unsigned char)chunk[i]))
                return false;
        off += want;
    }
    if (cn == 0)
        return true;
    return feed_byte(out, max, count, carry, &cn, '\n');
}

static bool ctel_open_read(const char *path, struct platform_private_file *file,
                           uint64_t *size)
{
    platform_private_file_init(file);
    if (platform_private_file_observe(path, file) != PLATFORM_OBSERVATION_OK)
        return false;
    if (!platform_private_file_validate_owner_private(file) ||
        !platform_private_file_size(file, size)) {
        platform_private_file_close(file);
        return false;
    }
    if (*size > (uint64_t)ZCL_CTEL_ROTATE_BYTES + 8192ull) {
        platform_private_file_close(file);
        return false;
    }
    return true;
}

bool zcl_contrib_telemetry_read_recent(const char *jsonl_path,
                                       struct zcl_contrib_telemetry_event *out,
                                       size_t max_out, size_t *count_out)
{
    struct platform_private_file file;
    uint64_t size = 0;
    size_t count = 0;
    if (count_out)
        *count_out = 0;
    if (!jsonl_path || !count_out || (max_out > 0 && !out))
        return ctel_fail("read missing input");
    if (platform_private_path_absent(jsonl_path) || ctel_odd_path(jsonl_path))
        return ctel_fail("read path refused");
    if (!ctel_open_read(jsonl_path, &file, &size))
        return ctel_fail("read open refused");
    if (!ctel_scan(&file, size, out, max_out, &count)) {
        platform_private_file_close(&file);
        return ctel_fail("read body refused");
    }
    platform_private_file_close(&file);
    *count_out = count;
    return true;
}

bool ctel_parse_pause(const char *line, bool *immediate, char *reason, size_t cap)
{
    const char *p = line;
    char schema[64], mode[16];
    if (!line || !immediate || !reason || cap < 2)
        return false;
    if (!take_lit(&p, "{"))
        return false;
    if (!need_str(&p, "schema", schema, sizeof schema, 0))
        return false;
    if (strcmp(schema, "zcl.contrib_pause.v1") != 0)
        return false;
    if (!need_str(&p, "mode", mode, sizeof mode, 1))
        return false;
    if (strcmp(mode, "immediate") == 0)
        *immediate = true;
    else if (strcmp(mode, "drain") == 0)
        *immediate = false;
    else
        return false;
    if (!need_str(&p, "reason", reason, cap, 1))
        return false;
    return take_lit(&p, "}") && *p == '\0';
}
