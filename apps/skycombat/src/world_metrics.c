/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: zero-heap multiplayer server telemetry: per-phase latency
 * rings, lifetime counters, and an integer-only status document. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "sky_combat/world_metrics.h"

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#endif

enum {
    WM_LINE_CAP = 256u, /* holds any summary line */
    WM_US_PER_SEC = 1000000u,
    WM_PERMILLE = 1000u,
    WM_X100 = 100u,
    WM_COUNTERS = 20u
};

static_assert(WORLD_METRICS_PHASES == WORLD_MP_IO + 1u, "one ring per phase");

static const char *const wm_phase_names[WORLD_METRICS_PHASES] = {"tick", "sim", "aoi", "encode", "io"};

#define WM_COUNTER_KEY(field) {#field, offsetof(struct world_metrics_counters, field)}
/* Document order is struct order. */
static const struct wm_counter_key {
    const char *key;
    size_t offset;
} wm_counter_keys[] = {
    WM_COUNTER_KEY(ticks),
    WM_COUNTER_KEY(over_budget),
    WM_COUNTER_KEY(joins),
    WM_COUNTER_KEY(leaves),
    WM_COUNTER_KEY(timeouts),
    WM_COUNTER_KEY(respawns),
    WM_COUNTER_KEY(kos),
    WM_COUNTER_KEY(rings),
    WM_COUNTER_KEY(baseline_misses),
    WM_COUNTER_KEY(pkts_in),
    WM_COUNTER_KEY(pkts_out),
    WM_COUNTER_KEY(pkts_stale),
    WM_COUNTER_KEY(pkts_rejected),
    WM_COUNTER_KEY(bytes_in),
    WM_COUNTER_KEY(bytes_out),
    WM_COUNTER_KEY(snap_raw_bytes),
    WM_COUNTER_KEY(snap_wire_bytes),
    WM_COUNTER_KEY(snap_count),
    WM_COUNTER_KEY(aoi_entities_total),
    WM_COUNTER_KEY(input_gaps)
};
#undef WM_COUNTER_KEY

static_assert(sizeof wm_counter_keys / sizeof wm_counter_keys[0] == WM_COUNTERS, "one key per counter");
static_assert(sizeof(struct world_metrics_counters) == WM_COUNTERS * sizeof(uint64_t),
              "every counter is uint64_t: a new field needs a key above");

/* ---- arithmetic ---- */

/* Saturating add: *value never wraps past UINT64_MAX. */
static void wm_add(uint64_t *value, uint64_t delta)
{
    uint64_t sum = *value + delta;
    *value = sum < *value ? UINT64_MAX : sum;
}

static uint64_t wm_delta(uint64_t now, uint64_t before)
{
    return now > before ? now - before : 0u;
}

/* now_us - since, clamped to [0, UINT32_MAX]. */
static uint32_t wm_elapsed_u32(uint64_t since, uint64_t now_us)
{
    if (now_us <= since) return 0u;
    uint64_t elapsed = now_us - since;
    return elapsed > UINT32_MAX ? UINT32_MAX : (uint32_t)elapsed;
}

static void wm_mul_u64(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo)
{
    uint64_t a0 = a & UINT32_MAX;
    uint64_t a1 = a >> 32u;
    uint64_t b0 = b & UINT32_MAX;
    uint64_t b1 = b >> 32u;
    uint64_t p0 = a0 * b0;
    uint64_t p1 = a0 * b1;
    uint64_t p2 = a1 * b0;
    uint64_t p3 = a1 * b1;
    uint64_t mid = (p0 >> 32u) + (p1 & UINT32_MAX) + (p2 & UINT32_MAX);
    *hi = p3 + (p1 >> 32u) + (p2 >> 32u) + (mid >> 32u);
    *lo = (mid << 32u) | (p0 & UINT32_MAX);
}

/* rest < den: exact floor(rest * scale / den) without 128-bit extensions or wrap. */
static uint64_t wm_fraction(uint64_t rest, uint64_t den, uint64_t scale)
{
    if (rest == 0u || scale == 0u) return 0u;
    uint64_t hi = 0u, lo = 0u;
    wm_mul_u64(rest, scale, &hi, &lo);
    uint64_t q = 0u;
    uint64_t rem = hi;
    for (unsigned i = 0u; i < 64u; i++) {
        bool carry = (rem >> 63u) != 0u;
        rem = (rem << 1u) | (lo >> 63u);
        lo <<= 1u;
        q <<= 1u;
        if (carry || rem >= den) {
            rem -= den;
            q |= 1u;
        }
    }
    return q;
}

/* floor(num * scale / den) for any numerator and denominator, with a
 * nonzero constant scale: never wraps, and saturates at UINT64_MAX when
 * the exact result would not fit. */
static uint64_t wm_scaled_ratio(uint64_t num, uint64_t den, uint64_t scale)
{
    if (den == 0u) return 0u;
    uint64_t whole = num / den;
    if (whole > UINT64_MAX / scale) return UINT64_MAX;
    whole *= scale;
    uint64_t part = wm_fraction(num % den, den, scale);
    if (part > UINT64_MAX - whole) return UINT64_MAX;
    return whole + part;
}

static uint64_t wm_rate_per_second(uint64_t delta, uint64_t interval_us)
{
    return wm_scaled_ratio(delta, interval_us, WM_US_PER_SEC);
}

static uint64_t wm_next_seq(const struct world_metrics *m)
{
    return m->report_seq < UINT64_MAX ? m->report_seq + 1u : UINT64_MAX;
}

/* ---- tick path ---- */

static void wm_push(struct zprofile_ring *ring, uint32_t us)
{
    const struct zprofile_sample sample = {.frame_us = us};
    (void)zprofile_ring_push(ring, &sample);
}

void world_metrics_init(struct world_metrics *m, uint64_t now_us, uint32_t budget_us)
{
    if (!m) return;
    memset(m, 0, sizeof *m);
    for (uint32_t ph = 0; ph < WORLD_METRICS_PHASES; ph++)
        (void)zprofile_ring_init(&m->ring[ph], m->samples[ph], WORLD_METRICS_WINDOW);
    m->budget_us = budget_us != 0u ? budget_us : WORLD_METRICS_BUDGET_60HZ_US;
    m->started_us = now_us;
    m->last_report_us = now_us;
}

void world_metrics_tick_begin(struct world_metrics *m, uint64_t now_us)
{
    if (!m) return;
    m->tick_start_us = now_us;
    m->phase_mark_us = now_us;
    m->aoi_rows_last_tick = 0u;
}

void world_metrics_phase_mark(struct world_metrics *m, enum world_metrics_phase ph, uint64_t now_us)
{
    if (!m || ph == WORLD_MP_TICK || (uint32_t)ph >= WORLD_METRICS_PHASES) return;
    wm_push(&m->ring[ph], wm_elapsed_u32(m->phase_mark_us, now_us));
    m->phase_mark_us = now_us;
}

void world_metrics_tick_end(struct world_metrics *m, uint64_t now_us, uint32_t active_players)
{
    if (!m) return;
    uint32_t total = wm_elapsed_u32(m->tick_start_us, now_us);
    wm_push(&m->ring[WORLD_MP_TICK], total);
    m->players_active = active_players;
    if (active_players > m->players_peak) m->players_peak = active_players;
    wm_add(&m->total.ticks, 1u);
    if (total > m->budget_us) wm_add(&m->total.over_budget, 1u);
}

static uint64_t *wm_event_counter(struct world_metrics *m, enum world_metrics_event ev)
{
    struct world_metrics_counters *t = &m->total;
    switch (ev) {
    case WORLD_ME_JOIN: return &t->joins;
    case WORLD_ME_LEAVE: return &t->leaves;
    case WORLD_ME_TIMEOUT: return &t->timeouts;
    case WORLD_ME_RESPAWN: return &t->respawns;
    case WORLD_ME_KO: return &t->kos;
    case WORLD_ME_RING: return &t->rings;
    case WORLD_ME_BASELINE_MISS: return &t->baseline_misses;
    default: return NULL;
    }
}

void world_metrics_event(struct world_metrics *m, enum world_metrics_event ev)
{
    if (!m) return;
    uint64_t *counter = wm_event_counter(m, ev);
    if (counter) wm_add(counter, 1u);
}

void world_metrics_ingress(struct world_metrics *m, uint32_t bytes, bool stale, bool rejected)
{
    if (!m) return;
    wm_add(&m->total.pkts_in, 1u);
    wm_add(&m->total.bytes_in, bytes);
    if (stale) wm_add(&m->total.pkts_stale, 1u);
    if (rejected) wm_add(&m->total.pkts_rejected, 1u);
}

void world_metrics_egress(struct world_metrics *m, uint32_t bytes)
{
    if (!m) return;
    wm_add(&m->total.pkts_out, 1u);
    wm_add(&m->total.bytes_out, bytes);
}

void world_metrics_snapshot(struct world_metrics *m, uint32_t raw_bytes, uint32_t wire_bytes,
                            uint32_t entity_rows)
{
    if (!m) return;
    wm_add(&m->total.snap_raw_bytes, raw_bytes);
    wm_add(&m->total.snap_wire_bytes, wire_bytes);
    wm_add(&m->total.snap_count, 1u);
    wm_add(&m->total.aoi_entities_total, entity_rows);
    uint64_t rows = (uint64_t)m->aoi_rows_last_tick + entity_rows;
    m->aoi_rows_last_tick = rows > UINT32_MAX ? UINT32_MAX : (uint32_t)rows;
}

void world_metrics_input_gap(struct world_metrics *m, uint32_t missed_ticks)
{
    if (!m) return;
    wm_add(&m->total.input_gaps, missed_ticks);
}

/* ---- reports ---- */

/* One consistent reading of m for a report. */
struct wm_view {
    struct zprofile_stats phase[WORLD_METRICS_PHASES];
    uint64_t interval_us;
    uint64_t bytes_in, bytes_out, pkts_in, pkts_out; /* since the interval started */
};

static void wm_collect(struct world_metrics *m, uint64_t now_us, struct wm_view *v)
{
    memset(v, 0, sizeof *v);
    for (uint32_t ph = 0; ph < WORLD_METRICS_PHASES; ph++)
        (void)zprofile_ring_stats(&m->ring[ph], m->scratch, WORLD_METRICS_WINDOW, m->budget_us,
                                  &v->phase[ph]);
    v->interval_us = wm_delta(now_us, m->last_report_us);
    v->bytes_in = wm_delta(m->total.bytes_in, m->prev.bytes_in);
    v->bytes_out = wm_delta(m->total.bytes_out, m->prev.bytes_out);
    v->pkts_in = wm_delta(m->total.pkts_in, m->prev.pkts_in);
    v->pkts_out = wm_delta(m->total.pkts_out, m->prev.pkts_out);
}

static void wm_advance(struct world_metrics *m, uint64_t now_us)
{
    m->prev = m->total;
    m->last_report_us = now_us;
    m->report_seq = wm_next_seq(m);
}

static uint64_t wm_counter_at(const struct world_metrics_counters *c, size_t index)
{
    return *(const uint64_t *)((const char *)c + wm_counter_keys[index].offset);
}

/* Text that is staged before the caller's buffer is touched, so a report
 * is either complete or leaves buf exactly as it was. Every append is all
 * or nothing, and a full sink keeps the rest out. */
struct wm_sink {
    char *buf;
    size_t cap; /* includes the NUL slot */
    size_t len;
    bool full;
};

static void wm_sink_write(struct wm_sink *s, const char *data, size_t n)
{
    if (s->full) return;
    if (n > s->cap - s->len - 1u) {
        s->full = true;
        return;
    }
    memcpy(s->buf + s->len, data, n);
    s->len += n;
}

static void wm_sink_text(struct wm_sink *s, const char *text)
{
    wm_sink_write(s, text, strlen(text));
}

static void wm_sink_u64(struct wm_sink *s, uint64_t value)
{
    char digits[20];
    unsigned n = 0;
    do {
        digits[n++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value != 0u);
    for (unsigned i = 0; i < n / 2u; i++) {
        char swap = digits[i];
        digits[i] = digits[n - 1u - i];
        digits[n - 1u - i] = swap;
    }
    wm_sink_write(s, digits, n);
}

/* The staged text length in buf, or 0 when it does not fit. */
static size_t wm_sink_done(struct wm_sink *s, char *buf, size_t cap)
{
    if (s->full || !buf || cap <= s->len) return 0u;
    s->buf[s->len] = '\0';
    memcpy(buf, s->buf, s->len + 1u);
    return s->len;
}

/* ,"key":value */
static void wm_emit_member(struct wm_sink *s, const char *key, uint64_t value)
{
    wm_sink_text(s, ",\"");
    wm_sink_text(s, key);
    wm_sink_text(s, "\":");
    wm_sink_u64(s, value);
}

static void wm_emit_phases(struct wm_sink *s, const struct wm_view *v)
{
    for (uint32_t ph = 0; ph < WORLD_METRICS_PHASES; ph++) {
        const struct zprofile_stats *st = &v->phase[ph];
        wm_sink_text(s, ",\"");
        wm_sink_text(s, wm_phase_names[ph]);
        wm_sink_text(s, "\":{\"n\":");
        wm_sink_u64(s, st->n);
        wm_emit_member(s, "min_us", st->min_us);
        wm_emit_member(s, "mean_us", st->mean_us);
        wm_emit_member(s, "p50_us", st->p50_us);
        wm_emit_member(s, "p95_us", st->p95_us);
        wm_emit_member(s, "p99_us", st->p99_us);
        wm_emit_member(s, "max_us", st->max_us);
        wm_sink_text(s, "}");
    }
}

static void wm_emit_counters(struct wm_sink *s, const struct world_metrics_counters *c)
{
    wm_sink_text(s, ",\"counters\":{");
    for (size_t i = 0; i < WM_COUNTERS; i++) {
        wm_sink_text(s, i == 0 ? "\"" : ",\"");
        wm_sink_text(s, wm_counter_keys[i].key);
        wm_sink_text(s, "\":");
        wm_sink_u64(s, wm_counter_at(c, i));
    }
    wm_sink_text(s, "}");
}

static void wm_emit_derived(struct wm_sink *s, const struct world_metrics *m, const struct wm_view *v)
{
    wm_emit_member(s, "interval_us", v->interval_us);
    wm_emit_member(s, "bytes_in_per_sec", wm_rate_per_second(v->bytes_in, v->interval_us));
    wm_emit_member(s, "bytes_out_per_sec", wm_rate_per_second(v->bytes_out, v->interval_us));
    wm_emit_member(s, "pkts_in_per_sec", wm_rate_per_second(v->pkts_in, v->interval_us));
    wm_emit_member(s, "pkts_out_per_sec", wm_rate_per_second(v->pkts_out, v->interval_us));
    wm_emit_member(s, "snap_compression_permille",
                   wm_scaled_ratio(m->total.snap_wire_bytes, m->total.snap_raw_bytes, WM_PERMILLE));
    wm_emit_member(s, "aoi_entities_avg_x100",
                   wm_scaled_ratio(m->total.aoi_entities_total, m->total.snap_count, WM_X100));
}

static void wm_emit_json(struct wm_sink *s, const struct world_metrics *m, const struct wm_view *v,
                         uint64_t seq, uint64_t unix_ts, uint64_t now_us)
{
    const struct zprofile_stats *tick = &v->phase[WORLD_MP_TICK];
    wm_sink_text(s, "{\"schema\":\"zcl.mmo_status.v1\"");
    wm_emit_member(s, "seq", seq);
    wm_emit_member(s, "ts_unix", unix_ts);
    wm_emit_member(s, "uptime_s", wm_delta(now_us, m->started_us) / WM_US_PER_SEC);
    wm_sink_text(s, ",\"window\":{\"ticks\":");
    wm_sink_u64(s, tick->n);
    wm_emit_member(s, "budget_us", m->budget_us);
    wm_emit_member(s, "over_budget", tick->budget_exceeded);
    wm_sink_text(s, "}");
    wm_emit_phases(s, v);
    wm_sink_text(s, ",\"players\":{\"active\":");
    wm_sink_u64(s, m->players_active);
    wm_emit_member(s, "peak", m->players_peak);
    wm_sink_text(s, "}");
    wm_emit_counters(s, &m->total);
    wm_emit_derived(s, m, v);
    wm_sink_text(s, "}");
}

size_t world_metrics_format_status_json(struct world_metrics *m, uint64_t now_us, uint64_t unix_ts,
                                        char *buf, size_t cap, bool advance_interval)
{
    char stage[WORLD_METRICS_JSON_CAP];
    struct wm_sink sink = {.buf = stage, .cap = sizeof stage};
    struct wm_view view;
    if (!m) return 0u;
    wm_collect(m, now_us, &view);
    wm_emit_json(&sink, m, &view, advance_interval ? wm_next_seq(m) : m->report_seq, unix_ts, now_us);
    size_t len = wm_sink_done(&sink, buf, cap);
    if (len != 0u && advance_interval) wm_advance(m, now_us);
    return len;
}

size_t world_metrics_format_summary_line(struct world_metrics *m, uint64_t now_us, char *buf, size_t cap)
{
    char stage[WM_LINE_CAP];
    struct wm_sink sink = {.buf = stage, .cap = sizeof stage};
    struct wm_view view;
    if (!m) return 0u;
    wm_collect(m, now_us, &view);
    const struct zprofile_stats *tick = &view.phase[WORLD_MP_TICK];
    wm_sink_text(&sink, "MMO_TELEMETRY ticks=");
    wm_sink_u64(&sink, m->total.ticks);
    wm_sink_text(&sink, " players=");
    wm_sink_u64(&sink, m->players_active);
    wm_sink_text(&sink, " tick_p50_us=");
    wm_sink_u64(&sink, tick->p50_us);
    wm_sink_text(&sink, " tick_p95_us=");
    wm_sink_u64(&sink, tick->p95_us);
    wm_sink_text(&sink, " tick_p99_us=");
    wm_sink_u64(&sink, tick->p99_us);
    wm_sink_text(&sink, " tick_max_us=");
    wm_sink_u64(&sink, tick->max_us);
    wm_sink_text(&sink, " bytes_out_per_sec=");
    wm_sink_u64(&sink, wm_rate_per_second(view.bytes_out, view.interval_us));
    return wm_sink_done(&sink, buf, cap);
}

/* ---- status file ---- */

static bool wm_tmp_path(const char *path, char *tmp, size_t cap)
{
#if defined(_WIN32)
    unsigned long pid = (unsigned long)GetCurrentProcessId();
#else
    unsigned long pid = (unsigned long)getpid();
#endif
    /* The process id keeps two writers of one file off each other's temporary. */
    int n = snprintf(tmp, cap, "%s.%lu.tmp", path, pid);
    return n > 0 && (size_t)n < cap;
}

#if defined(_WIN32)

static bool wm_utf16(const char *path, wchar_t *wide, int cap)
{
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, cap) > 0;
}

static bool wm_write_all(HANDLE file, const char *data, size_t len)
{
    while (len != 0u) {
        DWORD chunk = len > 0xffffffffu ? 0xffffffffu : (DWORD)len;
        DWORD wrote = 0;
        if (!WriteFile(file, data, chunk, &wrote, NULL) || wrote == 0u) return false;
        data += wrote;
        len -= wrote;
    }
    return true;
}

static bool wm_publish(const char *tmp, const char *path, const char *data, size_t len)
{
    wchar_t wide_tmp[WORLD_METRICS_PATH_MAX], wide_path[WORLD_METRICS_PATH_MAX];
    if (!wm_utf16(tmp, wide_tmp, WORLD_METRICS_PATH_MAX) ||
        !wm_utf16(path, wide_path, WORLD_METRICS_PATH_MAX))
        return false;
    HANDLE file = CreateFileW(wide_tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return false;
    bool ok = wm_write_all(file, data, len);
    if (!CloseHandle(file)) ok = false;
    if (ok && !MoveFileExW(wide_tmp, wide_path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        ok = false;
    if (!ok) DeleteFileW(wide_tmp);
    return ok;
}

#else /* POSIX */

static bool wm_write_all(int fd, const char *data, size_t len)
{
    while (len != 0u) {
        ssize_t wrote = write(fd, data, len);
        if (wrote < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (wrote == 0) return false;
        data += wrote;
        len -= (size_t)wrote;
    }
    return true;
}

static bool wm_publish(const char *tmp, const char *path, const char *data, size_t len)
{
    int flags = O_WRONLY | O_CREAT | O_TRUNC;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(tmp, flags, 0644);
    if (fd < 0) return false;
    bool ok = wm_write_all(fd, data, len);
    if (close(fd) != 0) ok = false;
    if (ok && rename(tmp, path) != 0) ok = false;
    if (!ok) unlink(tmp);
    return ok;
}

#endif

bool world_metrics_write_atomic(const char *path, const char *data, size_t len)
{
    char tmp[WORLD_METRICS_PATH_MAX];
    if (!path || !path[0] || (!data && len != 0u)) return false;
    if (!wm_tmp_path(path, tmp, sizeof tmp)) return false;
    return wm_publish(tmp, path, data, len);
}
