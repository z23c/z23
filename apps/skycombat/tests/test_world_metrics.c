/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: prove the world server telemetry: exact nearest-rank
 * percentiles over a wrapping ring, saturating counters, integer rates,
 * the status document, and the atomic status file. Run with no arguments;
 * --sample prints one status document for an external reader such as
 * build/bin/jsonq. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "sky_combat/world_metrics.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !defined(_WIN32)
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* ---- checks ---- */

static int g_failures;

static void check_cond(bool ok, const char *expr, int line)
{
    if (ok) return;
    fprintf(stderr, "FAIL line %d: %s\n", line, expr);
    g_failures++;
}

static void check_eq(unsigned long long got, unsigned long long want, const char *what, int line)
{
    if (got == want) return;
    fprintf(stderr, "FAIL line %d: %s (got %llu, want %llu)\n", line, what, got, want);
    g_failures++;
}

#define CHECK(expr) check_cond((expr), #expr, __LINE__)
#define CHECK_EQ(got, want) check_eq((unsigned long long)(got), (unsigned long long)(want), #got " == " #want, __LINE__)

/* Every key of "counters", in document order. */
static const char *const counter_keys[] = {
    "counters.ticks",           "counters.over_budget",    "counters.joins",
    "counters.leaves",          "counters.timeouts",       "counters.respawns",
    "counters.kos",             "counters.rings",          "counters.baseline_misses",
    "counters.pkts_in",         "counters.pkts_out",       "counters.pkts_stale",
    "counters.pkts_rejected",   "counters.bytes_in",       "counters.bytes_out",
    "counters.snap_raw_bytes",  "counters.snap_wire_bytes", "counters.snap_count",
    "counters.aoi_entities_total", "counters.input_gaps"
};
enum { COUNTER_FIELDS = 20 };
static_assert(sizeof counter_keys / sizeof counter_keys[0] == COUNTER_FIELDS, "one key per counter");
static_assert(sizeof(struct world_metrics_counters) == COUNTER_FIELDS * sizeof(uint64_t),
              "the counters are exactly the twenty uint64_t fields the document names");

/* ---- a strict reader for the documents this module writes ---- */

struct jread {
    const char *text;
    size_t pos, len;
    const char *want; /* dotted path of the integer to return */
    unsigned want_depth;
    bool on_path[9]; /* the value at each depth lies on the wanted path */
    bool ok, found;
    uint64_t value;
};

static bool jread_fail(struct jread *p)
{
    p->ok = false;
    return false;
}

static int jread_at(const struct jread *p)
{
    return p->pos < p->len ? (unsigned char)p->text[p->pos] : -1;
}

static bool jread_hex(struct jread *p, unsigned count)
{
    for (unsigned i = 0; i < count; i++) {
        int c = jread_at(p);
        bool digit = c >= '0' && c <= '9';
        bool alpha = (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        if (!digit && !alpha) return false;
        p->pos++;
    }
    return true;
}

static bool jread_escape(struct jread *p)
{
    int e = jread_at(p);
    if (e == 'u') {
        p->pos++;
        return jread_hex(p, 4);
    }
    if (e <= 0 || !strchr("\"\\/bfnrt", (char)e)) return false;
    p->pos++;
    return true;
}

/* A string with no escape decodes into out. One with an escape is valid
 * JSON too, but then cannot spell a wanted path. */
static bool jread_string(struct jread *p, char *out, size_t cap, bool *plain)
{
    size_t n = 0;
    *plain = true;
    if (jread_at(p) != '"') return false;
    p->pos++;
    for (;;) {
        if (p->pos >= p->len) return false;
        char c = p->text[p->pos++];
        if (c == '"') break;
        if ((unsigned char)c < 0x20u) return false;
        if (c == '\\') {
            *plain = false;
            if (!jread_escape(p)) return false;
        } else if (n + 1u < cap) {
            out[n++] = c;
        }
    }
    out[n] = '\0';
    return true;
}

/* Non-negative integers only: a sign, a fraction or an exponent is refused. */
static bool jread_number(struct jread *p, uint64_t *out)
{
    uint64_t value = 0;
    unsigned digits = 0;
    for (;;) {
        int c = jread_at(p);
        if (c < '0' || c > '9') break;
        if (digits == 1u && value == 0u) return false; /* no leading zero */
        if (value > (UINT64_MAX - (uint64_t)(c - '0')) / 10u) return false;
        value = value * 10u + (uint64_t)(c - '0');
        digits++;
        p->pos++;
    }
    *out = value;
    return digits != 0u;
}

/* key equals the depth-th dot-separated segment of the wanted path. */
static bool jread_key_matches(const struct jread *p, unsigned depth, const char *key)
{
    const char *segment = p->want;
    for (unsigned d = 0; d < depth; d++) {
        segment = strchr(segment, '.');
        if (!segment) return false;
        segment++;
    }
    size_t n = strlen(key);
    return strncmp(segment, key, n) == 0 && (segment[n] == '.' || segment[n] == '\0');
}

static bool jread_value(struct jread *p, unsigned depth);

static bool jread_object(struct jread *p, unsigned depth)
{
    if (depth >= 8u || jread_at(p) != '{') return jread_fail(p);
    p->pos++;
    if (jread_at(p) == '}') {
        p->pos++;
        return true;
    }
    for (;;) {
        char key[64];
        bool plain;
        if (!jread_string(p, key, sizeof key, &plain)) return jread_fail(p);
        if (jread_at(p) != ':') return jread_fail(p);
        p->pos++;
        p->on_path[depth + 1u] = p->on_path[depth] && plain && jread_key_matches(p, depth, key);
        if (!jread_value(p, depth + 1u)) return false;
        int c = jread_at(p);
        p->pos++;
        if (c == '}') return true;
        if (c != ',') return jread_fail(p);
    }
}

/* The schema uses objects, string keys and non-negative integers only. */
static bool jread_value(struct jread *p, unsigned depth)
{
    int c = jread_at(p);
    if (c == '{') return jread_object(p, depth);
    if (c == '"') {
        char ignored[64];
        bool plain;
        return jread_string(p, ignored, sizeof ignored, &plain) ? true : jread_fail(p);
    }
    /* Only a number on the wanted path is kept; the others must not clobber it. */
    uint64_t value = 0;
    if (!jread_number(p, &value)) return jread_fail(p);
    if (p->on_path[depth] && depth == p->want_depth) {
        p->value = value;
        p->found = true;
    }
    return true;
}

/* Validates the whole text and returns the integer at a path such as
 * "tick.p50_us". False for invalid JSON, anything but integers, trailing
 * text, or a path that is missing. */
static bool json_int_at(const char *text, size_t len, const char *path, uint64_t *out)
{
    struct jread p = {.text = text, .len = len, .want = path, .ok = true};
    p.on_path[0] = true;
    for (const char *c = path; *c; c++)
        if (*c == '.') p.want_depth++;
    p.want_depth++;
    if (!jread_value(&p, 0) || !p.ok || p.pos != len || !p.found) return false;
    *out = p.value;
    return true;
}

static bool json_valid(const char *text, size_t len)
{
    uint64_t seq;
    return json_int_at(text, len, "seq", &seq);
}

static void check_reader(const char *text, size_t len, const char *path, bool found, uint64_t want)
{
    uint64_t value = 12345; /* left alone, and so never equal to 0, when the path is missing */
    CHECK(json_int_at(text, len, path, &value) == found);
    if (!found) return;
    CHECK_EQ(value, want);
}

#define CHECK_FIELD(text, len, path, want) \
    check_json_field((text), (len), (path), (uint64_t)(want), __LINE__)

static void check_json_field(const char *text, size_t len, const char *path, uint64_t want, int line)
{
    uint64_t got = 0;
    if (!json_int_at(text, len, path, &got)) {
        fprintf(stderr, "FAIL line %d: %s missing or document invalid\n", line, path);
        g_failures++;
        return;
    }
    check_eq(got, want, path, line);
}

/* "<name>": n, min_us, mean_us, p50_us, p95_us, p99_us, max_us */
static void check_phase(const char *text, size_t len, const char *name, uint32_t n, uint32_t min_us,
                        uint32_t mean_us, uint32_t p50, uint32_t p95, uint32_t p99, uint32_t max_us)
{
    static const char *const keys[] = {"n", "min_us", "mean_us", "p50_us", "p95_us", "p99_us", "max_us"};
    const uint32_t want[] = {n, min_us, mean_us, p50, p95, p99, max_us};
    char path[48];
    for (size_t i = 0; i < sizeof keys / sizeof keys[0]; i++) {
        snprintf(path, sizeof path, "%s.%s", name, keys[i]);
        CHECK_FIELD(text, len, path, want[i]);
    }
}

/* buf[0..n) still holds the filler byte: a refused call wrote nothing. */
static void check_untouched(const char *buf, size_t n, char filler)
{
    for (size_t i = 0; i < n; i++)
        if (buf[i] != filler) {
            fprintf(stderr, "FAIL: byte %zu of a refused buffer was written\n", i);
            g_failures++;
            return;
        }
}

/* Nothing a POSIX shell would read specially: no quote, backslash,
 * dollar, backtick, control character or space. */
static bool sh_safe(const char *text, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        char c = text[i];
        bool letter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
        bool digit = c >= '0' && c <= '9';
        bool punct = c != '\0' && (strchr("{}\",:=.", c) != NULL);
        if (!letter && !digit && !punct) return false;
    }
    return true;
}

/* The reader refuses what the schema promises never to appear. */
static void test_json_reader(void)
{
    static const char *const bad[] = {
        "", "{", "{} x", "{\"a\":1,}", "{\"a\":1,\"b\":2", "{\"a\":}", "{\"a\":1\"b\":2}",
        "{\"a\":1.5}", "{\"a\":1e3}", "{\"a\":-1}", "{\"a\":01}", "{\"a\":+1}",
        "{\"a\":18446744073709551616}", "{\"a\":[1]}", "{\"a\":true}", "{\"a\":null}",
        "{\"a\":\"\\q\"}", "{\"a\":\"\\u00\"}", "{\"a\":\"x", " {\"a\":1}", "{\"a\":1} ",
        "{\"a\":\t1}", "{\"a\":\n1}"
    };
    static const char good[] =
        "{\"a\":{\"b\":0,\"c\":18446744073709551615},\"s\":\"x\\n\\u0041\",\"\":7}";
    const size_t good_len = sizeof good - 1u;
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        check_reader(bad[i], strlen(bad[i]), "a", false, 0);
    check_reader(good, good_len, "a.b", true, 0);
    check_reader(good, good_len, "a.c", true, UINT64_MAX);
    check_reader(good, good_len, "", true, 7);
    check_reader(good, good_len, "a", false, 0);
    check_reader(good, good_len, "s", false, 0);
    check_reader(good, good_len, "a.d", false, 0);
    check_reader(good, good_len, "a.b.c", false, 0);
    check_reader(good, good_len - 1u, "a.b", false, 0); /* truncated */
}

/* ---- synthetic server traffic ---- */

/* One tick of total_us: four phases in order, then the whole tick. */
static void run_tick(struct world_metrics *m, uint64_t start_us, uint32_t sim, uint32_t aoi,
                     uint32_t encode, uint32_t io, uint32_t total_us, uint32_t players)
{
    world_metrics_tick_begin(m, start_us);
    world_metrics_phase_mark(m, WORLD_MP_SIM, start_us + sim);
    world_metrics_phase_mark(m, WORLD_MP_AOI, start_us + sim + aoi);
    world_metrics_phase_mark(m, WORLD_MP_ENCODE, start_us + sim + aoi + encode);
    world_metrics_phase_mark(m, WORLD_MP_IO, start_us + sim + aoi + encode + io);
    world_metrics_tick_end(m, start_us + total_us, players);
}

/* Three packets in, two out: 300 bytes in and 100 bytes out per tick. */
static void run_traffic(struct world_metrics *m)
{
    for (unsigned i = 0; i < 3; i++) world_metrics_ingress(m, 100, false, false);
    world_metrics_egress(m, 60);
    world_metrics_egress(m, 40);
}

/* Nearest-rank percentile computed independently of the module: a copy
 * sorted by insertion sort, then the ceil(pct * n / 100)-th value, with
 * the rank held to [1, n] so 0 is the minimum and 100 the maximum. */
static uint32_t reference_percentile(const uint32_t *values, uint32_t n, uint32_t pct)
{
    uint32_t sorted[WORLD_METRICS_WINDOW];
    memcpy(sorted, values, (size_t)n * sizeof sorted[0]);
    for (uint32_t i = 1; i < n; i++) {
        uint32_t value = sorted[i];
        uint32_t j = i;
        while (j > 0u && sorted[j - 1u] > value) {
            sorted[j] = sorted[j - 1u];
            j--;
        }
        sorted[j] = value;
    }
    uint64_t rank = ((uint64_t)pct * n + 99u) / 100u;
    if (rank < 1u) rank = 1u;
    if (rank > n) rank = n;
    return sorted[rank - 1u];
}

static uint32_t reference_mean(const uint32_t *values, uint32_t n)
{
    uint64_t sum = 0;
    for (uint32_t i = 0; i < n; i++) sum += values[i];
    return (uint32_t)(sum / n);
}

static uint32_t count_over(const uint32_t *values, uint32_t n, uint32_t budget_us)
{
    uint32_t over = 0;
    for (uint32_t i = 0; i < n; i++)
        if (values[i] > budget_us) over++;
    return over;
}

/* ---- the tests ---- */

static void test_init(void)
{
    static struct world_metrics m;
    const struct world_metrics_counters zero = {0};
    CHECK_EQ(WORLD_METRICS_WINDOW, 256u);
    CHECK_EQ(WORLD_METRICS_PHASES, 5u);
    CHECK_EQ(WORLD_METRICS_JSON_CAP, 4096u);
    CHECK_EQ(WORLD_MP_TICK, 0);
    CHECK_EQ(WORLD_MP_SIM, 1);
    CHECK_EQ(WORLD_MP_AOI, 2);
    CHECK_EQ(WORLD_MP_ENCODE, 3);
    CHECK_EQ(WORLD_MP_IO, 4);
    CHECK_EQ(WORLD_ME_JOIN, 0);
    CHECK_EQ(WORLD_ME_LEAVE, 1);
    CHECK_EQ(WORLD_ME_TIMEOUT, 2);
    CHECK_EQ(WORLD_ME_RESPAWN, 3);
    CHECK_EQ(WORLD_ME_KO, 4);
    CHECK_EQ(WORLD_ME_RING, 5);
    CHECK_EQ(WORLD_ME_BASELINE_MISS, 6);

    memset(&m, 0xa5, sizeof m);
    world_metrics_init(&m, 5000, 0);
    CHECK_EQ(m.budget_us, 16667u); /* budget 0 selects the 60 Hz default */
    CHECK_EQ(m.started_us, 5000u);
    CHECK_EQ(m.last_report_us, 5000u);
    CHECK_EQ(m.report_seq, 0u);
    CHECK_EQ(m.tick_start_us, 0u);
    CHECK_EQ(m.phase_mark_us, 0u);
    CHECK_EQ(m.players_active, 0u);
    CHECK_EQ(m.players_peak, 0u);
    CHECK_EQ(m.aoi_rows_last_tick, 0u);
    CHECK(memcmp(&m.total, &zero, sizeof zero) == 0);
    CHECK(memcmp(&m.prev, &zero, sizeof zero) == 0);
    for (uint32_t ph = 0; ph < WORLD_METRICS_PHASES; ph++) {
        CHECK(m.ring[ph].samples == m.samples[ph]);
        CHECK_EQ(m.ring[ph].cap, WORLD_METRICS_WINDOW);
        CHECK_EQ(m.ring[ph].count, 0u);
        CHECK_EQ(m.ring[ph].head, 0u);
    }
    world_metrics_init(&m, 7000, 8333);
    CHECK_EQ(m.budget_us, 8333u); /* a budget of its own is kept */
    CHECK_EQ(m.started_us, 7000u);

    /* Phases and events outside their enums change nothing. */
    world_metrics_phase_mark(&m, WORLD_MP_TICK, 9000);
    world_metrics_phase_mark(&m, (enum world_metrics_phase)5, 9000);
    world_metrics_phase_mark(&m, (enum world_metrics_phase)-1, 9000);
    world_metrics_event(&m, (enum world_metrics_event)7);
    world_metrics_event(&m, (enum world_metrics_event)-1);
    for (uint32_t ph = 0; ph < WORLD_METRICS_PHASES; ph++) CHECK_EQ(m.ring[ph].count, 0u);
    CHECK(memcmp(&m.total, &zero, sizeof zero) == 0);
    CHECK_EQ(m.phase_mark_us, 0u);

    /* NULL is ignored everywhere, never dereferenced. */
    world_metrics_init(NULL, 1, 1);
    world_metrics_tick_begin(NULL, 1);
    world_metrics_phase_mark(NULL, WORLD_MP_SIM, 1);
    world_metrics_tick_end(NULL, 1, 1);
    world_metrics_event(NULL, WORLD_ME_JOIN);
    world_metrics_ingress(NULL, 1, true, false);
    world_metrics_egress(NULL, 1);
    world_metrics_snapshot(NULL, 1, 1, 1);
    world_metrics_input_gap(NULL, 1);
}

#define Z_PHASE \
    "{\"n\":0,\"min_us\":0,\"mean_us\":0,\"p50_us\":0,\"p95_us\":0,\"p99_us\":0,\"max_us\":0}"
#define Z_COUNTERS \
    "\"counters\":{\"ticks\":0,\"over_budget\":0,\"joins\":0,\"leaves\":0,\"timeouts\":0,\"respawns\":0," \
    "\"kos\":0,\"rings\":0,\"baseline_misses\":0,\"pkts_in\":0,\"pkts_out\":0,\"pkts_stale\":0," \
    "\"pkts_rejected\":0,\"bytes_in\":0,\"bytes_out\":0,\"snap_raw_bytes\":0,\"snap_wire_bytes\":0," \
    "\"snap_count\":0,\"aoi_entities_total\":0,\"input_gaps\":0}"
static const char empty_document[] =
    "{\"schema\":\"zcl.mmo_status.v1\",\"seq\":0,\"ts_unix\":1700000000,\"uptime_s\":0,"
    "\"window\":{\"ticks\":0,\"budget_us\":16667,\"over_budget\":0},"
    "\"tick\":" Z_PHASE ",\"sim\":" Z_PHASE ",\"aoi\":" Z_PHASE ",\"encode\":" Z_PHASE ",\"io\":" Z_PHASE ","
    "\"players\":{\"active\":0,\"peak\":0}," Z_COUNTERS ","
    "\"interval_us\":0,\"bytes_in_per_sec\":0,\"bytes_out_per_sec\":0,\"pkts_in_per_sec\":0,"
    "\"pkts_out_per_sec\":0,\"snap_compression_permille\":0,\"aoi_entities_avg_x100\":0}";
static const char empty_line[] =
    "MMO_TELEMETRY ticks=0 players=0 tick_p50_us=0 tick_p95_us=0 tick_p99_us=0 tick_max_us=0 "
    "bytes_out_per_sec=0";

/* Empty rings give zeros, never a divide by zero, and the schema comes first. */
static void test_empty_document(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    char line[256];
    world_metrics_init(&m, 1000000, 0);
    size_t len = world_metrics_format_status_json(&m, 1000000, 1700000000, json, sizeof json, false);
    CHECK(len > 0);
    CHECK_EQ(len, strlen(json));
    CHECK(json[len] == '\0');
    CHECK(strcmp(json, empty_document) == 0); /* the whole schema, byte for byte */
    CHECK(sh_safe(json, len));
    CHECK(json_valid(json, len));
    size_t line_len = world_metrics_format_summary_line(&m, 1000000, line, sizeof line);
    CHECK_EQ(line_len, strlen(line));
    CHECK(strcmp(line, empty_line) == 0);

    /* The first advance covers the time since init. */
    len = world_metrics_format_status_json(&m, 4100000, 1700000003, json, sizeof json, true);
    CHECK(json_valid(json, len));
    CHECK_FIELD(json, len, "seq", 1);
    CHECK_FIELD(json, len, "uptime_s", 3);
    CHECK_FIELD(json, len, "interval_us", 3100000);
    CHECK_EQ(m.report_seq, 1u);
    CHECK_EQ(m.last_report_us, 4100000u);
}

/* A clock that goes backwards records zero, and a zero tick is never over budget. */
static void test_clock_backwards(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    world_metrics_init(&m, 5000, 100);
    world_metrics_tick_begin(&m, 6000);
    world_metrics_phase_mark(&m, WORLD_MP_SIM, 5500);
    world_metrics_phase_mark(&m, WORLD_MP_AOI, 5500); /* an unmoved clock */
    world_metrics_tick_end(&m, 5500, 3);
    CHECK_EQ(m.phase_mark_us, 5500u);
    CHECK_EQ(m.total.ticks, 1u);
    CHECK_EQ(m.total.over_budget, 0u);
    size_t len = world_metrics_format_status_json(&m, 5000, 1, json, sizeof json, false);
    CHECK(json_valid(json, len));
    check_phase(json, len, "tick", 1, 0, 0, 0, 0, 0, 0);
    check_phase(json, len, "sim", 1, 0, 0, 0, 0, 0, 0);
    check_phase(json, len, "aoi", 1, 0, 0, 0, 0, 0, 0);
    CHECK_FIELD(json, len, "window.over_budget", 0);
    CHECK_FIELD(json, len, "interval_us", 0); /* no time since the last report */
}

/* 256 ticks of 17..272 us against a 217 us budget. */
static void test_window_percentiles(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    uint32_t totals[WORLD_METRICS_WINDOW];
    const uint32_t n = WORLD_METRICS_WINDOW;
    world_metrics_init(&m, 0, 217);
    for (uint32_t i = 0; i < n; i++) {
        totals[i] = i + 17u;
        run_tick(&m, (uint64_t)i * 1000000u, 7, 5, 3, 2, totals[i], 1 + i % 40u);
    }
    size_t len = world_metrics_format_status_json(&m, (uint64_t)n * 1000000u, 1, json, sizeof json, false);
    CHECK(json_valid(json, len));
    /* Nearest rank on 17..272: ceil(p * 256 / 100) - 1 is 127, 243 and 253. */
    check_phase(json, len, "tick", n, 17, 144, 144, 260, 270, 272);
    check_phase(json, len, "sim", n, 7, 7, 7, 7, 7, 7);
    check_phase(json, len, "aoi", n, 5, 5, 5, 5, 5, 5);
    check_phase(json, len, "encode", n, 3, 3, 3, 3, 3, 3);
    check_phase(json, len, "io", n, 2, 2, 2, 2, 2, 2);
    CHECK_FIELD(json, len, "window.ticks", n);
    CHECK_FIELD(json, len, "window.budget_us", 217);
    CHECK_FIELD(json, len, "window.over_budget", 55);
    CHECK_FIELD(json, len, "counters.ticks", n);
    CHECK_FIELD(json, len, "counters.over_budget", 55);
    CHECK_FIELD(json, len, "players.active", 16); /* 1 + 255 % 40 */
    CHECK_FIELD(json, len, "players.peak", 40);
    /* The same numbers from the independent reference. */
    CHECK_EQ(reference_percentile(totals, n, 50), 144);
    CHECK_EQ(reference_percentile(totals, n, 95), 260);
    CHECK_EQ(reference_percentile(totals, n, 99), 270);
    CHECK_EQ(reference_percentile(totals, n, 0), 17);
    CHECK_EQ(reference_percentile(totals, n, 100), 272);
    CHECK_EQ(reference_mean(totals, n), 144);
    CHECK_EQ(count_over(totals, n, 217), 55);
    CHECK_EQ(m.total.ticks, n);
    CHECK_EQ(m.total.over_budget, 55);
    CHECK_EQ(m.players_peak, 40);
    CHECK_EQ(m.players_active, 16);
}

/* 356 pseudo-random ticks: the rings keep the newest 256, the counters all. */
static void test_ring_wrap(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    enum { RUN = WORLD_METRICS_WINDOW + 100 };
    static uint32_t totals[RUN];
    const uint32_t n = WORLD_METRICS_WINDOW;
    const uint32_t run = RUN;
    const uint32_t budget = 2500;
    uint32_t seed = 7;
    world_metrics_init(&m, 0, budget);
    for (uint32_t i = 0; i < run; i++) {
        seed = seed * 1103515245u + 12345u;
        totals[i] = 100u + (seed >> 16) % 5000u;
        run_tick(&m, (uint64_t)i * 100000u, 20, 20, 20, 20, totals[i], 4);
    }
    size_t len = world_metrics_format_status_json(&m, (uint64_t)run * 100000u, 1, json, sizeof json, false);
    CHECK(json_valid(json, len));
    const uint32_t *newest = totals + (run - n);
    CHECK_FIELD(json, len, "window.ticks", n);
    CHECK_FIELD(json, len, "counters.ticks", run);
    CHECK_FIELD(json, len, "counters.over_budget", count_over(totals, run, budget));
    CHECK_FIELD(json, len, "window.over_budget", count_over(newest, n, budget));
    CHECK_FIELD(json, len, "tick.p50_us", reference_percentile(newest, n, 50));
    CHECK_FIELD(json, len, "tick.p95_us", reference_percentile(newest, n, 95));
    CHECK_FIELD(json, len, "tick.p99_us", reference_percentile(newest, n, 99));
    CHECK_FIELD(json, len, "tick.min_us", reference_percentile(newest, n, 0));
    CHECK_FIELD(json, len, "tick.max_us", reference_percentile(newest, n, 100));
    CHECK_FIELD(json, len, "tick.mean_us", reference_mean(newest, n));
    /* Each phase sample is the gap to the previous mark, so 20 us every time. */
    check_phase(json, len, "sim", n, 20, 20, 20, 20, 20, 20);
    check_phase(json, len, "aoi", n, 20, 20, 20, 20, 20, 20);
    check_phase(json, len, "encode", n, 20, 20, 20, 20, 20, 20);
    check_phase(json, len, "io", n, 20, 20, 20, 20, 20, 20);
}

static void test_counters(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    world_metrics_init(&m, 0, 0);
    world_metrics_event(&m, WORLD_ME_JOIN);
    world_metrics_event(&m, WORLD_ME_JOIN);
    world_metrics_event(&m, WORLD_ME_LEAVE);
    world_metrics_event(&m, WORLD_ME_TIMEOUT);
    world_metrics_event(&m, WORLD_ME_RESPAWN);
    world_metrics_event(&m, WORLD_ME_KO);
    world_metrics_event(&m, WORLD_ME_KO);
    world_metrics_event(&m, WORLD_ME_KO);
    world_metrics_event(&m, WORLD_ME_RING);
    world_metrics_event(&m, WORLD_ME_BASELINE_MISS);

    world_metrics_ingress(&m, 100, false, false);
    world_metrics_ingress(&m, 120, true, false);
    world_metrics_ingress(&m, 300, false, true);
    world_metrics_ingress(&m, 50, true, true); /* stale and rejected at once */
    world_metrics_egress(&m, 400);
    world_metrics_egress(&m, 60);
    world_metrics_input_gap(&m, 2);
    world_metrics_input_gap(&m, 0); /* nothing missed adds nothing */

    /* The first tick is 1000..1200 (200 us), the second 2000..2100 (100 us). */
    world_metrics_tick_begin(&m, 1000);
    CHECK_EQ(m.aoi_rows_last_tick, 0u);
    world_metrics_snapshot(&m, 1000, 250, 40);
    world_metrics_snapshot(&m, 1000, 250, 60);
    CHECK_EQ(m.aoi_rows_last_tick, 100u);
    world_metrics_phase_mark(&m, WORLD_MP_IO, 1100);
    world_metrics_tick_end(&m, 1200, 12);
    CHECK_EQ(m.aoi_rows_last_tick, 100u); /* still the last tick once it ended */
    world_metrics_tick_begin(&m, 2000);
    CHECK_EQ(m.aoi_rows_last_tick, 0u); /* a new tick starts from no rows */
    world_metrics_tick_end(&m, 2100, 9);

    size_t len = world_metrics_format_status_json(&m, 2100, 5, json, sizeof json, false);
    CHECK(json_valid(json, len));
    CHECK_FIELD(json, len, "counters.joins", 2);
    CHECK_FIELD(json, len, "counters.leaves", 1);
    CHECK_FIELD(json, len, "counters.timeouts", 1);
    CHECK_FIELD(json, len, "counters.respawns", 1);
    CHECK_FIELD(json, len, "counters.kos", 3);
    CHECK_FIELD(json, len, "counters.rings", 1);
    CHECK_FIELD(json, len, "counters.baseline_misses", 1);
    CHECK_FIELD(json, len, "counters.pkts_in", 4);
    CHECK_FIELD(json, len, "counters.bytes_in", 570);
    CHECK_FIELD(json, len, "counters.pkts_stale", 2);
    CHECK_FIELD(json, len, "counters.pkts_rejected", 2);
    CHECK_FIELD(json, len, "counters.pkts_out", 2);
    CHECK_FIELD(json, len, "counters.bytes_out", 460);
    CHECK_FIELD(json, len, "counters.snap_raw_bytes", 2000);
    CHECK_FIELD(json, len, "counters.snap_wire_bytes", 500);
    CHECK_FIELD(json, len, "counters.snap_count", 2);
    CHECK_FIELD(json, len, "counters.aoi_entities_total", 100);
    CHECK_FIELD(json, len, "counters.input_gaps", 2);
    CHECK_FIELD(json, len, "counters.ticks", 2);
    CHECK_FIELD(json, len, "counters.over_budget", 0);
    CHECK_FIELD(json, len, "players.active", 9);
    CHECK_FIELD(json, len, "players.peak", 12);
    CHECK_FIELD(json, len, "snap_compression_permille", 250);
    CHECK_FIELD(json, len, "aoi_entities_avg_x100", 5000);
    check_phase(json, len, "io", 1, 100, 100, 100, 100, 100, 100);
    check_phase(json, len, "tick", 2, 100, 150, 100, 200, 200, 200);

    /* Counters hold at UINT64_MAX instead of wrapping. */
    m.total.bytes_in = UINT64_MAX - 5u;
    m.total.input_gaps = UINT64_MAX - 1u;
    world_metrics_ingress(&m, 10, false, false);
    world_metrics_input_gap(&m, 5);
    CHECK_EQ(m.total.bytes_in, UINT64_MAX);
    CHECK_EQ(m.total.pkts_in, 5u);
    CHECK_EQ(m.total.input_gaps, UINT64_MAX);
    len = world_metrics_format_status_json(&m, 2100, 5, json, sizeof json, false);
    CHECK(json_valid(json, len));
    CHECK_FIELD(json, len, "counters.bytes_in", UINT64_MAX);
    CHECK(strstr(json, "\"bytes_in\":18446744073709551615") != NULL);
}

/* Every key names its own counter: 1, 2, 3, ... in struct order. */
static void test_counter_keys(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    uint64_t values[COUNTER_FIELDS];
    world_metrics_init(&m, 0, 0);
    for (size_t i = 0; i < COUNTER_FIELDS; i++) values[i] = (uint64_t)i + 1u;
    memcpy(&m.total, values, sizeof values);
    size_t len = world_metrics_format_status_json(&m, 0, 0, json, sizeof json, false);
    CHECK(json_valid(json, len));
    for (size_t i = 0; i < COUNTER_FIELDS; i++) CHECK_FIELD(json, len, counter_keys[i], i + 1u);
}

/* Sixty ticks of traffic per report at 60 Hz: a rate is floor(bytes * 1e6 / interval_us). */
static void test_rates(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    char line[256];
    const uint64_t start = 10000000;
    const uint64_t frame = 16667;
    world_metrics_init(&m, start, 0);
    for (uint32_t i = 0; i < 60; i++) {
        run_tick(&m, start + (uint64_t)i * frame, 3, 3, 3, 3, 17, 3);
        run_traffic(&m);
    }
    /* 18000 bytes in 1000020 us is 17999.64; 180 packets is 179.99. */
    uint64_t report = start + 60u * frame;
    size_t len = world_metrics_format_status_json(&m, report, 1700000001, json, sizeof json, true);
    CHECK(json_valid(json, len));
    CHECK(sh_safe(json, len));
    CHECK_FIELD(json, len, "seq", 1);
    CHECK_FIELD(json, len, "ts_unix", 1700000001);
    CHECK_FIELD(json, len, "uptime_s", 1);
    CHECK_FIELD(json, len, "interval_us", 1000020);
    CHECK_FIELD(json, len, "bytes_in_per_sec", 18000ull * 1000000ull / 1000020ull);
    CHECK_FIELD(json, len, "bytes_in_per_sec", 17999);
    CHECK_FIELD(json, len, "pkts_in_per_sec", 180ull * 1000000ull / 1000020ull);
    CHECK_FIELD(json, len, "pkts_in_per_sec", 179);
    CHECK_FIELD(json, len, "bytes_out_per_sec", 6000ull * 1000000ull / 1000020ull);
    CHECK_FIELD(json, len, "bytes_out_per_sec", 5999);
    CHECK_FIELD(json, len, "pkts_out_per_sec", 120ull * 1000000ull / 1000020ull);
    CHECK_FIELD(json, len, "pkts_out_per_sec", 119);
    CHECK_FIELD(json, len, "counters.bytes_in", 18000);
    CHECK_EQ(m.report_seq, 1u);
    CHECK_EQ(m.prev.bytes_in, 18000u);
    CHECK_EQ(m.last_report_us, report);

    /* A reader that does not advance reports the running interval and changes nothing. */
    len = world_metrics_format_status_json(&m, report + 500000u, 1700000002, json, sizeof json, false);
    CHECK(json_valid(json, len));
    CHECK_FIELD(json, len, "seq", 1);
    CHECK_FIELD(json, len, "interval_us", 500000);
    CHECK_FIELD(json, len, "bytes_in_per_sec", 0);
    CHECK_EQ(m.report_seq, 1u);
    CHECK_EQ(m.prev.bytes_in, 18000u);
    CHECK_EQ(m.last_report_us, report);

    /* The next interval covers only its own traffic, which now differs:
     * 30 frames hold 24000 bytes and 120 packets in (4 packets a tick). */
    for (uint32_t i = 60; i < 90; i++) {
        run_tick(&m, start + (uint64_t)i * frame, 3, 3, 3, 3, 17, 3);
        run_traffic(&m);
        world_metrics_ingress(&m, 500, false, false);
    }
    report = start + 90u * frame;
    /* The log line reads the interval that is about to close. */
    size_t line_len = world_metrics_format_summary_line(&m, report, line, sizeof line);
    CHECK_EQ(line_len, strlen(line));
    CHECK(strcmp(line, "MMO_TELEMETRY ticks=90 players=3 tick_p50_us=17 tick_p95_us=17 tick_p99_us=17 "
                       "tick_max_us=17 bytes_out_per_sec=5999") == 0);
    len = world_metrics_format_status_json(&m, report, 1700000003, json, sizeof json, true);
    CHECK(json_valid(json, len));
    CHECK_FIELD(json, len, "seq", 2);
    CHECK_FIELD(json, len, "interval_us", 500010); /* 30 frames */
    CHECK_FIELD(json, len, "bytes_in_per_sec", 24000ull * 1000000ull / 500010ull);
    CHECK_FIELD(json, len, "bytes_in_per_sec", 47999);
    CHECK_FIELD(json, len, "pkts_in_per_sec", 120ull * 1000000ull / 500010ull);
    CHECK_FIELD(json, len, "pkts_in_per_sec", 239);
    CHECK_FIELD(json, len, "bytes_out_per_sec", 3000ull * 1000000ull / 500010ull);
    CHECK_FIELD(json, len, "bytes_out_per_sec", 5999);
    CHECK_FIELD(json, len, "pkts_out_per_sec", 60ull * 1000000ull / 500010ull);
    CHECK_FIELD(json, len, "pkts_out_per_sec", 119);
    CHECK_FIELD(json, len, "counters.bytes_in", 42000); /* 18000 before, 24000 since */
    CHECK_FIELD(json, len, "counters.ticks", 90);
    CHECK_EQ(m.report_seq, 2u);
    CHECK_EQ(m.prev.bytes_in, 42000u);

    /* Two advances at one instant give an empty interval: rates are 0, not a fault. */
    len = world_metrics_format_status_json(&m, report, 1700000004, json, sizeof json, true);
    CHECK(json_valid(json, len));
    CHECK_FIELD(json, len, "seq", 3);
    CHECK_FIELD(json, len, "interval_us", 0);
    CHECK_FIELD(json, len, "bytes_out_per_sec", 0);
}

/* Too small a buffer returns 0 and leaves the buffer and the interval alone. */
static void test_small_buffers(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP], twin[WORLD_METRICS_JSON_CAP], line[256];
    world_metrics_init(&m, 0, 0);
    run_tick(&m, 1000, 4, 3, 2, 1, 40, 8);
    size_t len = world_metrics_format_status_json(&m, 2000, 7, json, sizeof json, false);
    size_t line_len = world_metrics_format_summary_line(&m, 2000, line, sizeof line);
    CHECK(len > 0);
    CHECK(line_len > 0);

    memset(twin, 0x7f, sizeof twin);
    CHECK_EQ(world_metrics_format_status_json(&m, 2000, 7, twin, len, true), 0u); /* no room for the NUL */
    CHECK_EQ(world_metrics_format_status_json(&m, 2000, 7, twin, len / 2u, false), 0u);
    CHECK_EQ(world_metrics_format_status_json(&m, 2000, 7, twin, 0u, false), 0u);
    CHECK_EQ(world_metrics_format_status_json(&m, 2000, 7, NULL, sizeof twin, false), 0u);
    CHECK_EQ(world_metrics_format_status_json(NULL, 2000, 7, twin, sizeof twin, false), 0u);
    check_untouched(twin, sizeof twin, 0x7f);
    /* A refused report did not close its interval. */
    CHECK_EQ(m.report_seq, 0u);
    CHECK_EQ(m.last_report_us, 0u);
    CHECK_EQ(m.prev.ticks, 0u);

    CHECK_EQ(world_metrics_format_summary_line(&m, 2000, twin, line_len), 0u);
    CHECK_EQ(world_metrics_format_summary_line(&m, 2000, NULL, sizeof twin), 0u);
    CHECK_EQ(world_metrics_format_summary_line(NULL, 2000, twin, sizeof twin), 0u);
    check_untouched(twin, sizeof twin, 0x7f);

    /* One byte more than the text, for the NUL, is enough. */
    CHECK_EQ(world_metrics_format_status_json(&m, 2000, 7, twin, len + 1u, false), len);
    CHECK(memcmp(twin, json, len + 1u) == 0);
    memset(twin, 0x7f, sizeof twin);
    CHECK_EQ(world_metrics_format_summary_line(&m, 2000, twin, line_len + 1u), line_len);
    CHECK(memcmp(twin, line, line_len + 1u) == 0);
}

/* Every counter at UINT64_MAX and every sample clamped to UINT32_MAX
 * still gives one document that fits WORLD_METRICS_JSON_CAP. */
static void test_extreme_values(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    const uint64_t spacing = 1000000000000ull; /* ticks 1000 s apart, far past UINT32_MAX us */
    const uint32_t n = WORLD_METRICS_WINDOW;
    world_metrics_init(&m, 0, UINT32_MAX);
    memset(&m.total, 0xff, sizeof m.total);
    m.players_active = UINT32_MAX;
    m.players_peak = UINT32_MAX;
    m.report_seq = UINT64_MAX;
    for (uint32_t i = 0; i < n; i++) {
        world_metrics_tick_begin(&m, (uint64_t)i * spacing);
        world_metrics_phase_mark(&m, WORLD_MP_SIM, (uint64_t)i * spacing + spacing / 2u);
        world_metrics_tick_end(&m, (uint64_t)i * spacing + spacing, UINT32_MAX);
    }
    CHECK_EQ(m.total.ticks, UINT64_MAX); /* 2^64 - 1 + 256 saturates */
    const uint64_t now = (uint64_t)n * spacing;
    size_t len = world_metrics_format_status_json(&m, now, UINT64_MAX, json, sizeof json, true);
    CHECK(len > 0);
    CHECK(len < WORLD_METRICS_JSON_CAP);
    CHECK(json_valid(json, len));
    CHECK(sh_safe(json, len));
    CHECK_FIELD(json, len, "seq", UINT64_MAX);
    CHECK_FIELD(json, len, "ts_unix", UINT64_MAX);
    CHECK_FIELD(json, len, "uptime_s", now / 1000000u);
    CHECK_FIELD(json, len, "window.budget_us", UINT32_MAX);
    CHECK_FIELD(json, len, "window.over_budget", 0); /* a clamped tick equals, not exceeds, the budget */
    check_phase(json, len, "tick", n, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
                UINT32_MAX);
    check_phase(json, len, "sim", n, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX, UINT32_MAX,
                UINT32_MAX);
    CHECK_FIELD(json, len, "players.active", UINT32_MAX);
    CHECK_FIELD(json, len, "players.peak", UINT32_MAX);
    for (size_t i = 0; i < COUNTER_FIELDS; i++) CHECK_FIELD(json, len, counter_keys[i], UINT64_MAX);

    /* floor((2^64 - 1) * 1e6 / 2^40) over an interval of 2^40 us. */
    memset(&m.prev, 0, sizeof m.prev);
    m.last_report_us = 0;
    len = world_metrics_format_status_json(&m, 1ull << 40, 1, json, sizeof json, false);
    CHECK(json_valid(json, len));
    CHECK_FIELD(json, len, "interval_us", 1ull << 40);
    CHECK_FIELD(json, len, "bytes_in_per_sec", 1000000ull * (1ull << 24) - 1ull);
    /* The exact result does not fit: it reports UINT64_MAX, never a wrapped number. */
    len = world_metrics_format_status_json(&m, 17, 1, json, sizeof json, false);
    CHECK_FIELD(json, len, "interval_us", 17);
    CHECK_FIELD(json, len, "bytes_in_per_sec", UINT64_MAX);
    CHECK_FIELD(json, len, "pkts_out_per_sec", UINT64_MAX);
    CHECK_FIELD(json, len, "snap_compression_permille", 1000);
    CHECK_FIELD(json, len, "aoi_entities_avg_x100", 100);
    /* An interval past UINT64_MAX / 1e6 cannot wrap either: the exact
     * floor((2^64 - 1) * 1e6 / (2^63 + 5)) is 1999999. */
    uint64_t rate = 0;
    len = world_metrics_format_status_json(&m, (1ull << 63) + 5u, 1, json, sizeof json, false);
    CHECK(json_int_at(json, len, "bytes_in_per_sec", &rate));
    CHECK(rate >= 1999998u);
    CHECK(rate <= 2000000u);
}

#if !defined(_WIN32)
static int count_entries(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return -1;
    int n = 0;
    while (readdir(d) != NULL) n++;
    closedir(d);
    return n;
}

/* -1 where /proc is absent: the comparisons then hold trivially. */
static int count_open_fds(void)
{
    return count_entries("/proc/self/fd");
}

static bool read_file(const char *path, char *buf, size_t cap, size_t *len)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    size_t n = fread(buf, 1, cap, file);
    bool ok = n < cap; /* the whole file, so nothing was cut off */
    if (ferror(file)) ok = false;
    if (fclose(file) != 0) ok = false;
    *len = ok ? n : 0u;
    return ok;
}

static bool read_equals(const char *path, const char *data, size_t len)
{
    static char buf[8192];
    size_t n = 0;
    if (!read_file(path, buf, sizeof buf, &n)) return false;
    return n == len && len <= sizeof buf && memcmp(buf, data, len) == 0;
}

static bool make_scratch(char *dir, size_t cap)
{
    const char *base = getenv("TMPDIR");
    if (!base) base = "/tmp";
    int n = snprintf(dir, cap, "%s/world-metrics-test.XXXXXX", base);
    if (n <= 0 || (size_t)n >= cap) return false;
    return mkdtemp(dir) != NULL;
}
#endif

static void test_atomic_write(void)
{
#if defined(_WIN32)
    fputs("test_world_metrics: the status file checks need POSIX; skipped\n", stderr);
#else
    static struct world_metrics m;
    static char huge[WORLD_METRICS_PATH_MAX + 16u];
    char dir[512], path[600], tmp[700], missing[700], payload[WORLD_METRICS_JSON_CAP + 1u];
    const char first[] = "{\"schema\":\"zcl.mmo_status.v1\",\"seq\":1}\n";
    const char second[] = "{\"schema\":\"zcl.mmo_status.v1\",\"seq\":222222}\n";
    if (!make_scratch(dir, sizeof dir)) {
        CHECK(!"mkdtemp failed");
        return;
    }
    int n = snprintf(path, sizeof path, "%s/status.json", dir);
    CHECK(n > 0);
    CHECK((size_t)n < sizeof path);
    /* The module's temporary name, so a failure can be staged against it. */
    n = snprintf(tmp, sizeof tmp, "%s.%lu.tmp", path, (unsigned long)getpid());
    CHECK(n > 0);
    CHECK((size_t)n < sizeof tmp);
    const int bare_dir = count_entries(dir);
    const int fds = count_open_fds();

    /* A target that cannot be replaced leaves no temporary behind. */
    CHECK(mkdir(path, 0700) == 0);
    CHECK(!world_metrics_write_atomic(path, first, strlen(first)));
    CHECK(count_entries(dir) == bare_dir + 1);
    CHECK(rmdir(path) == 0);
    /* A temporary that cannot be opened is refused the same way. */
    CHECK(mkdir(tmp, 0700) == 0);
    CHECK(!world_metrics_write_atomic(path, first, strlen(first)));
    CHECK(rmdir(tmp) == 0);
    CHECK(count_entries(dir) == bare_dir);
    CHECK(count_open_fds() == fds);

    /* Round trip: exactly the bytes given, and nothing else in the directory. */
    CHECK(world_metrics_write_atomic(path, first, strlen(first)));
    CHECK(read_equals(path, first, sizeof first - 1u));
    CHECK(count_entries(dir) == bare_dir + 1);
    /* A longer file, then a shorter one over it: no tail of the old file survives. */
    CHECK(world_metrics_write_atomic(path, second, strlen(second)));
    CHECK(read_equals(path, second, sizeof second - 1u));
    CHECK(world_metrics_write_atomic(path, first, strlen(first)));
    CHECK(read_equals(path, first, sizeof first - 1u));
    CHECK(count_entries(dir) == bare_dir + 1);
    CHECK(count_open_fds() == fds);

    /* Refusals. */
    n = snprintf(missing, sizeof missing, "%s/absent/status.json", dir);
    CHECK(n > 0);
    CHECK(!world_metrics_write_atomic(missing, first, strlen(first)));
    CHECK(!world_metrics_write_atomic(NULL, first, 1));
    CHECK(!world_metrics_write_atomic("", first, 1));
    CHECK(!world_metrics_write_atomic(path, NULL, 1));
    memset(huge, 'a', sizeof huge - 1u);
    CHECK(!world_metrics_write_atomic(huge, first, strlen(first)));
    CHECK(count_entries(dir) == bare_dir + 1);
    CHECK(count_open_fds() == fds);
    /* Zero bytes is an empty file, with or without data. */
    CHECK(world_metrics_write_atomic(path, NULL, 0));
    CHECK(read_equals(path, "", 0));

    /* A real report, written with its newline, reads back byte for byte. */
    world_metrics_init(&m, 0, 0);
    run_tick(&m, 1000, 4, 3, 2, 1, 900, 8);
    size_t len = world_metrics_format_status_json(&m, 2000, 1700000000, payload, sizeof payload - 1u, false);
    CHECK(len > 0);
    payload[len++] = '\n';
    CHECK(world_metrics_write_atomic(path, payload, len));
    CHECK(read_equals(path, payload, len));

    /* rmdir only works on an empty directory: nothing was left behind. */
    CHECK(unlink(path) == 0);
    CHECK(rmdir(dir) == 0);
    CHECK(count_open_fds() == fds);
#endif
}

/* One realistic document on stdout, for an external reader. */
static int print_sample(void)
{
    static struct world_metrics m;
    char json[WORLD_METRICS_JSON_CAP];
    const uint64_t start = 1000000;
    world_metrics_init(&m, start, 0);
    for (uint32_t i = 0; i < 300; i++) {
        run_tick(&m, start + (uint64_t)i * 16667u, 200 + i % 700, 100 + i % 300, 60 + i % 90, 40 + i % 50,
                 1600 + i % 9000, 8 + i % 30);
        run_traffic(&m);
        if (i % 7 == 0) world_metrics_ingress(&m, 64, true, false);
        if (i % 40 == 0) world_metrics_event(&m, WORLD_ME_JOIN);
        if (i % 3 == 0) world_metrics_snapshot(&m, 9000 + i % 1000, 2200 + i % 300, 150 + i % 40);
    }
    size_t len = world_metrics_format_status_json(&m, start + 300u * 16667u, 1760000000, json, sizeof json,
                                                  true);
    if (len == 0u) return 1;
    puts(json);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--sample") == 0) return print_sample();
    test_json_reader();
    test_init();
    test_empty_document();
    test_clock_backwards();
    test_window_percentiles();
    test_ring_wrap();
    test_counters();
    test_counter_keys();
    test_rates();
    test_small_buffers();
    test_extreme_values();
    test_atomic_write();
    if (g_failures > 0) {
        fprintf(stderr, "test_world_metrics: %d failures\n", g_failures);
        return 1;
    }
    puts("test_world_metrics: PASS");
    return 0;
}
