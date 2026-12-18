/* Copyright 2026 Rhett Creighton
 *
 * test_mcp_telemetry — the MCP server's per-call request log
 * (tools/mcp/mcp_telemetry.c) at both ends: the writer a record goes through
 * and the two `ops telemetry mcp` leaves that read it back, then the real
 * `z23 mcp serve` over pipes writing the same lines.
 *
 * The writer and reader cases drive the module directly under an injected
 * clock, so every timestamp, day file and percentile is exact. The leaf
 * cases go through the command registry against a hand-written fixture day,
 * which also proves the reply fits its budget and carries no self-referential
 * next[] entry. A FIFO or symlink planted as the day file or as
 * writer_failures is read as nothing, counted as a writer failure, and never
 * waited for or written through. The server half needs build/bin/z23-dev;
 * the host-need row builds it for `make t-fast-exact ONLY=mcp_telemetry`.
 *
 * make t-fast-exact ONLY=mcp_telemetry */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE /* realpath */
#endif

#include "test/test_core.h"

#include "command/native_command.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "mcp/mcp_policy.h"
#include "mcp/mcp_telemetry.h"
#include "platform/clock.h"
#include "platform/time_compat.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MT_BIN "build/bin/z23-dev"
/* 2026-12-01T10:11:12Z. */
#define MT_NOW_MS INT64_C(1796119872000)
#define MT_DAY "2026-12-01"
#define MT_TALLY_DAY "2026-11-30"

/* ── the injected clock ─────────────────────────────────────────────────
 * Wall is fixed; the monotonic reading advances by exactly 1 ms per call,
 * so a record taken right after a reading reports elapsed_us 1000. */

static int64_t mt_mono_ns;
static int64_t mt_mono(void *self)
{
    (void)self;
    mt_mono_ns += 1000000;
    return mt_mono_ns;
}

static int64_t mt_wall(void *self)
{
    (void)self;
    return MT_NOW_MS;
}

static const clock_iface_t mt_clock = {.now_monotonic_ns = mt_mono,
                                       .now_wall_ms = mt_wall};

/* ── fixtures ─────────────────────────────────────────────────────────── */

static bool mt_file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static bool mt_write(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    bool ok = fputs(text, f) != EOF;
    return fclose(f) == 0 && ok;
}

static bool mt_read(const char *path, char *out, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return false;
    size_t n = fread(out, 1, cap - 1, f);
    bool ok = !ferror(f);
    fclose(f);
    out[n] = '\0';
    return ok;
}

/* <datadir>/mcp/telemetry, created; out holds the path. */
static bool mt_make_dir(const char *datadir, char *out, size_t cap)
{
    char mcp[PATH_MAX];
    if (!mcp_telemetry_dir(datadir, out, cap) ||
        snprintf(mcp, sizeof mcp, "%s/mcp", datadir) >= (int)sizeof mcp)
        return false;
    return (mkdir(mcp, 0700) == 0 || errno == EEXIST) &&
           (mkdir(out, 0700) == 0 || errno == EEXIST);
}

/* <datadir>/mcp/telemetry/<day>.jsonl into out. */
static void mt_day_path(const char *datadir, const char *day, char *out,
                        size_t cap)
{
    char dir[PATH_MAX];
    if (!mcp_telemetry_dir(datadir, dir, sizeof dir) ||
        snprintf(out, cap, "%s/%s.jsonl", dir, day) >= (int)cap)
        out[0] = '\0';
}

static bool mt_put_line(const char *datadir, const char *day, const char *line)
{
    char dir[PATH_MAX], path[PATH_MAX];
    FILE *f;
    if (!mt_make_dir(datadir, dir, sizeof dir))
        return false;
    snprintf(path, sizeof path, "%s/%s.jsonl", dir, day);
    f = fopen(path, "a");
    if (!f)
        return false;
    bool ok = fprintf(f, "%s\n", line) > 0;
    return fclose(f) == 0 && ok;
}

static bool mt_ends_with(const char *s, const char *suffix)
{
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

/* Everything one day's scan hands back, oldest first. */
struct mt_seen {
    struct mcp_telemetry_record rec[64];
    char raw[64][1024];
    size_t n;
    long lines, unreadable;
};

static bool mt_collect(const struct mcp_telemetry_record *r, const char *line,
                       size_t len, void *ctx)
{
    struct mt_seen *s = ctx;
    if (s->n < 64) {
        size_t c = len < sizeof s->raw[0] - 1 ? len : sizeof s->raw[0] - 1;
        s->rec[s->n] = *r;
        memcpy(s->raw[s->n], line, c);
        s->raw[s->n][c] = '\0';
        s->n++;
    }
    return true;
}

static bool mt_scan(const char *datadir, const char *day, struct mt_seen *s)
{
    char dir[PATH_MAX];
    memset(s, 0, sizeof *s);
    return mcp_telemetry_dir(datadir, dir, sizeof dir) &&
           mcp_telemetry_scan_day(dir, day, mt_collect, s, &s->lines,
                                  &s->unreadable);
}

/* ── frames and replies, shaped as the server builds them ─────────────── */

static const char mt_init_frame[] =
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
    "\"protocolVersion\":\"2025-06-18\",\"capabilities\":{},\"clientInfo\":"
    "{\"name\":\"mt\",\"version\":\"1\"}}}";
static const char mt_init_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-06-18\","
    "\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"z23-local\","
    "\"version\":\"0.1.0\"}}}";
static const char mt_list_frame[] =
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}";
static const char mt_list_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[]}}";
static const char mt_call_frame[] =
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{"
    "\"name\":\"z23_run\",\"arguments\":{\"path\":\"discover.schema\"}}}";
static const char mt_call_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\","
    "\"text\":\"{\\\"ok\\\":true}\"}],\"isError\":false}}";
/* What mcp_refusal_text + mcp_reply_tool_text build for a policy refusal. */
static const char mt_refused_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"content\":[{\"type\":\"text\","
    "\"text\":\"{\\\"ok\\\":false,\\\"error\\\":{\\\"code\\\":"
    "\\\"READ_REFUSED_WALLET_DATA\\\",\\\"message\\\":\\\"withheld\\\"}}\"}],"
    "\"isError\":true}}";
/* What mcp_cap_text builds for a cut JSON-object text. */
static const char mt_truncated_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"content\":[{\"type\":\"text\","
    "\"text\":\"{\\\"truncated\\\":true,\\\"original_bytes\\\":20480,"
    "\\\"partial\\\":\\\"{\\\\\\\"ok\\\\\\\":true}\\\"}\"}],\"isError\":false}}";
static const char mt_tool_error_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"content\":[{\"type\":\"text\","
    "\"text\":\"EXECUTE_FAILED: boom\"}],\"isError\":true}}";
/* What mcp_reply_refused builds for an initialize the server refuses. */
static const char mt_init_refused_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32001,\"message\":\"no\","
    "\"data\":{\"code\":\"IDENTITY_TOO_LARGE\"}}}";
static const char mt_too_large_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,"
    "\"message\":\"frame too large\"}}";
static const char mt_nul_reply[] =
    "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,"
    "\"message\":\"parse error: frame holds a raw NUL byte\"}}";

/* ── 1. writer: records ───────────────────────────────────────────────── */

static int case_days(void)
{
    int failures = 0;
    char day[11];
    TEST("civil days round-trip and refuse impossible dates") {
        ASSERT(mcp_telemetry_day_valid("1970-01-01"));
        ASSERT(mcp_telemetry_day_valid("2024-02-29"));
        ASSERT(mcp_telemetry_day_valid("9999-12-31"));
        ASSERT(!mcp_telemetry_day_valid("2023-02-29"));
        ASSERT(!mcp_telemetry_day_valid("1969-12-31"));
        ASSERT(!mcp_telemetry_day_valid("2026-13-01"));
        ASSERT(!mcp_telemetry_day_valid("2026-1-01"));
        ASSERT(!mcp_telemetry_day_valid("2026-01-01x"));
        ASSERT(!mcp_telemetry_day_valid(""));
        ASSERT(!mcp_telemetry_day_valid(NULL));
        ASSERT_EQ(mcp_telemetry_day_number("1970-01-01"), 0);
        ASSERT_EQ(mcp_telemetry_day_number("1970-01-02"), 1);
        ASSERT_EQ(mcp_telemetry_day_number("1972-02-29"), 789);
        ASSERT_EQ(mcp_telemetry_day_number("2026-12-01") -
                      mcp_telemetry_day_number("2026-11-16"), 15);
        ASSERT_EQ(mcp_telemetry_day_number("2026-02-30"), -1);
        ASSERT(mcp_telemetry_day_from_number(0, day));
        ASSERT_STR_EQ(day, "1970-01-01");
        ASSERT(mcp_telemetry_day_from_number(789, day));
        ASSERT_STR_EQ(day, "1972-02-29");
        ASSERT(mcp_telemetry_day_from_number(mcp_telemetry_day_number(MT_DAY),
                                             day));
        ASSERT_STR_EQ(day, MT_DAY);
        ASSERT(mcp_telemetry_day_from_number(36524, day));
        ASSERT_STR_EQ(day, "2069-12-31");
        ASSERT(mcp_telemetry_day_from_number(36525, day));
        ASSERT_STR_EQ(day, "2070-01-01");
        ASSERT(!mcp_telemetry_day_from_number(-1, day));
        mcp_telemetry_day_of(0, day);
        ASSERT_STR_EQ(day, "1970-01-01");
        mcp_telemetry_day_of(MT_NOW_MS / 1000, day);
        ASSERT_STR_EQ(day, MT_DAY);
        PASS();
    } _test_next:;
    return failures;
}

/* Records 1 and 2 are checked as whole lines (field order, and the fields a
 * non-tools/call record must NOT carry). */
static int case_records(const char *datadir)
{
    int failures = 0;
    char path[PATH_MAX], text[8192], want[1024];
    const clock_iface_t *previous = clock_default();
    struct json_value v;
    clock_set_default(&mt_clock);
    mt_mono_ns = INT64_C(5000000000);
    setenv("ZCL_AGENT_SESSION", "ses_1", 1);
    unsetenv(MCP_TELEMETRY_ENV);
    mcp_telemetry_attach(datadir);
    TEST("each handled request appends one JSON object with its fields in order") {
        int64_t started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame), mt_init_reply,
                             strlen(mt_init_reply), started);
        started = platform_time_monotonic_us();
        mcp_telemetry_note(NULL, 16384);
        mcp_telemetry_record(mt_call_frame, strlen(mt_call_frame), mt_call_reply,
                             strlen(mt_call_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        mt_day_path(datadir, MT_DAY, path, sizeof path);
        ASSERT(path[0]);
        ASSERT(mt_file_exists(path));
        ASSERT(mt_read(path, text, sizeof text));
        char *newline = strchr(text, '\n');
        char *second = newline ? strchr(newline + 1, '\n') : NULL;
        ASSERT(second && !strchr(second + 1, '\n'));
        *newline = '\0';
        *second = '\0';
        snprintf(want, sizeof want,
                 "{\"ts\":\"2026-12-01T10:11:12Z\",\"session\":\"ses_1\","
                 "\"method\":\"initialize\",\"ok\":true,\"is_error\":false,"
                 "\"elapsed_us\":1000,\"reply_bytes\":%zu,\"budget_bytes\":0,"
                 "\"truncated\":false}",
                 strlen(mt_init_reply));
        ASSERT_STR_EQ(text, want);
        snprintf(want, sizeof want,
                 "{\"ts\":\"2026-12-01T10:11:12Z\",\"session\":\"ses_1\","
                 "\"method\":\"tools/call\",\"tool\":\"z23_run\",\"ok\":true,"
                 "\"is_error\":false,\"elapsed_us\":1000,\"reply_bytes\":%zu,"
                 "\"budget_bytes\":16384,\"truncated\":false}",
                 strlen(mt_call_reply));
        ASSERT_STR_EQ(newline + 1, want);
        static const char *const frames[] = {
            "{\"method\":\"tools/call\",\"params\":{\"name\":\"z23_code\","
            "\"arguments\":{\"sub\":\"packet\",\"input\":{\"goal\":\"private-goal\"}}}}",
            "{\"method\":\"tools/call\",\"params\":{\"name\":\"z23_code\","
            "\"arguments\":{\"sub\":\"private-label\"}}}",
            "{\"method\":\"tools/call\",\"params\":{\"name\":\"z23_run\","
            "\"arguments\":{\"sub\":\"guide\"}}}"
        };
        for (size_t i = 0; i < sizeof frames / sizeof frames[0]; i++)
            mcp_telemetry_record(frames[i], strlen(frames[i]), mt_call_reply,
                                 strlen(mt_call_reply), platform_time_monotonic_us());
        char recorded[8192];
        ASSERT(mt_read(path, recorded, sizeof recorded));
        ASSERT(!strstr(recorded, "private-"));
        const char *tag = strstr(recorded, "\"code_sub\":\"packet\"");
        ASSERT(tag && !strstr(tag + 1, "\"code_sub\""));
        /* Both lines are valid JSON objects, as the reader sees them. */
        json_init(&v);
        ASSERT(json_read(&v, text, strlen(text)) && v.type == JSON_OBJ);
        json_free(&v);
        json_init(&v);
        ASSERT(json_read(&v, newline + 1, strlen(newline + 1)) && v.type == JSON_OBJ);
        json_free(&v);
        PASS();
    } _test_next:;
    clock_set_default(previous);
    return failures;
}

static int case_refused_and_cut(const char *datadir)
{
    int failures = 0;
    struct mt_seen s;
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    setenv("ZCL_AGENT_SESSION", "ses_1", 1);
    unsetenv(MCP_TELEMETRY_ENV);
    mcp_telemetry_attach(datadir);
    TEST("a refused call and a truncated call are recorded as such") {
        struct json_value v;
        int64_t started;
        /* The literals above are the shapes the server builds. */
        json_init(&v);
        ASSERT(json_read(&v, mt_truncated_reply, strlen(mt_truncated_reply)));
        json_free(&v);
        json_init(&v);
        ASSERT(json_read(&v, mt_refused_reply, strlen(mt_refused_reply)));
        json_free(&v);

        started = platform_time_monotonic_us();
        /* The authority tap: refused by wallet-data policy, budget 16384. */
        mcp_telemetry_note("READ_REFUSED_WALLET_DATA", 16384);
        mcp_telemetry_record(mt_call_frame, strlen(mt_call_frame),
                             mt_refused_reply, strlen(mt_refused_reply), started);
        started = platform_time_monotonic_us();
        /* Admitted, held to a 256-byte budget, and the reply was cut. */
        mcp_telemetry_note(NULL, 256);
        mcp_telemetry_record(mt_call_frame, strlen(mt_call_frame),
                             mt_truncated_reply, strlen(mt_truncated_reply),
                             started);
        started = platform_time_monotonic_us();
        /* Admitted and the tool itself failed: an error, not a refusal. */
        mcp_telemetry_note(NULL, 16384);
        mcp_telemetry_record(mt_call_frame, strlen(mt_call_frame),
                             mt_tool_error_reply, strlen(mt_tool_error_reply),
                             started);
        started = platform_time_monotonic_us();
        /* An initialize the server refused carries error.data.code. */
        mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame),
                             mt_init_refused_reply,
                             strlen(mt_init_refused_reply), started);
        started = platform_time_monotonic_us();
        /* A frame over the size limit arrives as no frame, answered -32600. */
        mcp_telemetry_record(NULL, 0, mt_too_large_reply,
                             strlen(mt_too_large_reply), started);
        started = platform_time_monotonic_us();
        /* A raw NUL frame is a parse error (-32700), not a refusal. */
        mcp_telemetry_record(NULL, 0, mt_nul_reply, strlen(mt_nul_reply),
                             started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        ASSERT(mt_scan(datadir, MT_DAY, &s));
        ASSERT_EQ((long)s.n, 6);
        ASSERT_EQ(s.lines, 6);
        ASSERT_EQ(s.unreadable, 0);
        /* 1: a policy refusal — tool before ok, refusal last, is_error. */
        ASSERT(!s.rec[0].ok);
        ASSERT(s.rec[0].is_error);
        ASSERT(s.rec[0].has_refusal);
        ASSERT_STR_EQ(s.rec[0].refusal, "READ_REFUSED_WALLET_DATA");
        ASSERT_STR_EQ(s.rec[0].tool, "z23_run");
        ASSERT(!s.rec[0].truncated);
        ASSERT_EQ(s.rec[0].budget_bytes, 16384);
        ASSERT_EQ(s.rec[0].elapsed_us, 1000);
        ASSERT_EQ(s.rec[0].reply_bytes, (int64_t)strlen(mt_refused_reply));
        ASSERT(strstr(s.raw[0], "\"tool\":\"z23_run\",\"ok\":false,\"is_error\":true") != NULL);
        ASSERT(mt_ends_with(s.raw[0], "\"truncated\":false,\"refusal\":\"READ_REFUSED_WALLET_DATA\"}"));
        /* 2: admitted and cut. */
        ASSERT(s.rec[1].ok);
        ASSERT(!s.rec[1].is_error);
        ASSERT(s.rec[1].truncated);
        ASSERT(!s.rec[1].has_refusal);
        ASSERT_EQ(s.rec[1].budget_bytes, 256);
        ASSERT(mt_ends_with(s.raw[1], "\"budget_bytes\":256,\"truncated\":true}"));
        /* 3: the tool failed on its own. */
        ASSERT(!s.rec[2].ok);
        ASSERT(s.rec[2].is_error);
        ASSERT(!s.rec[2].truncated);
        ASSERT(!s.rec[2].has_refusal);
        /* 4: initialize refused — the typed code, no tool, no budget. */
        ASSERT(!s.rec[3].ok);
        ASSERT(s.rec[3].has_refusal);
        ASSERT_STR_EQ(s.rec[3].refusal, "IDENTITY_TOO_LARGE");
        ASSERT(!s.rec[3].has_tool);
        ASSERT_EQ(s.rec[3].budget_bytes, 0);
        /* 5: the frame-size budget refusal. */
        ASSERT(!s.rec[4].ok);
        ASSERT_STR_EQ(s.rec[4].method, "(unparsed)");
        ASSERT_STR_EQ(s.rec[4].refusal, "FRAME_TOO_LARGE");
        ASSERT(!s.rec[4].has_tool);
        /* 6: a parse error is not a refusal. */
        ASSERT(!s.rec[5].ok);
        ASSERT_STR_EQ(s.rec[5].method, "(unparsed)");
        ASSERT(!s.rec[5].has_refusal);
        ASSERT_EQ(s.rec[5].line, 6);
        PASS();
    } _test_next:;
    clock_set_default(previous);
    return failures;
}

/* ── 2. writer: rotation, the switch, a failing write ─────────────────── */

static int case_rotation(const char *datadir)
{
    int failures = 0;
    char dir[PATH_MAX], path[PATH_MAX], text[4096];
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    unsetenv(MCP_TELEMETRY_ENV);
    unsetenv("ZCL_AGENT_SESSION");
    TEST("rotation removes day files older than 14 days and nothing else") {
        struct stat st;
        ASSERT(mt_make_dir(datadir, dir, sizeof dir));
        mt_day_path(datadir, "2026-11-16", path, sizeof path);
        ASSERT(mt_write(path, "old-15\n"));
        mt_day_path(datadir, "2026-11-17", path, sizeof path);
        ASSERT(mt_write(path, "old-14\n"));
        mt_day_path(datadir, "2025-01-01", path, sizeof path);
        ASSERT(mt_write(path, "older\n"));
        mt_day_path(datadir, "2026-12-02", path, sizeof path);
        ASSERT(mt_write(path, "future\n"));
        mt_day_path(datadir, MT_DAY, path, sizeof path);
        ASSERT(mt_write(path, "today\n"));
        snprintf(path, sizeof path, "%s/notes.txt", dir);
        ASSERT(mt_write(path, "not a day file\n"));
        snprintf(path, sizeof path, "%s/2026-13-40.jsonl", dir);
        ASSERT(mt_write(path, "not a day either\n"));
        mcp_telemetry_attach(datadir);
        int64_t started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_list_frame, strlen(mt_list_frame), mt_list_reply,
                             strlen(mt_list_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        mt_day_path(datadir, "2026-11-16", path, sizeof path);
        ASSERT(!mt_file_exists(path));
        mt_day_path(datadir, "2025-01-01", path, sizeof path);
        ASSERT(!mt_file_exists(path));
        mt_day_path(datadir, "2026-11-17", path, sizeof path);
        ASSERT(stat(path, &st) == 0);
        mt_day_path(datadir, "2026-12-02", path, sizeof path);
        ASSERT(stat(path, &st) == 0);
        snprintf(path, sizeof path, "%s/notes.txt", dir);
        ASSERT(stat(path, &st) == 0);
        snprintf(path, sizeof path, "%s/2026-13-40.jsonl", dir);
        ASSERT(stat(path, &st) == 0);
        mt_day_path(datadir, MT_DAY, path, sizeof path);
        ASSERT(stat(path, &st) == 0);
        ASSERT(mt_read(path, text, sizeof text));
        /* The record went to today's file, after the line already there. */
        ASSERT(strstr(text, "today\n") == text);
        struct mt_seen s;
        ASSERT(mt_scan(datadir, MT_DAY, &s));
        ASSERT_EQ(s.lines, 2);
        ASSERT_EQ(s.unreadable, 1);
        ASSERT_EQ((long)s.n, 1);
        ASSERT_EQ(s.rec[0].line, 2);
        ASSERT_STR_EQ(s.rec[0].method, "tools/list");
        ASSERT(s.rec[0].ok);
        PASS();
    } _test_next:;
    clock_set_default(previous);
    return failures;
}

static int case_disabled(const char *datadir)
{
    int failures = 0;
    char dir[PATH_MAX];
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    TEST("ZCL_MCP_TELEMETRY=0 writes nothing") {
        setenv(MCP_TELEMETRY_ENV, "0", 1);
        mcp_telemetry_attach(datadir);
        int64_t started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame), mt_init_reply,
                             strlen(mt_init_reply), started);
        mcp_telemetry_record(mt_call_frame, strlen(mt_call_frame), mt_call_reply,
                             strlen(mt_call_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        ASSERT(mcp_telemetry_dir(datadir, dir, sizeof dir));
        /* Not even the directory. */
        ASSERT(!mt_file_exists(dir));
        /* Any other value leaves writing on. */
        setenv(MCP_TELEMETRY_ENV, "1", 1);
        mcp_telemetry_attach(datadir);
        started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame), mt_init_reply,
                             strlen(mt_init_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        struct mt_seen s;
        ASSERT(mt_scan(datadir, MT_DAY, &s));
        ASSERT_EQ((long)s.n, 1);
        PASS();
    } _test_next:;
    unsetenv(MCP_TELEMETRY_ENV);
    clock_set_default(previous);
    return failures;
}

/* A server may be started on a datadir that does not exist yet: app.receive
 * waits for the operator's consent before materializing its private datadir
 * under an otherwise empty HOME, and test_app_receive_ui holds that HOME
 * empty until then. The writer must never be what brings it into being. */
static int case_no_datadir(const char *root)
{
    int failures = 0;
    char datadir[PATH_MAX];
    struct stat st;
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    unsetenv(MCP_TELEMETRY_ENV);
    TEST("an absent datadir is left absent, and that is no failure") {
        snprintf(datadir, sizeof datadir, "%s/absent", root);
        mcp_telemetry_attach(datadir);
        int64_t started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame), mt_init_reply,
                             strlen(mt_init_reply), started);
        mcp_telemetry_record(mt_call_frame, strlen(mt_call_frame), mt_call_reply,
                             strlen(mt_call_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        /* Not the datadir, so nothing under it either. */
        ASSERT(stat(datadir, &st) != 0 && errno == ENOENT);
        /* A datadir that is a regular file is no datadir either. */
        snprintf(datadir, sizeof datadir, "%s/not-a-dir", root);
        ASSERT(mt_write(datadir, "keep\n"));
        mcp_telemetry_attach(datadir);
        mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame), mt_init_reply,
                             strlen(mt_init_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        ASSERT(stat(datadir, &st) == 0 && S_ISREG(st.st_mode));
        /* Once the datadir exists the same writer records under it. */
        snprintf(datadir, sizeof datadir, "%s/absent", root);
        ASSERT(mkdir(datadir, 0700) == 0);
        mcp_telemetry_attach(datadir);
        started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_list_frame, strlen(mt_list_frame), mt_list_reply,
                             strlen(mt_list_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        struct mt_seen s;
        ASSERT(mt_scan(datadir, MT_DAY, &s));
        ASSERT_EQ((long)s.n, 1);
        ASSERT_STR_EQ(s.rec[0].method, "tools/list");
        PASS();
    } _test_next:;
    clock_set_default(previous);
    return failures;
}

static int case_failed_write(const char *datadir)
{
    int failures = 0;
    char dir[PATH_MAX], path[PATH_MAX];
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    unsetenv(MCP_TELEMETRY_ENV);
    TEST("a failed write is counted and mirrored, never raised") {
        ASSERT(mt_make_dir(datadir, dir, sizeof dir));
        /* A directory where the day file belongs: every append fails. */
        mt_day_path(datadir, MT_DAY, path, sizeof path);
        ASSERT(mkdir(path, 0700) == 0);
        mcp_telemetry_attach(datadir);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        int64_t started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame), mt_init_reply,
                             strlen(mt_init_reply), started);
        started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_call_frame, strlen(mt_call_frame), mt_call_reply,
                             strlen(mt_call_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 2);
        /* The mirror carries the count to a later reader... */
        ASSERT_EQ(mcp_telemetry_stored_writer_failures(dir), 2);
        snprintf(path, sizeof path, "%s/writer_failures", dir);
        ASSERT(mt_file_exists(path));
        /* ...and a fresh attach picks it up, as a summary in this process
         * would report it. */
        mcp_telemetry_attach(datadir);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 2);
        /* The failure count survives the day file becoming writable. */
        mt_day_path(datadir, MT_DAY, path, sizeof path);
        ASSERT(rmdir(path) == 0);
        started = platform_time_monotonic_us();
        mcp_telemetry_record(mt_list_frame, strlen(mt_list_frame), mt_list_reply,
                             strlen(mt_list_reply), started);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 2);
        ASSERT_EQ(mcp_telemetry_stored_writer_failures(dir), 2);
        struct mt_seen s;
        ASSERT(mt_scan(datadir, MT_DAY, &s));
        ASSERT_EQ((long)s.n, 1);
        ASSERT_STR_EQ(s.rec[0].method, "tools/list");
        PASS();
    } _test_next:;
    clock_set_default(previous);
    return failures;
}

/* ── 2b. planted files: FIFOs and symlinks at the three paths ────────── */

/* probe() in a forked child with alarm(2) armed, so a call that waits on a
 * FIFO ends there instead of here. The verdict: 0 = it returned true, 1 = it
 * returned false, 2 = SIGALRM ended it (it never returned), -1 = the fork or
 * the wait failed. */
static int mt_under_alarm(bool (*probe)(void))
{
    pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        alarm(2);
        bool ok = probe();
        alarm(0);
        _exit(ok ? 0 : 1);
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != pid)
        return -1;
    if (WIFSIGNALED(status))
        return WTERMSIG(status) == SIGALRM ? 2 : -1;
    return WEXITSTATUS(status) == 0 ? 0 : 1;
}

static const char *mt_probe_datadir; /* the datadir a probe attaches to */
static const char *mt_probe_dir;     /* its telemetry directory */

/* attach() on a datadir whose writer_failures is whatever the case planted;
 * no failure has been seen in this process, so the count is 0. */
static bool mt_probe_attach(void)
{
    mcp_telemetry_attach(mt_probe_datadir);
    return mcp_telemetry_writer_failures() == 0;
}

/* scan_day() on a day file that is whatever the case planted: an empty day. */
static bool mt_probe_scan(void)
{
    long lines = -1, bad = -1;
    return mcp_telemetry_scan_day(mt_probe_dir, MT_DAY, NULL, NULL, &lines,
                                  &bad) &&
           lines == 0 && bad == 0;
}

/* One record on a datadir whose day file cannot be appended to, which takes
 * the mirror path: exactly one failure, or the mirror never returned. */
static bool mt_probe_record(void)
{
    mcp_telemetry_attach(mt_probe_datadir);
    int64_t started = platform_time_monotonic_us();
    mcp_telemetry_record(mt_init_frame, strlen(mt_init_frame), mt_init_reply,
                         strlen(mt_init_reply), started);
    return mcp_telemetry_writer_failures() == 1;
}

/* open() on a FIFO waits — for a reader when writing, for a writer when
 * reading — and the readers ran it bare: attach() before the serve loop has
 * read a frame (with writing off too, since the kill switch came after the
 * read), and both leaves through scan_day(). Nothing is ever read from such
 * a file: it is an empty day and no failures. */
static int case_fifo_readers(const char *datadir)
{
    int failures = 0;
    char dir[PATH_MAX], path[PATH_MAX];
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    unsetenv(MCP_TELEMETRY_ENV);
    TEST("a FIFO as writer_failures or as the day file is read as nothing, never waited for") {
        ASSERT(mt_make_dir(datadir, dir, sizeof dir));
        snprintf(path, sizeof path, "%s/writer_failures", dir);
        ASSERT(mkfifo(path, 0600) == 0);
        /* attach() at start, writing on and writing off. */
        mt_probe_datadir = datadir;
        ASSERT_EQ(mt_under_alarm(mt_probe_attach), 0);
        setenv(MCP_TELEMETRY_ENV, "0", 1);
        ASSERT_EQ(mt_under_alarm(mt_probe_attach), 0);
        unsetenv(MCP_TELEMETRY_ENV);
        /* The day file, as scan_day() opens it. */
        mt_day_path(datadir, MT_DAY, path, sizeof path);
        ASSERT(mkfifo(path, 0600) == 0);
        mt_probe_dir = dir;
        ASSERT_EQ(mt_under_alarm(mt_probe_scan), 0);
        /* What a leaf would report for that directory. */
        ASSERT_EQ(mcp_telemetry_stored_writer_failures(dir), 0);
        PASS();
    } _test_next:;
    unsetenv(MCP_TELEMETRY_ENV);
    clock_set_default(previous);
    return failures;
}

/* The mirror of the failure count is a write into the operator's datadir,
 * made on the serve loop inside record(): through a symlink it would
 * truncate whatever the link names, into a FIFO its open would wait for a
 * reader. Neither happens, and a reader takes nothing through the link. */
static int case_symlink_mirror(const char *datadir)
{
    int failures = 0;
    char dir[PATH_MAX], path[PATH_MAX], link[PATH_MAX], victim[PATH_MAX],
        text[32];
    struct stat st;
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    unsetenv(MCP_TELEMETRY_ENV);
    TEST("a symlinked or FIFO writer_failures is not written through, nor waited for") {
        ASSERT(mt_make_dir(datadir, dir, sizeof dir));
        /* A file outside the telemetry directory, named by the mirror path. */
        snprintf(victim, sizeof victim, "%s/victim.txt", datadir);
        ASSERT(mt_write(victim, "KEEP-ME\n"));
        snprintf(link, sizeof link, "%s/writer_failures", dir);
        ASSERT(symlink(victim, link) == 0);
        /* One failed append: a directory where the day file belongs. */
        mt_day_path(datadir, MT_DAY, path, sizeof path);
        ASSERT(mkdir(path, 0700) == 0);
        mt_probe_datadir = datadir;
        ASSERT_EQ(mt_under_alarm(mt_probe_record), 0);
        ASSERT(mt_read(victim, text, sizeof text));
        ASSERT_STR_EQ(text, "KEEP-ME\n");
        /* Still the link itself, not a file the mirror put in its place. */
        ASSERT(lstat(link, &st) == 0 && S_ISLNK(st.st_mode));
        ASSERT_EQ(mcp_telemetry_stored_writer_failures(dir), 0);
        /* A FIFO there is refused the same way, without waiting. */
        ASSERT(unlink(link) == 0);
        ASSERT(mkfifo(link, 0600) == 0);
        ASSERT_EQ(mt_under_alarm(mt_probe_record), 0);
        PASS();
    } _test_next:;
    clock_set_default(previous);
    return failures;
}

/* ── 3. reader: the tally over a fixture day ──────────────────────────── */

/* Ten records, elapsed_us 50..500 in a known order, plus two lines the
 * reader must count and skip. */
static bool mt_write_tally_fixture(const char *datadir)
{
    static const char *const lines[] = {
        "{\"ts\":\"2026-11-30T10:00:00Z\",\"session\":\"\",\"method\":\"initialize\",\"ok\":true,\"is_error\":false,\"elapsed_us\":100,\"reply_bytes\":200,\"budget_bytes\":0,\"truncated\":false}",
        "{\"ts\":\"2026-11-30T10:00:01Z\",\"session\":\"\",\"method\":\"tools/call\",\"tool\":\"z23_run\",\"code_sub\":\"private-label\",\"ok\":true,\"is_error\":false,\"elapsed_us\":300,\"reply_bytes\":500,\"budget_bytes\":16384,\"truncated\":false}",
        "{\"ts\":\"2026-11-30T10:00:02Z\",\"session\":\"\",\"method\":\"tools/call\",\"tool\":\"z23_code\",\"code_sub\":\"guide\",\"ok\":false,\"is_error\":true,\"elapsed_us\":200,\"reply_bytes\":300,\"budget_bytes\":16384,\"truncated\":false,\"refusal\":\"NO_CHECKOUT\"}",
        "{\"ts\":\"2026-11-30T10:00:03Z\",\"session\":\"\",\"method\":\"tools/list\",\"ok\":true,\"is_error\":false,\"elapsed_us\":50,\"reply_bytes\":100,\"budget_bytes\":0,\"truncated\":false}",
        "{\"ts\":\"2026-11-30T10:00:04Z\",\"session\":\"\",\"method\":\"tools/call\",\"tool\":\"z23_run\",\"ok\":true,\"is_error\":false,\"elapsed_us\":400,\"reply_bytes\":16384,\"budget_bytes\":256,\"truncated\":true}",
        "{\"ts\":\"2026-11-30T10:00:05Z\",\"session\":\"\",\"method\":\"ping\",\"ok\":true,\"is_error\":false,\"elapsed_us\":150,\"reply_bytes\":50,\"budget_bytes\":0,\"truncated\":false}",
        "{\"ts\":\"2026-11-30T10:00:06Z\",\"session\":\"\",\"method\":\"tools/call\",\"tool\":\"z23_search\",\"ok\":true,\"is_error\":false,\"elapsed_us\":250,\"reply_bytes\":700,\"budget_bytes\":16384,\"truncated\":false}",
        "{\"ts\":\"2026-11-30T10:00:07Z\",\"session\":\"\",\"method\":\"tools/call\",\"tool\":\"z23_run\",\"ok\":false,\"is_error\":true,\"elapsed_us\":350,\"reply_bytes\":400,\"budget_bytes\":16384,\"truncated\":false}",
        "{\"ts\":\"2026-11-30T10:00:08Z\",\"session\":\"\",\"method\":\"tools/list\",\"ok\":true,\"is_error\":false,\"elapsed_us\":500,\"reply_bytes\":100,\"budget_bytes\":0,\"truncated\":false}",
        "{\"ts\":\"2026-11-30T10:00:09Z\",\"session\":\"\",\"method\":\"tools/call\",\"tool\":\"z23_run\",\"ok\":true,\"is_error\":false,\"elapsed_us\":450,\"reply_bytes\":900,\"budget_bytes\":16384,\"truncated\":false}",
        "not json at all",
        "{\"ts\":\"2026-11-30T10:00:10Z\",\"session\":\"\",\"method\":\"ping\"",
    };
    char dir[PATH_MAX], path[PATH_MAX];
    if (!mt_make_dir(datadir, dir, sizeof dir))
        return false;
    mt_day_path(datadir, MT_TALLY_DAY, path, sizeof path);
    FILE *f = fopen(path, "w");
    if (!f)
        return false;
    for (size_t i = 0; i < sizeof lines / sizeof lines[0]; i++) {
        /* The last line is an unfinished record: no newline. */
        if (fprintf(f, "%s%s", lines[i], i + 1 < sizeof lines / sizeof lines[0] ? "\n" : "") < 0) {
            fclose(f);
            return false;
        }
    }
    return fclose(f) == 0;
}

static long mt_map_count(const struct mcp_telemetry_key_count *keys, size_t n,
                         const char *key)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(keys[i].key, key) == 0)
            return keys[i].count;
    return -1;
}

static int case_tally(const char *datadir)
{
    int failures = 0;
    char dir[PATH_MAX];
    struct mcp_telemetry_tally t;
    mcp_telemetry_tally_init(&t);
    int64_t p[3] = {-1, -1, -1};
    TEST("the tally folds a fixture day into exact counts and percentiles") {
        ASSERT(mt_write_tally_fixture(datadir));
        ASSERT(mcp_telemetry_dir(datadir, dir, sizeof dir));
        /* An absent day is empty, not an error. */
        ASSERT(mcp_telemetry_tally_day(&t, dir, "2026-11-29"));
        ASSERT(!mcp_telemetry_tally_elapsed(&t, p));
        ASSERT(mcp_telemetry_tally_day(&t, dir, MT_TALLY_DAY));
        ASSERT_EQ(t.calls, 10);
        ASSERT_EQ(t.errors, 2);
        ASSERT_EQ(t.refusals, 1);
        ASSERT_EQ(t.truncations, 1);
        ASSERT_EQ(t.unreadable, 2);
        ASSERT_EQ(t.days, 1);
        ASSERT_EQ(t.reply_bytes_total, 19634);
        ASSERT_EQ(t.reply_bytes_max, 16384);
        /* sorted: 50 100 150 200 250 300 350 400 450 500; nearest rank. */
        ASSERT(mcp_telemetry_tally_elapsed(&t, p));
        ASSERT_EQ(p[0], 250);
        ASSERT_EQ(p[1], 500);
        ASSERT_EQ(p[2], 500);
        ASSERT_EQ((long)t.tools_n, 3);
        ASSERT_EQ(mt_map_count(t.tools, t.tools_n, "z23_run"), 4);
        ASSERT_EQ(mt_map_count(t.tools, t.tools_n, "z23_code"), 1);
        ASSERT_EQ(mt_map_count(t.tools, t.tools_n, "z23_search"), 1);
        ASSERT_EQ(mt_map_count(t.tools, t.tools_n, "tools/list"), -1);
        ASSERT_EQ(t.tools_other, 0);
        ASSERT_EQ((long)t.methods_n, 4);
        ASSERT_EQ(mt_map_count(t.methods, t.methods_n, "tools/call"), 6);
        ASSERT_EQ(mt_map_count(t.methods, t.methods_n, "initialize"), 1);
        ASSERT_EQ(mt_map_count(t.methods, t.methods_n, "tools/list"), 2);
        ASSERT_EQ(mt_map_count(t.methods, t.methods_n, "ping"), 1);
        ASSERT_EQ((long)t.refusal_codes_n, 1);
        ASSERT_EQ(mt_map_count(t.refusal_codes, t.refusal_codes_n, "NO_CHECKOUT"), 1);
        /* Feeding the same day again doubles the counts: the tally is a
         * fold, not a dedupe. With every value twice, the nearest rank
         * still lands on the same values. */
        ASSERT(mcp_telemetry_tally_day(&t, dir, MT_TALLY_DAY));
        ASSERT_EQ(t.calls, 20);
        ASSERT_EQ(t.days, 2);
        ASSERT(mcp_telemetry_tally_elapsed(&t, p));
        ASSERT_EQ(p[0], 250);
        ASSERT_EQ(p[1], 500);
        ASSERT_EQ(p[2], 500);
        PASS();
    } _test_next:;
    mcp_telemetry_tally_free(&t);
    return failures;
}

/* ── 4. the leaves, through the command registry ──────────────────────── */

static int mt_exec(const char *path, const char *input_json, char *out,
                   size_t out_size, struct json_value *root, bool *parsed)
{
    const struct zcl_command_registry *reg = zcl_command_catalog();
    const struct zcl_command_spec *spec =
        reg ? zcl_command_registry_find(reg, path, NULL) : NULL;
    struct json_value input;
    out[0] = '\0';
    *parsed = false;
    if (!spec)
        return 0;
    json_init(&input);
    if (!json_read(&input, input_json, strlen(input_json)))
        json_set_object(&input);
    struct zcl_command_context ctx = {
        .registry = reg,
        .granted_capabilities = ~(uint64_t)0,
        .authority_ceiling = ZCL_COMMAND_AUTH_OWNER,
    };
    enum zcl_command_exit code = ZCL_COMMAND_EXIT_OK;
    size_t n = zcl_command_registry_execute_json(reg, spec, &ctx, &input, false,
                                                 path, NULL, 0, 0, NULL, out,
                                                 out_size, &code);
    json_free(&input);
    json_init(root);
    *parsed = n > 0 && json_read(root, out, strlen(out)) && root->type == JSON_OBJ;
    return (int)n;
}


/* The leaves read under the datadir the process is bound to, and default
 * their window to "today": bind the fixture and the injected clock together
 * and put both back afterwards. */
static const char *mt_previous_datadir;

static const clock_iface_t *mt_leaf_enter(const char *datadir)
{
    const clock_iface_t *previous = clock_default();
    clock_set_default(&mt_clock);
    mt_previous_datadir = zcl_native_command_datadir();
    zcl_native_bridge_bind_rpc(datadir, 0);
    /* A leaf reports max(stored, live) writer failures: re-attach so the
     * live count is this fixture's, not an earlier case's. */
    unsetenv(MCP_TELEMETRY_ENV);
    mcp_telemetry_attach(datadir);
    return previous;
}

static void mt_leaf_leave(const clock_iface_t *previous)
{
    zcl_native_bridge_bind_rpc(mt_previous_datadir, 0);
    clock_set_default(previous);
}

/* An integer at `key` or `object.key` of root; 0 when absent. */
static int mt_json_int(const struct json_value *root, const char *path)
{
    char key[64];
    const char *dot = strchr(path, '.');
    if (!dot)
        return (int)json_get_int(json_get(root, path));
    size_t n = (size_t)(dot - path);
    if (n >= sizeof key)
        return 0;
    memcpy(key, path, n);
    key[n] = '\0';
    return (int)json_get_int(json_get(json_get(root, key), dot + 1));
}

/* The next[] rule: the sibling is named, the leaf itself never. */
static bool mt_next_ok(const struct json_value *root, const char *self,
                       const char *sibling)
{
    const struct json_value *next = json_get(root, "next");
    bool saw_sibling = false;
    if (!next || next->type != JSON_ARR)
        return false;
    for (size_t i = 0; i < next->num_children; i++) {
        const char *np = json_get_str(json_get(&next->children[i], "command"));
        if (np && strcmp(np, self) == 0)
            return false;
        if (np && strcmp(np, sibling) == 0)
            saw_sibling = true;
    }
    return saw_sibling;
}

static int case_leaf_summary_math(const char *datadir)
{
    int failures = 0;
    static char out[ZCL_COMMAND_LIST_BUDGET + 1];
    struct json_value root;
    const clock_iface_t *previous = mt_leaf_enter(datadir);
    int n;
    bool parsed;
    json_init(&root);
    TEST("ops.telemetry.mcp.summary answers the fixture day's exact math") {
        ASSERT(mt_write_tally_fixture(datadir));
        n = mt_exec("ops.telemetry.mcp.summary",
                    "{\"from\":\"2026-11-30\",\"to\":\"2026-11-30\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        printf("(%d bytes) ", n);
        ASSERT(n > 0 && (size_t)n <= ZCL_COMMAND_LIST_BUDGET);
        ASSERT(json_get_bool(json_get(&root, "ok")));
        const struct json_value *d = json_get(&root, "data");
        ASSERT(d && d->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(d, "from")), "2026-11-30");
        ASSERT_STR_EQ(json_get_str(json_get(d, "to")), "2026-11-30");
        ASSERT_EQ(mt_json_int(d, "days"), 1);
        ASSERT_EQ(mt_json_int(d, "calls"), 10);
        ASSERT_EQ(mt_json_int(d, "errors"), 2);
        ASSERT_EQ(mt_json_int(d, "refusals"), 1);
        ASSERT_EQ(mt_json_int(d, "truncations"), 1);
        ASSERT_EQ(mt_json_int(d, "unreadable"), 2);
        ASSERT_EQ(mt_json_int(d, "writer_failures"), 0);
        ASSERT_EQ(mt_json_int(d, "elapsed_us.p50"), 250);
        ASSERT_EQ(mt_json_int(d, "elapsed_us.p95"), 500);
        ASSERT_EQ(mt_json_int(d, "elapsed_us.max"), 500);
        ASSERT_EQ(mt_json_int(d, "reply_bytes.total"), 19634);
        ASSERT_EQ(mt_json_int(d, "reply_bytes.max"), 16384);
        ASSERT_EQ(mt_json_int(d, "tools.z23_run"), 4);
        ASSERT_EQ(mt_json_int(d, "tools.z23_code"), 1);
        const struct json_value *subs = json_get(d, "code_subs");
        ASSERT_EQ(mt_json_int(subs, "guide.calls"), 1);
        ASSERT_EQ(mt_json_int(subs, "guide.errors"), 1);
        ASSERT_EQ(mt_json_int(subs, "guide.elapsed_us"), 200);
        ASSERT_EQ(mt_json_int(subs, "guide.reply_bytes"), 300);
        ASSERT(json_get(json_get(d, "code_subs"), "private-label") == NULL);
        ASSERT_EQ(mt_json_int(d, "methods.tools/call"), 6);
        ASSERT_EQ(mt_json_int(d, "methods.ping"), 1);
        ASSERT_EQ(mt_json_int(d, "refusal_codes.NO_CHECKOUT"), 1);
        ASSERT(json_get(json_get(d, "tools"), "(other)") == NULL);
        ASSERT(mt_next_ok(&root, "ops.telemetry.mcp.summary",
                          "ops.telemetry.mcp.calls"));
        json_free(&root);
        PASS();
    } _test_next:;
    mt_leaf_leave(previous);
    return failures;
}

static int case_leaf_summary_empty(const char *datadir)
{
    int failures = 0;
    static char out[ZCL_COMMAND_LIST_BUDGET + 1];
    struct json_value root;
    const clock_iface_t *previous = mt_leaf_enter(datadir);
    int n;
    bool parsed;
    json_init(&root);
    TEST("ops.telemetry.mcp.summary defaults to today and reports writer_failures") {
        /* The injected clock says 2026-12-01: no input reads that day, which
         * has no file. An empty day is an honest empty, not an error. */
        n = mt_exec("ops.telemetry.mcp.summary", "{}", out, sizeof out, &root,
                    &parsed);
        ASSERT(parsed);
        ASSERT(json_get_bool(json_get(&root, "ok")));
        const struct json_value *d = json_get(&root, "data");
        ASSERT_STR_EQ(json_get_str(json_get(d, "from")), MT_DAY);
        ASSERT_STR_EQ(json_get_str(json_get(d, "to")), MT_DAY);
        ASSERT_EQ(mt_json_int(d, "days"), 0);
        ASSERT_EQ(mt_json_int(d, "calls"), 0);
        ASSERT_EQ(mt_json_int(d, "errors"), 0);
        ASSERT(json_get(json_get(d, "elapsed_us"), "p50")->type == JSON_NULL);
        ASSERT(json_get(json_get(d, "elapsed_us"), "p95")->type == JSON_NULL);
        ASSERT(json_get(json_get(d, "elapsed_us"), "max")->type == JSON_NULL);
        ASSERT_EQ(mt_json_int(d, "reply_bytes.total"), 0);
        ASSERT_EQ(mt_json_int(d, "reply_bytes.max"), 0);
        ASSERT(json_get(d, "tools") && json_get(d, "tools")->type == JSON_OBJ);
        ASSERT(json_get(json_get(d, "tools"), "z23_run") == NULL);
        ASSERT(json_get(json_get(d, "methods"), "tools/call") == NULL);
        ASSERT(json_get(json_get(d, "refusal_codes"), "NO_CHECKOUT") == NULL);
        json_free(&root);
        /* writer_failures is this process's live count when it has one, else
         * the count the writer mirrored into the directory. */
        char dir[PATH_MAX], path[PATH_MAX];
        ASSERT(mt_make_dir(datadir, dir, sizeof dir));
        ASSERT_EQ(mcp_telemetry_stored_writer_failures(dir), 0);
        setenv(MCP_TELEMETRY_ENV, "1", 1);
        mcp_telemetry_attach(datadir);
        ASSERT_EQ((long)mcp_telemetry_writer_failures(), 0);
        snprintf(path, sizeof path, "%s/writer_failures", dir);
        ASSERT(mt_write(path, "7\n"));
        n = mt_exec("ops.telemetry.mcp.summary", "{}", out, sizeof out, &root,
                    &parsed);
        ASSERT(parsed && json_get_bool(json_get(&root, "ok")));
        ASSERT_EQ(mt_json_int(json_get(&root, "data"), "writer_failures"), 7);
        json_free(&root);
        (void)n;
        PASS();
    } _test_next:;
    unsetenv(MCP_TELEMETRY_ENV);
    mt_leaf_leave(previous);
    return failures;
}

static int case_leaf_summary_window(const char *datadir)
{
    int failures = 0;
    static char out[ZCL_COMMAND_LIST_BUDGET + 1];
    struct json_value root;
    const clock_iface_t *previous = mt_leaf_enter(datadir);
    int n;
    bool parsed;
    json_init(&root);
    TEST("ops.telemetry.mcp.summary refuses a bad window by name") {
        /* The valid window at the end includes this day even when the
         * preceding tally and summary cases were filtered out. */
        ASSERT(mt_write_tally_fixture(datadir));
        n = mt_exec("ops.telemetry.mcp.summary", "{\"from\":\"2026-11-30\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        /* to defaults to today (2026-12-01): a valid two-day window. */
        ASSERT(json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "data"), "to")), MT_DAY);
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.summary", "{\"from\":\"2026-13-01\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        ASSERT(!json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "BAD_DAY");
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.summary", "{\"to\":\"20261130\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        ASSERT(!json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "BAD_DAY");
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.summary",
                    "{\"from\":\"2026-12-01\",\"to\":\"2026-11-30\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        ASSERT(!json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "BAD_RANGE");
        json_free(&root);
        json_init(&root);
        /* A 31-day window is the widest; one more day is refused. */
        n = mt_exec("ops.telemetry.mcp.summary",
                    "{\"from\":\"2026-10-31\",\"to\":\"2026-12-01\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        ASSERT(!json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "BAD_RANGE");
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.summary",
                    "{\"from\":\"2026-11-01\",\"to\":\"2026-12-01\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        ASSERT(json_get_bool(json_get(&root, "ok")));
        ASSERT_EQ(mt_json_int(json_get(&root, "data"), "days"), 1);
        ASSERT_EQ(mt_json_int(json_get(&root, "data"), "calls"), 10);
        json_free(&root);
        (void)n;
        PASS();
    } _test_next:;
    mt_leaf_leave(previous);
    return failures;
}

static int case_leaf_undeclared_key(const char *datadir)
{
    int failures = 0;
    static char out[ZCL_COMMAND_LIST_BUDGET + 1];
    struct json_value root;
    const clock_iface_t *previous = mt_leaf_enter(datadir);
    int n;
    bool parsed;
    json_init(&root);
    TEST("the kernel rejects an input key a leaf does not declare") {
        /* `day` belongs to the sibling; `from` belongs to this leaf. */
        n = mt_exec("ops.telemetry.mcp.summary", "{\"day\":\"2026-11-30\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        ASSERT(!json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "INVALID_INPUT");
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.calls", "{\"from\":\"2026-11-30\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed);
        ASSERT(!json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "INVALID_INPUT");
        json_free(&root);
        (void)n;
        PASS();
    } _test_next:;
    mt_leaf_leave(previous);
    return failures;
}

/* Twelve tools/call records over two tools, three of them refused. Lines
 * 3, 6, 9 and 12 are z23_search; lines 2, 5 and 9 are the refused ones. */
static bool mt_write_calls_fixture(const char *datadir)
{
    char line[512], dir[PATH_MAX], path[PATH_MAX];
    /* Start the day over: the fixture is the whole file. */
    if (!mt_make_dir(datadir, dir, sizeof dir))
        return false;
    snprintf(path, sizeof path, "%s/%s.jsonl", dir, MT_TALLY_DAY);
    (void)unlink(path);
    for (int i = 1; i <= 12; i++) {
        const char *tool = i % 3 == 0 ? "z23_search" : "z23_run";
        bool ok = i != 2 && i != 5 && i != 9;
        snprintf(line, sizeof line,
                 "{\"ts\":\"2026-11-30T10:%02d:%02dZ\",\"session\":\"\",\"method\":"
                 "\"tools/call\",\"tool\":\"%s\",\"ok\":%s,\"is_error\":%s,"
                 "\"elapsed_us\":%d,\"reply_bytes\":%d,\"budget_bytes\":16384,"
                 "\"truncated\":false%s}",
                 i, i, tool, ok ? "true" : "false", ok ? "false" : "true",
                 100 + i, 300 + i, ok ? "" : ",\"refusal\":\"NO_CHECKOUT\"");
        if (!mt_put_line(datadir, MT_TALLY_DAY, line))
            return false;
    }
    return true;
}

static int case_leaf_calls_newest(const char *datadir)
{
    int failures = 0;
    static char out[ZCL_COMMAND_LIST_BUDGET + 1];
    struct json_value root;
    const clock_iface_t *previous = mt_leaf_enter(datadir);
    int n;
    bool parsed;
    json_init(&root);
    TEST("ops.telemetry.mcp.calls returns the newest records of a day first") {
        ASSERT(mt_write_calls_fixture(datadir));
        n = mt_exec("ops.telemetry.mcp.calls",
                    "{\"day\":\"2026-11-30\",\"limit\":5}", out, sizeof out,
                    &root, &parsed);
        ASSERT(parsed);
        printf("(%d bytes) ", n);
        ASSERT(n > 0 && (size_t)n <= ZCL_COMMAND_LIST_BUDGET);
        ASSERT(json_get_bool(json_get(&root, "ok")));
        const struct json_value *d = json_get(&root, "data");
        ASSERT_STR_EQ(json_get_str(json_get(d, "day")), "2026-11-30");
        ASSERT_EQ(mt_json_int(d, "returned"), 5);
        ASSERT_EQ(mt_json_int(d, "matching"), 12);
        ASSERT(json_get_bool(json_get(d, "truncated")));
        ASSERT_EQ(mt_json_int(d, "remaining"), 7);
        ASSERT_EQ(mt_json_int(d, "unreadable"), 0);
        const struct json_value *recs = json_get(d, "records");
        ASSERT(recs && recs->type == JSON_ARR && recs->num_children == 5);
        /* Newest first, each with its line, the record otherwise untouched. */
        for (size_t i = 0; i < recs->num_children; i++) {
            const struct json_value *r = &recs->children[i];
            char want_ts[32];
            int line_no = 12 - (int)i;
            snprintf(want_ts, sizeof want_ts, "2026-11-30T10:%02d:%02dZ", line_no,
                     line_no);
            ASSERT_EQ(json_get_int(json_get(r, "line")), (int64_t)line_no);
            ASSERT_STR_EQ(json_get_str(json_get(r, "method")), "tools/call");
            ASSERT_STR_EQ(json_get_str(json_get(r, "ts")), want_ts);
            ASSERT_EQ(json_get_int(json_get(r, "elapsed_us")), (int64_t)(line_no + 100));
            ASSERT_EQ(json_get_int(json_get(r, "reply_bytes")), (int64_t)(line_no + 300));
        }
        /* Line 12: a z23_search that succeeded; line 9: a refused one. */
        ASSERT_STR_EQ(json_get_str(json_get(&recs->children[0], "tool")), "z23_search");
        ASSERT(json_get_bool(json_get(&recs->children[0], "ok")));
        ASSERT(json_get(&recs->children[0], "refusal") == NULL);
        ASSERT(!json_get_bool(json_get(&recs->children[3], "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(&recs->children[3], "refusal")), "NO_CHECKOUT");
        ASSERT(mt_next_ok(&root, "ops.telemetry.mcp.calls",
                          "ops.telemetry.mcp.summary"));
        json_free(&root);
        PASS();
    } _test_next:;
    mt_leaf_leave(previous);
    return failures;
}

static int case_leaf_calls_filters(const char *datadir)
{
    int failures = 0;
    static char out[ZCL_COMMAND_LIST_BUDGET + 1];
    struct json_value root;
    const clock_iface_t *previous = mt_leaf_enter(datadir);
    int n;
    bool parsed;
    json_init(&root);
    TEST("ops.telemetry.mcp.calls filters by tool, by ok and by cursor") {
        ASSERT(mt_write_calls_fixture(datadir));
        n = mt_exec("ops.telemetry.mcp.calls",
                    "{\"day\":\"2026-11-30\",\"tool\":\"z23_search\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed && json_get_bool(json_get(&root, "ok")));
        const struct json_value *d = json_get(&root, "data");
        ASSERT_EQ(mt_json_int(d, "matching"), 4);
        ASSERT_EQ(mt_json_int(d, "returned"), 4);
        ASSERT(!json_get_bool(json_get(d, "truncated")));
        ASSERT_EQ(mt_json_int(d, "remaining"), 0);
        const struct json_value *recs = json_get(d, "records");
        ASSERT(recs->num_children == 4);
        for (size_t i = 0; i < recs->num_children; i++) {
            ASSERT_STR_EQ(json_get_str(json_get(&recs->children[i], "tool")), "z23_search");
            ASSERT_EQ(json_get_int(json_get(&recs->children[i], "line")), (int64_t)(12 - 3 * i));
        }
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.calls", "{\"day\":\"2026-11-30\",\"ok\":false}",
                    out, sizeof out, &root, &parsed);
        ASSERT(parsed && json_get_bool(json_get(&root, "ok")));
        d = json_get(&root, "data");
        ASSERT_EQ(mt_json_int(d, "matching"), 3);
        recs = json_get(d, "records");
        ASSERT(recs->num_children == 3);
        for (size_t i = 0; i < recs->num_children; i++) {
            ASSERT(!json_get_bool(json_get(&recs->children[i], "ok")));
            ASSERT(json_get_bool(json_get(&recs->children[i], "is_error")));
            ASSERT_STR_EQ(json_get_str(json_get(&recs->children[i], "refusal")), "NO_CHECKOUT");
        }
        ASSERT_EQ(json_get_int(json_get(&recs->children[0], "line")), 9);
        ASSERT_EQ(json_get_int(json_get(&recs->children[2], "line")), 2);
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.calls",
                    "{\"day\":\"2026-11-30\",\"before_line\":4,\"limit\":2}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed && json_get_bool(json_get(&root, "ok")));
        d = json_get(&root, "data");
        ASSERT_EQ(mt_json_int(d, "matching"), 3);
        ASSERT_EQ(mt_json_int(d, "returned"), 2);
        ASSERT(json_get_bool(json_get(d, "truncated")));
        ASSERT_EQ(mt_json_int(d, "remaining"), 1);
        recs = json_get(d, "records");
        ASSERT_EQ(json_get_int(json_get(&recs->children[0], "line")), 3);
        ASSERT_EQ(json_get_int(json_get(&recs->children[1], "line")), 2);
        json_free(&root);
        json_init(&root);
        /* A tool nobody called matches nothing. */
        n = mt_exec("ops.telemetry.mcp.calls",
                    "{\"day\":\"2026-11-30\",\"tool\":\"z23_nothing\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed && json_get_bool(json_get(&root, "ok")));
        d = json_get(&root, "data");
        ASSERT_EQ(mt_json_int(d, "matching"), 0);
        ASSERT(json_get(d, "records")->num_children == 0);
        json_free(&root);
        (void)n;
        PASS();
    } _test_next:;
    mt_leaf_leave(previous);
    return failures;
}

static int case_leaf_calls_edges(const char *datadir)
{
    int failures = 0;
    static char out[ZCL_COMMAND_LIST_BUDGET + 1];
    struct json_value root;
    const clock_iface_t *previous = mt_leaf_enter(datadir);
    int n;
    bool parsed;
    json_init(&root);
    TEST("ops.telemetry.mcp.calls: an empty day is empty, a bad day is refused") {
        n = mt_exec("ops.telemetry.mcp.calls", "{\"day\":\"2026-11-29\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed && json_get_bool(json_get(&root, "ok")));
        const struct json_value *d = json_get(&root, "data");
        ASSERT_EQ(mt_json_int(d, "returned"), 0);
        ASSERT_EQ(mt_json_int(d, "matching"), 0);
        ASSERT(!json_get_bool(json_get(d, "truncated")));
        ASSERT_EQ(mt_json_int(d, "remaining"), 0);
        ASSERT(json_get(d, "records") && json_get(d, "records")->num_children == 0);
        json_free(&root);
        json_init(&root);
        /* No input: today under the injected clock, which has no file. */
        n = mt_exec("ops.telemetry.mcp.calls", "{}", out, sizeof out, &root,
                    &parsed);
        ASSERT(parsed && json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "data"), "day")), MT_DAY);
        ASSERT_EQ(mt_json_int(json_get(&root, "data"), "returned"), 0);
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.calls", "{\"day\":\"2026-13-01\"}", out,
                    sizeof out, &root, &parsed);
        ASSERT(parsed && !json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "BAD_DAY");
        json_free(&root);
        json_init(&root);
        /* The input types bound the page: limit 0 is not a page. */
        n = mt_exec("ops.telemetry.mcp.calls", "{\"day\":\"2026-11-30\",\"limit\":0}",
                    out, sizeof out, &root, &parsed);
        ASSERT(parsed && !json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "INVALID_INPUT");
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.calls", "{\"day\":\"2026-11-30\",\"limit\":501}",
                    out, sizeof out, &root, &parsed);
        ASSERT(parsed && !json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "INVALID_INPUT");
        json_free(&root);
        json_init(&root);
        n = mt_exec("ops.telemetry.mcp.calls", "{\"day\":\"2026-11-30\",\"ok\":\"yes\"}",
                    out, sizeof out, &root, &parsed);
        ASSERT(parsed && !json_get_bool(json_get(&root, "ok")));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&root, "error"), "code")), "INVALID_INPUT");
        json_free(&root);
        (void)n;
        PASS();
    } _test_next:;
    mt_leaf_leave(previous);
    return failures;
}

static int case_policy(void)
{
    int failures = 0;
    const struct zcl_command_registry *reg = zcl_command_catalog();
    static const char *const leaves[] = {"ops.telemetry.mcp.summary",
                                         "ops.telemetry.mcp.calls"};
    struct mcp_refusal why = {0};
    TEST("both leaves are read leaves MCP admits without --wallet-reads") {
        ASSERT(reg != NULL);
        for (size_t i = 0; i < 2; i++) {
            const struct zcl_command_spec *spec =
                zcl_command_registry_find(reg, leaves[i], NULL);
            ASSERT(spec != NULL);
            ASSERT(spec->effect == ZCL_COMMAND_EFFECT_READ);
            ASSERT(spec->authority == ZCL_COMMAND_AUTH_OPERATOR);
            ASSERT(spec->handler != NULL);
            ASSERT(spec->budget_bytes == ZCL_COMMAND_LIST_BUDGET);
            ASSERT(spec->input_keys && strlen(spec->input_keys) > 0);
            ASSERT(!mcp_policy_wallet_data(spec));
            ASSERT(mcp_policy_allows(spec, reg, NULL, &why));
            ASSERT(why.code == NULL);
        }
        /* The branch itself is not a runnable leaf. */
        const struct zcl_command_spec *branch =
            zcl_command_registry_find(reg, "ops.telemetry.mcp", NULL);
        ASSERT(branch != NULL);
        ASSERT(branch->mode == ZCL_COMMAND_MODE_BRANCH);
        ASSERT(!mcp_policy_allows(branch, reg, NULL, &why));
        ASSERT_STR_EQ(why.code, "NOT_A_LEAF");
        PASS();
    } _test_next:;
    return failures;
}

/* ── 5. the server itself ─────────────────────────────────────────────── */

struct mt_srv {
    pid_t pid;
    int to_child, from_child;
    char line[65536];
};

static const char *mt_srv_extra_env; /* "NAME=value" or NULL */
static const char *mt_srv_home; /* HOME for the child; NULL = the datadir */

static bool mt_srv_start(struct mt_srv *m, const char *datadir,
                         const char *errfile)
{
    int in[2], out[2];
    char bin[PATH_MAX], arg[PATH_MAX], home_env[PATH_MAX + 8];
    const char *const args[] = {MT_BIN, "mcp", "serve", arg, NULL};
    char *envp[] = {home_env, (char *)"PATH=/usr/bin:/bin:/usr/local/bin",
                    (char *)"ZCL_CLI_TEST_NO_SERVICE_LOOKUP=1", NULL, NULL};
    if (mt_srv_extra_env)
        envp[3] = (char *)mt_srv_extra_env;
    snprintf(arg, sizeof arg, "--datadir=%s", datadir);
    snprintf(home_env, sizeof home_env, "HOME=%s",
             mt_srv_home ? mt_srv_home : datadir);
    memset(m, 0, sizeof *m);
    m->to_child = m->from_child = -1;
    if (!realpath(MT_BIN, bin) || pipe(in) != 0 || pipe(out) != 0)
        return false;
    m->pid = fork();
    if (m->pid < 0)
        return false;
    if (m->pid == 0) {
        int err = open(errfile, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        dup2(in[0], STDIN_FILENO);
        dup2(out[1], STDOUT_FILENO);
        if (err >= 0)
            dup2(err, STDERR_FILENO);
        close(in[0]), close(in[1]), close(out[0]), close(out[1]);
        execve(bin, (char *const *)args, envp);
        _exit(127);
    }
    close(in[0]);
    close(out[1]);
    m->to_child = in[1];
    m->from_child = out[0];
    return true;
}

static bool mt_srv_send(struct mt_srv *m, const char *frame)
{
    size_t n = strlen(frame);
    return write(m->to_child, frame, n) == (ssize_t)n &&
           write(m->to_child, "\n", 1) == 1;
}

/* Send one frame and read one reply line, or false when deadline_ms passes
 * without the next byte: a serve loop held in a write shows as a timeout. */
static bool mt_srv_call_within(struct mt_srv *m, const char *req,
                               int deadline_ms)
{
    size_t used = 0;
    if (!mt_srv_send(m, req))
        return false;
    for (;;) {
        struct pollfd p = {.fd = m->from_child, .events = POLLIN};
        char c;
        if (poll(&p, 1, deadline_ms) <= 0 || read(m->from_child, &c, 1) != 1)
            return false;
        if (c == '\n') {
            m->line[used] = '\0';
            return true;
        }
        if (used + 1 < sizeof m->line)
            m->line[used++] = c;
    }
}

/* Send one frame and read one reply line (blocking, 30 s deadline). */
static bool mt_srv_call(struct mt_srv *m, const char *req)
{
    return mt_srv_call_within(m, req, 30000);
}

/* Close stdin, reap, and return the exit status (-1 if killed or hung). */
static int mt_srv_finish(struct mt_srv *m)
{
    int status = 0;
    close(m->to_child);
    struct pollfd p = {.fd = m->from_child, .events = POLLIN};
    for (int i = 0; i < 100; i++) {
        char sink[512];
        if (poll(&p, 1, 30000) <= 0 || read(m->from_child, sink, sizeof sink) <= 0)
            break;
    }
    close(m->from_child);
    pid_t waited;
    do {
        waited = waitpid(m->pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == m->pid && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* The one YYYY-MM-DD.jsonl in a telemetry directory, into out (and its day
 * into `day`). */
static bool mt_only_day_file(const char *dir, char *out, size_t cap, char *day,
                             size_t day_cap)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    bool found = false;
    (void)day_cap;
    if (!d)
        return false;
    while ((e = readdir(d)) != NULL) {
        char name_day[11];
        if (strlen(e->d_name) != 16 || strcmp(e->d_name + 10, ".jsonl") != 0)
            continue;
        memcpy(name_day, e->d_name, 10);
        name_day[10] = '\0';
        if (!mcp_telemetry_day_valid(name_day))
            continue;
        if (found) {
            closedir(d);
            return false;
        }
        memcpy(day, name_day, 11);
        snprintf(out, cap, "%s/%s", dir, e->d_name);
        found = true;
    }
    closedir(d);
    return found;
}

static int case_server(const char *root)
{
    int failures = 0;
    char datadir[PATH_MAX], dir[PATH_MAX], path[PATH_MAX], day[11], text[16384];
    struct mt_srv m;
    bool started = false;
    struct mt_seen s;
    TEST("z23 mcp serve appends one JSONL line per handled request") {
        snprintf(datadir, sizeof datadir, "%s/state", root);
        ASSERT(mkdir(datadir, 0700) == 0);
        snprintf(path, sizeof path, "%s/err.txt", root);
        ASSERT(mt_srv_start(&m, datadir, path));
        started = true;
        ASSERT(mt_srv_call(&m, mt_init_frame));
        ASSERT(strstr(m.line, "\"serverInfo\"") != NULL);
        /* A notification is handled without a reply: no record. */
        ASSERT(mt_srv_send(&m, "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/"
                                  "initialized\"}"));
        ASSERT(mt_srv_call(&m, mt_list_frame));
        ASSERT(strstr(m.line, "\"name\":\"z23_code\"") != NULL);
        ASSERT(mt_srv_call(&m,
                           "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
                           "\"params\":{\"name\":\"z23_describe\",\"arguments\":"
                           "{\"path\":\"lab.run\"}}}"));
        ASSERT(strstr(m.line, "\"isError\":false") != NULL);
        ASSERT(mt_srv_finish(&m) == 0);
        started = false;
        ASSERT(mcp_telemetry_dir(datadir, dir, sizeof dir));
        ASSERT(mt_only_day_file(dir, path, sizeof path, day, sizeof day));
        ASSERT(mcp_telemetry_day_valid(day));
        ASSERT(mt_read(path, text, sizeof text));
        size_t lines = 0;
        for (const char *p = text; (p = strchr(p, '\n')) != NULL; p++)
            lines++;
        ASSERT_EQ((long)lines, 3);
        ASSERT(mt_scan(datadir, day, &s));
        ASSERT_EQ((long)s.n, 3);
        ASSERT_EQ(s.lines, 3);
        ASSERT_EQ(s.unreadable, 0);
        ASSERT_STR_EQ(s.rec[0].method, "initialize");
        ASSERT(s.rec[0].ok && !s.rec[0].has_tool);
        ASSERT_STR_EQ(s.rec[1].method, "tools/list");
        ASSERT(s.rec[1].ok && !s.rec[1].has_tool && s.rec[1].budget_bytes == 0);
        ASSERT_STR_EQ(s.rec[2].method, "tools/call");
        ASSERT_STR_EQ(s.rec[2].tool, "z23_describe");
        ASSERT(s.rec[2].ok && !s.rec[2].is_error && !s.rec[2].truncated);
        ASSERT(s.rec[2].budget_bytes == 16384);
        ASSERT(s.rec[2].reply_bytes > 0 && s.rec[2].elapsed_us >= 0);
        /* ts is the node-log shape and names the day file it is in. */
        ASSERT(strlen(s.rec[0].ts) == 20 && mt_ends_with(s.rec[0].ts, "Z"));
        ASSERT(strncmp(s.rec[0].ts, day, 10) == 0);
        ASSERT_STR_EQ(s.rec[0].session, "");
        PASS();
    } _test_next:;
    if (started && m.pid > 0) {
        kill(m.pid, SIGKILL);
        TEST_DISCARD(mt_srv_finish(&m));
    }
    return failures;
}

static int case_server_disabled(const char *root)
{
    int failures = 0;
    char datadir[PATH_MAX], dir[PATH_MAX], path[PATH_MAX];
    struct mt_srv m;
    bool started = false;
    TEST("with ZCL_MCP_TELEMETRY=0 the server writes no telemetry") {
        snprintf(datadir, sizeof datadir, "%s/state-off", root);
        ASSERT(mkdir(datadir, 0700) == 0);
        snprintf(path, sizeof path, "%s/err.txt", root);
        mt_srv_extra_env = MCP_TELEMETRY_ENV "=0";
        ASSERT(mt_srv_start(&m, datadir, path));
        started = true;
        mt_srv_extra_env = NULL;
        ASSERT(mt_srv_call(&m, mt_init_frame));
        ASSERT(mt_srv_call(&m, mt_list_frame));
        ASSERT(mt_srv_finish(&m) == 0);
        started = false;
        ASSERT(mcp_telemetry_dir(datadir, dir, sizeof dir));
        ASSERT(!mt_file_exists(dir));
        /* The replies were served all the same. */
        ASSERT(strstr(m.line, "\"tools\"") != NULL);
        PASS();
    } _test_next:;
    mt_srv_extra_env = NULL;
    if (started && m.pid > 0) {
        kill(m.pid, SIGKILL);
        TEST_DISCARD(mt_srv_finish(&m));
    }
    return failures;
}

/* The shape test_app_receive_ui holds: a fresh empty HOME, a server aimed
 * at a private datadir under it that does not exist yet. Requests are
 * answered, and HOME stays as empty as it was. */
static int case_server_no_datadir(const char *root)
{
    int failures = 0;
    char home[PATH_MAX], datadir[PATH_MAX], path[PATH_MAX];
    struct mt_srv m;
    bool started = false;
    TEST("a server on a datadir that does not exist yet creates nothing") {
        snprintf(home, sizeof home, "%s/fresh-home", root);
        snprintf(datadir, sizeof datadir, "%s/private-app-data", home);
        ASSERT(mkdir(home, 0700) == 0);
        snprintf(path, sizeof path, "%s/err-no-dd.txt", root);
        mt_srv_home = home;
        ASSERT(mt_srv_start(&m, datadir, path));
        started = true;
        mt_srv_home = NULL;
        ASSERT(mt_srv_call(&m, mt_init_frame));
        ASSERT(strstr(m.line, "\"serverInfo\"") != NULL);
        ASSERT(mt_srv_call(&m, mt_list_frame));
        ASSERT(strstr(m.line, "\"name\":\"z23_code\"") != NULL);
        ASSERT(mt_srv_call(&m,
                           "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\","
                           "\"params\":{\"name\":\"z23_describe\",\"arguments\":"
                           "{\"path\":\"lab.run\"}}}"));
        ASSERT(strstr(m.line, "\"isError\":false") != NULL);
        ASSERT(mt_srv_finish(&m) == 0);
        started = false;
        struct stat st;
        ASSERT(stat(datadir, &st) != 0 && errno == ENOENT);
        /* HOME holds nothing but its two directory entries. */
        DIR *d = opendir(home);
        ASSERT(d != NULL);
        struct dirent *e;
        long entries = 0;
        while ((e = readdir(d)) != NULL)
            entries += strcmp(e->d_name, ".") != 0 && strcmp(e->d_name, "..") != 0;
        ASSERT(closedir(d) == 0);
        ASSERT_EQ(entries, 0);
        PASS();
    } _test_next:;
    mt_srv_home = NULL;
    if (started && m.pid > 0) {
        kill(m.pid, SIGKILL);
        TEST_DISCARD(mt_srv_finish(&m));
    }
    return failures;
}

/* The day file is opened on the serve loop before the reply goes out, and
 * open() for writing on a FIFO waits for a reader: a FIFO planted as today's
 * file must cost the record (one writer failure), never the reply. */
static int case_server_fifo_day(const char *root)
{
    int failures = 0;
    char datadir[PATH_MAX], dir[PATH_MAX], path[PATH_MAX], today[11],
        day[11];
    struct mt_srv m;
    bool started = false;
    TEST("a FIFO as the day file costs the record, not the reply") {
        snprintf(datadir, sizeof datadir, "%s/fifo-day-datadir", root);
        ASSERT(mkdir(datadir, 0700) == 0);
        ASSERT(mt_make_dir(datadir, dir, sizeof dir));
        /* Today's file by the server's own reckoning, and the next day's in
         * case UTC midnight falls between this and its first record. */
        mcp_telemetry_day_of((int64_t)time(NULL), today);
        long first = mcp_telemetry_day_number(today);
        ASSERT(first >= 0);
        for (long n = first; n <= first + 1; n++) {
            ASSERT(mcp_telemetry_day_from_number(n, day));
            mt_day_path(datadir, day, path, sizeof path);
            ASSERT(mkfifo(path, 0600) == 0);
        }
        snprintf(path, sizeof path, "%s/err-fifo-day.txt", root);
        ASSERT(mt_srv_start(&m, datadir, path));
        started = true;
        /* Two seconds, not the usual thirty: a loop held in open() shows as
         * a timeout. */
        ASSERT(mt_srv_call_within(&m, mt_init_frame, 2000));
        ASSERT(strstr(m.line, "\"serverInfo\"") != NULL);
        ASSERT(mt_srv_finish(&m) == 0);
        started = false;
        /* The record was counted where a later reader sees it. */
        ASSERT_EQ(mcp_telemetry_stored_writer_failures(dir), 1);
        PASS();
    } _test_next:;
    if (started && m.pid > 0) {
        kill(m.pid, SIGKILL);
        TEST_DISCARD(mt_srv_finish(&m));
    }
    return failures;
}

int test_mcp_telemetry(void)
{
    int failures = 0;
    char root[PATH_MAX], writer[PATH_MAX], refused[PATH_MAX], off[PATH_MAX],
        fail[PATH_MAX], leaves[PATH_MAX], fifo[PATH_MAX], mirror[PATH_MAX];
    if (!test_mkdtemp(root, sizeof root, "mcp_telemetry")) {
        printf("FAIL: cannot create the mcp_telemetry fixture\n");
        return 1;
    }
    snprintf(writer, sizeof writer, "%s/writer", root);
    snprintf(refused, sizeof refused, "%s/refused", root);
    snprintf(off, sizeof off, "%s/off", root);
    snprintf(fail, sizeof fail, "%s/fail", root);
    snprintf(leaves, sizeof leaves, "%s/leaves", root);
    snprintf(fifo, sizeof fifo, "%s/fifo", root);
    snprintf(mirror, sizeof mirror, "%s/mirror", root);
    if (mkdir(writer, 0700) != 0 || mkdir(refused, 0700) != 0 ||
        mkdir(off, 0700) != 0 || mkdir(fail, 0700) != 0 ||
        mkdir(leaves, 0700) != 0 || mkdir(fifo, 0700) != 0 ||
        mkdir(mirror, 0700) != 0) {
        printf("FAIL: cannot create the mcp_telemetry sub-fixtures\n");
        TEST_DISCARD(test_rm_rf_recursive(root));
        return 1;
    }
    failures += case_days();
    failures += case_records(writer);
    failures += case_refused_and_cut(refused);
    failures += case_rotation(writer);
    failures += case_disabled(off);
    failures += case_no_datadir(root);
    failures += case_failed_write(fail);
    failures += case_fifo_readers(fifo);
    failures += case_symlink_mirror(mirror);
    failures += case_tally(leaves);
    failures += case_leaf_summary_math(leaves);
    failures += case_leaf_summary_empty(leaves);
    failures += case_leaf_summary_window(leaves);
    failures += case_leaf_undeclared_key(leaves);
    failures += case_leaf_calls_newest(leaves);
    failures += case_leaf_calls_filters(leaves);
    failures += case_leaf_calls_edges(leaves);
    failures += case_policy();
    if (!mt_file_exists(MT_BIN)) {
        printf("mcp_telemetry: SKIP (server half: %s missing; make dev-bin)\n",
               MT_BIN);
    } else {
        failures += case_server(root);
        failures += case_server_disabled(root);
        failures += case_server_no_datadir(root);
        failures += case_server_fifo_day(root);
    }
    TEST_DISCARD(test_rm_rf_recursive(root));
    printf("=== mcp_telemetry: %d failures ===\n", failures);
    return failures;
}
