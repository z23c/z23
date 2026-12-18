/* Copyright 2026 Rhett Creighton
 *
 * Per-call MCP telemetry (tools/mcp/mcp_telemetry.h): one JSONL line per
 * handled request under <datadir>/mcp/telemetry/<day>.jsonl, and the reader
 * the `ops telemetry mcp` leaves use.
 *
 * The writer is deliberately dull — open, one write, close — and keeps no
 * state on the hot path beyond the day whose file it last opened. It derives
 * everything about a request from the two frames the server already holds,
 * so the server's hook is one call after the reply is built. The two facts
 * it cannot see there, the typed refusal code and the text budget, the
 * authority callback stashes through mcp_telemetry_note() before dispatch
 * returns. A failure to write is counted and mirrored, never raised.
 *
 * The writer makes <datadir>/mcp/telemetry but never the datadir. A server
 * started on a datadir that does not exist yet (a fresh HOME before the
 * operator consents to anything) writes nothing and leaves it absent: until
 * the datadir exists there is nothing to write under, and that is not a
 * failure. */

#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE /* gmtime_r */
#endif

#include "mcp/mcp_telemetry.h"

#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "base/utc_tm.h"
#include "command/native_command.h"
#include "json/json.h"
#include "mcp/mcp_rpc.h"
#include "platform/time_compat.h"
#include "util/file_tree_ops.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Opened on every host that has the flags (the serve loop that writes is
 * POSIX only; the Windows readers keep the fstat in mt_open_regular as
 * their whole guard). */
#ifndef O_NONBLOCK
#define O_NONBLOCK 0
#endif
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#ifndef O_NOFOLLOW
#define O_NOFOLLOW 0
#endif

#define MT_TAG "mcp.telemetry"
#define MT_LINE_MAX 2048
#define MT_SCAN_LINE 4096
#define MT_DAY_SUFFIX ".jsonl"
#define MT_FAILURES_FILE "writer_failures"

/* ── civil days ─────────────────────────────────────────────────────────
 * Days are counted from 1970-01-01 with the proleptic Gregorian calendar
 * (Howard Hinnant's civil algorithms), so a day file's name alone tells its
 * age and no libc calendar call sits under the rotation decision. */

static bool mt_digits(const char *s, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (s[i] < '0' || s[i] > '9')
            return false;
    return true;
}

static long mt_days_from_civil(long y, long m, long d)
{
    y -= m <= 2;
    long era = (y >= 0 ? y : y - 399) / 400;
    long yoe = y - era * 400;
    long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

/* Howard Hinnant's civil_from_days: the exact inverse of mt_days_from_civil
 * for every day number in [0, 9999-12-31], so a date that does not exist
 * (02-30) comes back as the date it normalizes to. */
static void mt_civil_from_days(long n, long *y, long *m, long *d)
{
    long z = n + 719468;
    long era = (z >= 0 ? z : z - 146096) / 146097;
    long doe = z - era * 146097;
    long yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    long doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    long mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp + (mp < 10 ? 3 : -9);
    *y = yoe + era * 400 + (*m <= 2);
}

static bool mt_split_day(const char *day, long *y, long *m, long *d)
{
    if (!day || strlen(day) != 10 || day[4] != '-' || day[7] != '-' ||
        !mt_digits(day, 4) || !mt_digits(day + 5, 2) || !mt_digits(day + 8, 2))
        return false;
    *y = (day[0] - '0') * 1000 + (day[1] - '0') * 100 + (day[2] - '0') * 10 +
         (day[3] - '0');
    *m = (day[5] - '0') * 10 + (day[6] - '0');
    *d = (day[8] - '0') * 10 + (day[9] - '0');
    /* A day that exists round-trips through its day number: 02-30 comes back
     * as 03-02 (03-01 in a leap year), 04-31 as 05-01, 00 as the day before. */
    long yy, mm, dd;
    mt_civil_from_days(mt_days_from_civil(*y, *m, *d), &yy, &mm, &dd);
    return *y >= 1970 && yy == *y && mm == *m && dd == *d;
}

bool mcp_telemetry_day_valid(const char *day)
{
    long y, m, d;
    return mt_split_day(day, &y, &m, &d);
}

long mcp_telemetry_day_number(const char *day)
{
    long y, m, d;
    return mt_split_day(day, &y, &m, &d) ? mt_days_from_civil(y, m, d) : -1;
}

bool mcp_telemetry_day_from_number(long n, char out[11])
{
    if (!out || n < 0 || n > mt_days_from_civil(9999, 12, 31))
        return false;
    long y, m, d;
    mt_civil_from_days(n, &y, &m, &d);
    snprintf(out, 11, "%04ld-%02ld-%02ld", y, m, d);
    return true;
}

void mcp_telemetry_day_of(int64_t unix_seconds, char out[11])
{
    time_t t = (time_t)(unix_seconds < 0 ? 0 : unix_seconds);
    struct tm tm;
    if (!zcl_utc_tm(t, &tm) || strftime(out, 11, "%Y-%m-%d", &tm) != 10)
        snprintf(out, 11, "1970-01-01");
}

/* ── paths and bounded copies ─────────────────────────────────────────── */

static void mt_copy(char *dst, size_t cap, const char *src)
{
    size_t n = src ? strlen(src) : 0;
    if (n >= cap)
        n = cap - 1;
    if (n)
        memcpy(dst, src, n);
    dst[n] = '\0';
}

bool mcp_telemetry_dir(const char *datadir, char *out, size_t cap)
{
    int n = (!datadir || !datadir[0] || !out)
                ? -1
                : snprintf(out, cap, "%s/%s", datadir, MCP_TELEMETRY_DIR);
    return n > 0 && (size_t)n < cap;
}

static bool mt_day_path(const char *dir, const char *day, char *out, size_t cap)
{
    int n = snprintf(out, cap, "%s/%s" MT_DAY_SUFFIX, dir, day);
    return n > 0 && (size_t)n < cap;
}

/* "YYYY-MM-DD.jsonl" and nothing else is a day file; the failures mirror and
 * anything an operator dropped in the directory is left alone. */
static bool mt_day_from_name(const char *name, char day[11])
{
    if (strlen(name) != 10 + sizeof(MT_DAY_SUFFIX) - 1 ||
        strcmp(name + 10, MT_DAY_SUFFIX) != 0)
        return false;
    memcpy(day, name, 10);
    day[10] = '\0';
    return mcp_telemetry_day_valid(day);
}

/* ── the writer ───────────────────────────────────────────────────────── */

static struct {
    bool attached, enabled, warned;
    char dd[PATH_MAX]; /* the datadir the writer serves */
    char dir[PATH_MAX]; /* dd/mcp/telemetry */
    char day[11]; /* the day whose file was last opened; "" = none yet */
    unsigned failures;
    char refusal[64]; /* the stash mcp_telemetry_note() fills */
    size_t budget;
} g;

/* Open path and keep it only as a regular file. The last component is never
 * followed through a symlink (O_NOFOLLOW); a FIFO, socket or device never
 * makes the caller wait (O_NONBLOCK, dropped again once the file is known
 * regular); anything else is closed again. *err is 0 or the errno behind a
 * -1: the open's own (ENOENT, ELOOP for a symlink, EISDIR, ENXIO for a FIFO
 * nobody reads, ...) or EINVAL for what opened but is not a regular file.
 * flags carry the direction and the rest. */
static int mt_open_regular(const char *path, int flags, int *err)
{
    *err = 0;
    int fd = open(path, flags | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        *err = errno ? errno : EIO;
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        *err = errno ? errno : EIO;
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        *err = EINVAL;
        return -1;
    }
#if !defined(_WIN32) /* no fcntl there, and O_NONBLOCK is 0 above */
    int fl = fcntl(fd, F_GETFL);
    if (fl >= 0)
        (void)fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
#endif
    return fd;
}

/* path open for reading as a regular file, or false with *out NULL: *empty
 * is then true when there is simply nothing to read there (absent, a
 * symlink, not a regular file) and false when the path cannot be read and
 * the caller must say so. */
static bool mt_open_read(const char *path, FILE **out, bool *empty)
{
    *out = NULL;
    *empty = false;
    int err = 0;
    int fd = mt_open_regular(path, O_RDONLY, &err);
    if (fd < 0) {
        *empty = err == ENOENT || err == ELOOP || err == EINVAL;
        return false;
    }
    *out = fdopen(fd, "r");
    if (!*out)
        close(fd);
    return *out != NULL;
}

static long mt_read_stored(const char *dir)
{
    char path[PATH_MAX], text[32];
    if (snprintf(path, sizeof path, "%s/" MT_FAILURES_FILE, dir) >=
        (int)sizeof path)
        return 0;
    FILE *f;
    bool empty;
    if (!mt_open_read(path, &f, &empty))
        return 0;
    bool got = fgets(text, sizeof text, f) != NULL;
    fclose(f);
    if (!got)
        return 0;
    char *end = NULL;
    long v = strtol(text, &end, 10);
    return end != text && v > 0 && v <= (long)UINT_MAX ? v : 0;
}

/* The whole buffer, retrying EINTR; *err is 0 or the errno that stopped it. */
static bool mt_write_all(int fd, const char *buf, size_t n, int *err)
{
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w <= 0) {
            if (w < 0 && errno == EINTR)
                continue;
            break;
        }
        off += (size_t)w;
    }
    *err = off == n ? 0 : (errno ? errno : EIO);
    return off == n;
}

/* Best effort: the live count into <dir>/writer_failures, so a summary read
 * from another process can report failures this one saw. Runs on the serve
 * loop inside record(), so it takes the regular-file open like every other
 * path here: a symlink or a FIFO there is left alone, never written through
 * or waited for. */
static void mt_mirror(void)
{
    char path[PATH_MAX], text[32];
    if (snprintf(path, sizeof path, "%s/" MT_FAILURES_FILE, g.dir) >=
        (int)sizeof path)
        return;
    int n = snprintf(text, sizeof text, "%u\n", g.failures);
    int err;
    int fd = mt_open_regular(path, O_WRONLY | O_CREAT | O_TRUNC, &err);
    if (fd < 0)
        return;
    (void)mt_write_all(fd, text, (size_t)n, &err);
    close(fd);
}

static void mt_failed(int err)
{
    g.failures++;
    mt_mirror();
    if (g.warned)
        return;
    g.warned = true;
    LOG_WARN(MT_TAG,
             "telemetry write failed (errno=%d); check free disk space and "
             "write access to the datadir's mcp/telemetry directory. Further "
             "failures are counted without repeated warnings; writer_failures "
             "stores the count when it can be written",
             err);
}

void mcp_telemetry_attach(const char *datadir)
{
    const char *env = getenv(MCP_TELEMETRY_ENV);
    g.dir[0] = '\0';
    g.dd[0] = '\0';
    g.day[0] = '\0';
    g.warned = false;
    g.refusal[0] = '\0';
    g.budget = 0;
    g.enabled = !(env && strcmp(env, "0") == 0);
    g.failures = 0;
    /* The stored count is read only when writing is on: the kill switch
     * covers every path the writer touches. */
    if (g.enabled && datadir && datadir[0] &&
        mcp_telemetry_dir(datadir, g.dir, sizeof g.dir)) {
        mt_copy(g.dd, sizeof g.dd, datadir);
        g.failures = (unsigned)mt_read_stored(g.dir);
    }
    g.attached = true;
}

/* Whether the datadir the writer serves exists. Checked at every record,
 * not at attach: the datadir may well appear later in the server's life. */
static bool mt_datadir_present(void)
{
    struct stat st;
    return stat(g.dd, &st) == 0 && S_ISDIR(st.st_mode);
}

void mcp_telemetry_note(const char *refusal_code, size_t budget_bytes)
{
    mt_copy(g.refusal, sizeof g.refusal, refusal_code);
    g.budget = budget_bytes;
}

unsigned mcp_telemetry_writer_failures(void)
{
    return g.failures;
}

/* The first tools/call content text, or NULL. */
static const char *mt_text(const struct json_value *reply)
{
    const struct json_value *content = json_get(json_get(reply, "result"),
                                                "content");
    const struct json_value *text =
        (content && content->type == JSON_ARR && content->num_children)
            ? json_get(&content->children[0], "text")
            : NULL;
    return text && text->type == JSON_STR ? json_get_str(text) : NULL;
}

/* mcp_cap_text opens a cut object with {"truncated":true and ends a cut
 * non-object with "\n[truncated: "; the marker is never in an uncut reply. */
static bool mt_truncated_text(const char *text)
{
    return text && (strncmp(text, "{\"truncated\":true", 17) == 0 ||
                    strstr(text, "\n[truncated: ") != NULL);
}

/* The refusal the server answered with, when it refused by policy or
 * budget: the authority's stash first; else the typed data.code a JSON-RPC
 * error carries (initialize refused); else the one budget refusal a reply
 * can carry without a frame to describe it — a frame over the size limit
 * arrives as no frame at all and is answered -32600. */
static void mt_refusal(const char *stash, const struct json_value *reply,
                       bool no_frame, char out[64])
{
    mt_copy(out, 64, stash);
    const struct json_value *error = json_get(reply, "error");
    if (out[0] || !error || error->type != JSON_OBJ)
        return;
    const struct json_value *code = json_get(json_get(error, "data"), "code");
    if (code && code->type == JSON_STR) {
        mt_copy(out, 64, json_get_str(code));
    } else if (no_frame &&
               json_get_int(json_get(error, "code")) == MCP_ERR_INVALID_REQUEST) {
        mt_copy(out, 64, "FRAME_TOO_LARGE");
    }
}

/* A frame that parses to one JSON object. */
static bool mt_parse(struct json_value *v, const char *text, size_t len)
{
    return text && len > 0 && json_read(v, text, len) && v->type == JSON_OBJ;
}

/* The record's stamp: ISO-8601 UTC at second precision, the node-log shape. */
static void mt_stamp(int64_t now_s, char ts[24])
{
    struct tm tm;
    if (!zcl_utc_tm((time_t)now_s, &tm) ||
        strftime(ts, 24, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0)
        mt_copy(ts, 24, "1970-01-01T00:00:00Z");
}

/* A closed measurement vocabulary, independent of dispatch authority.
 * Only constants from this table reach the day file or summary keys. */
const char *const mcp_telemetry_code_names[MCP_TELEMETRY_CODE_SLOTS] = {
    NULL, "identity", "guide", "capsule", "tests", "impact", "packet",
    "find", "body", "refs", "link-inputs"
};

static unsigned mt_code_sub(const char *method, const char *tool,
                            const struct json_value *sub)
{
    if (!sub || sub->type != JSON_STR || strcmp(method, "tools/call") ||
        strcmp(tool, "z23_code"))
        return 0;
    for (unsigned i = 1; i < MCP_TELEMETRY_CODE_SLOTS; i++)
        if (strcmp(json_get_str(sub), mcp_telemetry_code_names[i]) == 0)
            return i;
    return 0;
}

/* A record's fields, rendered, before they become one JSON line. */
struct mt_rec {
    unsigned code_sub;
    char ts[24], session[128], method[64], tool[64], refusal[64];
    bool is_call, ok, is_error, truncated;
    int64_t elapsed_us, reply_bytes, budget_bytes;
};

/* From the request frame: the method (MCP_TELEMETRY_UNPARSED when there is
 * no parsable frame) and, for a tools/call, the tool name. */
static void mt_rec_request(struct mt_rec *rec, const struct json_value *f,
                           bool have_frame)
{
    const struct json_value *v = have_frame ? json_get(f, "method") : NULL;
    mt_copy(rec->method, sizeof rec->method,
            v && v->type == JSON_STR ? json_get_str(v)
                                     : MCP_TELEMETRY_UNPARSED);
    rec->is_call = strcmp(rec->method, "tools/call") == 0;
    const struct json_value *params = rec->is_call ? json_get(f, "params") : NULL;
    v = json_get(params, "name");
    mt_copy(rec->tool, sizeof rec->tool,
            v && v->type == JSON_STR ? json_get_str(v) : "");
    rec->code_sub = mt_code_sub(rec->method, rec->tool,
                                json_get(json_get(params, "arguments"), "sub"));
}

/* From the reply frame: whether the call succeeded, the refusal it was
 * answered by, the budget it was held to and whether the cap cut it. */
static void mt_rec_reply(struct mt_rec *rec, const struct json_value *r,
                         bool have_reply, bool no_frame, const char *stash,
                         size_t budget)
{
    const struct json_value *v = json_get(json_get(r, "result"), "isError");
    rec->is_error = v && v->type == JSON_BOOL && v->val.b;
    rec->ok = have_reply && json_get(r, "error") == NULL && !rec->is_error;
    /* Only a tools/call passes through the authority, so only a tools/call
     * can consume the stash; anything else that lingered from a frame the
     * server never recorded stays behind. */
    mt_refusal(rec->is_call ? stash : NULL, r, no_frame, rec->refusal);
    rec->truncated = rec->is_call && mt_truncated_text(mt_text(r));
    rec->budget_bytes = rec->is_call ? (int64_t)budget : 0;
}

/* The JSON object of one record, its fields in the documented order. */
static bool mt_rec_json(const struct mt_rec *rec, struct json_value *line)
{
    json_set_object(line);
    bool ok = json_push_kv_str(line, "ts", rec->ts) &&
              json_push_kv_str(line, "session", rec->session) &&
              json_push_kv_str(line, "method", rec->method);
    if (rec->is_call)
        ok &= json_push_kv_str(line, "tool", rec->tool);
    if (rec->code_sub)
        ok &= json_push_kv_str(line, "code_sub", mcp_telemetry_code_names[rec->code_sub]);
    ok &= json_push_kv_bool(line, "ok", rec->ok) &&
          json_push_kv_bool(line, "is_error", rec->is_error) &&
          json_push_kv_int(line, "elapsed_us", rec->elapsed_us) &&
          json_push_kv_int(line, "reply_bytes", rec->reply_bytes) &&
          json_push_kv_int(line, "budget_bytes", rec->budget_bytes) &&
          json_push_kv_bool(line, "truncated", rec->truncated);
    if (rec->refusal[0])
        ok &= json_push_kv_str(line, "refusal", rec->refusal);
    return ok;
}

/* One record line, newline included; 0 when it does not fit. `now_s` is the
 * wall-clock second the record is stamped with — read once by the caller so
 * the stamp and the day file it lands in cannot straddle midnight. */
static size_t mt_line(const char *frame, size_t frame_len, const char *reply,
                      size_t reply_len, int64_t started_us, int64_t now_s,
                      const char *stash, size_t budget, char *out, size_t cap)
{
    struct json_value f, r, line;
    struct mt_rec rec = {0};
    json_init(&f);
    json_init(&r);
    json_init(&line);
    bool have_frame = mt_parse(&f, frame, frame_len);
    bool have_reply = reply_len <= INT64_MAX && mt_parse(&r, reply, reply_len);
    mt_rec_request(&rec, &f, have_frame);
    mt_rec_reply(&rec, &r, have_reply, frame == NULL, stash, budget);
    mt_stamp(now_s, rec.ts);
    const char *env = zcl_native_agent_session_env();
    mt_copy(rec.session, sizeof rec.session, env ? env : "");
    rec.elapsed_us = platform_time_monotonic_us() - started_us;
    if (rec.elapsed_us < 0)
        rec.elapsed_us = 0;
    rec.reply_bytes = (int64_t)reply_len;

    bool ok = mt_rec_json(&rec, &line);
    size_t n = ok ? json_write(&line, out, cap) : 0;
    json_free(&line);
    json_free(&r);
    json_free(&f);
    if (!n || n + 1 >= cap)
        return 0;
    out[n++] = '\n';
    out[n] = '\0';
    return n;
}

/* The day file for appending, making <datadir>/mcp/telemetry when it is not
 * there yet; -1 with *err set when it cannot be had as a regular file. The
 * open runs on the serve loop before the reply goes out, so a FIFO planted
 * as the day file costs the record, never the reply. */
static int mt_open_day(const char *path, int *err)
{
    int fd = mt_open_regular(path, O_WRONLY | O_APPEND | O_CREAT, err);
    if (fd < 0 && *err == ENOENT) {
        struct zcl_result made = zcl_mkdir_p(g.dir, 0700);
        if (!made.ok) {
            *err = errno ? errno : EIO;
            return -1;
        }
        fd = mt_open_regular(path, O_WRONLY | O_APPEND | O_CREAT, err);
    }
    return fd;
}

static bool mt_append(const char *day, const char *line, size_t n, int *err)
{
    char path[PATH_MAX];
    *err = 0;
    if (!mt_day_path(g.dir, day, path, sizeof path)) {
        *err = ENAMETOOLONG;
        return false;
    }
    int fd = mt_open_day(path, err);
    if (fd < 0)
        return false;
    bool ok = mt_write_all(fd, line, n, err);
    if (close(fd) != 0 && ok) {
        ok = false;
        *err = errno ? errno : EIO;
    }
    return ok;
}

/* Remove every day file older than MCP_TELEMETRY_KEEP_DAYS. Today's own
 * file is never a candidate: its age is zero by construction. */
static void mt_rotate(const char *today)
{
    long now = mcp_telemetry_day_number(today);
    DIR *d = now < 0 ? NULL : opendir(g.dir);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        char day[11], path[PATH_MAX];
        if (!mt_day_from_name(e->d_name, day) ||
            now - mcp_telemetry_day_number(day) <= MCP_TELEMETRY_KEEP_DAYS ||
            !mt_day_path(g.dir, day, path, sizeof path))
            continue;
        (void)unlink(path);
    }
    closedir(d);
}

void mcp_telemetry_record(const char *frame, size_t frame_len,
                          const char *reply, size_t reply_len,
                          int64_t started_us)
{
    char refusal[64], line[MT_LINE_MAX], day[11];
    size_t budget = g.budget;
    memcpy(refusal, g.refusal, sizeof refusal);
    g.refusal[0] = '\0';
    g.budget = 0;
    if (!g.attached || !g.enabled || !g.dir[0] || !mt_datadir_present())
        return;
    int64_t now_ms = clock_now_wall_ms();
    mcp_telemetry_day_of(now_ms / 1000, day);
    size_t n = mt_line(frame, frame_len, reply, reply_len, started_us,
                       now_ms / 1000, refusal, budget, line, sizeof line);
    if (!n) {
        mt_failed(EOVERFLOW);
        return;
    }
    if (strcmp(day, g.day) != 0) {
        mt_rotate(day);
        mt_copy(g.day, sizeof g.day, day);
    }
    int err = 0;
    if (!mt_append(day, line, n, &err))
        mt_failed(err);
}

/* ── the reader ───────────────────────────────────────────────────────── */

bool mcp_telemetry_parse(const char *line, size_t len,
                         struct mcp_telemetry_record *out)
{
    struct json_value v;
    json_init(&v);
    if (!out || !json_read(&v, line, len) || v.type != JSON_OBJ) {
        json_free(&v);
        return false;
    }
    const struct json_value *method = json_get(&v, "method");
    if (!method || method->type != JSON_STR) {
        json_free(&v);
        return false;
    }
    struct mcp_telemetry_record r;
    memset(&r, 0, sizeof r);
    const struct json_value *ts = json_get(&v, "ts");
    const struct json_value *session = json_get(&v, "session");
    const struct json_value *tool = json_get(&v, "tool");
    const struct json_value *refusal = json_get(&v, "refusal");
    mt_copy(r.ts, sizeof r.ts, ts && ts->type == JSON_STR ? json_get_str(ts) : "");
    mt_copy(r.session, sizeof r.session,
            session && session->type == JSON_STR ? json_get_str(session) : "");
    mt_copy(r.method, sizeof r.method, json_get_str(method));
    if (tool && tool->type == JSON_STR) {
        r.has_tool = true;
        mt_copy(r.tool, sizeof r.tool, json_get_str(tool));
    }
    r.code_sub = mt_code_sub(r.method, r.tool, json_get(&v, "code_sub"));
    if (refusal && refusal->type == JSON_STR) {
        r.has_refusal = true;
        mt_copy(r.refusal, sizeof r.refusal, json_get_str(refusal));
    }
    r.ok = json_get_bool(json_get(&v, "ok"));
    r.is_error = json_get_bool(json_get(&v, "is_error"));
    r.truncated = json_get_bool(json_get(&v, "truncated"));
    r.elapsed_us = json_get_int(json_get(&v, "elapsed_us"));
    r.reply_bytes = json_get_int(json_get(&v, "reply_bytes"));
    r.budget_bytes = json_get_int(json_get(&v, "budget_bytes"));
    json_free(&v);
    *out = r;
    return true;
}

/* One line of a day file into buf, without its newline; false at end of
 * file. *whole says the newline was found: a line longer than buf (not
 * ours) comes back cut, after reading on to its newline. */
static bool mt_read_line(FILE *f, char *buf, size_t cap, size_t *len,
                         bool *whole)
{
    if (!fgets(buf, (int)cap, f))
        return false;
    *len = strlen(buf);
    *whole = *len > 0 && buf[*len - 1] == '\n';
    if (*whole) {
        buf[--*len] = '\0';
        return true;
    }
    int c;
    while ((c = fgetc(f)) != EOF && c != '\n') {
    }
    return true;
}

bool mcp_telemetry_scan_day(const char *dir, const char *day,
                            bool (*on_record)(const struct mcp_telemetry_record *,
                                              const char *line, size_t len,
                                              void *ctx),
                            void *ctx, long *lines, long *unreadable)
{
    char path[PATH_MAX], buf[MT_SCAN_LINE];
    if (lines)
        *lines = 0;
    if (unreadable)
        *unreadable = 0;
    if (!mcp_telemetry_day_valid(day) ||
        !mt_day_path(dir, day, path, sizeof path))
        return false;
    FILE *f;
    bool empty = false;
    /* Nothing to read — absent, a symlink, or not a regular file — is an
     * empty day; anything else is the day's to report. */
    if (!mt_open_read(path, &f, &empty))
        return empty;
    long n = 0, bad = 0;
    for (;;) {
        size_t len;
        bool whole;
        struct mcp_telemetry_record r;
        if (!mt_read_line(f, buf, sizeof buf, &len, &whole))
            break;
        n++;
        /* A cut line (not ours) or one the writer did not finish: count it
         * and go on. */
        if (!whole || !mcp_telemetry_parse(buf, len, &r)) {
            bad++;
            continue;
        }
        r.line = n;
        if (on_record && !on_record(&r, buf, len, ctx))
            break;
    }
    bool ok = !ferror(f);
    fclose(f);
    if (lines)
        *lines = n;
    if (unreadable)
        *unreadable = bad;
    return ok;
}

void mcp_telemetry_tally_init(struct mcp_telemetry_tally *t)
{
    if (t)
        memset(t, 0, sizeof *t);
}

void mcp_telemetry_tally_free(struct mcp_telemetry_tally *t)
{
    if (!t)
        return;
    free(t->elapsed);
    t->elapsed = NULL;
    t->elapsed_n = t->elapsed_cap = 0;
}

/* Count one name, or fold it into "(other)" once the map is full or the
 * name is empty or too long for a key. */
static void mt_tally_key(struct mcp_telemetry_key_count *keys, size_t *n,
                         long *other, const char *name)
{
    if (!name[0] || strlen(name) >= MCP_TELEMETRY_KEY_MAX) {
        (*other)++;
        return;
    }
    for (size_t i = 0; i < *n; i++) {
        if (strcmp(keys[i].key, name) == 0) {
            keys[i].count++;
            return;
        }
    }
    if (*n >= MCP_TELEMETRY_KEYS_MAX) {
        (*other)++;
        return;
    }
    mt_copy(keys[*n].key, MCP_TELEMETRY_KEY_MAX, name);
    keys[*n].count = 1;
    (*n)++;
}

/* Day files can contain malformed counters. Never wrap accumulated costs. */
static void mt_cost_add(int64_t *sum, int64_t amount)
{
    if (amount > 0)
        *sum = *sum > INT64_MAX - amount ? INT64_MAX : *sum + amount;
}

void mcp_telemetry_tally_feed(struct mcp_telemetry_tally *t,
                              const struct mcp_telemetry_record *r)
{
    if (!t || !r)
        return;
    t->calls++;
    t->errors += !r->ok;
    t->refusals += r->has_refusal;
    t->truncations += r->truncated;
    mt_cost_add(&t->reply_bytes_total, r->reply_bytes);
    if (r->code_sub && r->code_sub < MCP_TELEMETRY_CODE_SLOTS) {
        struct mcp_telemetry_cost *c = &t->code_subs[r->code_sub];
        c->calls++;
        c->errors += !r->ok;
        mt_cost_add(&c->elapsed_us, r->elapsed_us);
        mt_cost_add(&c->reply_bytes, r->reply_bytes);
    }
    if (r->reply_bytes > t->reply_bytes_max)
        t->reply_bytes_max = r->reply_bytes;
    if (r->has_tool)
        mt_tally_key(t->tools, &t->tools_n, &t->tools_other, r->tool);
    mt_tally_key(t->methods, &t->methods_n, &t->methods_other, r->method);
    if (r->has_refusal)
        mt_tally_key(t->refusal_codes, &t->refusal_codes_n,
                     &t->refusal_codes_other, r->refusal);
    if (t->elapsed_n == t->elapsed_cap && !t->oom) {
        size_t cap = t->elapsed_cap ? t->elapsed_cap * 2 : 256;
        int64_t *grown = zcl_realloc(t->elapsed, cap * sizeof *grown,
                                     "mcp-telemetry/elapsed");
        if (!grown) {
            t->oom = true;
            return;
        }
        t->elapsed = grown;
        t->elapsed_cap = cap;
    }
    if (!t->oom)
        t->elapsed[t->elapsed_n++] = r->elapsed_us;
}

static bool mt_feed_one(const struct mcp_telemetry_record *r, const char *line,
                        size_t len, void *ctx)
{
    (void)line;
    (void)len;
    mcp_telemetry_tally_feed(ctx, r);
    return true;
}

bool mcp_telemetry_tally_day(struct mcp_telemetry_tally *t, const char *dir,
                             const char *day)
{
    long lines = 0, bad = 0;
    if (!t || !mcp_telemetry_scan_day(dir, day, mt_feed_one, t, &lines, &bad))
        return false;
    t->unreadable += bad;
    t->days += lines > 0;
    return true;
}

/* Sign only: a difference could overflow. */
static int mt_cmp_i64(const void *a, const void *b)
{
    const int64_t *x = a, *y = b;
    return (*x > *y) - (*x < *y);
}

/* Nearest rank: the ceil(p% x N)-th smallest value. */
static size_t mt_rank(size_t n, unsigned pct)
{
    size_t k = (n * pct + 99) / 100;
    return k ? k - 1 : 0;
}

bool mcp_telemetry_tally_elapsed(const struct mcp_telemetry_tally *t,
                                 int64_t p[3])
{
    if (!t || !p || !t->elapsed_n || t->oom)
        return false;
    int64_t *sorted = zcl_malloc(t->elapsed_n * sizeof *sorted,
                                 "mcp-telemetry/percentiles");
    if (!sorted)
        return false;
    memcpy(sorted, t->elapsed, t->elapsed_n * sizeof *sorted);
    qsort(sorted, t->elapsed_n, sizeof *sorted, mt_cmp_i64);
    p[0] = sorted[mt_rank(t->elapsed_n, 50)];
    p[1] = sorted[mt_rank(t->elapsed_n, 95)];
    p[2] = sorted[t->elapsed_n - 1];
    free(sorted);
    return true;
}

long mcp_telemetry_stored_writer_failures(const char *dir)
{
    return dir && dir[0] ? mt_read_stored(dir) : 0;
}
