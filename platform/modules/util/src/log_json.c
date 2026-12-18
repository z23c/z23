/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Implementation of the structured JSON log helper. */

#include "platform/time_compat.h"
#include "base/utc_tm.h"
#include "util/log_json.h"
#include "util/util.h"

#include <stdatomic.h>
#include <stdbool.h>

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static const char *level_name(enum log_json_level level)
{
    switch (level) {
    case LOG_JSON_INFO:  return "info";
    case LOG_JSON_WARN:  return "warn";
    case LOG_JSON_ERROR: return "error";
    }
    return "info";
}

/* Two-byte JSON escapes: input byte mapped to the character written
 * after the backslash. */
static const struct {
    unsigned char code;
    char letter;
} json_escape_table[] = {
    { '\\', '\\' },
    { '"',  '"'  },
    { '\b', 'b'  },
    { '\f', 'f'  },
    { '\n', 'n'  },
    { '\r', 'r'  },
    { '\t', 't'  },
};

/* Second character of the two-byte JSON escape for `c`, or 0 when `c`
 * has no two-byte escape. */
static char json_escape_letter(unsigned char c)
{
    for (size_t i = 0; i < sizeof(json_escape_table) / sizeof(json_escape_table[0]); i++) {
        if (json_escape_table[i].code == c) return json_escape_table[i].letter;
    }
    return 0;
}

/* Append the six-byte \uXXXX escape for control byte `c` at out[pos].
 * Returns the new position, or (size_t)-1 when it does not fit. */
static size_t append_unicode_escape(char *out, size_t cap, size_t pos,
                                    unsigned char c)
{
    if (pos >= cap || cap - pos < 7) return (size_t)-1;
    int n = snprintf(out + pos, cap - pos, "\\u%04x", (unsigned int)c);
    if (n < 0 || (size_t)n >= cap - pos) return (size_t)-1;
    return pos + (size_t)n;
}

size_t log_json_escape(char *out, size_t cap, const char *in)
{
    if (!out || cap == 0) return 0;
    if (!in) { out[0] = '\0'; return 0; }

    size_t pos = 0;
    for (size_t i = 0; in[i] != '\0' && cap - pos > 1; i++) {
        unsigned char c = (unsigned char)in[i];
        char letter = json_escape_letter(c);
        if (letter != '\0') {
            if (cap - pos < 3) goto done;
            out[pos++] = '\\';
            out[pos++] = letter;
        } else if (c < 0x20) {
            size_t next = append_unicode_escape(out, cap, pos, c);
            if (next == (size_t)-1) goto done;
            pos = next;
        } else {
            out[pos++] = (char)c;
        }
    }
done:
    out[pos] = '\0';
    return pos;
}

/* A partial fields fragment cannot be embedded in a valid JSON envelope. */
static bool render_json_fields(char *fields, size_t cap, const char *fmt,
                                va_list ap)
{
    fields[0] = '\0';
    if (!fmt || !*fmt) return true;
    int n = vsnprintf(fields, cap, fmt, ap);
    return n >= 0 && (size_t)n < cap;
}

/* Build the JSON line into `buf`.  Returns bytes written excluding NUL.
 * Used by both log_jsonf() (which then forwards to LogPrintStr) and the
 * unit tests (via log_json_format()). */
static size_t format_v(char *buf, size_t cap, enum log_json_level level,
                        const char *event, const char *fields_fmt,
                        va_list ap, char *fields, size_t fields_cap)
{
    if (!buf || cap == 0) return 0;
    buf[0] = '\0';

    /* ISO-8601 microsecond timestamp in UTC. */
    struct timespec t;
    if (platform_time_realtime_timespec(&t) != 0) {
        t.tv_sec = 0;
        t.tv_nsec = 0;
    }
    struct tm tm;
    char ts[64];
    int ts_n = zcl_utc_tm(t.tv_sec, &tm)
        ? (int)strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tm) : 0;
    if (ts_n <= 0) memcpy(ts, "1970-01-01T00:00:00", 20);

    char ev_safe[64];
    log_json_escape(ev_safe, sizeof(ev_safe), event ? event : "");

    /* Render the caller-supplied fields into a stack buffer first so
     * we know whether to emit a leading comma between "event" and the
     * fields.  An empty fields_fmt or fmt that produces nothing skips
     * the comma entirely. */
    if (!render_json_fields(fields, fields_cap, fields_fmt, ap)) return 0;

    int n;
    if (fields[0] != '\0') {
        n = snprintf(buf, cap,
                     "{\"ts\":\"%s.%06ldZ\",\"level\":\"%s\","
                     "\"event\":\"%s\",%s}\n",
                     ts, t.tv_nsec / 1000, level_name(level),
                     ev_safe, fields);
    } else {
        n = snprintf(buf, cap,
                     "{\"ts\":\"%s.%06ldZ\",\"level\":\"%s\","
                     "\"event\":\"%s\"}\n",
                     ts, t.tv_nsec / 1000, level_name(level), ev_safe);
    }
    if (n < 0 || (size_t)n >= cap) {
        buf[0] = '\0';
        return 0;
    }
    return (size_t)n;
}

/* ── Mirror hook ───────────────────────────────────────────────
 * One optional observer of every emitted line (NULL by default; the
 * trace module installs the OTLP log mirror).  Hook-off cost on the log
 * path is one atomic pointer load. */
static _Atomic(log_json_mirror_fn) g_mirror = NULL;

/* Set while the hook runs, so a line it emits is not mirrored again. */
static _Thread_local bool tls_mirroring = false;

void log_json_set_mirror(log_json_mirror_fn fn)
{
    g_mirror = fn;
}

bool log_json_mirror_installed(void)
{
    return g_mirror != NULL;
}

static void log_json_mirror(log_json_mirror_fn fn, enum log_json_level level,
                            const char *event, const char *fields)
{
    char ev[64];
    if (tls_mirroring) return;
    const char *source = event ? event : "";
    size_t n = 0;
    while (n < sizeof(ev) - 1 && source[n]) n++;
    memcpy(ev, source, n);
    ev[n] = '\0';
    tls_mirroring = true;
    fn(level, ev, fields);
    tls_mirroring = false;
}

void log_jsonf(enum log_json_level level, const char *event,
                const char *fields_fmt, ...)
{
    char line[2048];
    char fields[1536];
    va_list ap;
    va_start(ap, fields_fmt);
    size_t n = format_v(line, sizeof(line), level, event, fields_fmt, ap,
                        fields, sizeof(fields));
    va_end(ap);
    if (n > 0) {
        (void)LogPrintStr(line);
        log_json_mirror_fn fn = g_mirror;
        if (fn) log_json_mirror(fn, level, event, fields);
    }
}

size_t log_json_format(char *buf, size_t cap, enum log_json_level level,
                        const char *event, const char *fields_fmt, ...)
{
    va_list ap;
    char fields[1536];
    va_start(ap, fields_fmt);
    size_t n = format_v(buf, cap, level, event, fields_fmt, ap,
                        fields, sizeof(fields));
    va_end(ap);
    return n;
}

