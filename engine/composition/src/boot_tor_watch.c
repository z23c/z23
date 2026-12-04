/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * boot_tor_watch — see config/boot_tor_watch.h for the contract. */

#include "config/boot_tor_watch.h"

#include "net/tor_integration.h"
#include "util/log_macros.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* The armed instance, published for the tor_start_failed condition (whose
 * detect/remedy hooks take no context by construction). A registry POINTER,
 * not state: every mutable field lives in the caller's struct boot_svc_ctx.
 * Same shape as app_runtime_set_current() in config/runtime.h. */
static _Atomic(struct boot_tor_watch *) g_tor_watch;

/* Longest path accepted before fopen. Longer input is refused, not truncated. */
enum { TOR_WATCH_PATH_MAX = 4096 };

/* ── Clock arithmetic ──────────────────────────────────────────────── */

/* Both operands are non-negative, so the bound check itself cannot overflow. */
static bool tor_i64_add_pos(int64_t a, int64_t b, int64_t *out)
{
    if (!out || a < 0 || b < 0)
        return false;
    if (a > INT64_MAX - b)
        return false;
    *out = a + b;
    return true;
}

static bool tor_i64_mul_pos(int64_t a, int64_t b, int64_t *out)
{
    if (!out || b <= 0 || a < 0)
        return false;
    if (a > INT64_MAX / b)
        return false;
    *out = a * b;
    return true;
}

/* Elapsed settle time. A backward or negative sample is not settled and is
 * not subtracted, so it cannot wrap into a huge positive elapsed. */
static bool tor_up_settled(int64_t now_us, int64_t last_us)
{
    if (now_us < 0 || last_us < 0)
        return false;
    if (now_us < last_us)
        return false;
    return now_us - last_us >= BOOT_TOR_UP_SETTLE_US;
}

/* ── Pure helpers ──────────────────────────────────────────────────── */

int64_t boot_tor_watch_delay_us(int attempts)
{
    if (attempts <= 0)
        return BOOT_TOR_RETRY_FIRST_US;
    int64_t delay = BOOT_TOR_RETRY_FIRST_US;
    for (int i = 0; i < attempts; i++) {
        int64_t grown = 0;
        if (delay >= BOOT_TOR_RETRY_CAP_US ||
            !tor_i64_mul_pos(delay, BOOT_TOR_RETRY_GROWTH, &grown) ||
            grown >= BOOT_TOR_RETRY_CAP_US)
            return BOOT_TOR_RETRY_CAP_US;
        delay = grown;
    }
    return delay;
}

const char *boot_tor_fault_name(enum boot_tor_fault fault)
{
    switch (fault) {
    case BOOT_TOR_FAULT_NONE:           return "none";
    case BOOT_TOR_FAULT_PORT_IN_USE:    return "port_in_use";
    case BOOT_TOR_FAULT_DATADIR:        return "datadir";
    case BOOT_TOR_FAULT_CONFIG_INVALID: return "config_invalid";
    case BOOT_TOR_FAULT_EXITED:         return "exited";
    case BOOT_TOR_FAULT_START_LIMIT:    return "start_limit";
    }
    return "exited";
}

enum boot_tor_fault boot_tor_fault_classify(const char *line)
{
    if (!line)
        return BOOT_TOR_FAULT_EXITED;
    /* Bind failure first: it is the CAUSE that the later config lines are
     * only the consequence of. */
    if (strstr(line, "Address already in use") ||
        strstr(line, "Could not bind to"))
        return BOOT_TOR_FAULT_PORT_IN_USE;
    if (strstr(line, "Permission denied") ||
        strstr(line, "DataDirectory") ||
        strstr(line, "lock file") ||
        strstr(line, "Could not open"))
        return BOOT_TOR_FAULT_DATADIR;
    if (strstr(line, "parse/validate config") ||
        strstr(line, "Reading config failed") ||
        strstr(line, "Unknown option"))
        return BOOT_TOR_FAULT_CONFIG_INVALID;
    return BOOT_TOR_FAULT_EXITED;
}

/* ── Onion redaction ───────────────────────────────────────────────── */

static bool tor_redact_is_base32(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7');
}

static void tor_redact_put(char *out, size_t cap, size_t *o,
                           const char *src, size_t n)
{
    for (size_t i = 0; i < n && *o + 1 < cap; i++)
        out[(*o)++] = src[i];
}

/* Length of the onion token starting at `s`, or 0 when there is none:
 * a base32 run followed by ".onion", or a bare 56-char v3 address. */
static size_t tor_redact_onion_span(const char *s)
{
    size_t run = 0;
    while (tor_redact_is_base32(s[run]))
        run++;
    if (run >= 16 && strncmp(s + run, ".onion", 6) == 0)
        return run + 6;
    if (run >= 56)
        return run;
    return 0;
}

bool boot_tor_redact_onion(const char *line, char *out, size_t cap)
{
    if (!out || cap == 0)
        return false;
    out[0] = '\0';
    if (!line)
        return true;

    size_t o = 0;
    for (size_t i = 0; line[i] && o + 1 < cap;) {
        size_t span = tor_redact_onion_span(line + i);
        if (span > 0) {
            tor_redact_put(out, cap, &o, "<onion>", 7);
            i += span;
            continue;
        }
        /* Not an onion: copy the whole base32 run in one go so the scan
         * cannot re-inspect its interior and mistake a suffix for an
         * address. */
        size_t run = 0;
        while (tor_redact_is_base32(line[i + run]))
            run++;
        if (run == 0)
            run = 1;
        tor_redact_put(out, cap, &o, line + i, run);
        i += run;
    }
    out[o] = '\0';
    return true;
}

/* ── bounded copy and tor.log scan ─────────────────────────────────── */

/* `cap` counts the trailing NUL. Control bytes are refused: a datadir or
 * log path is a single path, never a multi-line or truncated prefix. */
static bool tor_path_fits(const char *text, size_t cap)
{
    if (!text || cap == 0u)
        return false;
    size_t n = 0;
    while (text[n] != '\0') {
        unsigned char c = (unsigned char)text[n];
        if (c < 0x20u || c == 0x7fu)
            return false;
        n++;
        if (n >= cap)
            return false;
    }
    return text[0] != '\0';
}

/* `wrote` is snprintf's return. Truncation or an encoding error clears
 * `out` so a short buffer never keeps a partial label or reason. */
static bool tor_format_fit(char *out, size_t cap, int wrote)
{
    if (!out || cap == 0u)
        return false;
    if (wrote < 0 || (size_t)wrote >= cap) {
        out[0] = '\0';
        return false;
    }
    return true;
}

static bool tor_log_is_warning(const char *line)
{
    return strstr(line, "[warn]") != NULL || strstr(line, "[err]") != NULL;
}

/* Fold one line into the running (class, quote) pair. */
static void tor_log_fold_line(char *line, enum boot_tor_fault *best,
                              char *out, size_t cap)
{
    if (!tor_log_is_warning(line))
        return;
    enum boot_tor_fault got = boot_tor_fault_classify(line);
    if (*best != BOOT_TOR_FAULT_NONE && got >= *best)
        return;
    *best = got;
    (void)boot_tor_redact_onion(line, out, cap);
}

static void tor_reason_clear(char *out, size_t cap)
{
    if (out && cap > 0u)
        out[0] = '\0';
}

static bool tor_log_args_ok(const char *path, char *out, size_t cap,
                            long scan_from)
{
    if (!path || !out || cap == 0u)
        return false;
    if (!tor_path_fits(path, TOR_WATCH_PATH_MAX)) {
        LOG_WARN("onion_tor",
                 "tor log path refused; empty, malformed, or longer than %d",
                 TOR_WATCH_PATH_MAX - 1);
        return false;
    }
    if (scan_from < 0) {
        LOG_WARN("onion_tor", "tor log scan offset %ld refused", scan_from);
        return false;
    }
    return true;
}

static FILE *tor_log_open_at(const char *path, long scan_from)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        LOG_WARN("onion_tor", "tor log unreadable at %s; reason unnamed",
                 path);
        return NULL;
    }
    if (scan_from > 0 && fseek(f, scan_from, SEEK_SET) != 0) {
        LOG_WARN("onion_tor", "tor log seek to %ld failed at %s",
                 scan_from, path);
        (void)fclose(f);
        return NULL;
    }
    return f;
}

static bool tor_log_finish(FILE *f, const char *path)
{
    int bad = ferror(f) != 0;
    if (fclose(f) != 0)
        bad = 1;
    if (bad)
        LOG_WARN("onion_tor", "tor log read failed at %s; reason unnamed",
                 path);
    return bad == 0;
}

/* fgets keeps the newline; a status/blocker string must not carry one. */
static void tor_log_strip_breaks(char *out)
{
    size_t n = strlen(out);
    while (n > 0u && (out[n - 1u] == '\n' || out[n - 1u] == '\r')) {
        n--;
        out[n] = '\0';
    }
}

enum boot_tor_fault boot_tor_log_scan_fault(const char *path, long scan_from,
                                            char *out, size_t cap)
{
    tor_reason_clear(out, cap);
    if (!tor_log_args_ok(path, out, cap, scan_from))
        return BOOT_TOR_FAULT_NONE;

    FILE *f = tor_log_open_at(path, scan_from);
    if (!f)
        return BOOT_TOR_FAULT_NONE;

    enum boot_tor_fault best = BOOT_TOR_FAULT_NONE;
    char line[512];
    while (fgets(line, (int)sizeof(line), f) != NULL)
        tor_log_fold_line(line, &best, out, cap);
    if (!tor_log_finish(f, path)) {
        tor_reason_clear(out, cap);
        return BOOT_TOR_FAULT_NONE;
    }
    tor_log_strip_breaks(out);
    return best;
}

/* Byte offset the scan should start from: the last BOOT_TOR_LOG_TAIL_BYTES
 * of the file, so a log that has appended across many boots does not make
 * the scan quote a dead instance's warning. A failed size check returns 0, which
 * scans from the start rather than seeking to a wrapped offset. */
static long tor_log_tail_offset(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    long size = -1;
    if (fseek(f, 0, SEEK_END) == 0)
        size = ftell(f);
    (void)fclose(f);
    if (size <= (long)BOOT_TOR_LOG_TAIL_BYTES)
        return 0;
    return size - (long)BOOT_TOR_LOG_TAIL_BYTES;
}

/* ── Arm / observe / retry ─────────────────────────────────────────── */

void boot_tor_watch_arm(struct boot_tor_watch *w, const char *datadir,
                        boot_tor_restart_fn restart, void *restart_ctx)
{
    if (!w || !datadir || !restart) {
        LOG_WARN("onion_tor",
                 "tor watch not armed (watch=%d datadir=%d restart=%d); a "
                 "failed Tor start would go unretried",
                 w != NULL, datadir != NULL, restart != NULL);
        return;
    }
    if (atomic_load(&w->armed))
        return;
    if (!tor_path_fits(datadir, sizeof(w->datadir))) {
        w->datadir[0] = '\0';
        LOG_WARN("onion_tor",
                 "tor watch not armed; datadir is empty, malformed, or "
                 "longer than %zu bytes",
                 sizeof(w->datadir) - 1u);
        return;
    }

    memmove(w->datadir, datadir, strlen(datadir) + 1);
    w->restart = restart;
    w->restart_ctx = restart_ctx;
    atomic_store(&w->attempts, 0);
    atomic_store(&w->fault, (int)BOOT_TOR_FAULT_NONE);
    atomic_store(&w->next_attempt_us, 0);
    atomic_store(&w->last_attempt_us, 0);
    atomic_store(&w->armed, true);
    atomic_store(&g_tor_watch, w);
}

void boot_tor_watch_disarm(struct boot_tor_watch *w)
{
    if (!w)
        return;
    /* Unpublish BEFORE clearing: the condition ring can be mid-tick. */
    struct boot_tor_watch *cur = w;
    (void)atomic_compare_exchange_strong(&g_tor_watch, &cur, NULL);
    atomic_store(&w->armed, false);
}

struct boot_tor_watch *boot_tor_watch_current(void)
{
    return atomic_load(&g_tor_watch);
}

bool boot_tor_watch_failed(const struct boot_tor_watch *w)
{
    if (!w || !atomic_load(&w->armed))
        return false;
    /* Both halves come from core's own predicates. is_requested() is sticky
     * until tor_integration_stop(), is_enabled() follows the live thread —
     * so a thread that dies long after boot reads exactly like one that
     * never started. */
    return tor_integration_is_requested() && !tor_integration_is_enabled();
}

static void tor_capture_limit(struct boot_tor_watch *w, char *out, size_t cap)
{
    atomic_store(&w->fault, (int)BOOT_TOR_FAULT_START_LIMIT);
    int n = snprintf(out, cap,
                     "Tor has used all %d starts one process allows; "
                     "restart the node to bring the onion back. The node keeps "
                     "validating.",
                     TOR_MAX_STARTS_IN_PROCESS);
    if (!tor_format_fit(out, cap, n))
        LOG_WARN("onion_tor",
                 "tor start-limit reason does not fit in %zu bytes", cap);
}

static void tor_capture_log(struct boot_tor_watch *w, char *out, size_t cap)
{
    char path[1024];
    enum boot_tor_fault fault = BOOT_TOR_FAULT_EXITED;
    if (tor_log_path(w->datadir, path, sizeof(path))) {
        enum boot_tor_fault seen =
            boot_tor_log_scan_fault(path, tor_log_tail_offset(path), out, cap);
        if (seen != BOOT_TOR_FAULT_NONE)
            fault = seen;
    } else {
        LOG_WARN("onion_tor",
                 "tor log path does not fit under datadir; the Tor failure "
                 "reason stays unquoted");
    }
    atomic_store(&w->fault, (int)fault);
    if (out[0] != '\0')
        return;
    int n = snprintf(out, cap, "embedded Tor exited during startup (%s)",
                     boot_tor_fault_name(fault));
    if (!tor_format_fit(out, cap, n))
        LOG_WARN("onion_tor",
                 "tor exit reason does not fit in %zu bytes", cap);
}

void boot_tor_watch_capture_fault(struct boot_tor_watch *w,
                                  char *out, size_t cap)
{
    if (!out || cap == 0u)
        return;
    out[0] = '\0';
    if (!w)
        return;
    if (tor_integration_start_limit_reached()) {
        tor_capture_limit(w, out, cap);
        return;
    }
    tor_capture_log(w, out, cap);
}

/* Keep clock validation shared by the due check and the retry entry point. */
static bool tor_retry_clock_ok(const struct boot_tor_watch *w, int64_t now_us)
{
    int64_t last = atomic_load(&w->last_attempt_us);
    return last >= 0 && now_us >= last;
}

bool boot_tor_watch_due(const struct boot_tor_watch *w, int64_t now_us)
{
    if (!w || !atomic_load(&w->armed) || tor_integration_start_limit_reached())
        return false;
    if (!tor_retry_clock_ok(w, now_us))
        return false;
    int64_t due = atomic_load(&w->next_attempt_us);
    return due >= 0 && now_us >= due;
}

bool boot_tor_watch_retry(struct boot_tor_watch *w, int64_t now_us)
{
    if (!w || !atomic_load(&w->armed) || !w->restart ||
        tor_integration_start_limit_reached())
        return false;
    if (!tor_retry_clock_ok(w, now_us))
        return false;

    int attempts = atomic_load(&w->attempts);
    if (attempts < 0)
        attempts = 0;
    int64_t delay = boot_tor_watch_delay_us(attempts);
    int64_t next = 0;
    if (!tor_i64_add_pos(now_us, delay, &next))
        return false;

    int stored = attempts;
    if (attempts < INT_MAX)
        stored = attempts + 1;
    atomic_store(&w->attempts, stored);
    atomic_store(&w->last_attempt_us, now_us);
    atomic_store(&w->next_attempt_us, next);

    LOG_WARN("onion_tor",
             "retrying embedded Tor start: attempt=%d reason=%s "
             "next_retry_in=%llds",
             stored,
             boot_tor_fault_name((enum boot_tor_fault)atomic_load(&w->fault)),
             (long long)(delay / 1000000LL));
    bool ok = w->restart(w->restart_ctx);
    if (!ok)
        LOG_WARN("onion_tor",
                 "embedded Tor start attempt %d returned failure; the watch "
                 "keeps retrying", stored);
    return ok;
}

void boot_tor_watch_note_up(struct boot_tor_watch *w)
{
    if (!w)
        return;
    atomic_store(&w->attempts, 0);
    atomic_store(&w->fault, (int)BOOT_TOR_FAULT_NONE);
    atomic_store(&w->next_attempt_us, 0);
}

bool boot_tor_watch_confirm_up(struct boot_tor_watch *w, bool running,
                               int64_t now_us)
{
    if (!running || now_us < 0)
        return false;
    if (w && !tor_up_settled(now_us, atomic_load(&w->last_attempt_us)))
        return false;
    boot_tor_watch_note_up(w);
    return true;
}

/* ── Status leg ────────────────────────────────────────────────────── */

/* The pet thread calls this. A short buffer becomes an empty label, which
 * the ready line omits; this leg does not log. */
static bool tor_status_put(char *out, size_t cap, const char *text)
{
    int n = snprintf(out, cap, "%s", text);
    return tor_format_fit(out, cap, n);
}

void boot_tor_watch_status(const struct boot_tor_watch *w,
                           char *out, size_t cap)
{
    if (!out || cap == 0u)
        return;
    if (!tor_integration_is_requested() && !tor_integration_is_enabled()) {
        (void)tor_status_put(out, cap, "tor=off");
        return;
    }
    if (tor_integration_is_ready() || tor_integration_is_usable()) {
        (void)tor_status_put(out, cap, "tor=ok");
        return;
    }
    if (!w || !atomic_load(&w->armed) || tor_integration_is_enabled()) {
        /* The thread is alive (or the watch is not armed yet): Tor is
         * bootstrapping. That is a different operator answer from "it never
         * came up", which is the whole point of this leg. */
        (void)tor_status_put(out, cap, "tor=starting");
        return;
    }
    enum boot_tor_fault fault = tor_integration_start_limit_reached()
        ? BOOT_TOR_FAULT_START_LIMIT
        : (enum boot_tor_fault)atomic_load(&w->fault);
    int n = snprintf(out, cap, "tor=failed(%s)", boot_tor_fault_name(fault));
    (void)tor_format_fit(out, cap, n);
}
