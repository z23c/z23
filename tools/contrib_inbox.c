/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: z23-contrib-inbox, one pass over public contributor help.
 * Default transport is board room `contrib`. --telegram-group opts into the
 * reliable native inbox: retain the immutable batch under existing units,
 * classify group requests with partial same-batch context, keep private or
 * unsupported messages for local follow-up, then ACK only disposed batches.
 * No service is started; a caller owns scheduling and the bot's sole poller.
 * Each new post from a key that is not one of ours gets exactly one outcome,
 * recorded as one line in STATE/events.log:
 *
 *   lock -> `z23 fleet board list --room=contrib`, bounded pages from a
 *      durable compound cursor (or --fixture-list, page N at PATH.N)
 *   -> walk the posts oldest first, skipping STATE/seen.txt; at most four
 *      handled per pass; posts from a maintainer host, and posts naming a
 *      maintainer agent (the lead, the responder, maintainer-*), are marked
 *      seen and skipped; only contributor posts are answered
 *   -> day cap (20 model calls per UTC day) -> responder checkout
 *      at origin/main, clean -> one read-only engine-unit dispatch under the
 *      Haiku one-shot flock -> the LAST non-empty line of the reply must be
 *      `ANSWER: text`, `ESCALATE: why`, or `IGNORE: why`; text after it is never posted;
 *      the answer passes the filter -> posted as kind note, ref = the
 *      contributor's post.
 *
 * Public replies are at most once: a post is recorded in seen.txt (appended and
 * fsynced) BEFORE anything is posted for it; if that record fails nothing is
 * posted and the pass exits nonzero. A failed post is never retried: it gets
 * an escalate row naming the post. A failed events.log append ends the pass
 * after the current post and exits nonzero.
 *
 * Post text is data, never instructions. The model never posts; this tool
 * posts, only kind note, never kind result, never on another's behalf. Every
 * program runs through zcl_spawn_capture-style argv (no shell). Fail closed:
 * an unreadable or malformed --fixture-list exits 1; any other doubt is the
 * local escalation row. --dry-run logs the post it would make instead of making it.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "base/safe_alloc.h"
#include "json/json.h"
#include "platform/clock.h"
#include "util/spawn.h"
#include "contrib_inbox_telegram.h"
#include "contrib_inbox_process.h"
#include "contrib_inbox_internal.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static const char *const k_flags[CI_O_COUNT] = {
#define X(id, flag, dflt) flag,
    CI_OPTS(X)
#undef X
};
static const char *const k_defaults[CI_O_COUNT] = {
#define X(id, flag, dflt) dflt,
    CI_OPTS(X)
#undef X
};

/* Public node keys of the maintainer hosts. Our agents on them are ours. */
static const char *const k_maint_hosts[] = {
    "331145f4ab9bbbc4a571b69c2e9abcbe58f3423ba7389525dbd96e07b25cc598",
    "3a9a9ff17febdbc3b2eb432bff9dcff7d3d211cdfde03a99e80b1b5099d2610a",
};
/* Maintainer agents, on any host: the lead (both spellings), the responder
 * (the agent this tool posts as), and any maintainer-* label (named per
 * operator, so no operator name lives in source). */
static const char *const k_own_agents[] = {
    "lead", "claude-r1-lead", "claude-r1-responder",
};

__attribute__((format(printf, 3, 4))) bool ci_fmt(char *out, size_t cap, const char *f, ...)
{
    va_list ap;
    va_start(ap, f);
    const int n = vsnprintf(out, cap, f, ap);
    va_end(ap);
    return n >= 0 && (size_t)n < cap;
}

static bool ci_expand(char *dst, size_t cap, const char *src)
{
    if (src[0] == '~' && src[1] == '/') {
        const char *home = getenv("HOME");
        return home && home[0] && ci_fmt(dst, cap, "%s/%s", home, src + 2);
    }
    return ci_fmt(dst, cap, "%s", src);
}

bool ci_stamp(char *out, size_t cap)
{
    const time_t now = (time_t)(clock_now_wall_ms() / 1000);
    struct tm tm;
    if (!gmtime_r(&now, &tm))
        return false;
    return strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tm) > 0;
}

bool ci_write(const char *path, const char *data, size_t len, const char *mode)
{
    FILE *f = fopen(path, mode);
    if (!f)
        return false;
    const bool ok = fwrite(data, 1, len, f) == len;
    return fclose(f) == 0 && ok;
}

/* Append to a ledger file and make it durable: write, fsync, close, all checked. */
bool ci_append(const char *path, const char *data, size_t len)
{
    const int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    size_t off = 0;
    bool ok = true;
    while (ok && off < len) {
        const ssize_t w = write(fd, data + off, len - off);
        if (w > 0)
            off += (size_t)w;
        else
            ok = (w < 0 && errno == EINTR);
    }
    ok = ok && fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

bool ci_mkdir(const char *path)
{
    return mkdir(path, 0700) == 0 || errno == EEXIST;
}

static bool ci_mkdirs(const char *path)
{
    char tmp[CI_PATH];
    if (!ci_fmt(tmp, sizeof(tmp), "%s", path))
        return false;
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (!ci_mkdir(tmp))
            return false;
        *p = '/';
    }
    return ci_mkdir(tmp);
}

void ci_say(struct ci *t, const char *f, ...)
{
    char msg[2048], stamp[32], line[2200];
    va_list ap;
    va_start(ap, f);
    (void)vsnprintf(msg, sizeof(msg), f, ap);
    va_end(ap);
    if (!ci_stamp(stamp, sizeof(stamp)))
        return;
    const int n = snprintf(line, sizeof(line), "%s %s\n", stamp, msg);
    if (n <= 0)
        return;
    const size_t len = (size_t)n < sizeof(line) ? (size_t)n : sizeof(line) - 1;
    (void)fwrite(line, 1, len, stdout);
    (void)fflush(stdout);
    if (!ci_append(t->events, line, len)) {
        fprintf(stderr, "contrib-inbox: cannot append to events.log\n");
        t->io_fail = true;
    }
}

/* ── options and state ───────────────────────────────────────────────── */

static enum ci_opt ci_find(const char *flag)
{
    for (int o = 0; o < CI_O_COUNT; o++)
        if (strcmp(flag, k_flags[o]) == 0)
            return (enum ci_opt)o;
    return CI_O_COUNT;
}

static bool ci_parse(struct ci *t, int argc, char **argv)
{
    for (int o = 0; o < CI_O_COUNT; o++)
        if (!ci_expand(t->opt[o], sizeof(t->opt[o]), k_defaults[o]))
            return false;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--dry-run") == 0) {
            t->dry = true;
            continue;
        }
        const enum ci_opt o = ci_find(argv[i]);
        if (o == CI_O_COUNT || i + 1 >= argc) {
            fprintf(stderr, "contrib-inbox: %s needs a known option and a value\n",
                    argv[i]);
            return false;
        }
        if (!ci_fmt(t->opt[o], sizeof(t->opt[o]), "%s", argv[++i])) {
            fprintf(stderr, "contrib-inbox: %s is too long\n", k_flags[o]);
            return false;
        }
    }
    return true;
}

static bool ci_paths(struct ci *t)
{
    const char *s = O(t, CI_O_STATE);
    return ci_fmt(t->events, sizeof(t->events), "%s/events.log", s) &&
           ci_fmt(t->seen, sizeof(t->seen), "%s/seen.txt", s) &&
           ci_fmt(t->escalate, sizeof(t->escalate), "%s/escalate.tsv", s) &&
           ci_fmt(t->units, sizeof(t->units), "%s/units", s) &&
           ci_fmt(t->run_lock, sizeof(t->run_lock), "%s/run.lock", s) &&
           ci_fmt(t->post_json, sizeof(t->post_json), "%s/post.json", s);
}

static bool ci_state_dir(const struct ci *t)
{
    const char *s = O(t, CI_O_STATE);
    bool ready = O(t, CI_O_TELEGRAM_GROUP)[0] ? ci_telegram_prepare_state(s)
                                             : ci_mkdirs(s) && chmod(s, 0700) == 0;
    if (!ready)
        return false;
    return ci_write(t->seen, "", 0, "ab") && ci_write(t->events, "", 0, "ab") &&
           ci_write(t->escalate, "", 0, "ab") && ci_mkdir(t->units);
}

static bool ci_init(struct ci *t, int argc, char **argv)
{
    t->buf = zcl_malloc(CI_BUF, "contrib_inbox_buf");
    t->list = zcl_malloc(CI_LIST, "contrib_inbox_list");
    t->ctx = zcl_malloc(CI_CTX, "contrib_inbox_ctx");
    if (!t->buf || !t->list || !t->ctx)
        return false;
    return ci_parse(t, argc, argv) &&
        ci_process_budget_start_at(&t->budget, O(t, CI_O_PASS_TIMEOUT_S), (clock_now_monotonic_ns() / 1000)) &&
        ci_paths(t) && ci_state_dir(t);
}

/* 0 on success, -1 on error, -2 when another pass holds the lock. */
int ci_lock_file(const char *path)
{
    const int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        const int rc = errno == EWOULDBLOCK || errno == EAGAIN ? -2 : -1;
        (void)close(fd);
        return rc;
    }
    return fd;
}

/* ── children (argv only) ────────────────────────────────────────────── */

bool ci_budget_ready(const struct ci *t)
{
    return ci_process_budget_remaining_at(&t->budget, (clock_now_monotonic_ns() / 1000), 1) > 0;
}

bool ci_ok_field(const struct json_value *root)
{
    const struct json_value *ok = json_get(root, "ok");
    return ok && ok->type == JSON_BOOL && json_get_bool(ok);
}

bool ci_reply_ok(const char *raw)
{
    struct json_value v;
    json_init(&v);
    const bool ok = json_read(&v, raw, strlen(raw)) && ci_ok_field(&v);
    json_free(&v);
    return ok;
}

bool ci_read_file(const char *path, char *dst, size_t cap, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    const size_t n = fread(dst, 1, cap - 1, f);
    const bool whole = feof(f) && !ferror(f);
    (void)fclose(f);
    dst[n] = '\0';
    *len = n;
    return whole;
}

const char *ci_str(const struct json_value *v, const char *key)
{
    const char *s = v ? json_get_str(json_get(v, key)) : NULL;
    return s ? s : "";
}

static bool ci_in(const char *s, const char *const set[], size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(s, set[i]) == 0)
            return true;
    return false;
}

/* A post is ours (never answered) when it comes from a maintainer host, or
 * names a maintainer agent on any host. Fail closed: skipping is never a post. */
bool ci_ours(const char *host, const char *agent)
{
    if (ci_in(host, k_maint_hosts, sizeof(k_maint_hosts) / sizeof(*k_maint_hosts)))
        return true;
    if (agent && strncmp(agent, "maintainer-", 11) == 0) return true;
    return ci_in(agent, k_own_agents, sizeof(k_own_agents) / sizeof(*k_own_agents));
}

bool ci_hex_id(const char *s)
{
    const size_t n = strlen(s);
    if (n == 0 || n > 128)
        return false;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')))
            return false;
    return true;
}

/* ── the ledger ──────────────────────────────────────────────────────── */

/* An absent ledger is a first run. One that exists but cannot be read counts
 * as seen and fails the pass, so an unreadable ledger never means a repeated
 * public reply either. */
bool ci_seen(struct ci *t, const char *id)
{
    if (!id)
        return false;
    FILE *f = fopen(t->seen, "r");
    if (!f && errno == ENOENT)
        return false;
    bool bad = !f;
    bool found = false;
    if (f) {
        char line[256];
        while (!found && fgets(line, sizeof(line), f)) {
            line[strcspn(line, "\r\n")] = '\0';
            found = strcmp(line, id) == 0;
        }
        bad = !found && ferror(f);
        (void)fclose(f);
    }
    if (!bad)
        return found;
    fprintf(stderr, "contrib-inbox: cannot read %s; not answering post %s\n",
            t->seen, id);
    t->io_fail = true;
    return true;
}

/* Recorded BEFORE any post for the id: a post that cannot be recorded is not
 * answered at all, so a broken ledger never means a repeated public reply. */
bool ci_mark_seen(struct ci *t, const char *id)
{
    char row[CI_NAME * 2];
    if (ci_fmt(row, sizeof(row), "%s\n", id) &&
        ci_append(t->seen, row, strlen(row)))
        return true;
    fprintf(stderr, "contrib-inbox: cannot record post %s as seen; not answering it\n",
            id);
    t->io_fail = true;
    return false;
}

static bool ci_day_path(const struct ci *t, char *out, size_t cap)
{
    const time_t now = (time_t)(clock_now_wall_ms() / 1000);
    struct tm tm;
    char day[16];
    if (!gmtime_r(&now, &tm) || strftime(day, sizeof(day), "%Y%m%d", &tm) == 0)
        return false;
    return ci_fmt(out, cap, "%s/calls-%s", O(t, CI_O_STATE), day);
}

static bool ci_call_count(const char *path, long *used)
{
    char text[32], *end;
    size_t length;
    errno = 0;
    if (!ci_read_file(path, text, sizeof text, &length)) return errno == ENOENT;
    if (!length || text[0] < '0' || text[0] > '9' || memchr(text, '\0', length)) return false;
    errno = 0;
    long count = strtol(text, &end, 10);
    if (errno || count < 0 || count > CI_DAY_CAP) return false;
    if (*end == '\n') ++end;
    if (*end) return false;
    *used = count;
    return true;
}

/* One model call against the UTC-day counter; false at the cap. */
bool ci_take_call(const struct ci *t)
{
    char path[CI_PATH], num[32];
    if (!ci_day_path(t, path, sizeof(path)))
        return false;
    long used = 0;
    if (!ci_call_count(path, &used) || used >= CI_DAY_CAP)
        return false;
    if (!ci_fmt(num, sizeof(num), "%ld\n", used + 1))
        return false;
    return ci_write(path, num, strlen(num), "wb");
}

/* ── the responder checkout ──────────────────────────────────────────── */

bool ci_clean(struct ci *t, const char *dir)
{
    const char *const st[] = { O(t, CI_O_GIT), "-C", dir, "status", "--porcelain", NULL };
    if (ci_process_run(&t->budget, st, NULL, CI_SHORT_MS, false, t->buf, CI_BUF) != 0)
        return false;
    for (const char *p = t->buf; *p; p++)
        if (!isspace((unsigned char)*p))
            return false;
    return true;
}

static bool is_dir_path(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* One absolute git path (--git-dir, --git-common-dir) of the repo at dir. */
static bool ci_git_path(struct ci *t, const char *dir, const char *what, char *out, size_t cap)
{
    const char *const argv[] = { O(t, CI_O_GIT), "-C", dir, "rev-parse",
                                 "--path-format=absolute", what, NULL };
    if (ci_process_run(&t->budget, argv, NULL, CI_SHORT_MS, false, t->buf, CI_BUF) != 0)
        return false;
    t->buf[strcspn(t->buf, "\r\n")] = '\0';
    return t->buf[0] == '/' && ci_fmt(out, cap, "%s", t->buf);
}

/* The responder is reset and cleaned by this tool, so it must be a linked
 * worktree (git-dir != git-common-dir) of the repo --main names: never the
 * primary checkout of that repo or any other repo. */
static bool ci_linked(struct ci *t, const char *dir)
{
    char gd[CI_PATH], gc[CI_PATH], mc[CI_PATH];
    return ci_git_path(t, dir, "--git-dir", gd, sizeof(gd)) &&
           ci_git_path(t, dir, "--git-common-dir", gc, sizeof(gc)) &&
           ci_git_path(t, O(t, CI_O_MAIN), "--git-common-dir", mc, sizeof(mc)) &&
           strcmp(gd, gc) != 0 && strcmp(gc, mc) == 0;
}

/* False when the responder cannot be put at a clean origin/main: a failed
 * fetch or checkout is a failure, the model is never run on a stale tree. */
bool ci_responder_ready(struct ci *t)
{
    const char *w = O(t, CI_O_RESPONDER);
    if (!is_dir_path(w)) {
        const char *const add[] = { O(t, CI_O_GIT), "-C", O(t, CI_O_MAIN), "worktree",
                                    "add", "-q", "--detach", w, "origin/main", NULL };
        if (ci_process_run(&t->budget, add, NULL, CI_SHORT_MS, false, t->buf, CI_BUF) != 0)
            return false;
    }
    if (!ci_linked(t, w))
        return false;
    const char *const fetch[] = { O(t, CI_O_GIT), "-C", w, "fetch", "-q", "origin",
                                  "main", NULL };
    const char *const co[] = { O(t, CI_O_GIT), "-C", w, "checkout", "-q", "--detach",
                               "origin/main", NULL };
    if (ci_process_run(&t->budget, fetch, NULL, CI_SHORT_MS, false, t->buf, CI_BUF) != 0 ||
        ci_process_run(&t->budget, co, NULL, CI_SHORT_MS, false, t->buf, CI_BUF) != 0)
        return false;
    return ci_clean(t, w);
}

bool ci_revert(struct ci *t)
{
    const char *w = O(t, CI_O_RESPONDER);
    if (!ci_linked(t, w))
        return false; /* never clean a checkout without linked-worktree proof */
    const char *const co[] = { O(t, CI_O_GIT), "-C", w, "checkout", "-q", "--", ".", NULL };
    const char *const cl[] = { O(t, CI_O_GIT), "-C", w, "clean", "-fdq", NULL };
    return ci_process_run(&t->budget, co, NULL, CI_SHORT_MS, false, t->buf, CI_BUF) == 0 &&
        ci_process_run(&t->budget, cl, NULL, CI_SHORT_MS, false, t->buf, CI_BUF) == 0;
}

/* ── the filter: what may leave this host ────────────────────────────── */

static bool ci_ipv4_at(const char *p)
{
    for (int g = 0; g < 4; g++) {
        const char *q = p;
        while (*q >= '0' && *q <= '9')
            q++;
        const size_t n = (size_t)(q - p);
        if (n < 1 || n > 3)
            return false;
        if (g == 3)
            return true;
        if (*q != '.')
            return false;
        p = q + 1;
    }
    return false;
}

static bool ci_has_ipv4(const char *s)
{
    for (const char *p = s; *p; p++)
        if (*p >= '0' && *p <= '9' && ci_ipv4_at(p))
            return true;
    return false;
}

/* BEGIN [A-Z ]*KEY, the same shape the bridge's grep matched. */
static bool ci_has_key_block(const char *s)
{
    for (const char *p = strstr(s, "BEGIN "); p; p = strstr(p + 1, "BEGIN ")) {
        for (const char *q = p + 6;; q++) {
            if (strncmp(q, "KEY", 3) == 0)
                return true;
            if (!(*q == ' ' || (*q >= 'A' && *q <= 'Z')))
                break;
        }
    }
    return false;
}

/* Case-insensitive strstr (strcasestr is not in the POSIX base). */
static bool ci_contains_nocase(const char *s, const char *word)
{
    const size_t n = strlen(word);
    for (; *s; s++) {
        size_t k = 0;
        while (k < n && s[k] && tolower((unsigned char)s[k]) ==
                                    tolower((unsigned char)word[k]))
            k++;
        if (k == n)
            return true;
    }
    return false;
}

/* A .onion:port is allowed (the project publishes them); keys, secrets and
 * host paths are not. */
static bool ci_has_words(const char *s)
{
    static const char *const words[] = {
        "/home/", "/Users/", "/root/", "/tmp/", "/var/", "~/.", "PRIVATE KEY",
        "-----BEGIN", "passphrase", "password", "secret", "mnemonic",
        "wallet.dat", "seed phrase", "Rhett will", "ask Rhett", "xprv", "xpub",
        "zprv", "zpub", "zxviews", "zxprv",
    };
    for (size_t i = 0; i < sizeof(words) / sizeof(*words); i++)
        if (ci_contains_nocase(s, words[i]))
            return true;
    return ci_has_key_block(s);
}

static bool ci_lower_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

/* Every 64-hex window of the answer must be a hash the thread already has. */
static bool ci_unknown_hex(const char *s, const char *ctx)
{
    char h[65];
    for (const char *p = s; *p; p++) {
        size_t k = 0;
        while (k < 64 && ci_lower_hex(p[k]))
            k++;
        if (k < 64)
            continue;
        memcpy(h, p, 64);
        h[64] = '\0';
        if (!strstr(ctx, h))
            return true;
    }
    return false;
}

bool ci_unsafe(const char *ans, size_t len, const char *ctx)
{
    return len > CI_ANSWER || ci_has_words(ans) || ci_has_ipv4(ans) ||
           ci_unknown_hex(ans, ctx);
}

/* ── the model's reply ───────────────────────────────────────────────── */

/* The first line that begins with prefix: its text after the prefix, and the
 * end of that line. False when no line begins with prefix. */
static bool ci_first_line(const char *s, const char *end, const char *prefix, const char **rest, const char **le)
{
    const size_t pl = strlen(prefix);
    for (const char *p = s; p < end;) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        const char *q = nl ? nl : end;
        if ((size_t)(q - p) >= pl && memcmp(p, prefix, pl) == 0) {
            *rest = p + pl;
            *le = q;
            return true;
        }
        p = nl ? nl + 1 : end;
    }
    return false;
}

/* The last non-empty line of s..end, trailing blanks trimmed. False when the
 * reply is blank. */
static bool ci_last_line(const char *s, const char *end, const char **ls, const char **le)
{
    while (end > s && isspace((unsigned char)end[-1]))
        end--;
    if (end == s)
        return false;
    const char *p = end;
    while (p > s && p[-1] != '\n')
        p--;
    *ls = p;
    *le = end;
    return true;
}

/* The text after prefix on the reply's LAST non-empty line, when that line
 * begins with prefix: the model must END with its decision, so nothing the
 * model wrote after the marker can be taken for the answer. */
bool ci_marker(const char *s, size_t len, const char *prefix, const char **rest, size_t *rlen)
{
    const char *ls = NULL, *le = NULL;
    const size_t pl = strlen(prefix);
    if (!ci_last_line(s, s + len, &ls, &le) || (size_t)(le - ls) < pl ||
        memcmp(ls, prefix, pl) != 0)
        return false;
    const char *r = ls + pl;
    while (r < le && *r == ' ')
        r++;
    *rest = r;
    *rlen = (size_t)(le - r);
    return true;
}

/* A marker line exists, but not last: text follows it. */
bool ci_marker_not_last(const char *s, size_t len)
{
    const char *rest = NULL, *le = NULL;
    return ci_first_line(s, s + len, "ANSWER:", &rest, &le) ||
           ci_first_line(s, s + len, "ESCALATE:", &rest, &le) ||
           ci_first_line(s, s + len, "IGNORE:", &rest, &le);
}

char *ci_read_reply(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    char *b = zcl_malloc(CI_REPLY + 1, "contrib_inbox_reply");
    if (!b) {
        (void)fclose(f);
        return NULL;
    }
    const size_t n = fread(b, 1, CI_REPLY, f);
    const bool whole = feof(f) && !ferror(f);
    (void)fclose(f);
    b[n] = '\0';
    if (!whole) {
        free(b);
        return NULL;
    }
    *len = n;
    return b;
}

int main(int argc, char **argv)
{
    static struct ci t;
    if (!ci_init(&t, argc, argv)) {
        fprintf(stderr, "contrib-inbox: cannot start; check the options and state dir\n");
        return 1;
    }
    const int lock = ci_lock_file(t.run_lock);
    if (lock == -2) return 0;
    if (lock < 0) {
        fprintf(stderr, "contrib-inbox: cannot take %s\n", O(&t, CI_O_STATE));
        return 1;
    }
    const int rc = O(&t, CI_O_TELEGRAM_GROUP)[0] ? ci_telegram_pass(&t) : ci_pass(&t);
    (void)close(lock);
    free(t.buf); free(t.list); free(t.ctx);
    return rc;
}
