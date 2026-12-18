/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: fleet.steer.presence - a live session posts its OWN presence.v1
 *          row so `fleet steer brief` can count it as a fresh session.
 *
 * The brief (native_fleet_steer.c, "brief: agent sessions") knows a session
 * only from a `note` row under ref presence-<ROLE> whose body is the strict
 * presence.v1 line, live while that row's mail ts is within 60 s. Nothing
 * wrote those rows. This leaf is the writer: it states only facts this
 * process can observe (host, pid, clock) plus what the caller passes, builds
 * the exact line, and hands it to the existing dev.agent.mail post leaf in
 * process. It owns no ledger and no second mail writer. Truthfulness:
 *   - it posts only when a session runs it, never on a timer of its own;
 *   - the row is dated by the mail leaf at post time and so expires by
 *     itself 60 s later; a session that ends simply stops refreshing, and
 *     `--phase=completed` ends it at once;
 *   - a stated pid must be a live process on this host, else the post is
 *     refused rather than faked;
 *   - credential-shaped values and binary_sha256 are never written.
 * Shapes mirror the reader's parser; the round-trip test pins the pair. */

#include "command/native_command.h"

#include "base/hex.h"
#include "command/native_dev_agents.h"
#include "command/native_code_priv.h"
#include "command/native_devagent.h"
#include "command/native_fleet.h"
#include "command/native_fleet_presence.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/time_compat.h"
#include "sha3/sha3.h"
#include "util/log_macros.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <signal.h>
#include <unistd.h>
#else
#include <process.h>
#endif

#define FPR_LOG "fleet.steer.presence"
#define FPR_ROLE_MAX 32u
#define FPR_WINDOW_S ZCL_PRESENCE_WINDOW_S
#define FPR_RECEIVER_REPEAT_S 45
#define FPR_SECRET_RUN 24u
/* Leave room for the JSON mail envelope in a 2048-byte board note. */
#define FPR_BODY_CAP 1536u

static const struct {
    const char *key;
    const char *extra_chars;
    size_t max;
} fpr_details[] = {
#define FPR_CHARS_WORD ""
#define FPR_CHARS_TEXT ZCL_PRESENCE_TEXT_CHARS
#define FPR_CHARS_METRIC ZCL_PRESENCE_METRIC_CHARS
#define FPR_DETAIL(key, out, shape, max) {#key, FPR_CHARS_##shape, max},
    ZCL_PRESENCE_DETAILS(FPR_DETAIL)
#undef FPR_DETAIL
#undef FPR_CHARS_METRIC
#undef FPR_CHARS_TEXT
#undef FPR_CHARS_WORD
};

#define FPR_DETAIL_COUNT (sizeof(fpr_details) / sizeof(fpr_details[0]))

static bool fpr_quiet;

void zcl_presence_quiet(bool on)
{
    fpr_quiet = on;
}

static const char *const fpr_phases[] = {"active", "running", "build", "test",
                                         "busy", "idle", "blocked",
                                         "completed"};

void zcl_presence_fail(struct zcl_command_reply *reply, const char *code,
                     const char *message, const char *evidence)
{
    if (!fpr_quiet)
        LOG_ERROR(FPR_LOG, "%s: %s (%s)", code, message, evidence);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_FAILED, code, "execute", false,
                           false, message, evidence);
}

/* Mirrors the reader's fmc_has_secret_word: a secret word anywhere, a vendor
 * key prefix only at the start of a word. */
static bool fpr_has_word(const char *s)
{
    static const char *const words[] = {
        "bearer", "password", "passwd", "secret", "apikey", "api_key",
        "api-key", "authorization", "private_key", "privkey"};
    static const char *const prefixes[] = {"sk-", "xai-", "gsk_", "ghp_",
                                           "gho_", "ghs_", "github_pat_",
                                           "glpat-", "akia"};
    char low[160];
    size_t i, j;
    for (i = 0; s[i] && i + 1 < sizeof(low); i++)
        low[i] = (char)tolower((unsigned char)s[i]);
    low[i] = '\0';
    for (j = 0; j < sizeof(words) / sizeof(words[0]); j++) {
        if (strstr(low, words[j]))
            return true;
    }
    for (i = 0; low[i]; i++) {
        if (i > 0 && isalnum((unsigned char)low[i - 1]))
            continue;
        for (j = 0; j < sizeof(prefixes) / sizeof(prefixes[0]); j++) {
            if (strncmp(low + i, prefixes[j], strlen(prefixes[j])) == 0)
                return true;
        }
    }
    return false;
}

static bool fpr_has_run(const char *s)
{
    size_t i = 0, run;
    while (s[i]) {
        for (run = 0; isalnum((unsigned char)s[i + run]); run++)
            ;
        if (run >= FPR_SECRET_RUN)
            return true;
        i += run ? run : 1u;
    }
    return false;
}

/* One value: nonempty, within max, an allowed alphabet, no credential shape. */
static bool fpr_value_ok(const char *v, size_t max, const char *extra_chars)
{
    size_t i, n = v ? strlen(v) : 0u;
    if (n == 0 || n > max)
        return false;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)v[i];
        if (!isalnum(c) && !strchr("._:@+-", (int)c) &&
            !strchr(extra_chars, (int)c))
            return false;
    }
    return !fpr_has_word(v) && !fpr_has_run(v);
}

bool zcl_presence_name_ok(const char *name)
{
    return fpr_value_ok(name, FPR_ROLE_MAX, "");
}

static bool fpr_head_ok(const char *head)
{
    if (!head) return false;
    if (strcmp(head, "UNKNOWN") == 0) return true;
    if (strlen(head) != 40) return false;
    for (size_t i = 0; i < 40; i++)
        if (!isxdigit((unsigned char)head[i]) || isupper((unsigned char)head[i]))
            return false;
    return true;
}

static bool fpr_ts_ok(const char *ts)
{
    static const char pat[] = "dddd-dd-ddTdd:dd:ddZ";
    size_t i;
    if (!ts || strlen(ts) != sizeof(pat) - 1u)
        return false;
    for (i = 0; pat[i]; i++) {
        if (pat[i] == 'd' ? !(ts[i] >= '0' && ts[i] <= '9') : ts[i] != pat[i])
            return false;
    }
    return true;
}

static void fpr_now_ts(char *out, size_t cap)
{
    struct tm tm_utc;
    time_t t = platform_time_wall_time_t();
    if (!platform_time_utc_tm(t, &tm_utc) ||
        strftime(out, cap, "%Y-%m-%dT%H:%M:%SZ", &tm_utc) == 0)
        out[0] = '\0';
}

static bool fpr_phase_ok(const char *p)
{
    size_t i;
    for (i = 0; p && i < sizeof(fpr_phases) / sizeof(fpr_phases[0]); i++) {
        if (strcmp(p, fpr_phases[i]) == 0)
            return true;
    }
    return false;
}

static const char *fpr_optional_bad(const struct zcl_presence_in *in)
{
    if (in->head && !fpr_head_ok(in->head))
        return "head";
    if (in->progress && !fpr_value_ok(in->progress, 96, ZCL_PRESENCE_TEXT_CHARS))
        return "progress";
    if (in->blockers && !fpr_value_ok(in->blockers, 96, ZCL_PRESENCE_TEXT_CHARS))
        return "blockers";
    return NULL;
}

/* A stated pid names a live process here, or the post is a false claim. */
static bool fpr_pid_live(long long pid)
{
#if defined(_WIN32)
    return pid > 0;
#else
    if (pid <= 0 || pid > 4194304)
        return false;
    return kill((pid_t)pid, 0) == 0 || errno == EPERM;
#endif
}

const char *zcl_presence_str(const struct zcl_command_request *req,
                           const char *key)
{
    const struct json_value *v = req->input ? json_get(req->input, key) : NULL;
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

static bool fpr_read_details(const struct zcl_command_request *req,
                             struct zcl_command_reply *reply,
                             const char *values[FPR_DETAIL_COUNT])
{
    for (size_t i = 0; i < FPR_DETAIL_COUNT; i++) {
        const struct json_value *v = req->input ? json_get(req->input, fpr_details[i].key) : NULL;
        if (!v)
            continue;
        const char *value = json_get_str(v);
        if (!fpr_value_ok(value, fpr_details[i].max, fpr_details[i].extra_chars) ||
            value[strlen(value) - 1] == ' ') {
            zcl_presence_fail(reply, "PRESENCE_BAD_FIELD",
                "optional presence fields must be nonempty strings within their character and byte bounds, without trailing space or credential-shaped text; nothing was posted",
                fpr_details[i].key);
            return false;
        }
        values[i] = value;
    }
    return true;
}

/* pid arrives as a string from the CLI, or an integer from a JSON caller. */
bool zcl_presence_pid_in(const struct zcl_command_request *req, long long *pid)
{
    const struct json_value *v = req->input ? json_get(req->input, "pid") : NULL;
    const char *s;
    char *end = NULL;
    if (!v) {
        *pid = (long long)getpid();
        return true;
    }
    if (v->type == JSON_INT) {
        *pid = (long long)json_get_int(v);
        return true;
    }
    s = v->type == JSON_STR ? json_get_str(v) : NULL;
    if (!s || !s[0])
        return false;
    errno = 0;
    *pid = strtoll(s, &end, 10);
    return errno == 0 && end && *end == '\0';
}


/* Validate the optional/free fields against the reader's shapes. */
static bool fpr_check(struct zcl_command_reply *reply, const struct zcl_presence_in *in,
                      const char *host)
{
    const char *bad = NULL;
    if (!fpr_value_ok(host, 64, ""))
        bad = "host";
    else if (!in->task || !fpr_value_ok(in->task, 96, ZCL_PRESENCE_TEXT_CHARS))
        bad = "task";
    else if (in->session && !fpr_value_ok(in->session, 64, ""))
        bad = "session";
    else if (in->started && !fpr_ts_ok(in->started))
        bad = "started";
    else if (in->source && !fpr_value_ok(in->source, 96, ZCL_PRESENCE_TEXT_CHARS))
        bad = "source";
    else
        bad = fpr_optional_bad(in);
    if (!bad)
        return true;
    zcl_presence_fail(reply, "PRESENCE_BAD_FIELD",
             "a presence field is missing, too long, outside the allowed characters (letters, digits, . _ : @ + -, plus spaces / , # in task and source), timestamp-shaped wrongly (started is YYYY-MM-DDTHH:MM:SSZ) or credential-shaped; nothing was posted",
             bad);
    return false;
}

static bool fpr_append_details(char *out, size_t cap,
                               const char *const values[FPR_DETAIL_COUNT])
{
    for (size_t i = 0; i < FPR_DETAIL_COUNT; i++) {
        if (!values[i])
            continue;
        int n = snprintf(out, cap, "; %s=%s", fpr_details[i].key, values[i]);
        if (n < 0 || (size_t)n >= cap)
            return false;
        out += n;
        cap -= (size_t)n;
    }
    return true;
}

static bool fpr_body(char *out, size_t cap, const struct zcl_presence_in *in,
                     const char *host, const char *now,
                     const char *const values[FPR_DETAIL_COUNT])
{
    char sess[72];
    int n;
    if (in->session)
        (void)snprintf(sess, sizeof(sess), "%s", in->session);
    else
        (void)snprintf(sess, sizeof(sess), "s%lld", in->pid);
    n = snprintf(out, cap,
                 "presence.v1; host=%s; session=%s; pid=%lld; started=%s; "
                 "role=%s; observed=%s; task=%s; phase=%s; source=%s; "
                 "head=%s; progress=%s; blockers=%s",
                 host, sess, in->pid, in->started ? in->started : now,
                 in->role, now, in->task, in->phase,
                 in->source ? in->source : "claude",
                 in->head ? in->head : "UNKNOWN",
                 in->progress ? in->progress : "UNKNOWN",
                 in->blockers ? in->blockers : "UNKNOWN");
    return n > 0 && (size_t)n < cap &&
           fpr_append_details(out + n, cap - (size_t)n, values);
}

/* Post through the existing dev.agent.mail leaf, in process. */
static bool fpr_post(const struct zcl_command_request *req,
                     struct zcl_command_reply *reply, const char *ref,
                     const char *body, long long *seq)
{
    struct json_value input;
    struct zcl_command_request sub;
    struct zcl_command_reply sr;
    const struct json_value *sv;
    bool ok;
    json_init(&input);
    json_set_object(&input);
    memset(&sub, 0, sizeof(sub));
    sub.input = &input;
    sub.context = req->context;
    sub.spec = zcl_command_registry_find(zcl_command_catalog(), "dev.agent.mail", NULL);
    sub.view = "normal";
    zcl_command_reply_init(&sr, "zcl.agent_mail.v1");
    ok = sub.spec &&
         json_push_kv_str(&input, "action", "post") &&
         json_push_kv_str(&input, "to", "*") &&
         json_push_kv_str(&input, "kind", "note") &&
         json_push_kv_str(&input, "ref", ref) &&
         json_push_kv_str(&input, "body", body);
    if (ok)
        zcl_native_handle_dev_agent_mail(&sub, &sr);
    ok = ok && sr.status == ZCL_COMMAND_STATUS_PASSED;
    if (!ok)
        zcl_presence_fail(reply, "PRESENCE_POST_REFUSED",
                 sr.error.message[0] ? sr.error.message
                                     : "the mail leaf did not accept the presence row; nothing was posted",
                 sr.error.code[0] ? sr.error.code : "dev.agent.mail");
    sv = ok ? json_get(&sr.data, "seq") : NULL;
    *seq = sv && sv->type == JSON_INT ? (long long)json_get_int(sv) : -1;
    zcl_command_reply_free(&sr);
    json_free(&input);
    return ok;
}


void zcl_presence_reply_skipped(struct zcl_command_reply *reply,
                                const char *role, const char *why)
{
    (void)json_push_kv_str(&reply->data, "role", role);
    (void)json_push_kv_bool(&reply->data, "skipped", true);
    (void)json_push_kv_str(&reply->data, "reason", why);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

/* Role, phase and pid: the fields every caller states. */
static bool fpr_validate(struct zcl_command_reply *reply,
                         const struct zcl_presence_in *in)
{
    if (!in->role || !zcl_presence_name_ok(in->role) ||
        strpbrk(in->role, ":@+")) {
        zcl_presence_fail(reply, "PRESENCE_BAD_ROLE",
                 "role must be 1..32 characters of letters, digits, '.', '_' or '-' (for example A, B or claude-main), and no credential-shaped text",
                 "role");
        return false;
    }
    if (!fpr_phase_ok(in->phase)) {
        zcl_presence_fail(reply, "PRESENCE_BAD_PHASE",
                 "phase must be one of active, running, build, test, busy, idle, blocked or completed; the first five count as busy work, idle has no open work, completed ends the session",
                 "phase");
        return false;
    }
    if (!fpr_pid_live(in->pid)) {
        zcl_presence_fail(reply, "PRESENCE_PID_NOT_LIVE",
                 "The pid does not identify a running process on this computer. Set pid to your running process ID and try again. This reports activity; it does not verify the caller's identity.",
                 "pid");
        return false;
    }
    return true;
}

/* A repeat of the same role and phase inside the floor adds no ledger row. */
static bool fpr_other_live_owner(const struct zcl_presence_rec *rec, bool have,
                                  const struct zcl_presence_in *in, long long now)
{
    return have && strcmp(in->phase, "completed") == 0 && in->owner &&
           rec->owner[0] && strcmp(rec->owner, in->owner) != 0 &&
           strcmp(rec->phase, "completed") != 0 && rec->beat <= now &&
           now - rec->beat < FPR_WINDOW_S;
}

static bool fpr_floor_hit(const struct zcl_presence_rec *rec, bool have,
                          const char *phase, long long now, int floor_s)
{
    return have && rec->beat <= now && now - rec->beat < floor_s &&
           strcmp(rec->phase, phase) == 0;
}

/* Mail ts has one-second resolution and the reader keeps the row it saw
 * first on a tie, so a completed row in the second of the previous post
 * would be ignored: wait out that second. */
static long long fpr_settle(const struct zcl_presence_rec *rec, bool have,
                            const char *phase, long long now)
{
    if (have && strcmp(phase, "completed") == 0 && rec->beat >= now) {
        platform_sleep_ms(1100);
        return (long long)platform_time_wall_time_t();
    }
    return now;
}

static void fpr_record(const struct zcl_presence_in *in,
                       const char *started, long long now)
{
    struct zcl_presence_rec rec;
    memset(&rec, 0, sizeof(rec));
    (void)snprintf(rec.owner, sizeof(rec.owner), "%s", in->owner ? in->owner : "");
    (void)snprintf(rec.started, sizeof(rec.started), "%s", started);
    (void)snprintf(rec.phase, sizeof(rec.phase), "%s", in->phase);
    rec.beat = now;
    if (!zcl_presence_rec_store(in->role, &rec) && !fpr_quiet)
        LOG_WARN(FPR_LOG, "cannot record presence state for role %s", in->role);
}

/* The start of the session this row continues: the caller's, else the
 * recorded start of a still-live row of the same owner, else now. */
static const char *fpr_started(const struct zcl_presence_in *in,
                               const struct zcl_presence_rec *rec, bool have,
                               long long now, const char *now_ts)
{
    if (in->started)
        return in->started;
    if (have && rec->started[0] && strcmp(rec->phase, "completed") != 0 &&
        rec->beat <= now && now - rec->beat < FPR_WINDOW_S &&
        strcmp(rec->owner, in->owner ? in->owner : "") == 0)
        return rec->started;
    return now_ts;
}

static void fpr_emit(const struct zcl_command_request *req,
                     struct zcl_command_reply *reply,
                     const struct zcl_presence_in *in, int floor_s,
                     const char *const values[FPR_DETAIL_COUNT])
{
    struct zcl_presence_in w = *in;
    struct zcl_presence_rec rec;
    char host[96], now_ts[32], ref[64], body[FPR_BODY_CAP], sess[72], head[65];
    long long seq = -1, now = (long long)platform_time_wall_time_t();
    bool have;
    zcl_agents_host_name(host, sizeof(host));
    if (!fpr_validate(reply, in))
        return;
    have = in->role && zcl_presence_rec_load(in->role, &rec);
    if (fpr_other_live_owner(&rec, have, in, now)) {
        zcl_presence_reply_skipped(reply, in->role,
                                   "a different live session owns this role");
        return;
    }
    if (fpr_floor_hit(&rec, have, in->phase, now, floor_s)) {
        zcl_presence_reply_skipped(reply, in->role,
                                   floor_s == FPR_RECEIVER_REPEAT_S ?
                                   "the receiver posted less than 45 s ago" :
                                   "the same role and phase was posted less than 30 s ago");
        return;
    }
    now = fpr_settle(&rec, have, in->phase, now);
    have = in->role && zcl_presence_rec_load(in->role, &rec);
    if (fpr_other_live_owner(&rec, have, in, now)) {
        zcl_presence_reply_skipped(reply, in->role,
                                   "a different live session owns this role");
        return;
    }
    fpr_now_ts(now_ts, sizeof(now_ts));
    if (!w.session) {
        (void)snprintf(sess, sizeof(sess), "r-%s", in->role);
        w.session = sess;
    }
    if (!w.head &&
        zcl_native_workspace_head(zcl_native_source_root(req), head, sizeof(head)))
        w.head = head;
    w.started = fpr_started(in, &rec, have, now, now_ts);
    if (!fpr_check(reply, &w, host))
        return;
    if (!now_ts[0] || !fpr_body(body, sizeof(body), &w, host, now_ts, values)) {
        zcl_presence_fail(reply, "PRESENCE_BAD_FIELD",
                 "the presence line could not be built within its size bound; shorten its fields",
                 "body");
        return;
    }
    (void)snprintf(ref, sizeof(ref), "presence-%s", in->role);
    if (!fpr_post(req, reply, ref, body, &seq))
        return;
    fpr_record(&w, w.started, now);
    (void)json_push_kv_str(&reply->data, "ref", ref);
    (void)json_push_kv_str(&reply->data, "role", in->role);
    (void)json_push_kv_str(&reply->data, "body", body);
    (void)json_push_kv_int(&reply->data, "seq", seq);
    (void)json_push_kv_int(&reply->data, "live_window_s", FPR_WINDOW_S);
    (void)json_push_kv_int(&reply->data, "repeat_every_s", floor_s);
    reply->status = ZCL_COMMAND_STATUS_PASSED;
    reply->exit_code = 0;
}

void zcl_presence_emit(const struct zcl_command_request *req,
                       struct zcl_command_reply *reply,
                       const struct zcl_presence_in *in)
{
    const char *values[FPR_DETAIL_COUNT] = {0};
    if (fpr_read_details(req, reply, values))
        fpr_emit(req, reply, in, ZCL_PRESENCE_FLOOR_S, values);
}

bool zcl_presence_receiver_role(const char *receiver, char *role, size_t cap)
{
    unsigned char digest[32];
    char hex[29];
    if (!receiver || !role || cap < 33)
        return false;
    zcl_sha3_256((const unsigned char *)receiver, strlen(receiver), digest);
    zcl_hex_encode(digest, 14, hex);
    return snprintf(role, cap, "r-%.14s-%.14s", hex, hex + 14) == 31;
}

void zcl_presence_emit_receiver(const struct zcl_command_request *req,
                                struct zcl_command_reply *reply,
                                const char *receiver, long long wait_ms)
{
    struct zcl_presence_in in;
    /* Keep five seconds for processing and transport after a full idle
     * wait. Slower receivers keep their existing refresh cadence. */
    int floor_s = wait_ms > 0 && wait_ms <= 10000
                      ? FPR_RECEIVER_REPEAT_S : ZCL_PRESENCE_FLOOR_S;
    char role[33];
    memset(&in, 0, sizeof(in));
    if (!zcl_presence_receiver_role(receiver, role, sizeof(role))) {
        zcl_presence_fail(reply, "PRESENCE_BAD_FIELD",
                          "receiver role could not be derived", "receiver");
        return;
    }
    in.role = role;
    in.owner = role;
    in.session = role;
    in.task = "dev.agent.receive";
    in.phase = "active";
    in.source = "native-receiver";
    in.head = "UNKNOWN";
    in.pid = (long long)getpid();
    const char *values[FPR_DETAIL_COUNT] = {0};
    fpr_emit(req, reply, &in, floor_s, values);
}

void zcl_native_handle_fleet_steer_presence(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zcl_presence_in in;
    const char *hook = zcl_presence_str(request, "hook");
    if (hook) {
        zcl_presence_hook(request, reply, hook);
        return;
    }
    memset(&in, 0, sizeof(in));
    in.role = zcl_presence_str(request, "role");
    in.task = zcl_presence_str(request, "task");
    in.phase = zcl_presence_str(request, "phase");
    in.session = zcl_presence_str(request, "session");
    in.owner = in.session;
    in.started = zcl_presence_str(request, "started");
    in.source = zcl_presence_str(request, "source");
    in.head = zcl_presence_str(request, "head");
    in.progress = zcl_presence_str(request, "progress");
    in.blockers = zcl_presence_str(request, "blockers");
    if (!zcl_presence_pid_in(request, &in.pid)) {
        zcl_presence_fail(reply, "PRESENCE_PID_NOT_LIVE",
                 "pid must be a whole number naming a running process on this host",
                 "pid");
        return;
    }
    zcl_presence_emit(request, reply, &in);
}
