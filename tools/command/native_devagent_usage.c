/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: dev.agent.outcomes usage_log — per-event model token usage read
 *          from Muse host session logs and Claude Code transcripts,
 *          deduplicated by event id, with each format's counter meaning kept.
 *
 * ── CONTRACT ──────────────────────────────────────────────────────────────
 *
 * WHY. A unit receipt records one token number per attempt, and that number
 * cannot say what it contains: the Muse wire has no cache field, so a
 * receipt's "billed" total silently includes cache reads, and a refused
 * attempt can record 0 while its model calls really ran. The model host's
 * own log records every call with its raw counters. This reader folds those
 * logs so usage is read from what the host observed, per event.
 *
 * INPUT. dev.agent.outcomes gains one optional key, usage_log: a path to one
 * JSONL file, or a directory walked for *.jsonl (depth <= DVU_MAX_DEPTH,
 * symlinks never followed). The outcomes model/since filters apply to usage
 * events too (since compares the event's UTC hour).
 *
 * FORMATS, recognized per line; any other line is ignored:
 *   muse    payload.event.kind == "model_completed". Event id = record id.
 *           Hour from recorded_at (microseconds). Counters from
 *           payload.event.usage: input_tokens (INCLUDES cache reads),
 *           output_tokens, cache_read_tokens, cache_write_tokens,
 *           reasoning_tokens.
 *   claude  type == "assistant" with message.usage. Event id = message.id;
 *           the transcript repeats one message on several lines, and the
 *           LAST line for an id in a transcript wins. Across copies, use
 *           the longest matching history for that id. Divergent histories
 *           with different final observations refuse with USAGE_CONFLICT.
 *           Hour from timestamp. Counters: input_tokens (EXCLUDES cache
 *           reads), output_tokens, cache_read_input_tokens,
 *           cache_creation_input_tokens, output_tokens_details
 *           .thinking_tokens.
 *   codex   event_msg payload.type == "token_count" with info.total_token_usage.
 *           Account creator_account_id + session_meta payload.id identify a
 *           rollout generation; ordinal orders cumulative checkpoints, including
 *           copied files. Keep the last checkpoint, never add last_token_usage.
 *           Unknown identity/ordinal is unkeyed. Resets, changed counter coverage
 *           and conflicting ordinals refuse with USAGE_CONFLICT. Model remains
 *           unknown. Cumulative-only child sessions and missing lineage refuse.
 *           Malformed records invalidate an active Codex namespace and refuse.
 *           Session totals may span model switches. Counter semantics
 *           are session_cumulative_latest; events count generations and by_hour
 *           assigns the whole snapshot to its observation hour. This is not
 *           interval usage, billed cost, or task attribution.
 *           token_usage_record supplies per-response usage and a response_id.
 *           Identical ids deduplicate; conflicting observations refuse. When
 *           present in a root session, response rows replace that account and
 *           session's checkpoints, after checking them for conflicts;
 *           child rows require matching metadata thread and session lineage.
 *           this counts observed responses and does not establish completeness.
 *           The record does not identify the actual model.
 *   kimi    context.append_loop_event carrying step.end with a usage object.
 *           The SDK event UUID identifies a step completion across wire copies.
 *           inputOther, output, inputCacheRead and inputCacheCreation stay
 *           separate. An accompanying usage.record has no event identity and
 *           repeats these counters. Model, requests and billing are unknown.
 *   uncached_input_tokens is derived per event so both formats compare:
 *   muse/codex input - cache_read, claude input.
 *
 * COUNTERS. A missing, negative or non-numeric counter is UNREPORTED: it is
 * never summed as 0, and each output row carries unreported[field] = the
 * number of its events that did not report it. An event with no id is
 * counted in `unkeyed` and not summed, since it cannot be deduplicated.
 *
 * OUTPUT. reply data gains "usage": {usage_log, files, lines, usage_lines,
 * malformed (a physical line containing NUL or invalid UTF-8, or a line
 * mentioning usage that is not one JSON object), skipped_lines (= malformed),
 * oversized_lines (a line over DVU_MAX_LINE bytes: counted, never parsed),
 * unreadable, unkeyed, events (distinct ids kept), duplicate_lines,
 * truncated, by_model:[{format, model, input_includes_cache_read, events, requests,
 * <counters>, unreported:{...}}], hours_total, by_hour: newest
 * DVU_MAX_HOURS within DVU_HOUR_BYTES {hour, format, model, events, <counters>,
 * unreported:{...}}, by_hour_truncated (true exactly when hours_total exceeds
 * the rows emitted),
 * runs_total, runs_unkeyed, by_run_truncated, by_run:[{format, session,
 * agent, agent_type, sidechain, model, events, <counters>,
 * unreported:{...}}]}.
 *   by_model is the aggregate and is always complete; requests is its count of
 *           distinct message or record ids (including Codex responses; absent
 *           for cumulative Codex generations). by_hour and by_run are detail,
 *           cut at their byte budgets with an explicit *_truncated flag.

 *   by_run: Claude events only, grouped by (sessionId, agentId, model,
 *           attributionAgent, isSidechain) so a delegated run is a countable
 *           attempt and differing agent_type or sidechain never merge;
 *           agent is "" for the lead thread and agent_type "" when
 *           attributionAgent is absent. Rows are ordered by that key; at
 *           most DVU_MAX_RUNS rows within DVU_RUN_BYTES are emitted while
 *           runs_total stays the true group count.
 *   runs_total: the number of distinct run-key groups.
 *   runs_unkeyed: kept Claude events in no run row, because the line has no
 *           sessionId or a session, agent or agent_type over 128 bytes.
 *   by_run_truncated: true exactly when runs_total exceeds the by_run rows
 *           emitted (DVU_MAX_RUNS or DVU_RUN_BYTES).
 *
 * FAILURE. usage_log present but not a nonempty UTF-8 string is BAD_INPUT; a path
 * that does not exist is USAGE_LOG_NOT_FOUND; one that is neither a file
 * nor a directory is BAD_INPUT. Unreadable files inside a directory are
 * counted, never fatal. JSON construction failure is ALLOC and clears reply
 * data rather than exposing a partial summary. Invalid derived UTF-8 also
 * refuses summary construction. Counter-total overflow is USAGE_OVERFLOW
 * and leaves reply data an empty object. The reader runs no process
 * and writes nothing.
 *
 * Tests: tests/harness/src/test_devagent_outcomes.c, usage section.
 */

#include "command/native_devagent_usage_internal.h"
#include "command/native_devagent_opencode.h"

#include "base/safe_alloc.h"
#include "zutf8/zutf8.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#ifdef ZCL_TESTING
static _Thread_local struct dvu_test_ops dvu_test_calls;

void dvu_test_set_ops(const struct dvu_test_ops *ops)
{
    dvu_test_calls = ops ? *ops : (struct dvu_test_ops){0};
}

/* Defaults call the same JSON and sort functions as a non-test build. */
#define qsort(...) \
    (dvu_test_calls.sort ? dvu_test_calls.sort(__VA_ARGS__) : qsort(__VA_ARGS__))
#define json_push_kv(...) \
    (dvu_test_calls.kv ? dvu_test_calls.kv(__VA_ARGS__) : json_push_kv(__VA_ARGS__))
#define json_push_back(...) \
    (dvu_test_calls.back ? dvu_test_calls.back(__VA_ARGS__) : json_push_back(__VA_ARGS__))
#define json_push_kv_str(...) \
    (dvu_test_calls.str ? dvu_test_calls.str(__VA_ARGS__) : json_push_kv_str(__VA_ARGS__))
#define json_push_kv_int(...) \
    (dvu_test_calls.integer ? dvu_test_calls.integer(__VA_ARGS__) : json_push_kv_int(__VA_ARGS__))
#define json_push_kv_bool(...) \
    (dvu_test_calls.boolean ? dvu_test_calls.boolean(__VA_ARGS__) : json_push_kv_bool(__VA_ARGS__))
#endif

#define DVU_MAX_DEPTH 8
#define DVU_MAX_FILES 50000
#define DVU_MAX_EVENTS 1000000u
#define DVU_MAX_HOURS 48u
#define DVU_MAX_RUNS 256u
#define DVU_MAX_LINE (16u << 20)
/* Detail rows are serialized against these byte budgets after the per-model
 * totals, so a large log never pushes the reply past the leaf budget. */
#define DVU_HOUR_BYTES 6144u
#define DVU_RUN_BYTES 8192u
#define DVU_RUN_STR_MAX 128u
#define DVU_HOUR_LEN 13u /* YYYY-MM-DDTHH */
#define DVU_PATH_MAX 4096u

enum dvu_field {
    DVU_IN,
    DVU_OUT,
    DVU_CREAD,
    DVU_CWRITE,
    DVU_REASON,
    DVU_UNCACHED, /* derived: comparable across formats */
    DVU_NF
};

static const char *const dvu_field_names[DVU_NF] = {
    "input_tokens",       "output_tokens",    "cache_read_tokens",
    "cache_write_tokens", "reasoning_tokens", "uncached_input_tokens",
};

enum dvu_format { DVU_MUSE, DVU_CLAUDE, DVU_CODEX, DVU_KIMI, DVU_OPENCODE,
                  DVU_CODEX_RESPONSE };

static const struct {
    const char *name;
    const char *counter_semantics;
    bool input_includes_cache_read;
    bool reports_requests;
} dvu_formats[] = {
    [DVU_MUSE] = {"muse", "event_latest", true, true},
    [DVU_CLAUDE] = {"claude", "event_latest", false, true},
    [DVU_CODEX] = {"codex", "session_cumulative_latest", true, false},
    [DVU_KIMI] = {"kimi", "sdk_step_usage", false, false},
    [DVU_OPENCODE] = {"opencode", "assistant_message_raw", false, false},
    [DVU_CODEX_RESPONSE] = {"codex", "response_usage", true, true},
};

/* One parsed line: pointers into the parsed row, copied on keep. */
struct dvu_fields {
    enum dvu_format format;
    const char *id;
    const char *model;
    const char *codex_namespace;
    const char *codex_scope;
    char hour[DVU_HOUR_LEN + 1];
    long long ts; /* UTC epoch seconds; -1 when absent or malformed */
    int64_t v[DVU_NF];
    int64_t ordinal;
    const char *session; /* NULL: not in any run row */
    const char *agent;
    const char *agent_type;
    bool sidechain;
    bool invalid_lineage;
};

struct dvu_event {
    char *id;
    char *model;
    char *codex_namespace;
    char *codex_scope;
    char *session; /* NULL: not in any run row */
    char *agent;
    char *agent_type;
    bool sidechain;
    char hour[DVU_HOUR_LEN + 1];
    long long ts; /* UTC epoch seconds; -1 when absent or malformed */
    enum dvu_format format;
    size_t seq; /* input order: the latest line for an id wins */
    int64_t v[DVU_NF];
    union {
        int64_t ordinal; /* Codex cumulative checkpoint */
        int64_t transcript; /* Claude input file number */
    };
};

struct dvu_scan {
    struct dvu_lead_usage *lead; /* Non-NULL when scanning only root Claude messages. */
    struct dvu_event *ev;
    size_t n;
    size_t cap;
    size_t seq;
    int64_t files;
    int64_t lines;
    int64_t usage_lines;
    int64_t malformed;
    int64_t oversized;
    int64_t unreadable;
    int64_t unkeyed;
    int64_t codex_snapshots_suppressed;
    bool truncated;
    bool alloc_failed;
    bool sum_overflow;
    bool conflict;
    const char *model;
    const char *since;
};

struct dvu_sum {
    int64_t events;
    int64_t v[DVU_NF];
    int64_t unreported[DVU_NF];
    long long ts_min; /* -1: no event with a valid time yet */
    long long ts_max;
};

static void dvu_fail(struct zcl_command_reply *reply, enum zcl_command_exit exit_code,
                     const char *code, const char *message)
{
    (void)fprintf(stderr, "dev.agent.outcomes: %s: %s\n", code, message);
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED, exit_code, code,
                           "usage", false, false, message,
                           "dev.agent.outcomes usage_log reader");
}

/* ── parsing ─────────────────────────────────────────────────────────── */

static const struct json_value *dvu_get(const struct json_value *obj,
                                        const char *key)
{
    return obj && obj->type == JSON_OBJ ? json_get(obj, key) : NULL;
}

static const char *dvu_str(const struct json_value *obj, const char *key)
{
    const struct json_value *v = dvu_get(obj, key);
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

/* Only an integer-encoded nonnegative int64_t is reported; else unknown (-1).
 * JSON_REAL loses its token spelling, so even integral doubles are unknown. */
static int64_t dvu_counter(const struct json_value *obj, const char *key)
{
    const struct json_value *v = dvu_get(obj, key);
    if (v && v->type == JSON_INT)
        return json_get_int(v) >= 0 ? json_get_int(v) : -1;
    return -1;
}

static void dvu_hour_from_us(int64_t us, char out[DVU_HOUR_LEN + 1])
{
    time_t secs = (time_t)(us / 1000000);
    struct tm tm_utc;
#if defined(_WIN32)
    bool conv = gmtime_s(&tm_utc, &secs) == 0;
#else
    bool conv = gmtime_r(&secs, &tm_utc) != NULL;
#endif
    if (us <= 0 || !conv ||
        strftime(out, DVU_HOUR_LEN + 1, "%Y-%m-%dT%H", &tm_utc) !=
            DVU_HOUR_LEN)
        (void)snprintf(out, DVU_HOUR_LEN + 1, "unknown");
}

static void dvu_hour_from_iso(const char *ts, char out[DVU_HOUR_LEN + 1])
{
    if (ts && strlen(ts) >= DVU_HOUR_LEN && ts[4] == '-' && ts[10] == 'T')
        (void)snprintf(out, DVU_HOUR_LEN + 1, "%.13s", ts);
    else
        (void)snprintf(out, DVU_HOUR_LEN + 1, "unknown");
}

/* True when ts starts with YYYY-MM-DDTHH:MM:SS (digits and separators at
 * fixed positions); anything after the seconds is not inspected. */
static bool dvu_iso_shape_ok(const char *ts)
{
    static const char pat[] = "dddd-dd-ddTdd:dd:dd";
    for (size_t i = 0; i < 19; i++) {
        bool ok = pat[i] == 'd' ? (ts[i] >= '0' && ts[i] <= '9') : ts[i] == pat[i];
        if (!ok)
            return false;
    }
    return true;
}

/* Howard Hinnant's days_from_civil, as in native_dev_index_ingest.c. */
static long long dvu_days_from_civil(long long y, int m, int d)
{
    y -= (m <= 2);
    long long era = (y >= 0 ? y : y - 399) / 400;
    long long yoe = y - era * 400;
    long long doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    long long doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

/* UTC epoch seconds for YYYY-MM-DDTHH:MM:SS; -1 when malformed, out of
 * range, or before 1970. */
static long long dvu_secs_from_iso(const char *ts)
{
    if (!ts || strlen(ts) < 19 || !dvu_iso_shape_ok(ts))
        return -1;
    long long y = (ts[0] - '0') * 1000 + (ts[1] - '0') * 100 +
                  (ts[2] - '0') * 10 + (ts[3] - '0');
    int mo = (ts[5] - '0') * 10 + (ts[6] - '0');
    int d = (ts[8] - '0') * 10 + (ts[9] - '0');
    int h = (ts[11] - '0') * 10 + (ts[12] - '0');
    int mi = (ts[14] - '0') * 10 + (ts[15] - '0');
    int s = (ts[17] - '0') * 10 + (ts[18] - '0');
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 60)
        return -1;
    long long secs = dvu_days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s;
    return secs < 0 ? -1 : secs;
}

static bool dvu_parse_muse(const struct json_value *row, struct dvu_fields *f)
{
    const struct json_value *ev = dvu_get(dvu_get(row, "payload"), "event");
    const char *kind = dvu_str(ev, "kind");
    if (!kind || strcmp(kind, "model_completed") != 0)
        return false;
    const struct json_value *u = dvu_get(ev, "usage");
    const struct json_value *at = dvu_get(row, "recorded_at");
    f->format = DVU_MUSE;
    f->id = dvu_str(row, "id");
    f->model = dvu_str(ev, "model");
    dvu_hour_from_us(at && at->type == JSON_INT ? json_get_int(at) : 0, f->hour);
    f->v[DVU_IN] = dvu_counter(u, "input_tokens");
    f->v[DVU_OUT] = dvu_counter(u, "output_tokens");
    f->v[DVU_CREAD] = dvu_counter(u, "cache_read_tokens");
    f->v[DVU_CWRITE] = dvu_counter(u, "cache_write_tokens");
    f->v[DVU_REASON] = dvu_counter(u, "reasoning_tokens");
    f->v[DVU_UNCACHED] = f->v[DVU_IN] >= 0 && f->v[DVU_CREAD] >= 0 &&
                                 f->v[DVU_IN] >= f->v[DVU_CREAD]
                             ? f->v[DVU_IN] - f->v[DVU_CREAD]
                             : -1;
    return true;
}

/* Absent or non-string is "". Returns whether the field is within the length
 * bound; the caller decides that an overlong field leaves the event unkeyed. */
static bool dvu_run_field(const struct json_value *row, const char *key,
                          const char **out)
{
    const char *v = dvu_str(row, key);
    *out = v ? v : "";
    return strlen(*out) <= DVU_RUN_STR_MAX;
}

/* Run identity of one Claude line; f->session stays NULL when unkeyed. */
static void dvu_claude_run(const struct json_value *row, struct dvu_fields *f)
{
    const char *session = dvu_str(row, "sessionId");
    const char *agent;
    const char *type;
    f->session = NULL;
    if (!session || !session[0] || strlen(session) > DVU_RUN_STR_MAX ||
        !dvu_run_field(row, "agentId", &agent) ||
        !dvu_run_field(row, "attributionAgent", &type))
        return;
    const struct json_value *side = dvu_get(row, "isSidechain");
    f->session = session;
    f->agent = agent;
    f->agent_type = type;
    f->sidechain = side && side->type == JSON_BOOL && side->val.b;
}

static bool dvu_parse_claude(const struct json_value *row, struct dvu_fields *f)
{
    const char *type = dvu_str(row, "type");
    const struct json_value *msg = dvu_get(row, "message");
    const struct json_value *u = dvu_get(msg, "usage");
    if (!type || strcmp(type, "assistant") != 0 || !u || u->type != JSON_OBJ)
        return false;
    f->format = DVU_CLAUDE;
    f->id = dvu_str(msg, "id");
    f->model = dvu_str(msg, "model");
    dvu_hour_from_iso(dvu_str(row, "timestamp"), f->hour);
    f->ts = dvu_secs_from_iso(dvu_str(row, "timestamp"));
    f->v[DVU_IN] = dvu_counter(u, "input_tokens");
    f->v[DVU_OUT] = dvu_counter(u, "output_tokens");
    f->v[DVU_CREAD] = dvu_counter(u, "cache_read_input_tokens");
    f->v[DVU_CWRITE] = dvu_counter(u, "cache_creation_input_tokens");
    f->v[DVU_REASON] = dvu_counter(dvu_get(u, "output_tokens_details"),
                                   "thinking_tokens");
    f->v[DVU_UNCACHED] = f->v[DVU_IN];
    dvu_claude_run(row, f);
    return true;
}

/* Account and rollout generation identify the cumulative counter namespace.
 * Parent-thread session_id and the current model do not identify it. */
static bool dvu_codex_identity(const struct json_value *row, char id[300])
{
    const struct json_value *p = dvu_get(row, "payload");
    const char *account = dvu_str(p, "creator_account_id");
    const char *generation = dvu_str(p, "id");
    if (!account || !generation || !account[0] || !generation[0] ||
        strlen(account) > 128 || strlen(generation) > 128)
        return false;
    int n = snprintf(id, 300, "%zu:%s%zu:%s", strlen(account), account,
                     strlen(generation), generation);
    return n > 0 && n < 300;
}

static int64_t dvu_codex_counter(const struct json_value *obj, const char *key)
{
    const struct json_value *v = dvu_get(obj, key);
    return v && v->type == JSON_INT && json_get_int(v) >= 0 ? json_get_int(v) : -1;
}

static bool dvu_parse_codex(const struct json_value *row, const char *id,
                            struct dvu_fields *f)
{
    const char *type = dvu_str(row, "type");
    const struct json_value *p = dvu_get(row, "payload");
    const char *kind = dvu_str(p, "type");
    const struct json_value *u = dvu_get(dvu_get(p, "info"), "total_token_usage");
    if (!type || strcmp(type, "event_msg") != 0 || !kind ||
        strcmp(kind, "token_count") != 0 || !u || u->type != JSON_OBJ)
        return false;
    const struct json_value *ordinal = dvu_get(row, "ordinal");
    f->ordinal = ordinal && ordinal->type == JSON_INT ? json_get_int(ordinal) : -1;
    f->format = DVU_CODEX;
    f->codex_namespace = id;
    f->id = f->ordinal >= 0 ? id : NULL;
    dvu_hour_from_iso(dvu_str(row, "timestamp"), f->hour);
    f->v[DVU_IN] = dvu_codex_counter(u, "input_tokens");
    f->v[DVU_OUT] = dvu_codex_counter(u, "output_tokens");
    f->v[DVU_CREAD] = dvu_codex_counter(u, "cached_input_tokens");
    f->v[DVU_CWRITE] = dvu_codex_counter(u, "cache_write_input_tokens");
    f->v[DVU_REASON] = dvu_codex_counter(u, "reasoning_output_tokens");
    f->v[DVU_UNCACHED] = f->v[DVU_IN] >= f->v[DVU_CREAD] && f->v[DVU_CREAD] >= 0
                               ? f->v[DVU_IN] - f->v[DVU_CREAD] : -1;
    return true;
}

struct dvu_codex_state {
    char id[300], scope[300], thread[129], session[129];
    bool child, child_checkpoint, child_response;
};

static bool dvu_response_bound(const struct dvu_codex_state *state,
                               const char *session, const char *thread)
{
    return state->id[0] && session && thread &&
           !strcmp(state->session, session) && !strcmp(state->thread, thread);
}

static bool dvu_parse_codex_response(const struct json_value *row,
                                     const struct dvu_codex_state *state,
                                     struct dvu_fields *f)
{
    const char *type = dvu_str(row, "type");
    if (!type || strcmp(type, "token_usage_record")) return false;
    const struct json_value *p = dvu_get(row, "payload");
    const struct json_value *u = dvu_get(p, "usage");
    const char *id = dvu_str(p, "response_id");
    const char *session = dvu_str(p, "session_id");
    const char *thread = dvu_str(p, "thread_id");
    bool bound = dvu_response_bound(state, session, thread);
    f->invalid_lineage = state->id[0] && !bound;
    f->format = DVU_CODEX_RESPONSE;
    f->codex_namespace = state->id;
    f->id = bound && id && id[0] && strlen(id) <= 128 && u && u->type == JSON_OBJ ? id : NULL;
    dvu_hour_from_iso(dvu_str(row, "timestamp"), f->hour);
    f->ts = dvu_secs_from_iso(dvu_str(row, "timestamp"));
    f->v[DVU_IN] = dvu_codex_counter(u, "input_tokens");
    f->v[DVU_OUT] = dvu_codex_counter(u, "output_tokens");
    f->v[DVU_CREAD] = dvu_codex_counter(u, "cached_input_tokens");
    f->v[DVU_CWRITE] = dvu_codex_counter(u, "cache_write_input_tokens");
    f->v[DVU_REASON] = dvu_codex_counter(u, "reasoning_output_tokens");
    f->v[DVU_UNCACHED] = f->v[DVU_IN] >= f->v[DVU_CREAD] && f->v[DVU_CREAD] >= 0
                               ? f->v[DVU_IN] - f->v[DVU_CREAD] : -1;
    return true;
}

/* Kimi Wire emits both a usage.record and a step.end for the same observation.
 * Only the latter has a stable, copy-independent identifier. */
static bool dvu_kimi_uuid(const char *id)
{
    if (!id || strlen(id) != 36) return false;
    const char *hex = "0123456789abcdef";
    return strspn(id, hex) == 8 && id[8] == '-' &&
           strspn(id + 9, hex) == 4 && id[13] == '-' &&
           strspn(id + 14, hex) == 4 && id[18] == '-' &&
           strspn(id + 19, hex) == 4 && id[23] == '-' &&
           strspn(id + 24, hex) == 12 && strcmp(id, "00000000-0000-0000-0000-000000000000");
}

static bool dvu_parse_kimi(const struct json_value *row, struct dvu_fields *f)
{
    const char *type = dvu_str(row, "type");
    const struct json_value *ev = dvu_get(row, "event");
    const char *kind = dvu_str(ev, "type");
    const struct json_value *u = dvu_get(ev, "usage");
    if (!type || strcmp(type, "context.append_loop_event") || !kind ||
        strcmp(kind, "step.end") || !u || u->type != JSON_OBJ) return false;
    f->format = DVU_KIMI;
    const char *uuid = dvu_str(ev, "uuid");
    f->id = dvu_kimi_uuid(uuid) ? uuid : NULL;
    int64_t ms = dvu_counter(row, "time");
    f->ordinal = ms;
    dvu_hour_from_us(ms > 0 && ms <= INT64_MAX / 1000 ? ms * 1000 : 0, f->hour);
    f->v[DVU_IN] = f->v[DVU_UNCACHED] = dvu_counter(u, "inputOther");
    f->v[DVU_OUT] = dvu_counter(u, "output");
    f->v[DVU_CREAD] = dvu_counter(u, "inputCacheRead");
    f->v[DVU_CWRITE] = dvu_counter(u, "inputCacheCreation");
    f->v[DVU_REASON] = -1;
    return true;
}

/* ── collection ──────────────────────────────────────────────────────── */

static bool dvu_filtered_out(const struct dvu_scan *s, const struct dvu_fields *f)
{
    if (s->model && (!f->model || strcmp(f->model, s->model) != 0))
        return true;
    return s->since && (strcmp(f->hour, "unknown") == 0 ||
                        strncmp(f->hour, s->since, DVU_HOUR_LEN) < 0);
}

static void dvu_event_free(struct dvu_event *e)
{
    free(e->id);
    free(e->model);
    free(e->codex_namespace);
    free(e->codex_scope);
    free(e->session);
    free(e->agent);
    free(e->agent_type);
}

/* Copy the run identity; false (nothing left allocated) on allocation failure. */
static bool dvu_keep_run(struct dvu_event *e, const struct dvu_fields *f)
{
    e->session = e->agent = e->agent_type = NULL;
    e->sidechain = f->sidechain;
    if (!f->session)
        return true;
    e->session = zcl_strdup(f->session, "devagent_usage_session");
    e->agent = zcl_strdup(f->agent, "devagent_usage_agent");
    e->agent_type = zcl_strdup(f->agent_type, "devagent_usage_agent_type");
    if (e->session && e->agent && e->agent_type)
        return true;
    free(e->session);
    free(e->agent);
    free(e->agent_type);
    e->session = e->agent = e->agent_type = NULL;
    return false;
}

static bool dvu_filter_after_dedup(enum dvu_format format)
{
    return format == DVU_CODEX || format == DVU_CODEX_RESPONSE ||
           format == DVU_KIMI || format == DVU_OPENCODE;
}

static bool dvu_event_keys(struct dvu_event *e, const struct dvu_fields *f)
{
    e->id = zcl_strdup(f->id, "devagent_usage_id");
    e->model = zcl_strdup(f->model ? f->model : "", "devagent_usage_model");
    e->codex_namespace = zcl_strdup(f->codex_namespace ? f->codex_namespace : "", "devagent_usage_namespace");
    e->codex_scope = zcl_strdup(f->codex_scope ? f->codex_scope : "", "devagent_usage_scope");
    if (e->id && e->model && e->codex_namespace && e->codex_scope && dvu_keep_run(e, f))
        return true;
    free(e->id); free(e->model); free(e->codex_namespace); free(e->codex_scope);
    return false;
}

static void dvu_keep(struct dvu_scan *s, const struct dvu_fields *f)
{
    if (!f->id || !f->id[0]) {
        s->unkeyed++;
        return;
    }
    if (!dvu_filter_after_dedup(f->format) && dvu_filtered_out(s, f))
        return;
    if (s->n >= DVU_MAX_EVENTS) {
        s->truncated = true;
        return;
    }
    if (s->n == s->cap) {
        size_t ncap = s->cap ? s->cap * 2u : 256u;
        struct dvu_event *t = zcl_realloc(s->ev, ncap * sizeof(*t),
                                          "devagent_usage_events");
        if (!t) {
            s->alloc_failed = true;
            return;
        }
        s->ev = t;
        s->cap = ncap;
    }
    struct dvu_event *e = &s->ev[s->n];
    if (!dvu_event_keys(e, f)) {
        s->alloc_failed = true;
        return;
    }
    memcpy(e->hour, f->hour, sizeof(e->hour));
    e->ts = f->ts;
    memcpy(e->v, f->v, sizeof(e->v));
    e->format = f->format;
    e->seq = s->seq++;
    if (f->format == DVU_CLAUDE)
        e->transcript = s->files;
    else
        e->ordinal = f->ordinal;
    s->n++;
}

static int dvu_codex_lineage(const char *generation, const char *session,
                             const struct json_value *parent)
{
    if (!generation || !session || strlen(session) > 128) return -1;
    if (!strcmp(generation, session))
        return !parent || parent->type == JSON_NULL ? 0 : -1;
    const char *parent_id = parent && parent->type == JSON_STR ? json_get_str(parent) : NULL;
    return parent_id && !strcmp(parent_id, session) ? 1 : -1;
}

static bool dvu_codex_scope(struct dvu_codex_state *state,
                            const char *account, const char *session)
{
    if (!account || !session) return false;
    int n = snprintf(state->scope, sizeof(state->scope), "%zu:%s%zu:%s",
                     strlen(account), account, strlen(session), session);
    return n > 0 && (size_t)n < sizeof(state->scope);
}

static void dvu_codex_meta(struct dvu_scan *s, struct dvu_codex_state *state,
                           const struct json_value *row)
{
    const char *type = dvu_str(row, "type");
    if (!type || strcmp(type, "session_meta") != 0)
        return;
    char id[300] = {0};
    (void)dvu_codex_identity(row, id);
    const struct json_value *p = dvu_get(row, "payload");
    const char *generation = dvu_str(p, "id");
    const char *session = dvu_str(p, "session_id");
    const char *account = dvu_str(p, "creator_account_id");
    int lineage = dvu_codex_lineage(generation, session, dvu_get(p, "parent_thread_id"));
    bool child = lineage == 1;
    if (!id[0] || lineage < 0) {
        s->conflict = true;
        id[0] = 0;
    }
    if (state->id[0] && (strcmp(state->id, id) ||
        strcmp(state->session, session ? session : "") || state->child != child))
        s->conflict = true;
    memcpy(state->id, id, sizeof(id));
    if (!dvu_codex_scope(state, account, session)) {
        s->conflict = true;
        state->scope[0] = 0;
    }
    (void)snprintf(state->thread, sizeof(state->thread), "%s", generation ? generation : "");
    (void)snprintf(state->session, sizeof(state->session), "%s", session ? session : "");
    state->child = child;
}

/* A line that cannot be read as one record; it also breaks an active Codex
 * namespace. */
static void dvu_skipped(struct dvu_scan *s, struct dvu_codex_state *state, int64_t *count)
{
    (*count)++;
    if (state->id[0])
        s->conflict = true;
    state->id[0] = 0;
}

static bool dvu_empty_agent(const struct json_value *v)
{
    return !v || v->type == JSON_NULL || (v->type == JSON_STR && !json_get_str(v)[0]);
}

static void dvu_lead_line(struct dvu_scan *s, const struct json_value *row)
{
    const char *type = dvu_str(row, "type");
    const struct json_value *usage = dvu_get(dvu_get(row, "message"), "usage");
    if (!type || strcmp(type, "assistant") != 0 || !usage)
        return;
    struct dvu_fields f = {0};
    const struct json_value *side = dvu_get(row, "isSidechain");
    const struct json_value *agent = dvu_get(row, "agentId");
    const struct json_value *attribution = dvu_get(row, "attributionAgent");
    if ((side && side->type == JSON_BOOL && side->val.b) ||
        (agent && agent->type == JSON_STR && json_get_str(agent)[0])) {
        s->lead->sidechain++;
    } else if (!side || side->type != JSON_BOOL ||
               !dvu_empty_agent(attribution) || !dvu_empty_agent(agent)) {
        s->lead->unattributed++;
    } else if (!dvu_parse_claude(row, &f)) {
        s->malformed++;
    } else {
        dvu_keep(s, &f);
    }
}

static void dvu_usage_row(struct dvu_scan *s, struct dvu_codex_state *state,
                          const struct json_value *row)
{
    struct dvu_fields f = { .ts = -1 };
    dvu_codex_meta(s, state, row);
    if (state->child && dvu_parse_codex(row, state->id, &f)) {
        state->child_checkpoint = true;
        f.codex_scope = state->scope;
        s->usage_lines++;
        dvu_keep(s, &f);
        return;
    }
    if (dvu_parse_muse(row, &f) || dvu_parse_claude(row, &f) ||
        dvu_parse_codex(row, state->id, &f) ||
        dvu_parse_codex_response(row, state, &f) || dvu_parse_kimi(row, &f)) {
        if (f.invalid_lineage) s->conflict = true;
        if (state->child && f.format == DVU_CODEX_RESPONSE && f.id)
            state->child_response = true;
        if (f.format == DVU_CODEX || f.format == DVU_CODEX_RESPONSE)
            f.codex_scope = state->scope;
        s->usage_lines++;
        dvu_keep(s, &f);
    }
}

static void dvu_line(struct dvu_scan *s, struct dvu_codex_state *state, const char *line,
                     size_t len, bool oversized)
{
    s->lines++;
    if (oversized) {
        dvu_skipped(s, state, &s->oversized);
        return;
    }
    if (memchr(line, 0, len) || !zutf8_validate_n(line, len)) {
        dvu_skipped(s, state, &s->malformed);
        return;
    }
    if (!s->lead && !state->id[0] && !strstr(line, "\"usage\"") && !strstr(line, "\"token_count\"") &&
        !strstr(line, "\"session_meta\""))
        return;
    struct json_value row;
    json_init(&row);
    if (!json_read(&row, line, len) || row.type != JSON_OBJ) {
        dvu_skipped(s, state, &s->malformed);
        json_free(&row);
        return;
    }
    if (s->lead)
        dvu_lead_line(s, &row);
    else
        dvu_usage_row(s, state, &row);
    json_free(&row);
}

/* Portable whole-line reader (not every target has getline): grows one
 * buffer until the line's newline or EOF. False at EOF or on OOM. */
struct dvu_linebuf {
    char *buf;
    size_t len;
    size_t cap;
    bool over; /* the line passed DVU_MAX_LINE; the excess is dropped */
};

static bool dvu_next_line(FILE *fp, struct dvu_linebuf *lb, bool *oom)
{
    lb->len = 0;
    lb->over = false;
    for (;;) {
        if (lb->len < DVU_MAX_LINE && lb->cap - lb->len < 4096u) {
            if (lb->cap > SIZE_MAX / 2u) {
                *oom = true;
                return false;
            }
            size_t ncap = lb->cap ? lb->cap * 2u : 65536u;
            char *t = zcl_realloc(lb->buf, ncap, "devagent_usage_line");
            if (!t) {
                *oom = true;
                return false;
            }
            lb->buf = t;
            lb->cap = ncap;
        }
        int c = fgetc(fp);
        if (c == EOF)
            return lb->len > 0 || lb->over;
        if (c == '\n' && lb->over)
            return true;
        if (lb->len >= DVU_MAX_LINE) {
            lb->over = true;
            continue;
        }
        lb->buf[lb->len++] = (char)c;
        lb->buf[lb->len] = 0;
        if (c == '\n')
            return true;
    }
}

static void dvu_read_file(struct dvu_scan *s, const char *path)
{
    if (s->files >= DVU_MAX_FILES) {
        s->truncated = true;
        return;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        s->unreadable++;
        return;
    }
    s->files++;
    struct dvu_linebuf lb = {0};
    struct dvu_codex_state state = {0};
    while (!s->alloc_failed && dvu_next_line(fp, &lb, &s->alloc_failed))
        dvu_line(s, &state, lb.buf, lb.len, lb.over);
    if (state.child_checkpoint && !state.child_response) s->conflict = true;
    bool failed = ferror(fp) != 0;
    if (fclose(fp) != 0 || failed)
        s->unreadable++;
    free(lb.buf);
}

static bool dvu_is_jsonl(const char *name)
{
    size_t len = strlen(name);
    return len > 6u && strcmp(name + len - 6u, ".jsonl") == 0;
}

/* Never follow a symlink out of the walked tree; Windows has no lstat. */
static int dvu_lstat(const char *path, struct stat *st)
{
#if defined(_WIN32)
    return stat(path, st);
#else
    return lstat(path, st);
#endif
}

static void dvu_walk(struct dvu_scan *s, const char *dir, int depth)
{
    DIR *d = opendir(dir);
    if (!d) {
        s->unreadable++;
        return;
    }
    struct dirent *e;
    char path[DVU_PATH_MAX];
    while (!s->alloc_failed && (e = readdir(d)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        struct stat st;
        int n = snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
        if (n < 0 || (size_t)n >= sizeof(path) || dvu_lstat(path, &st) != 0) {
            s->unreadable++;
        } else if (S_ISDIR(st.st_mode)) {
            if (depth < DVU_MAX_DEPTH)
                dvu_walk(s, path, depth + 1);
            else
                s->truncated = true;
        } else if (S_ISREG(st.st_mode) && dvu_is_jsonl(e->d_name)) {
            dvu_read_file(s, path);
        }
    }
    (void)closedir(d);
}

/* ── dedup and aggregation ───────────────────────────────────────────── */

static int dvu_cmp_id(const void *a, const void *b)
{
    const struct dvu_event *x = a, *y = b;
    if (x->format != y->format)
        return (int)x->format - (int)y->format;
    int c = strcmp(x->id, y->id);
    if (c)
        return c;
    if (x->format == DVU_CODEX && x->ordinal != y->ordinal)
        return (x->ordinal > y->ordinal) - (x->ordinal < y->ordinal);
    return (x->seq > y->seq) - (x->seq < y->seq);
}

static bool dvu_same_id(const struct dvu_event *a, const struct dvu_event *b)
{
    return a->format == b->format && strcmp(a->id, b->id) == 0;
}

static bool dvu_codex_checkpoint_conflict(const struct dvu_event *a,
                                           const struct dvu_event *b)
{
    if (a->ordinal == b->ordinal && strcmp(a->hour, b->hour) != 0)
        return true;
    /* A reset, changed coverage, or conflicting checkpoint cannot be folded. */
    for (int f = 0; f < DVU_NF; f++) {
        if ((a->v[f] < 0) != (b->v[f] < 0) || b->v[f] < a->v[f] ||
            (a->ordinal == b->ordinal && a->v[f] != b->v[f]))
            return true;
    }
    return false;
}

static bool dvu_snapshot_conflict(const struct dvu_event *a, const struct dvu_event *b)
{
    if (a->format == DVU_OPENCODE && strcmp(a->model, b->model)) return true;
    if (a->format == DVU_CODEX_RESPONSE)
        return strcmp(a->codex_namespace, b->codex_namespace) || a->ts != b->ts ||
               memcmp(a->v, b->v, sizeof(a->v));
    if (a->format == DVU_KIMI || a->format == DVU_OPENCODE)
        return a->ordinal != b->ordinal || memcmp(a->v, b->v, sizeof(a->v)) != 0;
    return a->format == DVU_CODEX && dvu_codex_checkpoint_conflict(a, b);
}

static bool dvu_snapshot_filtered(const struct dvu_scan *s, const struct dvu_event *e)
{
    if (!dvu_filter_after_dedup(e->format))
        return false;
    struct dvu_fields f = {.model = e->model};
    memcpy(f.hour, e->hour, sizeof(f.hour));
    return dvu_filtered_out(s, &f);
}

static int dvu_cmp_run_key(const struct dvu_event *x, const struct dvu_event *y);

static int dvu_cmp_scope(const void *a, const void *b)
{
    const struct dvu_event *x = a, *y = b;
    return strcmp(x->codex_scope, y->codex_scope);
}

/* Parent and child checkpoints may overlap. Prefer observed responses for
 * their account/root session, without claiming complete coverage. */
static void dvu_codex_prefer_responses(struct dvu_scan *s)
{
    if (s->n < 2) return;
    qsort(s->ev, s->n, sizeof(*s->ev), dvu_cmp_scope);
    size_t out = 0;
    for (size_t i = 0; i < s->n;) {
        size_t end = i + 1;
        while (end < s->n && !strcmp(s->ev[i].codex_scope,
                                     s->ev[end].codex_scope)) end++;
        bool responses = false;
        for (size_t j = i; j < end; j++)
            responses |= s->ev[j].format == DVU_CODEX_RESPONSE;
        for (size_t j = i; j < end; j++) {
            if (responses && s->ev[j].format == DVU_CODEX) {
                s->codex_snapshots_suppressed++;
                dvu_event_free(&s->ev[j]);
            } else
                s->ev[out++] = s->ev[j];
        }
        i = end;
    }
    s->n = out;
}

static bool dvu_same_observation(const struct dvu_event *a, const struct dvu_event *b)
{
    return !dvu_cmp_run_key(a, b) && a->ts == b->ts && !strcmp(a->hour, b->hour) &&
           !memcmp(a->v, b->v, sizeof(a->v));
}

static size_t dvu_transcript_end(const struct dvu_event *ev, size_t start, size_t end)
{
    size_t i = start + 1;
    while (i < end && ev[i].transcript == ev[start].transcript) i++;
    return i;
}

/* Within one message, seq order groups each file's observations. A later
 * directory entry can be an older prefix. Compare observed histories, never
 * directory order, wall-clock order or the numerical size of a counter. */
static bool dvu_select_transcript(struct dvu_event *ev, size_t n)
{
    size_t longest = 0, count = 0, end;
    bool same_final = true;
    for (size_t i = 0; i < n; i = end) {
        end = dvu_transcript_end(ev, i, n);
        if (!dvu_same_observation(&ev[end - 1], &ev[n - 1])) same_final = false;
        if (end - i > count) {
            longest = i;
            count = end - i;
        }
    }
    if (same_final) return true;
    for (size_t i = 0; i < n; i = end) {
        end = dvu_transcript_end(ev, i, n);
        for (size_t j = 0; j < end - i; j++)
            if (!dvu_same_observation(&ev[i + j], &ev[longest + j])) return false;
    }
    struct dvu_event winner = ev[longest + count - 1];
    ev[longest + count - 1] = ev[n - 1];
    ev[n - 1] = winner;
    return true;
}

static void dvu_check_codex_checkpoints(struct dvu_scan *s)
{
    if (s->n < 2) return;
    qsort(s->ev, s->n, sizeof(*s->ev), dvu_cmp_id);
    for (size_t i = 1; i < s->n; i++)
        if (s->ev[i].format == DVU_CODEX &&
            dvu_same_id(&s->ev[i - 1], &s->ev[i]) &&
            dvu_snapshot_conflict(&s->ev[i - 1], &s->ev[i]))
            s->conflict = true;
}

/* Keep the latest line for each id; returns the number of dropped lines. */
static int64_t dvu_dedup(struct dvu_scan *s)
{
    dvu_check_codex_checkpoints(s);
    dvu_codex_prefer_responses(s);
    if (s->n == 0)
        return 0;
    qsort(s->ev, s->n, sizeof(*s->ev), dvu_cmp_id);
    size_t out = 0;
    int64_t dropped = 0;
    for (size_t i = 0, end = 0; i < s->n; i++) {
        if (i == end) {
            end = i + 1;
            while (end < s->n && dvu_same_id(&s->ev[i], &s->ev[end])) end++;
            if (s->ev[i].format == DVU_CLAUDE &&
                s->ev[i].transcript != s->ev[end - 1].transcript &&
                !dvu_select_transcript(s->ev + i, end - i))
                s->conflict = true;
        }
        bool last = i + 1 == end;
        if (!last && dvu_snapshot_conflict(&s->ev[i], &s->ev[i + 1]))
            s->conflict = true;
        if (last && !dvu_snapshot_filtered(s, &s->ev[i])) {
            s->ev[out++] = s->ev[i];
        } else {
            if (!last)
                dropped++;
            dvu_event_free(&s->ev[i]);
        }
    }
    s->n = out;
    return dropped;
}

static int dvu_cmp_model(const void *a, const void *b)
{
    const struct dvu_event *x = a, *y = b;
    if (x->format != y->format)
        return (int)x->format - (int)y->format;
    return strcmp(x->model, y->model);
}

/* Newest hour first, then format, then model. */
static int dvu_cmp_hour(const void *a, const void *b)
{
    const struct dvu_event *x = a, *y = b;
    int c = strcmp(y->hour, x->hour);
    return c ? c : dvu_cmp_model(a, b);
}

static bool dvu_sum_add(struct dvu_sum *t, const struct dvu_event *e)
{
    t->events++;
    if (e->ts >= 0) {
        if (t->ts_min < 0 || e->ts < t->ts_min)
            t->ts_min = e->ts;
        if (t->ts_max < 0 || e->ts > t->ts_max)
            t->ts_max = e->ts;
    }
    for (int f = 0; f < DVU_NF; f++) {
        if (e->v[f] < 0)
            t->unreported[f]++;
        else {
            if (t->v[f] > INT64_MAX - e->v[f])
                return false;
            t->v[f] += e->v[f];
        }
    }
    return true;
}

/* JSON insertion may report success after an incomplete recursive copy.
 * Check the copied tree too; no partial summary is accepted on that path. */
static bool dvu_json_equal(const struct json_value *a,
                            const struct json_value *b);

static bool dvu_json_children_equal(const struct json_value *a,
                                     const struct json_value *b)
{
    if (a->num_children != b->num_children)
        return false;
    for (size_t k = 0; k < a->num_children; k++) {
        if (a->type == JSON_OBJ) {
            if (!b->keys[k] || strcmp(a->keys[k], b->keys[k]) != 0)
                return false;
        }
        if (!dvu_json_equal(&a->children[k], &b->children[k]))
            return false;
    }
    return true;
}

static bool dvu_json_equal(const struct json_value *a,
                            const struct json_value *b)
{
    if (a->type != b->type)
        return false;
    switch (a->type) {
    case JSON_STR:
        return b->val.s && strcmp(a->val.s, b->val.s) == 0;
    case JSON_INT:
        return a->val.i == b->val.i;
    case JSON_BOOL:
        return a->val.b == b->val.b;
    case JSON_OBJ:
    case JSON_ARR:
        return dvu_json_children_equal(a, b);
    default:
        return false;
    }
}

static bool dvu_json_kv(struct json_value *obj, const char *key,
                         const struct json_value *value)
{
    size_t n = obj->num_children;
    return json_push_kv(obj, key, value) && obj->num_children > n &&
           dvu_json_equal(value, &obj->children[n]);
}

static bool dvu_json_back(struct json_value *arr,
                           const struct json_value *value)
{
    size_t n = arr->num_children;
    return json_push_back(arr, value) && arr->num_children > n &&
           dvu_json_equal(value, &arr->children[n]);
}

static bool dvu_json_str(struct json_value *obj, const char *key,
                          const char *text)
{
    if (!text || !zutf8_validate(text))
        return false;
    size_t n = obj->num_children;
    if (!json_push_kv_str(obj, key, text) || obj->num_children <= n)
        return false;
    const struct json_value *v = &obj->children[n];
    return v->type == JSON_STR && v->val.s && strcmp(v->val.s, text) == 0;
}

static bool dvu_push_sum(struct json_value *row, const struct dvu_sum *t,
                         bool with_unreported)
{
    if (!json_push_kv_int(row, "events", t->events))
        return false;
    for (int f = 0; f < DVU_NF; f++)
        if (!json_push_kv_int(row, dvu_field_names[f], t->v[f]))
            return false;
    if (!with_unreported)
        return true;
    struct json_value un;
    json_init(&un);
    json_set_object(&un);
    bool ok = true;
    for (int f = 0; ok && f < DVU_NF; f++)
        ok = json_push_kv_int(&un, dvu_field_names[f], t->unreported[f]);
    ok = ok && dvu_json_kv(row, "unreported", &un);
    json_free(&un);
    return ok;
}

static bool dvu_model_input(struct json_value *row, const struct dvu_event *e)
{
    if (e->format == DVU_OPENCODE)
        return true; /* OpenCode does not establish input/cache overlap. */
    return json_push_kv_bool(row, "input_includes_cache_read",
                             dvu_formats[e->format].input_includes_cache_read);
}

static bool dvu_push_group_head(struct json_value *row, const struct dvu_event *e)
{
    return dvu_json_str(row, "format", dvu_formats[e->format].name) &&
           dvu_json_str(row, "model", e->model) &&
           dvu_json_str(row, "counter_semantics", dvu_formats[e->format].counter_semantics) &&
           (e->format != DVU_OPENCODE || dvu_json_str(row, "model_provenance", "opencode_message_modelID"));
}

/* Whether one more row fits the byte budget; counts the array comma. */
static bool dvu_fits(const struct json_value *row, size_t *used, size_t cap)
{
    size_t n = json_write(row, NULL, 0) + 1u;
    if (n > cap - *used)
        return false;
    *used += n;
    return true;
}

static bool dvu_push_by_model(struct json_value *usage, struct dvu_scan *s)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    if (s->n > 1)
        qsort(s->ev, s->n, sizeof(*s->ev), dvu_cmp_model);
    bool ok = true;
    for (size_t i = 0; ok && i < s->n;) {
        struct dvu_sum t;
        memset(&t, 0, sizeof(t));
        t.ts_min = t.ts_max = -1;
        size_t j = i;
        while (ok && j < s->n && dvu_cmp_model(&s->ev[i], &s->ev[j]) == 0)
            ok = dvu_sum_add(&t, &s->ev[j++]);
        if (!ok) {
            s->sum_overflow = true;
            break;
        }
        struct json_value row;
        json_init(&row);
        json_set_object(&row);
        ok = dvu_push_group_head(&row, &s->ev[i]) &&
             dvu_model_input(&row, &s->ev[i]) &&
             dvu_push_sum(&row, &t, true) &&
             (!dvu_formats[s->ev[i].format].reports_requests ||
              json_push_kv_int(&row, "requests", t.events)) &&
             dvu_json_back(&arr, &row);
        json_free(&row);
        i = j;
    }
    ok = ok && dvu_json_kv(usage, "by_model", &arr);
    json_free(&arr);
    return ok;
}

/* Appends the row when it fits the budget; *fit says whether it did. */
static bool dvu_push_hour_row(struct json_value *arr, const struct dvu_event *e,
                              const struct dvu_sum *t, size_t *used, bool *fit)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = dvu_json_str(&row, "hour", e->hour) &&
              dvu_push_group_head(&row, e) && dvu_push_sum(&row, t, true);
    *fit = ok && dvu_fits(&row, used, DVU_HOUR_BYTES);
    ok = ok && (!*fit || dvu_json_back(arr, &row));
    json_free(&row);
    return ok;
}

static bool dvu_push_by_hour(struct json_value *usage, struct dvu_scan *s)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    if (s->n > 1)
        qsort(s->ev, s->n, sizeof(*s->ev), dvu_cmp_hour);
    int64_t groups = 0;
    size_t emitted = 0, used = 0;
    bool full = false, ok = true;
    for (size_t i = 0; ok && i < s->n;) {
        struct dvu_sum t;
        memset(&t, 0, sizeof(t));
        t.ts_min = t.ts_max = -1;
        size_t j = i;
        while (ok && j < s->n && dvu_cmp_hour(&s->ev[i], &s->ev[j]) == 0)
            ok = dvu_sum_add(&t, &s->ev[j++]);
        if (!ok) {
            s->sum_overflow = true;
            break;
        }
        groups++;
        if (!full && emitted < DVU_MAX_HOURS) {
            bool fit = false;
            ok = dvu_push_hour_row(&arr, &s->ev[i], &t, &used, &fit);
            full = !fit;
            emitted += fit;
        }
        i = j;
    }
    ok = ok && json_push_kv_int(usage, "hours_total", groups) &&
         json_push_kv_bool(usage, "by_hour_truncated", (size_t)groups > emitted) &&
         dvu_json_kv(usage, "by_hour", &arr);
    json_free(&arr);
    return ok;
}

static const char *dvu_run_text(const char *s)
{
    return s ? s : "";
}

/* The run key: session, agent, model, agent_type, sidechain. Unkeyed events
 * (no session) lead. */
static int dvu_cmp_run_key(const struct dvu_event *x, const struct dvu_event *y)
{
    int c = strcmp(dvu_run_text(x->session), dvu_run_text(y->session));
    if (c)
        return c;
    c = strcmp(dvu_run_text(x->agent), dvu_run_text(y->agent));
    if (c)
        return c;
    c = strcmp(x->model, y->model);
    if (c)
        return c;
    c = strcmp(dvu_run_text(x->agent_type), dvu_run_text(y->agent_type));
    return c ? c : (int)x->sidechain - (int)y->sidechain;
}

static int dvu_cmp_run(const void *a, const void *b)
{
    return dvu_cmp_run_key(a, b);
}

/* Run-row members appended after the sum: requests always; the time
 * members only when at least one event had a valid time. */
static bool dvu_push_run_times(struct json_value *row, const struct dvu_sum *t)
{
    if (!json_push_kv_int(row, "requests", t->events))
        return false;
    if (t->ts_min < 0 || t->ts_max < 0)
        return true;
    return json_push_kv_int(row, "first_ts", t->ts_min) &&
           json_push_kv_int(row, "last_ts", t->ts_max) &&
           json_push_kv_int(row, "wall_s", t->ts_max - t->ts_min);
}

/* Appends the row when it fits the budget; *fit says whether it did. */
static bool dvu_push_run_row(struct json_value *arr, const struct dvu_event *e,
                             const struct dvu_sum *t, size_t *used, bool *fit)
{
    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    bool ok = dvu_json_str(&row, "format", dvu_formats[e->format].name) &&
              dvu_json_str(&row, "session", e->session) &&
              dvu_json_str(&row, "agent", e->agent) &&
              dvu_json_str(&row, "agent_type", e->agent_type) &&
              json_push_kv_bool(&row, "sidechain", e->sidechain) &&
              dvu_json_str(&row, "model", e->model) &&
              dvu_push_sum(&row, t, true) &&
              dvu_push_run_times(&row, t);
    *fit = ok && dvu_fits(&row, used, DVU_RUN_BYTES);
    ok = ok && (!*fit || dvu_json_back(arr, &row));
    json_free(&row);
    return ok;
}

/* Kept Claude events that are in no run row. */
static int64_t dvu_runs_unkeyed(const struct dvu_scan *s)
{
    int64_t n = 0;
    for (size_t i = 0; i < s->n; i++)
        if (s->ev[i].format == DVU_CLAUDE && !s->ev[i].session)
            n++;
    return n;
}

static bool dvu_push_by_run(struct json_value *usage, struct dvu_scan *s)
{
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    if (s->n > 1)
        qsort(s->ev, s->n, sizeof(*s->ev), dvu_cmp_run);
    int64_t groups = 0;
    size_t emitted = 0, used = 0;
    bool full = false, ok = true;
    for (size_t i = 0; ok && i < s->n;) {
        size_t j = i;
        struct dvu_sum t;
        memset(&t, 0, sizeof(t));
        t.ts_min = t.ts_max = -1;
        while (ok && j < s->n && dvu_cmp_run_key(&s->ev[i], &s->ev[j]) == 0)
            ok = dvu_sum_add(&t, &s->ev[j++]);
        if (!ok) {
            s->sum_overflow = true;
            break;
        }
        if (s->ev[i].session) {
            groups++;
            if (!full && emitted < DVU_MAX_RUNS) {
                bool fit = false;
                ok = dvu_push_run_row(&arr, &s->ev[i], &t, &used, &fit);
                full = !fit;
                emitted += fit;
            }
        }
        i = j;
    }
    ok = ok && json_push_kv_int(usage, "runs_total", groups) &&
         json_push_kv_int(usage, "runs_unkeyed", dvu_runs_unkeyed(s)) &&
         json_push_kv_bool(usage, "by_run_truncated",
                           groups > (int64_t)emitted) &&
         dvu_json_kv(usage, "by_run", &arr);
    json_free(&arr);
    return ok;
}

static void dvu_scan_free(struct dvu_scan *s)
{
    for (size_t i = 0; i < s->n; i++)
        dvu_event_free(&s->ev[i]);
    free(s->ev);
}

/* A sum with any unreported operand is unknown. */
static int64_t dvu_lead_counter(const struct dvu_sum *sum, enum dvu_field field)
{
    return sum->unreported[field] ? -1 : sum->v[field];
}

bool dvu_read_lead_usage(const char *path, struct dvu_lead_usage *out,
                         char *reason, size_t cap)
{
    if (!path || !out || !reason || !cap)
        return false;
    struct dvu_lead_usage lead = {0};
    struct dvu_scan scan = {.lead = &lead};
    struct dvu_sum sum = {.ts_min = -1, .ts_max = -1};
    const char *failure = NULL;
    struct stat st;
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
        (void)snprintf(reason, cap, "missing lead transcript or not a regular file");
        return false;
    }
    dvu_read_file(&scan, path);
    if (scan.unreadable || scan.alloc_failed || scan.truncated)
        failure = "unreadable or incomplete lead transcript";
    if (!failure) {
        lead.duplicates = dvu_dedup(&scan);
        for (size_t i = 0; i < scan.n; ++i) {
            if (!dvu_sum_add(&sum, &scan.ev[i])) {
                failure = "lead transcript token sum exceeds INT64_MAX";
                break;
            }
        }
    }
    dvu_scan_free(&scan);
    if (failure) {
        (void)snprintf(reason, cap, "%s", failure);
        return false;
    }
    lead.calls = sum.events;
    lead.unkeyed = scan.unkeyed;
    lead.skipped = scan.malformed + scan.oversized;
    lead.input = dvu_lead_counter(&sum, DVU_IN);
    lead.creation = dvu_lead_counter(&sum, DVU_CWRITE);
    lead.cache = dvu_lead_counter(&sum, DVU_CREAD);
    lead.output = dvu_lead_counter(&sum, DVU_OUT);
    *out = lead;
    return true;
}

static bool dvu_push_counts(struct json_value *usage, const struct dvu_scan *s,
                            int64_t duplicates)
{
    return json_push_kv_int(usage, "files", s->files) &&
           json_push_kv_int(usage, "lines", s->lines) &&
           json_push_kv_int(usage, "usage_lines", s->usage_lines) &&
           json_push_kv_int(usage, "malformed", s->malformed) &&
           json_push_kv_int(usage, "skipped_lines", s->malformed) &&
           json_push_kv_int(usage, "oversized_lines", s->oversized) &&
           json_push_kv_int(usage, "unreadable", s->unreadable) &&
           json_push_kv_int(usage, "unkeyed", s->unkeyed) &&
           json_push_kv_int(usage, "codex_snapshots_suppressed", s->codex_snapshots_suppressed) &&
           json_push_kv_int(usage, "events", (int64_t)s->n) &&
           json_push_kv_int(usage, "duplicate_lines", duplicates) &&
           json_push_kv_bool(usage, "truncated", s->truncated);
}

/* ── entry ───────────────────────────────────────────────────────────── */

/* The usage_log path; NULL when the key is absent (nothing to do) or after
 * failing the reply. */
static const char *dvu_path(const struct json_value *input,
                            struct zcl_command_reply *reply, struct stat *st)
{
    const struct json_value *v = dvu_get(input, "usage_log");
    if (!v)
        return NULL;
    const char *path = v->type == JSON_STR ? json_get_str(v) : NULL;
    if (!path || !path[0] || !zutf8_validate(path)) {
        dvu_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_INPUT",
                 "input key 'usage_log' must be a nonempty UTF-8 path");
        return NULL;
    }
    char msg[DVU_PATH_MAX + 96];
    if (stat(path, st) != 0) {
        (void)snprintf(msg, sizeof(msg), "usage_log '%s' cannot be read: %s",
                       path, strerror(errno));
        dvu_fail(reply, ZCL_COMMAND_EXIT_INVALID,
                 errno == ENOENT ? "USAGE_LOG_NOT_FOUND" : "USAGE_LOG_UNREADABLE",
                 msg);
        return NULL;
    }
    if (!S_ISDIR(st->st_mode) && !S_ISREG(st->st_mode)) {
        (void)snprintf(msg, sizeof(msg),
                       "usage_log '%s' is neither a file nor a directory", path);
        dvu_fail(reply, ZCL_COMMAND_EXIT_INVALID, "BAD_INPUT", msg);
        return NULL;
    }
    return path;
}

static void dvu_oc_keep(void *ctx, const struct dvu_oc_message *m)
{
    struct dvu_fields f = {.format = DVU_OPENCODE, .id = m->key, .model = m->model,
        .ordinal = m->created_ms, .ts = m->created_ms < 0 ? -1 : m->created_ms / 1000,
        .v = {m->input, m->output, m->cache_read, m->cache_write, m->reasoning, -1}};
    dvu_hour_from_us(m->created_ms > 0 && m->created_ms <= INT64_MAX / 1000
                     ? m->created_ms * 1000 : 0, f.hour);
    dvu_keep(ctx, &f);
}

static bool dvu_oc_scan(struct dvu_scan *s, const char *path, struct zcl_command_reply *reply)
{
    struct dvu_oc_counts c = {0};
    if (!path || !path[0] || !zutf8_validate(path) ||
        !dvu_oc_read(path, dvu_oc_keep, s, &c)) {
        json_free(&reply->data);
        json_set_object(&reply->data);
        dvu_fail(reply, ZCL_COMMAND_EXIT_INVALID, "USAGE_DB_UNREADABLE",
                 "opencode_db requires a readable OpenCode SQLite message table");
        return false;
    }
    s->files++;
    s->lines += c.rows;
    s->usage_lines += c.assistants;
    s->unkeyed += c.unkeyed;
    s->truncated |= c.truncated;
    return true;
}

static bool dvu_render(struct dvu_scan *scan, int64_t duplicates, const char *path,
                       const struct json_value *oc, struct zcl_command_reply *reply)
{
    struct json_value usage;
    json_init(&usage);
    json_set_object(&usage);
    bool ok = (!path || dvu_json_str(&usage, "usage_log", path)) &&
              (!oc || dvu_json_str(&usage, "opencode_db", json_get_str(oc))) &&
              dvu_push_counts(&usage, scan, duplicates) &&
              dvu_push_by_model(&usage, scan) &&
              dvu_push_by_hour(&usage, scan) &&
              dvu_push_by_run(&usage, scan) &&
              dvu_json_kv(&reply->data, "usage", &usage);
    json_free(&usage);
    return ok;
}

void dvu_push_usage(const struct json_value *input, const char *model,
                    const char *since, struct zcl_command_reply *reply)
{
    if (!reply) return;
    struct stat st = {0};
    const char *path = dvu_path(input, reply, &st);
    const struct json_value *oc = dvu_get(input, "opencode_db");
    if (!path && (!oc || dvu_get(input, "usage_log")))
        return;
    struct dvu_scan s;
    memset(&s, 0, sizeof(s));
    s.model = model;
    s.since = since;
    if (oc && !dvu_oc_scan(&s, json_get_str(oc), reply)) {
        dvu_scan_free(&s);
        return;
    }
    if (S_ISDIR(st.st_mode))
        dvu_walk(&s, path, 0);
    else if (path)
        dvu_read_file(&s, path);
    if (s.alloc_failed) {
        dvu_scan_free(&s);
        dvu_fail(reply, ZCL_COMMAND_EXIT_INTERNAL, "ALLOC",
                 "out of memory while reading usage_log");
        return;
    }
    int64_t duplicates = dvu_dedup(&s);
    if (s.conflict) {
        dvu_scan_free(&s);
        json_free(&reply->data);
        json_set_object(&reply->data);
        dvu_fail(reply, ZCL_COMMAND_EXIT_INVALID, "USAGE_CONFLICT",
                 "usage_log has conflicting Claude transcripts, Codex checkpoints, Kimi steps, or OpenCode message observations");
        return;
    }
    bool ok = dvu_render(&s, duplicates, path, oc, reply);
    dvu_scan_free(&s);
    if (!ok) {
        json_free(&reply->data);
        json_set_object(&reply->data);
        dvu_fail(reply, ZCL_COMMAND_EXIT_INTERNAL,
                 s.sum_overflow ? "USAGE_OVERFLOW" : "ALLOC",
                 s.sum_overflow ? "usage_log counter total exceeds INT64_MAX"
                                : "usage_log summary construction failed (allocation or invalid UTF-8)");
    }
}
