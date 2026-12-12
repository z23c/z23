/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: The tokens_per_landed_commit producer. A landed lane is a landed
 *          row of the land outcomes file in the trailing 7 days. The row
 *          joins worker labels by lane or unique train name. Codex rollouts
 *          join by exact worktree path. Count each response-bearing thread
 *          once from the checked stream, including children. The
 *          median covers observed lanes only. Cache reads stay separate.
 *
 * A malformed ledger line invalidates the measurement. The
 * ledger is read with a bounded line reader, one line at a time.
 */

#include "native_fleet_objectives.h"
#include "command/native_devagent_usage_internal.h"

#include "base/safe_alloc.h"
#include "platform/positioned_file.h"
#include <errno.h>
#include "sha3/sha3.h"
#include "json/json.h"
#include "platform/time_compat.h"

#include <dirent.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define TPC_WINDOW_S ((int64_t)7 * 86400)
#define TPC_LINE_CAP 8192u
#define TPC_ROLLOUT_LINE ((16u << 20) + 1u)
#define TPC_FIELDS 22u
#define TPC_TOKEN_DIGITS 18u
#define TPC_LANES_MAX 4096u

/* One landed lane and what its worker agents spent. */
struct tpc_lane {
    bool unknown, ledger;
    uint8_t identity[32];
    char name[104], train[104], worktree[512];
    int64_t tokens; /* uncached input + output */
    int64_t cache;  /* cache reads, detail only */
    int64_t agents; /* distinct result or rollout observations */
};

struct tpc_landed {
    int64_t start;
    int64_t end;
    struct tpc_lane *lanes;
    size_t n;
    size_t cap;
    bool oom;
    bool truncated;
};

/* One result row of the ledger: the agent that spent it and what it cost. */
struct tpc_result {
    const char *ts;
    const char *agent; /* task_id: the agent id */
    const char *model; /* the model column, raw */
    int64_t tokens;    /* uncached input + output */
    int64_t cache;     /* cache reads */
    int64_t out;       /* output tokens, the lead's share detail */
};

typedef void (*tpc_result_fn)(const struct tpc_result *r, void *user);

/* One joined agent row kept for the per-role report: its role and model
 * bucket (role index * TPC_MODELS + model index, set by tpc_fold_row) and
 * its cost. */
struct tpc_sample {
    uint8_t bucket;
    int64_t tokens;
    int64_t cache;
    int64_t out;
};

struct tpc_samples {
    struct tpc_sample *v;
    size_t n;
    size_t cap;
    bool oom;
};

/* Bounded identity sort shared by the KPI and role report. */
#define TPC_OBS_MAX 16384u
struct tpc_observation {
    uint8_t key[32];
    struct tpc_lane *lane;
    struct tpc_sample cost;
};

struct tpc_alias {
    const char *name;
    struct tpc_lane *lane;
};

struct tpc_fold {
    struct tpc_observation *obs;
    size_t count;
    struct tpc_alias *aliases;
    size_t names;
    const struct zcl_agent_index *ix;
    struct tpc_landed *l;
    struct tpc_samples *s;
};

static int64_t tpc_now(const struct zcl_objectives_options *options)
{
    return options && options->now > 0 ? options->now
                                       : platform_time_wall_unix();
}

static const char *tpc_home(void)
{
    const char *home = getenv("HOME");
#ifdef _WIN32
    if (!home || !home[0])
        home = getenv("USERPROFILE");
#endif
    return home;
}

/* $XDG_STATE_HOME/zclassic23/experiments/rows.tsv, else the same path under
 * ~/.local/state. The state root of the rest of z23 is not this one. */
static bool tpc_default_ledger(char *out, size_t cap)
{
    const char *xdg = getenv("XDG_STATE_HOME");
    const char *home = tpc_home();
    int n;
    if (xdg && xdg[0])
        n = snprintf(out, cap, "%s/zclassic23/experiments/rows.tsv", xdg);
    else if (home && home[0])
        n = snprintf(out, cap,
                     "%s/.local/state/zclassic23/experiments/rows.tsv", home);
    else
        return false;
    return n > 0 && (size_t)n < cap;
}

static bool tpc_resolve_ledger(const struct zcl_objectives_options *options,
                               char *buf, size_t cap, const char **out)
{
    if (options && options->experiments) {
        *out = options->experiments;
        return true;
    }
    if (!tpc_default_ledger(buf, cap))
        return false;
    *out = buf;
    return true;
}

bool zcl_objectives_experiments_path(
    const struct zcl_objectives_options *options, char *buf, size_t cap,
    const char **out)
{
    return tpc_resolve_ledger(options, buf, cap, out);
}

struct tpc_reader { // hardening-ok: buffer positioned file I/O for JSONL, not binary field decoding
    FILE *ledger;
    const struct platform_positioned_file *file;
    uint64_t offset;
    unsigned char buf[8192];
    size_t pos, used;
    bool failed;
};

static int tpc_next(struct tpc_reader *r)
{
    if (r->ledger)
        return fgetc(r->ledger);
    if (r->pos == r->used) {
        int64_t n = platform_positioned_file_read(r->file, r->buf, sizeof(r->buf), r->offset);
        if (n <= 0) {
            r->failed = n < 0;
            return EOF;
        }
        r->offset += (uint64_t)n;
        r->used = (size_t)n;
        r->pos = 0;
    }
    return r->buf[r->pos++];
}

/* Reads one physical line into `buf` (NUL-terminated, at most cap - 1 bytes
 * kept). 1 = a line, 2 = a line that overflowed the cap (drained to its end),
 * 0 = end of file, -1 = a read error. */
static int tpc_read_line(struct tpc_reader *f, char *buf, size_t cap, size_t *len)
{
    size_t n = 0;
    bool over = false;
    int ch = 0;
    while ((ch = tpc_next(f)) != EOF && ch != '\n') {
        if (ch == 0 || n + 1u >= cap)
            over = true;
        else
            buf[n++] = (char)ch;
    }
    buf[n] = '\0';
    if (f->failed || (f->ledger && ferror(f->ledger)))
        return -1;
    if (ch == EOF && n == 0 && !over)
        return 0;
    if (n > 0 && buf[n - 1] == '\r')
        buf[--n] = '\0';
    *len = n;
    return over ? 2 : 1;
}

static bool tpc_digits(const char *s, int64_t *out)
{
    int64_t v = 0;
    size_t len = strlen(s);
    if (len == 0 || len > TPC_TOKEN_DIGITS)
        return false;
    for (size_t i = 0; i < len; i++) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        v = v * 10 + (s[i] - '0');
    }
    *out = v;
    return true;
}

/* Splits `line` on tabs into `fields`. Returns the field count, or
 * TPC_FIELDS + 1 when the line has more fields than that. */
static size_t tpc_split(char *line, char *fields[TPC_FIELDS])
{
    size_t n = 0;
    char *p = line;
    for (;;) {
        if (n == TPC_FIELDS)
            return n + 1u;
        fields[n++] = p;
        p = strchr(p, '\t');
        if (!p)
            return n;
        *p++ = '\0';
    }
}

static int tpc_cmp_lane(const void *a, const void *b)
{
    const struct tpc_lane *x = a, *y = b;
    int order = strcmp(x->name, y->name);
    return order ? order : memcmp(x->identity, y->identity, 32);
}

static int tpc_cmp_alias(const void *a, const void *b)
{
    return strcmp(((const struct tpc_alias *)a)->name,
                  ((const struct tpc_alias *)b)->name);
}

/* Only exact worktree/note retries share a denominator entry. Ambiguous names
 * cannot select a lane. Never substitute a basename for an absolute cwd. */
static void tpc_index(struct tpc_fold *f)
{
    struct tpc_landed *l = f->l;
    size_t n = 0;
    if (l->n)
        qsort(l->lanes, l->n, sizeof(*l->lanes), tpc_cmp_lane);
    for (size_t i = 0; i < l->n; i++) {
        struct tpc_lane *src = &l->lanes[i];
        if (n && !tpc_cmp_lane(&l->lanes[n - 1], src))
            continue;
        if (n && !strcmp(l->lanes[n - 1].name, src->name))
            l->lanes[n - 1].unknown = src->unknown = true;
        l->lanes[n++] = *src;
    }
    l->n = n;
    for (size_t i = 0; i < n; i++) {
        struct tpc_lane *lane = &l->lanes[i];
        f->aliases[f->names++] = (struct tpc_alias){lane->name, lane};
        if (*lane->train && strcmp(lane->train, lane->name))
            f->aliases[f->names++] = (struct tpc_alias){lane->train, lane};
    }
    qsort(f->aliases, f->names, sizeof(*f->aliases), tpc_cmp_alias);
}

static struct tpc_lane *tpc_lookup(struct tpc_fold *f, const char *name)
{
    struct tpc_alias key = {name, NULL};
    struct tpc_alias *a = bsearch(&key, f->aliases, f->names,
                                  sizeof(key), tpc_cmp_alias);
    if (!a || (a > f->aliases && !tpc_cmp_alias(a, a - 1)) ||
        (a + 1 < f->aliases + f->names && !tpc_cmp_alias(a, a + 1)))
        return NULL;
    return a->lane;
}

static struct tpc_lane *tpc_add_lane(struct tpc_landed *l, const char *name)
{
    struct tpc_lane *slot;
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2u : 64u;
        struct tpc_lane *grown = zcl_realloc(l->lanes, cap * sizeof(*grown), "landed_lanes");
        if (!grown) {
            l->oom = true;
            return NULL;
        }
        l->lanes = grown;
        l->cap = cap;
    }
    slot = &l->lanes[l->n++];
    memset(slot, 0, sizeof(*slot));
    (void)snprintf(slot->name, sizeof(slot->name), "%s", name);
    return slot;
}

/* Saturating sum: a report total never wraps. */
static int64_t tpc_add(int64_t a, int64_t b)
{
    return (b > 0 && a > INT64_MAX - b) ? INT64_MAX : a + b;
}

/* The per-role report's buckets: nine roles (the eight job labels, then
 * "other") by the recorded model family. */
#define TPC_ROLES 9u
#define TPC_MODELS 8u
#define TPC_BUCKETS (TPC_ROLES * TPC_MODELS)
static const char *const tpc_roles[TPC_ROLES] = {
    "write", "cx", "review", "review1", "review2", "fix", "design", "check",
    "other"};
static const char *const tpc_models[TPC_MODELS] = {
    "haiku", "sonnet", "opus", "gpt", "kimi", "glm", "fable", "other"};

/* The role index of an agent's job kind (the label text before ':'). */
static size_t tpc_role_index(const char *kind)
{
    for (size_t i = 0; kind && i + 1u < TPC_ROLES; i++)
        if (strcmp(kind, tpc_roles[i]) == 0)
            return i;
    return TPC_ROLES - 1u;
}

/* Use the ledger model label. A harness name alone supplies no model family. */
static size_t tpc_model_index(const char *model)
{
    if (!model)
        return TPC_MODELS - 1u;
    for (size_t i = 0; i < 3u; i++)
        if (strstr(model, tpc_models[i]))
            return i;
    const char *slash = strrchr(model, '/');
    const char *name = slash ? slash + 1 : model;
    if (strncmp(name, "claude-fable", sizeof("claude-fable") - 1u) == 0)
        name += sizeof("claude-") - 1u;
    for (size_t i = 3u; i + 1u < TPC_MODELS; i++) {
        size_t n = strlen(tpc_models[i]);
        if (strncmp(name, tpc_models[i], n) == 0 &&
            (name[n] == '\0' || name[n] == '-'))
            return i;
    }
    return TPC_MODELS - 1u;
}

static bool tpc_samples_push(struct tpc_samples *s, struct tpc_sample sample)
{
    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2u : 256u;
        struct tpc_sample *grown =
            zcl_realloc(s->v, cap * sizeof(*grown), "tpc_samples");
        if (!grown) {
            s->oom = true;
            return false;
        }
        s->v = grown;
        s->cap = cap;
    }
    s->v[s->n++] = sample;
    return true;
}

static int tpc_cmp_obs(const void *a, const void *b)
{
    return memcmp(((const struct tpc_observation *)a)->key,
                  ((const struct tpc_observation *)b)->key, 32);
}

static void tpc_observe(struct tpc_fold *f, struct tpc_lane *lane,
                        struct tpc_sample cost, const char *identity)
{
    if (f->count == TPC_OBS_MAX) {
        f->l->truncated = true;
        return;
    }
    struct tpc_observation *o = &f->obs[f->count++];
    o->lane = lane;
    o->cost = cost;
    zcl_sha3_256((const unsigned char *)identity, strlen(identity), o->key);
}

/* Resolve all conflicts before publishing any sample for a lane. */
static size_t tpc_unique(struct tpc_observation *obs, size_t count)
{
    size_t n = 0;
    qsort(obs, count, sizeof(*obs), tpc_cmp_obs);
    for (size_t i = 0; i < count; i++) {
        struct tpc_observation *o = &obs[i];
        if (!n || tpc_cmp_obs(&obs[n - 1], o)) {
            obs[n++] = *o;
            continue;
        }
        struct tpc_observation *prev = &obs[n - 1];
        if (prev->lane != o->lane || prev->cost.tokens != o->cost.tokens ||
            prev->cost.cache != o->cost.cache || prev->cost.out != o->cost.out)
            prev->lane->unknown = o->lane->unknown = true;
    }
    return n;
}

static void tpc_reduce(struct tpc_fold *f)
{
    f->count = tpc_unique(f->obs, f->count);
    for (size_t i = 0; i < f->count; i++) {
        const struct tpc_observation *o = &f->obs[i];
        struct tpc_lane *lane = o->lane;
        if (lane->unknown)
            continue;
        lane->tokens = tpc_add(lane->tokens, o->cost.tokens);
        lane->cache = tpc_add(lane->cache, o->cost.cache);
        lane->agents++;
        if (f->s)
            (void)tpc_samples_push(f->s, o->cost);
    }
}

static void tpc_fold_row(const struct tpc_result *r, void *user)
{
    struct tpc_fold *f = user;
    const char *lane = zcl_objectives_agent_lane(f->ix, r->agent);
    struct tpc_lane *hit = lane ? tpc_lookup(f, lane) : NULL;
    int64_t when;
    if (!hit || !zcl_objectives_parse_iso8601(r->ts, &when) ||
        when < f->l->start || when > f->l->end)
        return;
    char key[TPC_LINE_CAP];
    int n = snprintf(key, sizeof(key), "result\t%s\t%s\t%s",
                     r->agent, r->model, r->ts);
    if (n < 0 || (size_t)n >= sizeof(key))
        return;
    size_t role = tpc_role_index(zcl_objectives_agent_kind(f->ix, r->agent));
    struct tpc_sample cost = {
        (uint8_t)(role * TPC_MODELS + tpc_model_index(r->model)),
        r->tokens, r->cache, r->out};
    hit->ledger = true;
    tpc_observe(f, hit, cost, key);
}

/* The lane a land note names: the text before its first ':'. */
static bool tpc_note_lane(const char *note, char *out, size_t cap)
{
    const char *colon = note ? strchr(note, ':') : NULL;
    size_t n = colon ? (size_t)(colon - note) : strlen(note ? note : "");
    if (n == 0 || n >= cap)
        return false;
    memcpy(out, note, n);
    out[n] = '\0';
    return true;
}

/* Recognize foreign Windows spellings without splitting POSIX filename '\'. */
static bool tpc_windows_worktree(const char *wt, size_t n)
{
    bool drive = n >= 3 &&
        ((wt[0] >= 'A' && wt[0] <= 'Z') || (wt[0] >= 'a' && wt[0] <= 'z')) &&
        wt[1] == ':' && (wt[2] == '/' || wt[2] == '\\');
    return drive || (n >= 2 && wt[0] == '\\' && wt[1] == '\\');
}

static bool tpc_worktree_separator(char c, bool windows)
{
    return c == '/' || (windows && c == '\\');
}

/* The lane a land row names: the basename of its "worktree" when that is
 * present and fits, else the note's lane prefix. json_get_str gives "" for a
 * missing key, which is absent here too. */
static bool tpc_basename(const char *wt, char *out, size_t cap)
{
    size_t n = strlen(wt), start;
    bool windows = tpc_windows_worktree(wt, n);
    while (n > 0 && tpc_worktree_separator(wt[n - 1], windows))
        n--;
    start = n;
    while (start > 0 && !tpc_worktree_separator(wt[start - 1], windows))
        start--;
    if (n > start && n - start < cap) {
        memcpy(out, wt + start, n - start);
        out[n - start] = '\0';
        return true;
    }
    return false;
}

static void tpc_landed_row(const struct json_value *row, void *user)
{
    struct tpc_landed *l = user;
    const char *state = json_get_str(json_get(row, "state"));
    char lane[104];
    int64_t when;
    if (!state || strcmp(state, "landed") != 0 || l->oom)
        return;
    if (!zcl_objectives_parse_iso8601(json_get_str(json_get(row, "ts")),
                                      &when) ||
        when < l->start || when > l->end)
        return;
    if (!tpc_basename(json_get_str(json_get(row, "worktree")), lane, sizeof(lane)) &&
        !tpc_note_lane(json_get_str(json_get(row, "note")), lane, sizeof(lane)))
        return;
    if (l->n >= TPC_LANES_MAX)
        l->truncated = true;
    else {
        struct tpc_lane *slot = tpc_add_lane(l, lane);
        if (!slot)
            return;
        const char *wt = json_get_str(json_get(row, "worktree"));
        if (strlen(wt) < sizeof(slot->worktree))
            memcpy(slot->worktree, wt, strlen(wt) + 1);
        const char *note = json_get_str(json_get(row, "note"));
        (void)tpc_note_lane(note, slot->train, sizeof(slot->train));
        uint8_t pair[64];
        zcl_sha3_256((const unsigned char *)wt, strlen(wt), pair);
        zcl_sha3_256((const unsigned char *)note, strlen(note), pair + 32);
        zcl_sha3_256(pair, sizeof(pair), slot->identity);
    }
}

/* Parses one ledger line and offers each valid result row to fn. False when
 * the line is malformed: the wrong field count, an unknown kind, or a token
 * column that is not a plain decimal count. A predict row is valid and
 * offered to nothing. */
static bool tpc_row(char *line, tpc_result_fn fn, void *user)
{
    char *fields[TPC_FIELDS];
    struct tpc_result r;
    int64_t tin, tout;
    int64_t when;
    if (tpc_split(line, fields) != TPC_FIELDS || !*fields[3] ||
        !zcl_objectives_parse_iso8601(fields[0], &when))
        return false;
    if (strcmp(fields[1], "predict") != 0 && strcmp(fields[1], "result") != 0)
        return false;
    if (!tpc_digits(fields[10], &tin) || !tpc_digits(fields[11], &tout) ||
        !tpc_digits(fields[12], &r.cache))
        return false;
    if (strcmp(fields[1], "result") != 0)
        return true;
    if (!tin && !tout && !r.cache && !strcmp(fields[21], "auto:hook"))
        return true; /* Unpopulated hook counters carry no usage evidence. */
    r.ts = fields[0];
    r.agent = fields[3];
    r.model = fields[8];
    r.tokens = tin + tout;
    r.out = tout;
    fn(&r, user);
    return true;
}

static bool tpc_scan_ledger(const char *path, struct tpc_fold *fold, bool *missing,
                            char *reason, size_t cap)
{
    static const char header[] =
        "ts\tkind\tbox\ttask_id\ttask_class\tstory\texecutor\tharness\tmodel\t"
        "effort\ttokens_in\ttokens_out\ttokens_cache\ttokens_reasoning\t"
        "tool_uses\tturns\twall_s\toutcome\tlines_added\tlines_removed\tdefects\tnote";
    struct tpc_reader r = {.ledger = fopen(path, "rb")};
    if (!r.ledger) {
        *missing = errno == ENOENT;
        (void)snprintf(reason, cap, "%s experiment ledger %s",
                       *missing ? "missing" : "unreadable", path);
        return *missing;
    }
    char line[TPC_LINE_CAP];
    size_t len, row = 1;
    int status = tpc_read_line(&r, line, sizeof(line), &len);
    /* Older ledgers use a two-column header with full-width data rows. */
    bool valid = status == 1 && (!strcmp(line, header) || !strcmp(line, "ts\tkind"));
    while (valid && (status = tpc_read_line(&r, line, sizeof(line), &len)) > 0) {
        row++;
        valid = status == 1 && tpc_row(line, tpc_fold_row, fold);
    }
    if (fclose(r.ledger) || status < 0) {
        (void)snprintf(reason, cap, "unreadable experiment ledger %s", path);
        return false;
    }
    if (!valid)
        (void)snprintf(reason, cap, "malformed experiment ledger row %zu in %s", row, path);
    return valid;
}

/* Read only the session header to bind a rollout. Never infer a lane from
 * prompt text, commit prefixes, a rebased tip or the transcript filename. */
static bool tpc_timestamp(const char *ts, int64_t *when)
{
    char iso[21];
    if (strlen(ts) == 24 && ts[19] == '.' && ts[23] == 'Z') {
        if (strspn(ts + 20, "0123456789") != 3)
            return false;
        memcpy(iso, ts, 19);
        memcpy(iso + 19, "Z", 2);
        ts = iso;
    }
    return zcl_objectives_parse_iso8601(ts, when);
}

static bool tpc_bind(struct tpc_fold *f, const struct json_value *doc, struct tpc_lane **out)
{
    int64_t when;
    const char *cwd = json_get_str(json_get(json_get(doc, "payload"), "cwd"));
    if (strcmp(json_get_str(json_get(doc, "type")), "session_meta") ||
        !tpc_timestamp(json_get_str(json_get(doc, "timestamp")), &when) ||
        (*cwd != '/' && !tpc_windows_worktree(cwd, strlen(cwd))))
        return false;
    char base[104];
    if (when >= f->l->start && when <= f->l->end && tpc_basename(cwd, base, sizeof(base))) {
        struct tpc_lane *lane = tpc_lookup(f, base);
        if (lane && !strcmp(cwd, lane->worktree))
            *out = lane;
    }
    return true;
}

struct tpc_thread {
    struct tpc_lane *lane;
    const char *thread, *session;
    char key[300];
};

static bool tpc_lineage(struct tpc_thread *t, const struct json_value *p)
{
    const char *account = json_get_str(json_get(p, "creator_account_id"));
    const struct json_value *parent = json_get(p, "parent_thread_id");
    t->thread = json_get_str(json_get(p, "id"));
    t->session = json_get_str(json_get(p, "session_id"));
    if (!*account || !*t->thread || !*t->session || strlen(t->session) > 128 ||
        strlen(t->thread) > 128 || strlen(account) > 128)
        return false;
    (void)snprintf(t->key, sizeof(t->key), "codex:%zu:%s%s",
                   strlen(account), account, t->thread);
    if (!strcmp(t->thread, t->session))
        return !parent || parent->type == JSON_NULL;
    return !strcmp(json_get_str(parent), t->session);
}

static int64_t tpc_counter(const struct json_value *u, const char *name)
{
    const struct json_value *v = json_get(u, name);
    return v && v->type == JSON_INT ? json_get_int(v) : -1;
}

/* The devagent usage_log API reopens a pathname. Read only bound response
 * records here, never cumulative checkpoints that may include children. */
static bool tpc_response(struct tpc_fold *f, const struct tpc_thread *t,
                         const struct json_value *row)
{
    const char *type = json_get_str(json_get(row, "type"));
    if (strcmp(type, "token_usage_record"))
        return *type && strcmp(type, "session_meta");
    const struct json_value *p = json_get(row, "payload");
    const char *id = json_get_str(json_get(p, "response_id"));
    if (!*id || strlen(id) > 128 ||
        strcmp(t->thread, json_get_str(json_get(p, "thread_id"))) ||
        strcmp(t->session, json_get_str(json_get(p, "session_id"))))
        return false;
    const struct json_value *u = json_get(p, "usage");
    int64_t input = tpc_counter(u, "input_tokens");
    int64_t out = tpc_counter(u, "output_tokens");
    int64_t cache = tpc_counter(u, "cached_input_tokens");
    if (cache < 0 || input < cache || out < 0 || input - cache > INT64_MAX - out)
        return false;
    struct tpc_sample cost = {TPC_BUCKETS - 1u, input - cache + out, cache, out};
    tpc_observe(f, t->lane, cost, id);
    return !f->l->truncated;
}

static bool tpc_stream(struct tpc_fold *f, struct tpc_thread *t, struct tpc_reader *fp, char *line)
{
    size_t len, start = f->count;
    int status;
    while ((status = tpc_read_line(fp, line, TPC_ROLLOUT_LINE, &len)) == 1) {
        struct json_value row;
        json_init(&row);
        bool ok = json_read(&row, line, len) && tpc_response(f, t, &row);
        json_free(&row);
        if (!ok)
            break;
    }
    /* Reuse the uncommitted tail as response scratch for this thread. */
    size_t count = f->count - start;
    f->count = start;
    if (status != 0 || !count)
        return false;
    size_t n = tpc_unique(f->obs + start, count);
    struct tpc_sample sum = {.bucket = TPC_BUCKETS - 1u};
    for (size_t i = 0; i < n; i++) {
        struct tpc_sample c = f->obs[start + i].cost;
        sum.tokens = tpc_add(sum.tokens, c.tokens);
        sum.cache = tpc_add(sum.cache, c.cache);
        sum.out = tpc_add(sum.out, c.out);
    }
    tpc_observe(f, t->lane, sum, t->key);
    return true;
}

struct tpc_scan {
    struct tpc_fold *fold;
    char *line;
    size_t remaining;
};

static bool tpc_rollout(const struct platform_positioned_file *file, void *context)
{
    struct tpc_scan *scan = context;
    struct tpc_fold *f = scan->fold;
    if (!scan->remaining) {
        f->l->truncated = true;
        return false;
    }
    scan->remaining--;
    char *line = scan->line;
    struct tpc_reader r = {.file = file};
    size_t len = 0;
    struct json_value doc;
    json_init(&doc);
    struct tpc_thread t = {0};
    int status = tpc_read_line(&r, line, TPC_ROLLOUT_LINE, &len);
    bool valid = status == 1 && json_read(&doc, line, len) && tpc_bind(f, &doc, &t.lane);
    /* Ledger result keys carry no shared session identifier. */
    if (t.lane && (t.lane->ledger || !tpc_lineage(&t, json_get(&doc, "payload")) ||
                   !tpc_stream(f, &t, &r, line)))
        t.lane->unknown = true;
    json_free(&doc);
    return valid && !r.failed && !f->l->truncated;
}

static bool tpl_jsonl_name(const char *name);

static bool tpc_rollout_name(const char *name)
{
    return !strncmp(name, "rollout-", 8) && tpl_jsonl_name(name);
}

static bool tpc_day(const char *root, time_t day, const struct platform_positioned_scan *scan)
{
    struct tm utc;
#ifdef _WIN32
    if (gmtime_s(&utc, &day) != 0)
#else
    if (!gmtime_r(&day, &utc))
#endif
        return false;
    char year[5], month[3], date[3];
    const char *parts[] = {year, month, date, NULL};
    return strftime(year, sizeof(year), "%Y", &utc) == 4 &&
           strftime(month, sizeof(month), "%m", &utc) == 2 &&
           strftime(date, sizeof(date), "%d", &utc) == 2 &&
           platform_positioned_file_scan(root, parts, scan);
}

static bool tpc_sessions(struct tpc_fold *f, const struct zcl_objectives_options *o,
                         char *header)
{
    char buf[1024];
    const char *root = o ? o->codex_sessions : NULL;
    if (!root) {
        if ((o && (o->experiments || o->outcomes)) || !tpc_home())
            return true;
        int n = snprintf(buf, sizeof(buf), "%s/.codex/sessions", tpc_home());
        if (n < 0 || (size_t)n >= sizeof(buf))
            return false;
        root = buf;
    }
    struct tpc_scan state = {f, header, 4096};
    const struct platform_positioned_scan scan = {tpc_rollout_name, tpc_rollout, &state};
    for (int i = 0; i <= 7; i++)
        if (!tpc_day(root, (time_t)(f->l->end - i * 86400), &scan))
            return false;
    return true;
}

static size_t tpc_joined(const struct tpc_landed *l);

static bool tpc_coverage(struct tpc_fold *f, const struct zcl_objectives_options *o,
                         char *header, char *reason, size_t cap)
{
    bool ok = !f->l->n || f->l->truncated || tpc_sessions(f, o, header);
    if (f->ix->capped || f->l->truncated) {
        (void)snprintf(reason, cap, "scan cap hit: incomplete token coverage");
        return false;
    }
    if (!ok)
        (void)snprintf(reason, cap, "unreadable rollout or malformed session header");
    return ok;
}

static bool tpc_join(const struct zcl_objectives_options *o, struct tpc_fold *f,
                     const char *ledger, int64_t *skipped, char *reason, size_t cap)
{
    struct zcl_command_reply scratch;
    zcl_command_reply_init(&scratch, NULL);
    f->obs = zcl_reply_alloc(&scratch, TPC_OBS_MAX * sizeof(*f->obs), "token observations");
    f->aliases = zcl_reply_alloc(&scratch, (2 * f->l->n + 1) * sizeof(*f->aliases),
                                 "landed train names");
    char *header = zcl_reply_alloc(&scratch, TPC_ROLLOUT_LINE, "rollout metadata");
    bool ok = f->obs && f->aliases && header;
    if (!ok)
        (void)snprintf(reason, cap, "out of memory indexing token observations");
    else {
        tpc_index(f);
        bool missing = false;
        *skipped = 0;
        ok = tpc_scan_ledger(ledger, f, &missing, reason, cap);
        if (ok)
            ok = tpc_coverage(f, o, header, reason, cap);
        if (ok)
            tpc_reduce(f);
        if (missing && ok) {
            ok = tpc_joined(f->l) > 0;
            if (ok)
                reason[0] = 0;
        }
    }
    zcl_command_reply_free(&scratch);
    return ok;
}

static int tpc_cmp_i64(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a, y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

/* Median of a sorted array (the mean of the two middles, rounded down) and
 * its p90 (nearest rank). */
static int64_t tpc_median(const int64_t *v, size_t n)
{
    if (n % 2u)
        return v[n / 2u];
    return v[n / 2u - 1u] + (v[n / 2u] - v[n / 2u - 1u]) / 2;
}

static int64_t tpc_p90(const int64_t *v, size_t n)
{
    return v[(n * 9u + 9u) / 10u - 1u];
}

/* Collects the joined lanes' token and cache sums, sorts both, and fills the
 * measured value and its detail. */
static bool tpc_fill(const struct tpc_landed *l, size_t joined,
                     const struct zcl_agent_index *ix, int64_t skipped,
                     struct zcl_objective_value *v)
{
    int64_t *tok = zcl_malloc(joined * sizeof(*tok), "tpc_tokens");
    int64_t *cac = zcl_malloc(joined * sizeof(*cac), "tpc_cache");
    size_t k = 0;
    if (!tok || !cac) {
        free(tok);
        free(cac);
        return false;
    }
    for (size_t i = 0; i < l->n; i++) {
        if (l->lanes[i].agents == 0)
            continue;
        tok[k] = l->lanes[i].tokens;
        cac[k++] = l->lanes[i].cache;
    }
    qsort(tok, joined, sizeof(*tok), tpc_cmp_i64);
    qsort(cac, joined, sizeof(*cac), tpc_cmp_i64);
    v->measured = true;
    v->value = tpc_median(tok, joined);
    (void)snprintf(v->note, sizeof(v->note),
                   "%zu landed lanes joined, %zu landed without an agent, p90 "
                   "%lld, cache-read median %lld%s, %lld malformed lines "
                   "skipped",
                   joined, l->n - joined, (long long)tpc_p90(tok, joined),
                   (long long)tpc_median(cac, joined),
                   ix->capped ? ", meta file cap hit" : "",
                   (long long)skipped);
    free(tok);
    free(cac);
    return true;
}

/* Each unmeasured branch names its cause first: the status column is short,
 * so the cause must lead the reason. */
static struct zcl_objective_value tpc_unmeasured(struct zcl_objective_value v,
                                                const char *why)
{
    v.measured = false;
    (void)snprintf(v.reason, sizeof(v.reason), "%s", why);
    return v;
}

static size_t tpc_joined(const struct tpc_landed *l)
{
    size_t joined = 0;
    for (size_t i = 0; i < l->n; i++)
        if (l->lanes[i].agents > 0)
            joined++;
    return joined;
}

static struct zcl_objective_value tpc_measure_in(
    const struct zcl_objectives_options *options,
    struct zcl_objective_value v, const char *ledger,
    const struct zcl_agent_index *ix, struct tpc_landed *landed)
{
    int64_t skipped = 0;
    size_t joined;
    struct tpc_fold fold = {.ix = ix, .l = landed};
    if (!tpc_join(options, &fold, ledger, &skipped, v.reason, sizeof(v.reason)))
        return v;
    if (landed->n == 0)
        return tpc_unmeasured(v, "no landed row in 7 days");
    joined = tpc_joined(landed);
    if (joined == 0) {
        (void)snprintf(v.reason, sizeof(v.reason),
                       "no landed lane joins a worker agent (%zu landed, %zu "
                       "agent labels indexed%s)",
                       landed->n, ix->n, ix->capped ? ", file cap hit" : "");
        return v;
    }
    if (!tpc_fill(landed, joined, ix, skipped, &v))
        return tpc_unmeasured(v, "out of memory joining agent token rows");
    return v;
}

struct zcl_objective_value zcl_objectives_tokens_per_landed_commit(
    const struct zcl_objectives_options *options)
{
    struct zcl_objective_value v;
    struct tpc_landed landed;
    struct zcl_agent_index ix;
    char ledger_buf[1024], outcomes_buf[1024];
    const char *ledger = NULL, *outcomes = NULL;
    int64_t now = tpc_now(options);

    memset(&v, 0, sizeof(v));
    memset(&landed, 0, sizeof(landed));
    landed.start = now - TPC_WINDOW_S;
    landed.end = now;

    if (!tpc_resolve_ledger(options, ledger_buf, sizeof(ledger_buf), &ledger))
        return tpc_unmeasured(v, "no experiment ledger path (no HOME)");
    if (!zcl_objectives_outcomes_path(options, outcomes_buf,
                                      sizeof(outcomes_buf), &outcomes))
        return tpc_unmeasured(v, "state root unavailable");
    if (!zcl_objectives_ledger_walk(outcomes, tpc_landed_row, &landed,
                                    v.reason, sizeof(v.reason))) {
        free(landed.lanes);
        return v;
    }
    if (landed.oom) {
        free(landed.lanes);
        return tpc_unmeasured(v, "out of memory reading landed lanes");
    }
    if (!zcl_objectives_agent_index_build(&ix)) {
        zcl_objectives_agent_index_free(&ix);
        free(landed.lanes);
        return tpc_unmeasured(v, "out of memory indexing agent meta files");
    }
    v = tpc_measure_in(options, v, ledger, &ix, &landed);
    zcl_objectives_agent_index_free(&ix);
    free(landed.lanes);
    return v;
}

/* ── fleet.objectives.value: the per-role, per-model spend report ─────── */

#define TPV_SCHEMA_OUT "zcl.fleet_objectives_value.v1"
#define TPV_LEAF "fleet.objectives.value"
#define TPV_SCREEN_MAX 8192u

#define TPL_PATH_CAP 1024u


struct tpv_lead {
    bool observed, measured;
    char reason[ZCL_OBJECTIVES_REASON_MAX];
    struct dvu_lead_usage sum;
};

/* The project directory encodes separators in the absolute checkout path.
 * A Windows drive prefix contributes two dashes, as in C--Users. */
static bool tpl_project_dir(char *out, size_t cap)
{
    char cwd[TPL_PATH_CAP];
    const char *home = tpc_home();
#ifdef _WIN32
    const char *separators = ":/\\";
#else
    const char *separators = "/";
#endif
    if (!home || !home[0] || !getcwd(cwd, sizeof(cwd)))
        return false;
    for (char *p = cwd; (p = strpbrk(p, separators)) != NULL; ++p)
        *p = '-';
    int n = snprintf(out, cap, "%s/.claude/projects/%s", home, cwd);
    return n > 0 && (size_t)n < cap;
}

static bool tpl_jsonl_name(const char *name)
{
    size_t n = strlen(name);
    return n > 6u && strcmp(name + n - 6u, ".jsonl") == 0;
}

/* The newest regular .jsonl directly under dir, into out. A tie keeps the
 * first one read. False when the directory or no transcript is there. */
static bool tpl_newest(const char *dir, char *out, size_t cap)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    struct stat st;
    time_t best = 0;
    bool found = false;
    char path[TPL_PATH_CAP];
    if (!d)
        return false;
    while ((e = readdir(d)) != NULL) {
        if (!tpl_jsonl_name(e->d_name) ||
            snprintf(path, sizeof(path), "%s/%s", dir, e->d_name) >=
                (int)sizeof(path) ||
            stat(path, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (found && st.st_mtime <= best)
            continue;
        if (snprintf(out, cap, "%s", path) >= (int)cap)
            continue;
        best = st.st_mtime;
        found = true;
    }
    (void)closedir(d);
    return found;
}

/* The transcript to read: the session option when set, else the newest one
 * under this checkout's project directory. */
static bool tpl_path(const struct zcl_objectives_options *options, char *buf,
                     size_t cap, const char **out)
{
    char dir[TPL_PATH_CAP];
    if (options && options->session) {
        *out = options->session;
        return true;
    }
    if (!tpl_project_dir(dir, sizeof(dir)) || !tpl_newest(dir, buf, cap))
        return false;
    *out = buf;
    return true;
}

/* Reads the lead's usage into lead. Never fails the report: an unreadable
 * transcript leaves the row unmeasured with the reason. */
static void tpv_lead_read(const struct zcl_objectives_options *options,
                          struct tpv_lead *lead)
{
    char buf[TPL_PATH_CAP];
    const char *path = NULL;
    struct dvu_lead_usage s;
    memset(&s, 0, sizeof(s));
    lead->measured = false;
    if (!tpl_path(options, buf, sizeof(buf), &path)) {
        (void)snprintf(lead->reason, sizeof(lead->reason),
                       "no lead transcript in this checkout's Claude project");
        return;
    }
    if (!dvu_read_lead_usage(path, &s, lead->reason, sizeof(lead->reason)))
        return;
    lead->observed = true;
    lead->sum = s;
    const char *reason = NULL;
    if (s.unkeyed || s.unattributed || s.skipped)
        reason = "incomplete lead transcript identity or record coverage";
    else if (!s.calls)
        reason = "no keyed root assistant usage in lead transcript";
    else if (s.input < 0 || s.creation < 0 || s.cache < 0 || s.output < 0)
        reason = "lead transcript omits one or more token counters";
    else if (s.input > INT64_MAX - s.creation || s.input + s.creation > INT64_MAX - s.output)
        reason = "lead transcript fresh tokens exceed INT64_MAX";
    if (reason)
        (void)snprintf(lead->reason, sizeof(lead->reason), "%s", reason);
    else
        lead->measured = true;
}

/* Everything the report reads: the landed lanes, the agent index, the joined
 * samples, the malformed-line count, and the non-empty groups in report
 * order. */
struct tpv_group {
    size_t bucket;
    size_t agents;
    int64_t fresh;
    int64_t fresh_median;
    int64_t cache_median;
};

/* One job role summed over every model family: its agents and fresh total. */
struct tpv_role {
    size_t agents;
    int64_t fresh;
};

struct tpv_read {
    struct tpc_landed landed;
    struct zcl_agent_index ix;
    struct tpc_samples samples;
    int64_t skipped;
    struct tpv_group groups[TPC_BUCKETS];
    struct tpv_role roles[TPC_ROLES];
    struct tpv_lead lead;
    int64_t worker_cache; /* cache reads over every joined agent */
    int64_t worker_out;   /* output tokens over every joined agent */
    size_t n;
    int64_t total;
};

static void tpv_free(struct tpv_read *rd)
{
    free(rd->landed.lanes);
    zcl_objectives_agent_index_free(&rd->ix);
    free(rd->samples.v);
}

/* Fills the group of one bucket from its samples. A bucket with no sample
 * keeps agents 0. False on an allocation failure. */
static bool tpv_group_of(const struct tpc_samples *s, size_t bucket,
                         struct tpv_group *g)
{
    int64_t *tok, *cac;
    size_t n = 0, k = 0;
    for (size_t i = 0; i < s->n; i++)
        if (s->v[i].bucket == bucket)
            n++;
    memset(g, 0, sizeof(*g));
    g->bucket = bucket;
    g->agents = n;
    if (n == 0)
        return true;
    tok = zcl_malloc(n * sizeof(*tok), "tpv_tokens");
    cac = zcl_malloc(n * sizeof(*cac), "tpv_cache");
    if (!tok || !cac) {
        free(tok);
        free(cac);
        return false;
    }
    for (size_t i = 0; i < s->n; i++) {
        if (s->v[i].bucket != bucket)
            continue;
        tok[k] = s->v[i].tokens;
        cac[k++] = s->v[i].cache;
        g->fresh = tpc_add(g->fresh, s->v[i].tokens);
    }
    qsort(tok, n, sizeof(*tok), tpc_cmp_i64);
    qsort(cac, n, sizeof(*cac), tpc_cmp_i64);
    g->fresh_median = tpc_median(tok, n);
    g->cache_median = tpc_median(cac, n);
    free(tok);
    free(cac);
    return true;
}

/* Biggest fresh total first; a tie goes to the earlier bucket. */
static int tpv_cmp_group(const void *a, const void *b)
{
    const struct tpv_group *x = a, *y = b;
    if (x->fresh != y->fresh)
        return x->fresh > y->fresh ? -1 : 1;
    return (x->bucket > y->bucket) - (x->bucket < y->bucket);
}

/* The non-empty groups, sorted, and the fresh total over them. */
static bool tpv_groups(struct tpv_read *rd)
{
    size_t n = 0;
    for (size_t b = 0; b < TPC_BUCKETS; b++) {
        struct tpv_group g;
        if (!tpv_group_of(&rd->samples, b, &g))
            return false;
        if (g.agents == 0)
            continue;
        struct tpv_role *r = &rd->roles[g.bucket / TPC_MODELS];
        rd->groups[n++] = g;
        rd->total = tpc_add(rd->total, g.fresh);
        r->agents += g.agents;
        r->fresh = tpc_add(r->fresh, g.fresh);
    }
    rd->n = n;
    qsort(rd->groups, n, sizeof(*rd->groups), tpv_cmp_group);
    return true;
}

/* A group's whole-percent share of the fresh total, rounded down. */
static int64_t tpv_share(int64_t fresh, int64_t total)
{
    return total > 0 ? (int64_t)((double)fresh * 100.0 / (double)total) : 0;
}

/* Reads the outcomes and the ledger into rd. False, with reason set, when
 * either input is missing or unreadable. */
static bool tpv_read(const struct zcl_objectives_options *options,
                     struct tpv_read *rd, char *reason, size_t cap)
{
    char ledger_buf[1024], outcomes_buf[1024];
    const char *ledger = NULL, *outcomes = NULL;
    struct tpc_fold fold = {.ix = &rd->ix, .l = &rd->landed, .s = &rd->samples};
    int64_t now = tpc_now(options);
    rd->landed.start = now - TPC_WINDOW_S;
    rd->landed.end = now;
    if (!tpc_resolve_ledger(options, ledger_buf, sizeof(ledger_buf), &ledger)) {
        (void)snprintf(reason, cap, "no experiment ledger path (no HOME)");
        return false;
    }
    if (!zcl_objectives_outcomes_path(options, outcomes_buf,
                                      sizeof(outcomes_buf), &outcomes)) {
        (void)snprintf(reason, cap, "state root unavailable");
        return false;
    }
    if (!zcl_objectives_ledger_walk(outcomes, tpc_landed_row, &rd->landed,
                                    reason, cap))
        return false;
    if (rd->landed.oom) {
        (void)snprintf(reason, cap, "out of memory reading landed lanes");
        return false;
    }
    if (!zcl_objectives_agent_index_build(&rd->ix)) {
        (void)snprintf(reason, cap, "out of memory indexing agent meta files");
        return false;
    }
    fold.ix = &rd->ix;
    if (!tpc_join(options, &fold, ledger, &rd->skipped, reason, cap))
        return false;
    if (rd->samples.oom) {
        (void)snprintf(reason, cap, "out of memory joining agent token rows");
        return false;
    }
    if (!tpv_groups(rd))
        return false;
    for (size_t i = 0; i < rd->samples.n; i++) {
        rd->worker_cache = tpc_add(rd->worker_cache, rd->samples.v[i].cache);
        rd->worker_out = tpc_add(rd->worker_out, rd->samples.v[i].out);
    }
    tpv_lead_read(options, &rd->lead);
    return true;
}

/* Appends one formatted piece of the screen, never past cap - 1. */
static void tpv_add(char *out, size_t cap, size_t *used, const char *fmt, ...)
{
    va_list ap;
    int w;
    if (*used + 1u >= cap)
        return;
    va_start(ap, fmt);
    w = vsnprintf(out + *used, cap - *used, fmt, ap);
    va_end(ap);
    if (w < 0)
        return;
    *used = (size_t)w >= cap - *used ? cap - 1u : *used + (size_t)w;
}

static void tpv_screen_row(char *out, size_t cap, size_t *used,
                           const struct tpv_group *g, int64_t total)
{
    tpv_add(out, cap, used, "%-8s %-6s %6zu %14lld %12lld %12lld %5lld\n",
            tpc_roles[g->bucket / TPC_MODELS],
            tpc_models[g->bucket % TPC_MODELS], g->agents,
            (long long)g->fresh, (long long)g->fresh_median,
            (long long)g->cache_median, (long long)tpv_share(g->fresh, total));
}

/* One line per job role that has agents: its fresh total and share. */
static void tpv_screen_roles(char *out, size_t cap, size_t *used,
                             const struct tpv_read *rd)
{
    tpv_add(out, cap, used, "\n%-8s %6s %14s %5s\n", "role", "agents",
            "fresh_total", "share");
    for (size_t r = 0; r < TPC_ROLES; r++) {
        const struct tpv_role *t = &rd->roles[r];
        if (t->agents == 0)
            continue;
        tpv_add(out, cap, used, "%-8s %6zu %14lld %5lld\n", tpc_roles[r],
                t->agents, (long long)t->fresh,
                (long long)tpv_share(t->fresh, rd->total));
    }
}

static int64_t tpv_lead_fresh(const struct dvu_lead_usage *s)
{
    return tpc_add(tpc_add(s->input, s->creation), s->output);
}

/* A share compares the measured lead with observed, joined workers. */
static int64_t tpv_lead_share(const struct tpv_read *rd, int64_t lead, int64_t workers)
{
    if (!rd->n || (!lead && !workers)) return -1;
    return tpv_share(lead, tpc_add(lead, workers));
}

static void tpv_screen_share(char *out, size_t cap, size_t *used, const char *label,
                             int64_t count, int64_t share)
{
    tpv_add(out, cap, used, ", %s %lld", label, (long long)count);
    if (share >= 0)
        tpv_add(out, cap, used, " (%lld%% of observed lead + worker total)", (long long)share);
    else
        tpv_add(out, cap, used, " (share unmeasured)");
}

static void tpv_screen_lead(char *out, size_t cap, size_t *used,
                            const struct tpv_read *rd)
{
    const struct dvu_lead_usage *s = &rd->lead.sum;
    if (!rd->lead.measured) {
        tpv_add(out, cap, used, "lead unmeasured: %s\n", rd->lead.reason);
        return;
    }
    tpv_add(out, cap, used, "lead %lld calls, fresh %lld",
            (long long)s->calls, (long long)tpv_lead_fresh(s));
    tpv_screen_share(out, cap, used, "cache_read", s->cache, tpv_lead_share(rd, s->cache, rd->worker_cache));
    tpv_screen_share(out, cap, used, "output", s->output, tpv_lead_share(rd, s->output, rd->worker_out));
    tpv_add(out, cap, used, ", %lld transcript lines skipped\n", (long long)s->skipped);
}

/* The plain-text table: one line per group, the role summary, then the
 * totals line. */
static void tpv_screen(char *out, size_t cap, const struct tpv_read *rd,
                       size_t joined, size_t agents)
{
    size_t used = 0;
    out[0] = '\0';
    tpv_add(out, cap, &used, "%-8s %-6s %6s %14s %12s %12s %5s\n", "role",
            "model", "agents", "fresh_total", "fresh_median", "cache_median",
            "share");
    for (size_t i = 0; i < rd->n; i++)
        tpv_screen_row(out, cap, &used, &rd->groups[i], rd->total);
    tpv_screen_roles(out, cap, &used, rd);
    tpv_screen_lead(out, cap, &used, rd);
    tpv_add(out, cap, &used,
            "landed %zu, joined %zu, agents %zu, fresh tokens %lld, %lld "
            "malformed lines skipped\n",
            rd->landed.n, joined, agents, (long long)rd->total,
            (long long)rd->skipped);
}

static bool tpv_push_rows(struct json_value *data, const struct tpv_read *rd)
{
    struct json_value rows;
    bool ok = true;
    json_init(&rows);
    json_set_array(&rows);
    for (size_t i = 0; ok && i < rd->n; i++) {
        const struct tpv_group *g = &rd->groups[i];
        struct json_value o;
        json_init(&o);
        json_set_object(&o);
        ok = json_push_kv_str(&o, "role", tpc_roles[g->bucket / TPC_MODELS]) &&
             json_push_kv_str(&o, "model", tpc_models[g->bucket % TPC_MODELS]) &&
             json_push_kv_int(&o, "agents", (int64_t)g->agents) &&
             json_push_kv_int(&o, "fresh_total", g->fresh) &&
             json_push_kv_int(&o, "fresh_median", g->fresh_median) &&
             json_push_kv_int(&o, "cache_median", g->cache_median) &&
             json_push_kv_int(&o, "share_pct", tpv_share(g->fresh, rd->total)) &&
             json_push_back(&rows, &o);
        json_free(&o);
    }
    ok = ok && json_push_kv(data, "rows", &rows);
    json_free(&rows);
    return ok;
}

/* The `roles` array: one object per job role that has agents, in role order.
 * share_pct is the role's share of all fresh tokens. */
static bool tpv_push_roles(struct json_value *data, const struct tpv_read *rd)
{
    struct json_value roles;
    bool ok = true;
    json_init(&roles);
    json_set_array(&roles);
    for (size_t r = 0; ok && r < TPC_ROLES; r++) {
        const struct tpv_role *t = &rd->roles[r];
        struct json_value o;
        if (t->agents == 0)
            continue;
        json_init(&o);
        json_set_object(&o);
        ok = json_push_kv_str(&o, "role", tpc_roles[r]) &&
             json_push_kv_int(&o, "agents", (int64_t)t->agents) &&
             json_push_kv_int(&o, "fresh_total", t->fresh) &&
             json_push_kv_int(&o, "share_pct",
                              tpv_share(t->fresh, rd->total)) &&
             json_push_back(&roles, &o);
        json_free(&o);
    }
    ok = ok && json_push_kv(data, "roles", &roles);
    json_free(&roles);
    return ok;
}

static bool tpv_push_totals(struct json_value *data, const struct tpv_read *rd,
                            size_t joined, size_t agents)
{
    struct json_value t;
    bool ok;
    json_init(&t);
    json_set_object(&t);
    ok = json_push_kv_int(&t, "lanes_landed", (int64_t)rd->landed.n) &&
         json_push_kv_int(&t, "lanes_joined", (int64_t)joined) &&
         json_push_kv_int(&t, "lanes_unknown", (int64_t)(rd->landed.n - joined)) &&
         json_push_kv_int(&t, "agents", (int64_t)agents) &&
         json_push_kv_int(&t, "fresh_total", rd->total) &&
         json_push_kv(data, "totals", &t);
    json_free(&t);
    return ok;
}

/* The lead object's counts: calls, the four token columns, the fresh total
 * (uncached input with cache creation, plus output, as the ledger counts it)
 * and the skipped lines. */
static bool tpv_push_lead_counts(struct json_value *o, const struct dvu_lead_usage *s)
{
    return json_push_kv_int(o, "calls", s->calls) &&
           json_push_kv_int(o, "input_tokens", s->input) &&
           json_push_kv_int(o, "cache_creation_tokens", s->creation) &&
           json_push_kv_int(o, "cache_read_tokens", s->cache) &&
           json_push_kv_int(o, "output_tokens", s->output) &&
           json_push_kv_int(o, "fresh_total", tpv_lead_fresh(s));
}

/* Omit undefined percentages, preserving the measured token counts. */
static bool tpv_push_lead_shares(struct json_value *o, const struct tpv_read *rd)
{
    const struct dvu_lead_usage *s = &rd->lead.sum;
    int64_t cache = tpv_lead_share(rd, s->cache, rd->worker_cache);
    int64_t output = tpv_lead_share(rd, s->output, rd->worker_out);
    return (cache < 0 || json_push_kv_int(o, "share_cache_read_pct", cache)) &&
           (output < 0 || json_push_kv_int(o, "share_output_pct", output));
}

/* The `lead` object: measured with its counts and shares, or unmeasured
 * with the reason. Either way the report carries it. */
static bool tpv_push_lead(struct json_value *data, const struct tpv_read *rd)
{
    struct json_value o;
    bool ok;
    json_init(&o);
    json_set_object(&o);
    ok = json_push_kv_bool(&o, "measured", rd->lead.measured);
    if (rd->lead.observed) {
        const struct dvu_lead_usage *s = &rd->lead.sum;
        ok = ok && json_push_kv_int(&o, "observed_calls", s->calls) &&
             json_push_kv_int(&o, "duplicate_lines", s->duplicates) &&
             json_push_kv_int(&o, "unkeyed", s->unkeyed) &&
             json_push_kv_int(&o, "unattributed", s->unattributed) &&
             json_push_kv_int(&o, "sidechain_lines", s->sidechain) &&
             json_push_kv_int(&o, "skipped", s->skipped);
    }
    if (!rd->lead.measured)
        ok = ok && json_push_kv_str(&o, "reason", rd->lead.reason);
    else
        ok = ok && tpv_push_lead_counts(&o, &rd->lead.sum) &&
             tpv_push_lead_shares(&o, rd);
    ok = ok && json_push_kv(data, "lead", &o);
    json_free(&o);
    return ok;
}

/* Builds the reply data from a finished read. False, with reason set, when
 * the object cannot be built. */
static bool tpv_build(struct json_value *data, const struct tpv_read *rd,
                      char *reason, size_t cap)
{
    char screen[TPV_SCREEN_MAX];
    size_t joined = tpc_joined(&rd->landed), agents = 0;
    bool ok;
    for (size_t i = 0; i < rd->n; i++)
        agents += rd->groups[i].agents;
    tpv_screen(screen, sizeof(screen), rd, joined, agents);
    ok = json_push_kv_str(data, "schema", TPV_SCHEMA_OUT) &&
         tpv_push_rows(data, rd) &&
         tpv_push_roles(data, rd) &&
         tpv_push_totals(data, rd, joined, agents) &&
         tpv_push_lead(data, rd) &&
         json_push_kv_int(data, "skipped", rd->skipped) &&
         json_push_kv_str(data, "screen", screen);
    if (!ok)
        (void)snprintf(reason, cap, "Not enough memory to build the %s report. Free memory and try again.",
                       TPV_LEAF);
    return ok;
}

bool zcl_objectives_value_data(const struct zcl_objectives_options *options,
                               struct json_value *data, char *reason,
                               size_t cap)
{
    struct tpv_read rd;
    bool ok;
    memset(&rd, 0, sizeof(rd));
    ok = tpv_read(options, &rd, reason, cap) && tpv_build(data, &rd, reason, cap);
    tpv_free(&rd);
    return ok;
}

static const char *tpv_input_str(const struct zcl_command_request *request,
                                 const char *key)
{
    const char *v;
    if (!request || !request->input)
        return NULL;
    v = json_get_str(json_get(request->input, key));
    return (v && v[0]) ? v : NULL;
}

/* The `fleet.objectives.value` leaf: read-only. `outcomes` and `experiments`
 * point the reader at a fixture; absent, the state root and the experiment
 * ledger default as they do for tokens_per_landed_commit. */
void zcl_native_handle_fleet_objectives_value(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct zcl_objectives_options options;
    if (!reply)
        return;
    zcl_command_reply_init(reply, TPV_SCHEMA_OUT);
    char reason[ZCL_OBJECTIVES_REASON_MAX] = "";
    memset(&options, 0, sizeof(options));
    options.outcomes = tpv_input_str(request, "outcomes");
    options.experiments = tpv_input_str(request, "experiments");
    options.session = tpv_input_str(request, "session");
    if (zcl_objectives_value_data(&options, &reply->data, reason,
                                  sizeof(reason))) {
        reply->status = ZCL_COMMAND_STATUS_PASSED;
        reply->exit_code = ZCL_COMMAND_EXIT_OK;
        return;
    }
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, "VALUE_UNREADABLE",
                           "decide", false, false, reason,
                           "pass outcomes= and experiments= to point at the "
                           "land outcomes file and the experiment ledger");
}
