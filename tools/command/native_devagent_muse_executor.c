/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: C's production executor for A's resident worker loop. This
 * is the ONLY Muse entry the worker drives: it adapts one claimed
 * wkr_job to one bounded muse_run_task and maps the structured result
 * back to wkr_result. It owns no queue, no ledger, no scheduler, and
 * no lifecycle state: claim/attempt/retry, the gate predicate, reap,
 * and result mail all stay in native_devagent_worker.c, which calls
 * this function through the wkr_executor_fn seam (never the reverse).
 *
 * TASK CARRIER. The worker hands executor-ready text: identity lines
 * plus the whole brief (a brief that does not fit the task buffer is
 * refused by the worker, never cut). Muse direction rides a machine
 * header at the TOP of the brief file:
 *
 *   muse-workspace: /abs/path/to/worktree
 *   muse-scope: src/
 *   muse-gate: group_name
 *   muse-model: model-id-or-empty
 *   muse-engine: engine-id-or-absent
 *
 *   <free prose prompt for the model...>
 *
 * wkr_job has no engine member. The queued engine arrives in this header
 * (the worker copies the whole brief into job->task). Absent: the muse
 * serve path below is unchanged. A header that names a registry row whose
 * wire is ENGINE_WIRE_LOCAL_CLI execs that row's program directly, with
 * no muse session. Any other present engine id refuses before a host is
 * spawned. A local-cli workspace may be drive-absolute on Windows; a
 * backslash never reaches muse serve. The program name is resolved
 * against absolute PATH entries before spawn and that absolute image is
 * what runs. Windows passes the worktree as the child directory; it does
 * not change this process's directory. An empty or repeated muse-engine
 * header refuses. Only a header with no muse-engine line stays on muse.
 *
 * Missing or malformed direction refuses WITHOUT spawning any host:
 * the result carries terminal "refused" through the normal channel.
 *
 * BOUNDS. job->token_cap (<=0 refuses: no unbounded runs) becomes the
 * MSP at-most-N cap. The wall cap splits 80/15: the turn gets
 * (cap-10)s with a 5s floor so a timeout verdict pre-empts the
 * worker's SIGKILL; the gate gets the rest. Caps under 30s refuse:
 * a model turn cannot honestly fit.
 *
 * SILENCE. The child wrapper captures the outcome through
 * executor_result.json, never this process's stdout: stdout is
 * pointed at /dev/null across the call so executor chatter can never
 * pollute the worker's streams. run.out comes from the worker.
 */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "command/native_devagent.h"
#include "services/muse_run.h"
#include "dev/test_group_catalog.h"
#include "base/safe_alloc.h"
#include "engine/engine.h"
#include "platform/environment_compat.h"
#include "platform/path_compat.h"
#include "util/spawn.h"

#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MX_EVIDENCE_MAX 2047

/* The header block ends at the first blank line; the prose prompt below
 * is never parsed for direction. */
static bool mx_header_end(const char *p, size_t len)
{
    return len == 0 || (len == 1 && (p[0] == '\r'));
}

/* True when this line carries "<key>: " or "<key>:\t". */
static bool mx_key_at(const char *p, size_t len, const char *key, size_t kl)
{
    return len > kl + 2 && strncmp(p, key, kl) == 0 && p[kl] == ':' &&
        (p[kl + 1] == ' ' || p[kl + 1] == '\t');
}

/* Copies one header value, trailing blanks trimmed. False when it is
 * empty or does not fit. */
static bool mx_header_value(const char *v, size_t vn, char *out, size_t cap)
{
    while (vn > 0 &&
        (v[vn - 1] == ' ' || v[vn - 1] == '\t' ||
            v[vn - 1] == '\r'))
        vn--;
    if (vn == 0 || vn >= cap) return false;
    memcpy(out, v, vn);
    out[vn] = '\0';
    return true;
}

/* One "muse-key: value" header line at a line start; value trimmed of
 * trailing blanks. False when the key is absent. */
static bool mx_header_line(const char *task, const char *key, char *out,
    size_t cap)
{
    size_t kl = strlen(key);
    const char *p = task;
    if (!task || !key || !out || cap == 0) return false;
    for (;;) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (mx_header_end(p, len)) return false;
        if (mx_key_at(p, len, key, kl))
            return mx_header_value(p + kl + 2, len - (kl + 2), out, cap);
        if (!eol) return false;
        p = eol + 1;
    }
}

/* The prompt is everything after the header block's blank line. */
static const char *mx_prompt(const char *task)
{
    const char *p;
    if (!task) return NULL;
    p = task;
    for (;;) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        if (len == 0) {
            const char *body = eol ? eol + 1 : p + strlen(p);
            while (*body == '\n' || *body == '\r') body++;
            return *body ? body : NULL;
        }
        if (len >= 9 && strncmp(p, "=== BRIEF", 9) == 0) return NULL;
        if (!eol) return NULL;
        p = eol + 1;
    }
}

/* Reads <rundir>/claim.json, bounded at 4 KiB. NULL when unreadable. */
static char *mx_read_claim(const char *rundir)
{
    char path[8192];
    FILE *f;
    char *text;
    long n;
    if (!rundir ||
        snprintf(path, sizeof(path), "%s/claim.json", rundir) >=
        (int)sizeof(path))
        return NULL;
    f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    n = ftell(f);
    if (n <= 0 || n > 4096) {
        fclose(f);
        return NULL;
    }
    (void)fseek(f, 0, SEEK_SET);
    text = zcl_malloc((size_t)n + 1, "devagent_muse.brief");
    if (!text) {
        fclose(f);
        return NULL;
    }
    if (fread(text, 1, (size_t)n, f) != (size_t)n) {
        free(text);
        fclose(f);
        return NULL;
    }
    text[n] = '\0';
    fclose(f);
    return text;
}

/* Copies the value of one flat JSON string field. `pat` is the whole
 * `"key":"` prefix; an absent field leaves out untouched. */
static void mx_json_str(const char *text, const char *pat, char *out,
    size_t cap)
{
    const char *p;
    if (!out || cap == 0) return;
    p = strstr(text, pat);
    if (!p) return;
    {
        const char *v = p + strlen(pat);
        const char *q = strchr(v, '"');
        if (q && (size_t)(q - v) < cap) {
            memcpy(out, v, (size_t)(q - v));
            out[q - v] = '\0';
        }
    }
}

/* Best-effort claim identity for provenance: worker/session out of
 * <rundir>/claim.json. Never blocks a run when unreadable. */
static void mx_claim_who(const char *rundir, char *worker, size_t wcap,
    char *session, size_t scap)
{
    char *text;
    if (worker && wcap > 0) worker[0] = '\0';
    if (session && scap > 0) session[0] = '\0';
    text = mx_read_claim(rundir);
    if (!text) return;
    mx_json_str(text, "\"worker\":\"", worker, wcap);
    mx_json_str(text, "\"session\":\"", session, scap);
    free(text);
}

static bool mx_dir_ok(const char *path)
{
    struct stat st;
    return path && path[0] && stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Fill a refused outcome through the normal channel (the worker still
 * writes run.out + receipt + mail for it). Always true: the executor
 * ran and the refusal is the result. */
static bool mx_refuse(struct wkr_result *res, const char *reason)
{
    if (!res) return false;
    memset(res, 0, sizeof(*res));
    (void)snprintf(res->terminal, sizeof(res->terminal), "refused");
    res->rc = 1;
    if (reason)
        (void)snprintf(res->evidence, sizeof(res->evidence), "%s",
            reason);
    return true;
}

bool zcl_devagent_worker_muse_workspace_abs(const char *workspace,
    bool local_cli)
{
    if (!workspace || !workspace[0])
        return false;
    if (local_cli) {
#if defined(_WIN32)
        return platform_path_drive_absolute(workspace);
#else
        return workspace[0] == '/' && strchr(workspace, '\\') == NULL;
#endif
    }
    return workspace[0] == '/' && strchr(workspace, '\\') == NULL;
}

/* One muse-engine header. The colon is required; a space after it is not.
 * Leading and trailing blanks are not part of the id. */
static bool mx_engine_header(const char *p, size_t len, const char **val,
    size_t *vn)
{
    static const char key[] = "muse-engine:";
    const size_t kl = sizeof(key) - 1;
    if (len < kl || memcmp(p, key, kl) != 0)
        return false;
    *val = p + kl;
    *vn = len - kl;
    return true;
}

struct mx_engine_hit {
    unsigned count;
    bool empty;
    bool overflow;
    char id[40];
};

static void mx_engine_trim(const char **v, size_t *n)
{
    while (*n > 0 && ((*v)[0] == ' ' || (*v)[0] == '\t')) {
        (*v)++;
        (*n)--;
    }
    while (*n > 0 &&
        ((*v)[*n - 1] == ' ' || (*v)[*n - 1] == '\t' || (*v)[*n - 1] == '\r'))
        (*n)--;
}

static void mx_engine_note(struct mx_engine_hit *hit, const char *v, size_t n)
{
    mx_engine_trim(&v, &n);
    hit->count++;
    if (n == 0)
        hit->empty = true;
    else if (n >= sizeof(hit->id))
        hit->overflow = true;
    else if (hit->count == 1) {
        memcpy(hit->id, v, n);
        hit->id[n] = '\0';
    }
}

/* The whole header, stopped at the first blank line. A later prose line
 * that mentions the key is not a header. */
static void mx_engine_scan(const char *task, struct mx_engine_hit *hit)
{
    const char *p;
    memset(hit, 0, sizeof(*hit));
    if (!task)
        return;
    p = task;
    for (;;) {
        const char *eol = strchr(p, '\n');
        size_t len = eol ? (size_t)(eol - p) : strlen(p);
        const char *val;
        size_t vn;
        if (len > 0 && p[len - 1] == '\r')
            len--;
        if (len == 0)
            return;
        if (mx_engine_header(p, len, &val, &vn))
            mx_engine_note(hit, val, vn);
        if (!eol)
            return;
        p = eol + 1;
    }
}

/* Absent header leaves *vendor NULL and keeps the muse path. An empty
 * value, a repeated header, or any other present id refuses. Empty and
 * duplicate never fall through to muse and never pick first versus last. */
static const char *mx_bind_engine(const struct wkr_job *job,
    const struct engine_vendor **vendor)
{
    struct mx_engine_hit hit;
    const struct engine_vendor *v;
    if (vendor)
        *vendor = NULL;
    if (!job)
        return "refused: engine is not a local cli";
    mx_engine_scan(job->task, &hit);
    if (hit.count > 1)
        return "refused: muse-engine is duplicated";
    if (hit.count == 0)
        return NULL;
    if (hit.empty)
        return "refused: muse-engine is empty";
    if (hit.overflow)
        return "refused: engine is not a local cli";
    v = engine_by_id(hit.id);
    if (!v || v->wire != ENGINE_WIRE_LOCAL_CLI)
        return "refused: engine is not a local cli";
    if (vendor)
        *vendor = v;
    return NULL;
}

static const char *mx_workspace_ready(const char *workspace, bool local)
{
    if (!zcl_devagent_worker_muse_workspace_abs(workspace, local) ||
        !mx_dir_ok(workspace))
        return "refused: muse-workspace is not an absolute directory";
    return NULL;
}

static const char *mx_direction_rest(const struct wkr_job *job, char *scope,
    size_t scap, char *gate, size_t gcap, char *model, size_t mcap,
    const char **prompt)
{
    char canonical[ZCL_TEST_GROUP_FULL_MAX];
    if (!mx_header_line(job->task, "muse-scope", scope, scap))
        return "refused: brief carries no muse-scope line";
    if (!mx_header_line(job->task, "muse-gate", gate, gcap))
        return "refused: brief carries no muse-gate line";
    if (!zcl_test_group_resolve_exact(gate, canonical))
        return "refused: unregistered test gate";
    if (snprintf(gate, gcap, "%s", canonical) >= (int)gcap)
        return "refused: test gate does not fit";
    *prompt = mx_prompt(job->task);
    if (!*prompt)
        return "refused: brief carries no prompt body";
    if (job->token_cap <= 0)
        return "refused: token cap is not positive";
    if (job->time_cap_s < 30)
        return "refused: time cap too small to attempt";
    if (!mx_header_line(job->task, "muse-model", model, mcap)) {
        if (snprintf(model, mcap, "%s", job->model) >= (int)mcap)
            return "refused: model does not fit";
    }
    return NULL;
}

/* The direction block plus the bounds. Returns the refusal reason, or
 * NULL when the job can be attempted. Every refusal named here happens
 * before any host is spawned. *vendor is set only for a local-cli row. */
static const char *mx_direction(const struct wkr_job *job, char *workspace,
    size_t wscap, char *scope, size_t scap, char *gate, size_t gcap,
    char *model, size_t mcap, const char **prompt,
    const struct engine_vendor **vendor)
{
    const char *why;
    bool local = false;
    if (!mx_dir_ok(job->rundir))
        return "refused: rundir is not a directory";
    if (!mx_header_line(job->task, "muse-workspace", workspace, wscap))
        return "refused: brief carries no muse-workspace line";
    why = mx_bind_engine(job, vendor);
    if (why)
        return why;
    if (vendor && *vendor)
        local = true;
    why = mx_workspace_ready(workspace, local);
    if (why)
        return why;
    return mx_direction_rest(job, scope, scap, gate, gcap, model, mcap,
        prompt);
}

/* Copies the job's identity and direction into the bounded task and
 * splits its budgets. Returns the refusal reason, or NULL when it fit. */
static const char *mx_fill_task(struct muse_run_task *t,
    const struct wkr_job *job, const char *workspace, const char *scope,
    const char *gate, const char *model, const char *prompt,
    const char *cworker)
{
    memset(t, 0, sizeof(*t));
    t->ref.seq = job->seq;
    if (snprintf(t->ref.name, sizeof(t->ref.name), "%s", job->name) >=
        (int)sizeof(t->ref.name))
        return "refused: ref name does not fit";
    t->ref.attempt = job->attempt;
    if (snprintf(t->worker, sizeof(t->worker), "%s", cworker) >=
        (int)sizeof(t->worker))
        return "refused: worker identity does not fit";
    if (snprintf(t->workspace, sizeof(t->workspace), "%s", workspace) >=
        (int)sizeof(t->workspace))
        return "refused: workspace does not fit";
    if (snprintf(t->scope, sizeof(t->scope), "%s", scope) >=
        (int)sizeof(t->scope))
        return "refused: scope does not fit";
    if (snprintf(t->gate, sizeof(t->gate), "%s", gate) >=
        (int)sizeof(t->gate))
        return "refused: gate does not fit";
    if (snprintf(t->model, sizeof(t->model), "%s", model) >=
        (int)sizeof(t->model))
        return "refused: model does not fit";
    t->prompt = prompt;
    if (snprintf(t->rundir, sizeof(t->rundir), "%s", job->rundir) >=
        (int)sizeof(t->rundir))
        return "refused: rundir does not fit";
    /* 80/15 split of the wall cap: the turn verdict pre-empts the
     * worker's SIGKILL so a timeout reports instead of vanishing. */
    t->budgets.turn_timeout_ms = (int64_t)(job->time_cap_s - 10) * 1000;
    if (t->budgets.turn_timeout_ms < 5000)
        t->budgets.turn_timeout_ms = 5000;
    t->budgets.gate_timeout_ms = (int)(job->time_cap_s * 150);
    if (t->budgets.gate_timeout_ms < 2000)
        t->budgets.gate_timeout_ms = 2000;
    t->budgets.max_total_tokens = (uint64_t)job->token_cap;
    t->caller_holds_claim = true;
    return NULL;
}

/* Runs the task with this process's stdout pointed at /dev/null: the
 * child wrapper owns the outcome file, so executor chatter must never
 * reach the worker's streams. */
static int mx_run_silent(const struct muse_run_task *t,
    struct muse_run_result *mres, char err[MUSE_RUN_ERROR_MAX])
{
    int devnull = open("/dev/null", O_WRONLY);
    int saved_out = -1;
    int rc;
    if (devnull >= 0) {
        saved_out = dup(STDOUT_FILENO);
        (void)dup2(devnull, STDOUT_FILENO);
        close(devnull);
    }
    memset(mres, 0, sizeof(*mres));
    err[0] = '\0';
    rc = muse_run_task(t, mres, err);
    if (saved_out >= 0) {
        (void)dup2(saved_out, STDOUT_FILENO);
        close(saved_out);
    }
    return rc;
}

/* The recorded value, or the stand-in for an absent reading. */
static const char *mx_or(const char *value, const char *absent)
{
    return value[0] ? value : absent;
}

/* The provenance block the result row carries: one key=value line per
 * recorded fact, with "-" or "none" standing in for an absent reading. */
static void mx_evidence(struct wkr_result *res,
    const struct muse_run_result *mres, const char *err)
{
    char evidence[MX_EVIDENCE_MAX + 1];
    int w = snprintf(evidence, sizeof(evidence),
        "ref=%lld/%s/%lld\nworker=%s\nverdict=%s\nterminal=%s\n"
        "tokens=%llu\nfiles=%lld\nbase=%.12s\ncandidate=%s\ngate=%s\n"
        "gate_evidence=%s\nmodel=%s\nsession=%s\nturn=%s\nwall_ms=%lld\n"
        "candidate_note=%.200s\n"
        "workspace_restored=%s\nworkspace_blocked=%s\n"
        "workspace_half_undone=%s\n"
        "workspace_restore=%.160s\n"
        "reason=%s\n",
        mres->ref.seq, mres->ref.name, mres->ref.attempt,
        mx_or(mres->worker, "-"),
        mx_or(mres->verdict, "refused"),
        mx_or(mres->terminal, "none"),
        (unsigned long long)mres->total_tokens, mres->files_changed,
        mx_or(mres->base, "none"),
        mx_or(mres->candidate_file, "none"),
        mx_or(mres->gate, "-"),
        mx_or(mres->gate_evidence, "-"),
        mx_or(mres->model_resolved, "-"),
        mx_or(mres->session, "-"),
        mx_or(mres->turn, "-"),
        mres->wall_ms,
        mx_or(mres->candidate_note, "-"),
        mres->workspace_restored ? "true" : "false",
        mres->workspace_blocked ? "true" : "false",
        mres->half_undone ? "true" : "false",
        mx_or(mres->workspace_restore, "-"),
        mx_or(mres->reason, mx_or(err, "-")));
    if (w > 0)
        (void)snprintf(res->evidence, sizeof(res->evidence), "%s",
            evidence);
}

#define MX_CLI_OUT_MAX 65536u

/* Named model, or the row default when the brief named none. A row that
 * accepts no model argument refuses a named one instead of dropping it. */
static const char *mx_cli_model(const struct engine_vendor *v,
    const char *named, char *out, size_t cap)
{
    const char *use;
    if (!engine_accepts_model_override(v, named))
        return "refused: engine accepts no model argument";
    use = (named && named[0]) ? named : v->default_model;
    if (!use || !use[0] || snprintf(out, cap, "%s", use) >= (int)cap)
        return "refused: model does not fit";
    return NULL;
}

static bool mx_write_prompt(const struct wkr_job *job, const char *prompt,
    char *path, size_t cap)
{
    if (!job || !prompt || !path || cap == 0)
        return false;
    if (snprintf(path, cap, "%s/cli-prompt.txt", job->rundir) >= (int)cap)
        return false;
    return zcl_devagent_worker_write_atomic(path, prompt, strlen(prompt));
}

static const char *mx_cli_inputs(const struct engine_vendor *v,
    const char *workspace, const char *model, const char *prompt,
    const char *prompt_path, struct engine_cli_inputs *in, char *turns,
    size_t tcap)
{
    if (!v || !in || !turns || tcap < 2)
        return "refused: engine argv refused";
    memset(in, 0, sizeof(*in));
    if (snprintf(turns, tcap, "1") >= (int)tcap)
        return "refused: engine argv refused";
    in->prompt = v->cli_prompt == ENGINE_CLI_PROMPT_FILE ? prompt_path : prompt;
    in->workdir = workspace;
    in->turns = engine_cli_accepts_turns(v) ? turns : NULL;
    in->model = v->cli_no_model_arg ? NULL : model;
    return NULL;
}

/* A codex row bills the ChatGPT plan. A pay-per-use OPENAI_API_KEY in the
 * environment would make `codex exec` bill the API. POSIX checks unsetenv.
 * Windows checks _putenv_s and then the process environment CreateProcess
 * copies. A leftover non-empty value refuses before any child is spawned. */
static bool mx_openai_key_gone(void)
{
    const char *left = getenv("OPENAI_API_KEY");
    return left == NULL || left[0] == '\0';
}

static const char *mx_scrub_codex(const struct engine_vendor *v)
{
    int rc;
    if (!v || !v->program || strcmp(v->program, "codex") != 0)
        return NULL;
#if defined(_WIN32)
    rc = _putenv_s("OPENAI_API_KEY", "");
    if (rc == 0 && platform_environment_unset("OPENAI_API_KEY") != 0)
        rc = -1;
#else
    rc = unsetenv("OPENAI_API_KEY");
#endif
    if (rc != 0 || !mx_openai_key_gone())
        return "refused: OPENAI_API_KEY could not be removed";
    return NULL;
}

/* A bare registry name, never a relative path the worktree could satisfy. */
static bool mx_program_bare(const char *name)
{
    size_t i;
    if (!name || !name[0] || name[0] == '.')
        return false;
    for (i = 0; name[i]; i++) {
        char c = name[i];
        if (c == '/' || c == '\\' || c == ':' || c == ' ' || i >= 64)
            return false;
    }
    return true;
}

static bool mx_segment_absolute(const char *seg, size_t n)
{
    if (n == 0 || seg[0] == '.')
        return false;
#if defined(_WIN32)
    return n >= 3 &&
        ((seg[0] >= 'A' && seg[0] <= 'Z') || (seg[0] >= 'a' && seg[0] <= 'z')) &&
        seg[1] == ':' && (seg[2] == '\\' || seg[2] == '/');
#else
    return seg[0] == '/';
#endif
}

static bool mx_regular_exec(const char *path)
{
    struct stat st;
    if (!path || stat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return false;
#if defined(_WIN32)
    return true;
#else
    return access(path, X_OK) == 0;
#endif
}

static bool mx_try_image(const char *dir, size_t dn, const char *name,
    char *out, size_t cap)
{
    int w;
    /* On POSIX '\\' is a filename byte. Only Windows treats it as a separator. */
#if defined(_WIN32)
    if (dn > 0 && (dir[dn - 1] == '/' || dir[dn - 1] == '\\'))
#else
    if (dn > 0 && dir[dn - 1] == '/')
#endif
        w = snprintf(out, cap, "%.*s%s", (int)dn, dir, name);
    else
        w = snprintf(out, cap, "%.*s/%s", (int)dn, dir, name);
    return w > 0 && (size_t)w < cap && mx_regular_exec(out);
}

static bool mx_try_named(const char *dir, size_t dn, const char *name,
    char *out, size_t cap)
{
#if defined(_WIN32)
    char exe[72];
    /* spawn_windows_search asks SearchPathW for ".exe". A basename with a
     * dot is launched unchanged (spawn_windows_explicit_image); a name with
     * no dot is launched only as name.exe, never as the extensionless file. */
    if (strchr(name, '.'))
        return mx_try_image(dir, dn, name, out, cap);
    if (snprintf(exe, sizeof(exe), "%s.exe", name) >= (int)sizeof(exe))
        return false;
    return mx_try_image(dir, dn, exe, out, cap);
#else
    return mx_try_image(dir, dn, name, out, cap);
#endif
}

/* Search only absolute PATH entries. Empty and relative segments, including
 * ".", are skipped so the brief worktree cannot supply the image. */
static const char *mx_resolve_program(const char *name, char *out, size_t cap)
{
    const char *path;
    const char *cursor;
    char sep;
    if (!mx_program_bare(name) || !out || cap == 0)
        return "refused: local cli program is not a bare name";
    path = getenv("PATH");
    if (!path)
        return "refused: local cli program was not found";
#if defined(_WIN32)
    sep = ';';
#else
    sep = ':';
#endif
    cursor = path;
    while (*cursor) {
        const char *end = strchr(cursor, sep);
        size_t n = end ? (size_t)(end - cursor) : strlen(cursor);
        if (mx_segment_absolute(cursor, n) &&
            mx_try_named(cursor, n, name, out, cap))
            return NULL;
        if (!end)
            break;
        cursor = end + 1;
    }
    return "refused: local cli program was not found";
}

static int mx_cli_spawn(const struct engine_vendor *v, const char **argv,
    const struct engine_cli_inputs *in, char *buf, size_t cap,
    int timeout_ms, bool *timed_out)
{
    const char *cwd = engine_cli_launch_cwd(v, in);
#if !defined(_WIN32)
    if (v->cli_needs_tty) {
        if (cwd)
            return -1; /* the PTY launch has no cwd: refuse */
        return zcl_spawn_pty_capture_observed((const char *const *)argv, buf,
            cap, timeout_ms, timed_out);
    }
#else
    (void)v;
#endif
    return zcl_spawn_capture_in_dir_observed((const char *const *)argv, cwd,
        buf, cap, timeout_ms, timed_out);
}

static bool mx_store_output(const struct wkr_job *job, const char *buf,
    size_t n, char *name, size_t cap)
{
    char path[4096 + 32];
    if (!name || cap == 0)
        return false;
    if (snprintf(name, cap, "cli-output.txt") >= (int)cap)
        return false;
    if (snprintf(path, sizeof(path), "%s/%s", job->rundir, name) >=
        (int)sizeof(path))
        return false;
    return zcl_devagent_worker_write_atomic(path, buf ? buf : "", n);
}

static void mx_local_terminal(struct wkr_result *res, int rc, bool timed_out,
    bool stored)
{
    if (timed_out) {
        (void)snprintf(res->terminal, sizeof(res->terminal), "timeout");
        res->rc = 124;
        return;
    }
    if (rc < 0 || !stored) {
        (void)snprintf(res->terminal, sizeof(res->terminal), "failed");
        res->rc = 1;
        return;
    }
    if (rc >= 128) {
        (void)snprintf(res->terminal, sizeof(res->terminal), "crashed");
        res->rc = rc > 125 ? 125 : rc;
        return;
    }
    if (rc == 0) {
        (void)snprintf(res->terminal, sizeof(res->terminal), "pass");
        res->rc = 0;
        return;
    }
    (void)snprintf(res->terminal, sizeof(res->terminal), "failed");
    res->rc = rc > 125 ? 125 : rc;
}

static void mx_local_evidence(struct wkr_result *res,
    const struct engine_vendor *v, const char *model, const char *scope,
    const char *gate, int rc, bool timed_out, const char *reason)
{
    (void)snprintf(res->evidence, sizeof(res->evidence),
        "wire=local-cli\nengine=%s\nprogram=%s\nexit=%d\ntimed_out=%s\n"
        "output=cli-output.txt\nmodel=%.120s\nscope=%.160s\ngate=%.80s\n"
        "tokens=unreported\nreason=%.160s\n",
        v->id, v->program ? v->program : "-", rc,
        timed_out ? "true" : "false", model ? model : "-",
        scope ? scope : "-", gate ? gate : "-", reason ? reason : "-");
}

/* Direct local-cli dispatch. The worker already applied the pre-spend
 * guard and is inside the confined child; this only execs the program. */
static bool mx_run_local(const struct wkr_job *job, struct wkr_result *res,
    const struct engine_vendor *v, const char *workspace, const char *scope,
    const char *gate, const char *model, const char *prompt)
{
    char model_buf[160], prompt_path[4096 + 32], turns[8], cand[64];
    char image[4096];
    char out[MX_CLI_OUT_MAX];
    const char *argv[ENGINE_CLI_ARGV_MAX];
    struct engine_cli_inputs in;
    const char *why;
    size_t argc;
    int timeout_ms, rc;
    bool timed_out = false;
    bool stored;
    memset(res, 0, sizeof(*res));
    why = mx_cli_model(v, model, model_buf, sizeof(model_buf));
    if (why)
        return mx_refuse(res, why);
    prompt_path[0] = '\0';
    if (v->cli_prompt == ENGINE_CLI_PROMPT_FILE &&
        !mx_write_prompt(job, prompt, prompt_path, sizeof(prompt_path)))
        return mx_refuse(res, "refused: prompt file unwritable");
    why = mx_cli_inputs(v, workspace, model_buf, prompt, prompt_path, &in,
        turns, sizeof(turns));
    if (why)
        return mx_refuse(res, why);
    argc = engine_cli_argv_build(v, &in, argv, ENGINE_CLI_ARGV_MAX);
    if (argc == 0)
        return mx_refuse(res, "refused: engine argv refused");
    why = mx_resolve_program(argv[0], image, sizeof(image));
    if (why)
        return mx_refuse(res, why);
    argv[0] = image;
    why = mx_scrub_codex(v);
    if (why)
        return mx_refuse(res, why);
    timeout_ms = (int)(job->time_cap_s - 10) * 1000;
    if (timeout_ms < 5000)
        timeout_ms = 5000;
    out[0] = '\0';
    rc = mx_cli_spawn(v, argv, &in, out, sizeof(out), timeout_ms, &timed_out);
    stored = mx_store_output(job, out, strlen(out), cand, sizeof(cand));
    mx_local_terminal(res, rc, timed_out, stored);
    if (stored)
        (void)snprintf(res->candidate, sizeof(res->candidate), "%s", cand);
    res->tokens_used = 0;
    res->turns = 1;
    (void)snprintf(res->provider, sizeof(res->provider), "local-cli");
    (void)snprintf(res->command, sizeof(res->command), "%s",
        v->program ? v->program : "-");
    (void)snprintf(res->source, sizeof(res->source), "%.180s",
        scope ? scope : "");
    (void)snprintf(res->diff, sizeof(res->diff), "%s", stored ? cand : "-");
    mx_local_evidence(res, v, model_buf, scope, gate, rc, timed_out,
        stored ? "-" : "output-unwritable");
    return true;
}

bool zcl_devagent_worker_muse_executor(const struct wkr_job *job,
    struct wkr_result *res)
{
    char workspace[4096], scope[512], gate[128], model[sizeof(job->task)];
    const char *prompt = NULL;
    const char *refusal;
    const struct engine_vendor *vendor = NULL;
    char cworker[64], csession[64];
    struct muse_run_task t;
    struct muse_run_result mres;
    char err[MUSE_RUN_ERROR_MAX];
    int rc;
    if (!job || !res) return false;
    memset(res, 0, sizeof(*res));
    refusal = mx_direction(job, workspace, sizeof(workspace), scope,
        sizeof(scope), gate, sizeof(gate), model, sizeof(model), &prompt,
        &vendor);
    if (refusal) return mx_refuse(res, refusal);
    if (vendor)
        return mx_run_local(job, res, vendor, workspace, scope, gate, model,
            prompt);
    mx_claim_who(job->rundir, cworker, sizeof(cworker), csession,
        sizeof(csession));
    refusal = mx_fill_task(&t, job, workspace, scope, gate, model, prompt,
        cworker);
    if (refusal) return mx_refuse(res, refusal);
    rc = mx_run_silent(&t, &mres, err);
    if (csession[0])
        (void)snprintf(mres.worker_session, sizeof(mres.worker_session),
            "%s", csession);
    (void)snprintf(res->terminal, sizeof(res->terminal), "%s",
        mres.verdict[0] ? mres.verdict : "refused");
    res->rc = rc == 0 ? 0 : 1;
    if (mres.candidate_file[0])
        (void)snprintf(res->candidate, sizeof(res->candidate), "%s",
            mres.candidate_file);
    /* The cap the session enforced: total less cache reads. */
    res->tokens_used = (long long)mres.billed_tokens;
    res->wall_ms = mres.wall_ms;
    mx_evidence(res, &mres, err);
    return true;
}
