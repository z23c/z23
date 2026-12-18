/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * engine_unit — dispatch ONE scoped unit of work to an engine, apply the
 * result in isolation, and judge it by running the gate.
 *
 *   THE MODEL PROPOSES. THE GATE DECIDES.
 *
 * Model output is not reproducible, so edits are judged by the unit test
 * group and observed worktree changes. A report is different: without edits
 * it is terminal REPORTED, not a gate pass; edits make it fail.
 *
 * This is the sole C23 engine-unit path. It preserves the predecessor shell
 * lane's measured lessons without retaining a second dispatcher.
 *
 * ── SAFETY BOUNDARIES, ALL FAIL-CLOSED ───────────────────────────────────
 *   - Dispatching consumes provider quota and may edit code; use --yes-dispatch
 *     on every single run. There is no config file that turns that off and no
 *     environment variable that implies it.
 *   - Work lands in an ISOLATED git worktree, never the caller's checkout.
 *   - The applier writes only contained relative paths under that worktree
 *     (engine/engine_patch.h). It cannot reach a datadir, and there is a live
 *     node on this host.
 *   - Nothing here pushes, deploys, or touches a datadir. A human reads the
 *     diff. That is not a policy this program enforces by asking nicely: it
 *     has no code that could do any of those things. --fleet-ledger is not
 *     an exception to that and is worth reading as the proof of it: asked to
 *     record what a run cost, this program opens nothing, holds no key, and
 *     hands six measured integers to an absolute path the operator named, on
 *     an argv with no shell. The datadir and the signing key stay entirely
 *     inside the program that already owns them.
 *   - A timeout reports itself AS a timeout, never as a failure or a pass.
 *   - There is deliberately NO node command leaf for any of this, and so no
 *     permit row in engine/composition/remote_command_classes.def. A leaf would be a way to ask
 *     the node to spend money at a vendor, and the moment one exists the only
 *     thing standing between a stranger and that bill is a class annotation
 *     someone has to get right. A human runs this program with an argument
 *     vector; there is no wire that reaches it. If a leaf is ever added, it
 *     stays REMOTE_CLASS_NEVER by having no permit row, and that is not a
 *     judgement call.
 *
 * ── WHY THIS IS A TLS CLIENT AND NOT A curl PIPELINE ─────────────────────
 * tools/lint/lintc/gate_tree_walk.c is right, and `curl` is a dependency a
 * stranger's machine may not have. This program uses the tree's own TLS
 * client (tools/acme/tls_client.h) and its own JSON parser. It is compiled
 * straight from source into its own executable, with no intermediate object
 * files, for the same reason z23-acme is: nothing that references a
 * TLS-client or trust-store symbol may appear in a Z23 object file, and
 * tests/harness/src/test_cold_join_sovereign.c P2 asserts exactly that.
 *
 * ── A CLI ENGINE IS AN ENGINE, AND check-no-shellouts STILL HOLDS ────────
 * One of the registered engines is an installed agent CLI rather than an HTTP
 * API. Putting it behind the same interface is deliberate: the caller should
 * not have to know which of its engines happens to speak HTTP, and the
 * verdict must be computed the same way for all of them, or "the gate
 * decides" quietly becomes "the gate decides, except for that one".
 *
 * That does mean this program launches another program, so the tension with
 * tools/lint/lintc/gate_tree_walk.c was checked rather than assumed, and it is
 * not a tension:
 *   - that gate protects the ALWAYS-RUNNING NODE binary. It scans app/, lib/,
 *     src/ and config/ for system(), popen() and execlp(), because a shell-out
 *     inside the resident process is what blocks the seccomp execve deny-list.
 *     Standalone tools under tools/ are out of its scope by design, and this
 *     is one: a human invokes it, the node never wraps it.
 *   - engine/modules/engine, which IS linked into the node, launches nothing
 *     at all. It has no spawn and no socket. Its one filesystem side effect
 *     is engine_receipt.c, which appends one caller-named JSONL ledger; every
 *     process this harness starts is still started from this file.
 *   - and it is not a shell-out in the first place. It goes through
 *     platform/modules/util zcl_spawn_capture, which execvp()s an argv directly. No
 *     /bin/sh, so no metacharacter ever expands, and nothing a model wrote
 *     can become a word in a command line.
 * If those three stop being true, the right answer is to fix this file, not
 * to widen the gate.
 */

#include "engine/engine.h"
#include "engine/engine_err.h"
#include "engine/engine_patch.h"
#include "engine/engine_prompt.h"
#include "engine/engine_receipt.h"
#include "engine/engine_secret.h"
#include "engine/engine_state.h"
#include "engine/engine_utf8.h"
#include "engine/engine_verdict.h"
#include "engine/engine_wire.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "base/safe_alloc.h"
#include "platform/clock.h"
#include "sha3/sha3.h"
#include "tls_client.h"
#include "json/json.h"
#include "util/clientversion.h"
#include "util/spawn.h"
#include "vcs/vcs_object.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#if defined(_WIN32)
#include <direct.h>
#endif

static int unit_mkdir(const char *path, int mode)
{
#if defined(_WIN32)
    (void)mode;
    return _mkdir(path);
#else
    return mkdir(path, (mode_t)mode);
#endif
}

static int unit_environment_set(const char *name, const char *value)
{
#if defined(_WIN32)
    return _putenv_s(name, value) == 0 ? 0 : -1;
#else
    return setenv(name, value, 1);
#endif
}

static bool unit_path_is_absolute(const char *path)
{
    if (!path || !path[0])
        return false;
#if defined(_WIN32)
    bool drive = ((path[0] >= 'A' && path[0] <= 'Z') ||
                  (path[0] >= 'a' && path[0] <= 'z')) &&
                 path[1] == ':' && (path[2] == '/' || path[2] == '\\');
    bool unc = (path[0] == '/' || path[0] == '\\') &&
               (path[1] == '/' || path[1] == '\\');
    return drive || unc || path[0] == '/';
#else
    return path[0] == '/';
#endif
}

#define UNIT_MAX_TASK_BYTES   (128u * 1024u)
#define UNIT_GATE_LOG_BYTES   (2u * 1024u * 1024u)
#define UNIT_DEFAULT_TURNS    3
#define UNIT_DEFAULT_TIMEOUT  3600
#define UNIT_MAX_TIMEOUT      21600
/* A probe asks for a handful of tokens. If a vendor has not answered in half
 * a minute the interesting fact is that it did not, not what it eventually
 * says. */
#define UNIT_PROBE_TIMEOUT_MS 30000
/* What a probe allows the model to emit. It is NOT the smallest number a
 * vendor will bill, and the difference was measured on 2026-09-02: with 16
 * tokens GLM-5.3 spent the whole budget on reasoning_content, returned an
 * empty `content` with finish_reason "length", and the probe reported the
 * leg as broken when it was working. A reasoning model must be allowed to
 * finish thinking before it can say "ok". A thousand tokens of a flash model
 * is still a fraction of a cent, and a probe nobody believes is worth
 * nothing at any price. */
#define UNIT_PROBE_OUTPUT_TOKENS 1024
/* A CLI starts a runtime, reads a config and opens its own session before it
 * says anything, so it gets more room than one HTTPS round trip. */
#define UNIT_PROBE_CLI_TIMEOUT_MS 120000
#define UNIT_PROBE_LOG_BYTES      (256u * 1024u)

struct unit_opts {
    const char *engine_id;
    const char *task_path;
    const char *group;
    const char *territory;
    const char *kind;
    const char *model;
    const char *reasoning_effort;
    const char *attempt_id;
    const char *resume_session_id;
    const char *worktree;
    const char *fixture_reply;
    const char *key_file;
    const char *state_dir;
    /* An absolute path to the z23 binary that owns the owner's fleet ledger,
     * or NULL. NULL is the default and means this run records nothing beyond
     * its own receipt — see unit_ledger_row(). */
    const char *fleet_ledger_bin;
    int    turns;
    int    cli_turns; /* 0 means omitted: the CLI inherits --rounds */
    bool   cli_turns_set;
    int    timeout_s;
    /* The gate gets its own clock. A cold worktree compiles the whole tree
     * before it runs one assertion, and on a loaded box that is minutes of
     * honest work with nothing to do with how long the model was given. Share
     * one budget between them and a slow build is reported as a TIMEOUT, which
     * points an operator at the model when the answer was the compiler. 0
     * means "same as --timeout". */
    int    gate_timeout_s;
    double max_cost_usd;
    bool   no_group;
    bool   yes_dispatch;
    bool   dry_run;
    bool   list;
    bool   probe;
};

static void usage(void)
{
    printf(
"engine_unit — dispatch one scoped unit of work to an engine and judge it\n"
"\n"
"  engine_unit [--engine ID] --task FILE (--group NAME | --no-group)\n"
"              --territory NAME --yes-dispatch [options]\n"
"  engine_unit --list\n"
"  engine_unit --probe --yes-dispatch [--engine ID] [--model ID]\n"
"\n"
"  --engine ID       which engine (see --list). Defaults to the registry\n"
"                    default, which the run prints when it is used\n"
"  --task FILE       the unit of work, in prose: one job, named files, a bar\n"
"  --group NAME      the test group that must run and pass afterwards\n"
"  --no-group        for a unit that genuinely cannot have one; the verdict\n"
"                    is then UNVERIFIED, which is not a pass\n"
"  --kind KIND       which prompt template fills the sections (see --list).\n"
"                    Defaults to a `kind:` line in the task file's header.\n"
"                    A named kind that supplies no body for a required\n"
"                    section is refused; a unit with no kind at all carries\n"
"                    no template bodies and says so on the run\n"
"  --territory NAME  a territory the tree declares (see `z23 code territory`).\n"
"                    Its generated brief — owns, routes, reaches, the gates\n"
"                    that bind it, where its evidence is weakest — is put in\n"
"                    the prompt. A name the tree does not declare is refused.\n"
"  --yes-dispatch    REQUIRED. Dispatch consumes provider quota and may\n"
"                    apply scoped edits; opt in per run, never by default\n"
"  --worktree DIR    isolated worktree to work in (created if absent)\n"
"  --model ID        override the engine's default model\n"
"  --reasoning-effort E  provider_default, low, medium, high, or xhigh\n"
"  --attempt-id ID   optional owner-supplied 64 lowercase hex correlation\n"
"                    additive v1 field; no authority; unit_id unchanged\n"
"  --resume UUID     continue a grok-cli session (canonical lowercase UUID)\n"
"  --max-turns N     installed-CLI turn cap (1..256); omitted uses --rounds\n"
"  --rounds N        judge/repair rounds (1..10, default %d)\n"
"  --turns N         compatibility spelling of --rounds\n"
"  --timeout N       dispatch wall clock in seconds (default %d, max %d)\n"
"  --gate-timeout N  wall clock for the gate run; defaults to --timeout. A\n"
"                    cold worktree builds the tree first, which is minutes\n"
"                    of honest work that says nothing about the model\n"
"  --state-dir DIR   0700 directory for the prompt, gate log, and receipt\n"
"  --fleet-ledger P  absolute path to a z23 binary, which is then asked to\n"
"                    record this run's tokens and wall time in the owner's\n"
"                    private fleet ledger. This program never opens the\n"
"                    ledger or a datadir itself. Omitted, nothing is\n"
"                    recorded anywhere but the receipt\n"
"  --max-cost-usd X  refuse to continue past this reported spend\n"
"  --key-file PATH   a private key file outside the repo\n"
"  --fixture-reply F for --engine fixture: a canned response body\n"
"  --dry-run         print the composed prompt and exit without dispatching\n"
"  --probe           one minimal real call per HTTPS vendor; prints the\n"
"                    status, the latency and what came back. Needs\n"
"                    --yes-dispatch: it consumes the configured provider access\n"
"\n"
"Exit: 0 a PASS whose group ran, or a terminal REPORTED report with no edits.\n"
"      REPORTED is not a gate pass; 1 any other verdict, including TIMEOUT\n"
"      and report edits. 2 usage or setup error. Never green by default.\n",
        UNIT_DEFAULT_TURNS, UNIT_DEFAULT_TIMEOUT, UNIT_MAX_TIMEOUT);
}

static void list_engines(void)
{
    printf("engines:\n");
    for (size_t i = 0; i < engine_count(); i++) {
        const struct engine_vendor *v = engine_at(i);
        printf("  %-10s %-46s %-6s%s\n", v->id, v->display,
               v->costs_money ? "SPENDS" : "free",
               v->is_default ? "  (default)" : "");
    }
    /* The kinds come from the same table --kind selects from, so a kind
     * printed here is a kind that can be chosen and a kind that can be
     * chosen is printed here. Two lists would eventually disagree. */
    printf("prompt template kinds (--kind):\n");
    for (size_t i = 0; i < engine_prompt_kind_count(); i++) {
        const char *k = engine_prompt_kind_at(i);
        printf("  %s  [%s]\n", k ? k : "?",
               engine_prompt_tier_name(engine_prompt_kind_tier(k)));
    }
}

/* ── argument parsing ────────────────────────────────────────────────── */

static bool need_value(int argc, int i, const char *flag)
{
    if (i + 1 < argc)
        return true;
    LOG_FAIL("engine_unit", "%s needs a value", flag);
}

static int fail_setup(const char *why)
{
    engine_emit(stderr, "engine_unit: %s\n", why);
    return 2;
}

static bool attempt_option_valid(const char *id)
{
    if (engine_receipt_attempt_id_valid(id))
        return true;
    (void)fail_setup("--attempt-id needs exactly 64 lowercase hex characters");
    return false;
}

/* The options whose value is numeric; parse_numeric_option() reads it. */
static bool numeric_flag(const char *a)
{
    static const char *const flags[] = {
        "--turns", "--rounds", "--timeout", "--gate-timeout",
        "--max-cost-usd", "--max-turns",
    };
    for (size_t i = 0; i < sizeof(flags) / sizeof(flags[0]); i++)
        if (strcmp(a, flags[i]) == 0)
            return true;
    return false;
}

/* One numeric value. False when it is refused, and the caller reports it.
 * --timeout and --gate-timeout are range-checked in main(). */
static bool parse_timeout_value(const char *v, int *out)
{
    if (*v < '0' || *v > '9') return false;
    char *end = NULL;
    errno = 0;
    long value = strtol(v, &end, 10);
    if (errno == ERANGE || *end != '\0' || value > UNIT_MAX_TIMEOUT)
        return false;
    *out = (int)value;
    return true;
}

static bool parse_numeric_option(const char *flag, const char *v,
                                 struct unit_opts *o)
{
    if (strcmp(flag, "--turns") == 0 || strcmp(flag, "--rounds") == 0)
        return engine_cli_turns_parse(v, &o->turns) && o->turns <= 10;
    if (strcmp(flag, "--max-turns") == 0) {
        o->cli_turns_set = true;
        return engine_cli_turns_parse(v, &o->cli_turns);
    }
    if (strcmp(flag, "--timeout") == 0)
        return parse_timeout_value(v, &o->timeout_s);
    else if (strcmp(flag, "--gate-timeout") == 0)
        return parse_timeout_value(v, &o->gate_timeout_s);
    else
        o->max_cost_usd = atof(v);
    return true;
}

/* The options that take no value. False when a is not one of them. */
static bool parse_switch_flag(const char *a, struct unit_opts *o)
{
    if (strcmp(a, "--no-group") == 0)     { o->no_group = true;   return true; }
    if (strcmp(a, "--yes-dispatch") == 0) { o->yes_dispatch = true; return true; }
    if (strcmp(a, "--dry-run") == 0)      { o->dry_run = true;    return true; }
    if (strcmp(a, "--list") == 0)         { o->list = true;       return true; }
    if (strcmp(a, "--probe") == 0)        { o->probe = true;      return true; }
    return false;
}

static bool parse_args(int argc, char **argv, struct unit_opts *o)
{
    memset(o, 0, sizeof(*o));
    o->turns = UNIT_DEFAULT_TURNS;
    o->timeout_s = UNIT_DEFAULT_TIMEOUT;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strncmp(a, "--resume=", 9) == 0) {
            o->resume_session_id = a + 9;
            continue;
        }
        if (strncmp(a, "--max-turns=", 12) == 0) {
            if (!parse_numeric_option("--max-turns", a + 12, o))
                LOG_FAIL("engine_unit", "--max-turns requires decimal 1..256");
            continue;
        }
        if (strncmp(a, "--rounds=", 9) == 0) {
            if (!parse_numeric_option("--rounds", a + 9, o))
                LOG_FAIL("engine_unit", "--rounds requires decimal 1..10");
            continue;
        }
#define TAKE(flag, field)                                   \
        if (strcmp(a, flag) == 0) {                         \
            if (!need_value(argc, i, flag)) return false; \
            o->field = argv[++i];                           \
            continue;                                       \
        }
        TAKE("--engine", engine_id)
        TAKE("--task", task_path)
        TAKE("--group", group)
        TAKE("--territory", territory)
        TAKE("--kind", kind)
        TAKE("--model", model)
        TAKE("--reasoning-effort", reasoning_effort)
        TAKE("--attempt-id", attempt_id)
        TAKE("--resume", resume_session_id)
        TAKE("--worktree", worktree)
        TAKE("--fixture-reply", fixture_reply)
        TAKE("--key-file", key_file)
        TAKE("--state-dir", state_dir)
        TAKE("--fleet-ledger", fleet_ledger_bin)
#undef TAKE
        if (numeric_flag(a)) {
            if (!need_value(argc, i, a))
                return false;
            const char *v = argv[++i];
            if (!parse_numeric_option(a, v, o)) {
                if (strcmp(a, "--max-turns") == 0)
                    LOG_FAIL("engine_unit", "--max-turns requires decimal 1..256");
                LOG_FAIL("engine_unit", "--rounds requires decimal 1..10");
            }
            continue;
        }
        if (parse_switch_flag(a, o))
            continue;
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            usage();
            exit(0);
        }
        LOG_FAIL("engine_unit", "unknown argument '%s'", a);
    }
    return attempt_option_valid(o->attempt_id);
}

/* ── small file helpers ──────────────────────────────────────────────── */

static char *read_file(const char *path, size_t cap, size_t *out_len)
{
    if (out_len)
        *out_len = 0;
    FILE *f = fopen(path, "rb");
    if (!f)
        LOG_NULL("engine_unit", "cannot open %s", path);
    char *buf = zcl_malloc(cap + 1, "engine_unit_file");
    if (!buf) {
        (void)fclose(f);
        LOG_NULL("engine_unit", "cannot allocate %zu bytes for %s", cap + 1, path);
    }
    const size_t n = fread(buf, 1, cap, f);
    const bool over = (fgetc(f) != EOF);
    (void)fclose(f);
    if (over) {
        free(buf);
        LOG_NULL("engine_unit", "refusing %s: larger than its %zu-byte cap",
                 path, cap);
    }
    buf[n] = '\0';
    if (out_len)
        *out_len = n;
    return buf;
}

/* Run a program with no shell (zcl_spawn_capture: execvp, argv only) and
 * capture its stdout. stderr is discarded by that primitive's documented
 * contract; every token this harness judges on — the SUITE VERDICT line and
 * the pass/fail token — is written to stdout by tests/harness/src/test_parallel.c,
 * and a token that fails to arrive produces a REFUSED verdict rather than a
 * pass, so a lost message can never read as success. */
static int run(const char *const argv[], char *buf, size_t cap, int timeout_ms)
{
    return zcl_spawn_capture(argv, buf, cap, timeout_ms);
}

#if !defined(_WIN32)
extern char **environ;
#endif

/* Drop the PARENT agent session's markers before a CLI child starts, so a
 * funnel driven from inside a Claude Code session never makes a nested
 * session. Every CLAUDE_CODE_* name and the CLAUDECODE, CLAUDE_PID and
 * CLAUDE_EFFORT markers are scrubbed by prefix: new session markers appear
 * with Claude Code releases, so an exact list always lags behind. Auth and
 * provider selection (CLAUDE_CODE_OAUTH_TOKEN, CLAUDE_CODE_USE_BEDROCK,
 * CLAUDE_CODE_USE_VERTEX) must survive, so they are kept; ANTHROPIC_* is
 * untouched. The subscription login lives in files under the home directory,
 * and a child needs its provider choice. No CODEX_* marker is scrubbed:
 * `codex exec` documents none and its auth is CODEX_HOME. */
static bool unit_is_agent_session_var(const char *entry)
{
    static const char *const keep[] = {
        "CLAUDE_CODE_OAUTH_TOKEN=", "CLAUDE_CODE_USE_BEDROCK=",
        "CLAUDE_CODE_USE_VERTEX=",
    };
    static const char *const exact[] = {
        "CLAUDECODE=", "CLAUDE_PID=", "CLAUDE_EFFORT=",
    };
    for (size_t i = 0; i < sizeof(keep) / sizeof(keep[0]); i++)
        if (strncmp(entry, keep[i], strlen(keep[i])) == 0)
            return false;
    for (size_t i = 0; i < sizeof(exact) / sizeof(exact[0]); i++)
        if (strncmp(entry, exact[i], strlen(exact[i])) == 0)
            return true;
    return strncmp(entry, "CLAUDE_CODE_", strlen("CLAUDE_CODE_")) == 0;
}

static void unit_scrub_agent_session_env(void)
{
#if !defined(_WIN32)
    char name[128];
    for (size_t i = 0; environ && environ[i];) {
        const char *eq = strchr(environ[i], '=');
        size_t n = eq ? (size_t)(eq - environ[i]) : 0;
        if (!unit_is_agent_session_var(environ[i]) || n == 0 ||
            n >= sizeof(name)) {
            i++;
            continue;
        }
        memcpy(name, environ[i], n);
        name[n] = '\0';
        (void)unsetenv(name); /* shifts the array: do not advance i */
    }
#endif
}

/* The codex rows bill the ChatGPT plan login. A pay-per-use OPENAI_API_KEY in
 * the parent environment would make `codex exec` bill the API instead, so a
 * row whose program is codex never passes it to the child. */
static void unit_scrub_pay_per_use_key(const struct engine_vendor *v)
{
#if !defined(_WIN32)
    if (v->program && strcmp(v->program, "codex") == 0)
        (void)unsetenv("OPENAI_API_KEY");
#else
    (void)v;
#endif
}

/* A CLI row owns its stdio transport choice. Both implementations exec the
 * exact argv with no shell and preserve the timeout observation; a vendor id
 * is never consulted here. */
static int run_cli(const struct engine_vendor *v, const char *const argv[],
                   const char *cwd, char *buf, size_t cap, int timeout_ms,
                   bool *timed_out)
{
    unit_scrub_agent_session_env();
    unit_scrub_pay_per_use_key(v);
    if (v->cli_needs_tty) {
        if (cwd) return -1; /* the PTY launch has no cwd: refuse */
        return zcl_spawn_pty_capture_observed(
            argv, buf, cap, timeout_ms, timed_out);
    }
    return zcl_spawn_capture_in_dir_observed(
        argv, cwd, buf, cap, timeout_ms, timed_out);
}

/* ── the isolated worktree ───────────────────────────────────────────── */

static bool worktree_exists(const char *dir)
{
    struct stat st;
    return dir && stat(dir, &st) == 0 && S_ISDIR(st.st_mode);
}

/* Create --state-dir if it is not there yet. Every artifact written into it
 * has passed through the redacting writer, but the directory itself is where
 * a transcript lands, so it is created 0700 and never 0755. A caller who
 * names a directory that cannot be created is told now, not once per write. */
static bool state_dir_prepare(const struct unit_opts *o)
{
    if (!o->state_dir || !o->state_dir[0])
        return true;
    if (!unit_path_is_absolute(o->state_dir))
        LOG_FAIL("engine_unit",
                 "refusing a relative --state-dir; pass an absolute path");
    if (unit_mkdir(o->state_dir, 0700) != 0 && errno != EEXIST)
        LOG_FAIL("engine_unit", "cannot create the state directory %s",
                 o->state_dir);
    struct stat st;
    if (stat(o->state_dir, &st) != 0 || !S_ISDIR(st.st_mode))
        LOG_FAIL("engine_unit", "--state-dir %s is not a directory",
                 o->state_dir);
    return true;
}

/* An existing worktree is never primed, no matter whether the caller asked
 * for --no-group. Say so explicitly when --no-group is set, so an operator
 * (and the --no-group fixture, which pre-creates its worktree) can see that
 * priming was skipped rather than simply never mentioned. */
static void emit_worktree_existing(const struct unit_opts *o, const char *out)
{
    if (o->no_group)
        engine_emit(stdout,
                    "  worktree:   %s (existing; prime skipped: --no-group, "
                    "no gate to measure)\n",
                    out);
    else
        engine_emit(stdout, "  worktree:   %s (existing)\n", out);
}

static bool worktree_prepare(const struct unit_opts *o, char *out, size_t out_len)
{
    if (!o->worktree || !o->worktree[0])
        LOG_FAIL("engine_unit",
                 "refusing to run without --worktree: a unit never edits the "
                 "caller's checkout");
    if (o->worktree[0] != '/')
        LOG_FAIL("engine_unit",
                 "refusing a relative --worktree; pass an absolute path");
    (void)snprintf(out, out_len, "%s", o->worktree);
    if (worktree_exists(out)) {
        emit_worktree_existing(o, out);
        return true;
    }
    /* Detached: a leftover `engine/unit` branch from a killed e2e run used
     * to make the next `git worktree add -b engine/unit` refuse, so the
     * fixture harness could not write state.txt. This program never pushes
     * the worktree; the path is the identity the operator inspects. */
    const char *const add[] = { "git", "worktree", "add", "--detach",
                                out, "HEAD", NULL };
    char log[8192];
    if (run(add, log, sizeof(log), 120000) != 0)
        LOG_FAIL("engine_unit", "could not create the worktree at %s", out);

    /* --no-group never runs the gate, so a stub vendor tree cannot become a
     * hollow green. Priming copies archives and initializes vendor/tor; on a
     * nested worktree that work exceeds the 300s group budget and is why
     * test_engine's fixture e2e failed under proof load. Skip it here.
     * A git worktree that WILL run the gate still must prime: without vendor
     * archives the gate builds against the Tor STUB and the failure surfaces
     * about twenty-five minutes later at ship time. */
    if (o->no_group) {
        engine_emit(stdout,
                    "  worktree:   %s (created detached; prime skipped: "
                    "--no-group, no gate to measure)\n",
                    out);
        return true;
    }
    const char *const prime[] = { "make", "-C", out, "worktree-prime", NULL };
    if (run(prime, log, sizeof(log), 600000) != 0)
        LOG_FAIL("engine_unit",
                 "could not prime %s: without vendor archives the gate would "
                 "measure a stub build", out);
    engine_emit(stdout, "  worktree:   %s (created detached, primed)\n", out);
    return true;
}

/* Record the committed base before dispatch. An empty prefix proves that
 * Git resolved the supplied directory as the worktree root. */
static bool worktree_start_head(const char *dir, char head[41])
{
    const char *const argv[] = { "git", "-C", dir, "rev-parse", "--is-inside-work-tree", "--show-prefix",
                                 "--verify", "HEAD^{commit}", NULL };
    char buf[56] = {0};
    struct zcl_spawn_binary_observation ob = {0};
    struct zcl_result r = zcl_spawn_capture_binary(argv, buf, sizeof(buf) - 1, 10000, &ob);
    if (!r.ok || !ob.eof || !ob.exit_observed || ob.exit_code || ob.timed_out || ob.overflow)
        return false;
    const char *prefix = buf[4] == '\r' ? "true\r\n\r\n" : "true\n\n";
    size_t n = strlen(prefix), eol = (n - 4) / 2;
    if (ob.output_len != n + 40 + eol || memcmp(buf, prefix, n) ||
        memcmp(buf + n + 40, prefix + 4, eol))
        return false;
    buf[n + 40] = '\0';
    uint8_t oid[20];
    if (!zcl_hex_decode_lower(buf + n, oid, sizeof oid))
        return false;
    memcpy(head, buf + n, 41);
    return true;
}

/* How many changed paths the unit actually changed. This is measured from the
 * worktree, not claimed by the engine; status failure is unknown, not zero. */
static bool worktree_changed_files(const char *dir, size_t *count_out)
{
    const char *const argv[] = { "git", "-C", dir, "status", "--porcelain",
                                 NULL };
    char *buf = zcl_malloc(UNIT_GATE_LOG_BYTES, "engine_unit_status");
    if (!buf) {
        LOG_WARN("engine_unit", "cannot allocate the status buffer");
        return false;
    }
    struct zcl_spawn_binary_observation observation = {0};
    const struct zcl_result result = zcl_spawn_capture_binary(
        argv, buf, UNIT_GATE_LOG_BYTES, 60000, &observation);
    size_t count = 0;
    const bool complete = result.ok && observation.eof &&
        observation.exit_observed && observation.exit_code == 0 &&
        !observation.timed_out && !observation.overflow;
    if (complete) {
        for (size_t i = 0; i < observation.output_len; i++) {
            if (buf[i] == '\n')
                count++;
        }
    } else {
        LOG_WARN("engine_unit",
                 "git status did not produce a complete successful result; "
                 "changed-file count is unknown");
    }
    free(buf);
    if (!complete)
        return false;
    *count_out = count;
    return true;
}

/* ── prompt composition ──────────────────────────────────────────────── */

/* The rules a unit must read before it writes C in this tree. Kept in one
 * place so the prompt and the parser cannot describe different contracts. */
/* The rules a unit is held to, and the decision about which wire carries
 * them, live in engine/modules/engine (engine/engine_prompt.h). They used to be a
 * static here, and being a static here is how they went missing from every
 * CLI dispatch: no test links this tool, so nothing could assert them. */


/* ── the territory brief ──────────────────────────────────────────────────
 *
 * --territory used to be an opaque label: a string the operator typed, copied
 * into the prompt and into the receipt, meaning whatever the operator hoped
 * it meant. A model told "Territory: core/modules/net" learns nothing it could not
 * have guessed from the task text.
 *
 * It now has to name a real territory, and the unit carries that territory's
 * generated brief — what it owns, which registered groups its files route to,
 * how many of its public functions a registered test entry point actually
 * reaches, and where its evidence is weakest. Every
 * number is regenerated from the code index by `code territory NAME` on this
 * run. This harness computes none of it and stores none of it, so the brief
 * cannot go stale the way a written one does.
 *
 * It does NOT carry which lint gates bind the territory. That analysis is
 * real — territory_brief_build() computes it — but it is wired into a
 * different command, `code general`, which this path never calls. This
 * comment claimed otherwise for as long as it existed, which meant a
 * reviewer reading it believed the model had been told which gates apply to
 * its change. It had not. Say what the command actually emits.
 *
 * It is fetched by RUNNING that command rather than by linking cognition/modules/territory,
 * and that is not laziness. cognition/modules/territory reaches the code index and
 * therefore SQLite, while this program is compiled straight to an executable
 * alongside a TLS client precisely so that none of its objects can ever
 * appear in a scanned epoch tree (see ENGINE_UNIT_SRCS in the Makefile, and
 * the P2 assertion in tests/harness/src/test_cold_join_sovereign.c that it keeps
 * honest). A subprocess leaves that property untouched.
 *
 * The exit status is checked but is not the evidence: zcl_spawn_capture
 * documents that it returns 0 when waitpid() fails ECHILD, so "0" can mean
 * "unknown". The evidence is the reply itself — it must parse, report ok, and
 * report found — which a lost or empty capture cannot fake.
 *
 * Fail-closed. If --territory is given and the brief cannot be obtained — no
 * binary, a command error, or a name the tree does not declare — the unit is
 * refused rather than dispatched with the old opaque label. Dispatching with
 * a label that means nothing is the thing being replaced.
 */

#define UNIT_BRIEF_BYTES   (64u * 1024u)
#define UNIT_BRIEF_TIMEOUT 180000   /* ms; a cold reach walk is seconds */

static const char *brief_binary(void)
{
    const char *e = getenv("ZCL_Z23_BIN");
    return (e && e[0]) ? e : "build/bin/z23-dev";
}

/* On success returns the canonical JSON reply on the heap. On failure returns
 * NULL and writes a reason a person can act on into `why`. */
static char *territory_brief_fetch(const char *name, char *why, size_t why_cap)
{
    const char *bin = brief_binary();
    char *buf = zcl_malloc(UNIT_BRIEF_BYTES, "engine_unit_brief");
    if (!buf) {
        (void)snprintf(why, why_cap, "cannot allocate the brief buffer");
        return NULL;
    }
    const char *const argv[] = { bin, "code", "territory", name, NULL };
    int rc = run(argv, buf, UNIT_BRIEF_BYTES, UNIT_BRIEF_TIMEOUT);
    if (rc != 0) {
        (void)snprintf(why, why_cap,
                       "`%s code territory %s` exited %d; build the binary "
                       "(make z23-dev) or point ZCL_Z23_BIN at one",
                       bin, name, rc);
        free(buf);
        return NULL;
    }
    struct json_value v;
    json_init(&v);
    if (!json_read(&v, buf, strlen(buf))) {
        (void)snprintf(why, why_cap, "%s did not answer with JSON", bin);
        json_free(&v);
        free(buf);
        return NULL;
    }
    const struct json_value *ok    = json_get(&v, "ok");
    const struct json_value *data  = json_get(&v, "data");
    const struct json_value *found = data ? json_get(data, "found") : NULL;
    bool usable = ok && json_get_bool(ok) && found && json_get_bool(found);
    json_free(&v);
    if (!usable) {
        (void)snprintf(why, why_cap,
                       "the tree declares no territory named %s; run "
                       "`%s code territory` for the list", name, bin);
        free(buf);
        return NULL;
    }
    return buf;
}

/* How the reply reaches the tree depends on the vendor's delivery, and only
 * on that. An API engine returns text, so it is told the file envelope. A CLI
 * engine already has the worktree open and edits it in place, so telling it
 * the envelope invites it to PRINT files instead of writing them — the one
 * output this harness would then apply twice, or not at all. */
static const char *delivery_text(const struct engine_vendor *v)
{
    if (v->delivery == ENGINE_DELIVERS_ENVELOPE)
        return engine_patch_protocol_text();
    return
"OUTPUT PROTOCOL — you are running inside the worktree this unit was given,\n"
"so edit its files directly with your own tools. Do NOT print file contents\n"
"as a reply: nothing you print is applied. What lands in the tree is exactly\n"
"what you wrote to disk, and that is what the gate is run against.\n";
}

/* The authored stance for a territory, or NULL when nobody has written one.
 * engine/modules/engine/include/engine/personas.def is the only place one exists, and
 * check-persona-resolves keeps every row pointing at things that still do.
 * A stance is pasted into a prompt and read nowhere else: nothing branches
 * on it and no verdict, gate or receipt is affected by whether one exists. */
static const char *persona_stance(const char *territory)
{
    if (!territory || !territory[0])
        return NULL;
#define PERSONA(t, stance, evidence) \
    if (strcmp(territory, (t)) == 0) return (stance);
#include "engine/personas.def"
#undef PERSONA
    return NULL;
}

/* Append one template body under a heading that is NOT a section marker.
 * Deliberately not a marker: the audit checks that the declared sections are
 * present and in order, and a template body inventing a second copy of a
 * marker would make that check pass for the wrong reason. */
static int append_body(char *p, size_t room, const char *heading,
                       const char *body)
{
    if (!body || !body[0])
        return 0;
    return snprintf(p, room, "%s\n\n%s\n\n", heading, body);
}

/* The territory section: the tree's measured brief when one resolved, else a
 * line saying none was declared. Returns the snprintf() result. */
static int compose_territory_head(const struct unit_opts *o, const char *brief,
                                  char *out, size_t room)
{
    if (brief)
        return snprintf(out, room,
            "# Territory %s\n\n"
            "What follows is the tree's own answer about this territory,\n"
            "regenerated from the code index on this run. It is not a written\n"
            "description and nobody maintains it by hand.\n"
            "\n"
            "Read `routed` and `reached` as the different facts they are.\n"
            "Routed says which registered group runs when a file here\n"
            "changes. Reached says a registered test entry point actually\n"
            "calls that public function. They are never added together, and\n"
            "`unknown` is the call graph refusing to answer — not a quiet\n"
            "vote for either neighbour.\n"
            "\n%s\n\n",
            o->territory, brief);
    return snprintf(out, room, "Territory: none declared.\n\n");
}

/* The closing instruction: how the unit is judged, or that it has no group. */
static int compose_gate_note(const struct unit_opts *o, char *out, size_t room)
{
    if (o->no_group)
        return snprintf(out, room,
            "This unit was dispatched with no test group. Say plainly in your\n"
            "reply what is therefore unverified. It will not be recorded as a\n"
            "pass.\n");
    return snprintf(out, room,
        "After your reply is applied, this exact command is run:\n"
        "    make t-fast-exact ONLY=%s\n"
        "Its machine-readable SUITE VERDICT line must report a NON-ZERO\n"
        "groups_ran, zero groups_failed, and a cold (not cached) run. A\n"
        "groups_ran of 0 means the group is registered with nothing in it,\n"
        "and counts as a FAILURE no matter what any exit code says.\n"
        "\n"
        "Nothing you write about your own work is read as evidence. If you\n"
        "change nothing, the outcome is recorded as a FAILURE even if the\n"
        "gate passes, because a passing gate over an unchanged tree is\n"
        "evidence about the tree and not about you.\n", o->group);
}

/* Adds one section of `emitted` bytes at the end of the composed prompt, so
 * *n tracks its length. False when that section is refused by the cap. */
static bool compose_prompt_advance(size_t cap, int *n, int emitted)
{
    if (emitted < 0 || (size_t)emitted >= cap - (size_t)*n)
        return false;
    *n += emitted;
    return true;
}

/* The carried state leads everything else, including the kind's own
 * constraints. False when it does not fit the cap. */
static bool compose_prompt_carried(const char *carried_preamble, char *p,
                                   size_t cap, int *n)
{
    /* Carried state leads everything else, including the kind's own
     * constraints: it is what THIS run already knows about itself, from an
     * earlier turn or an earlier attempt, and reading it after the task
     * would frame it as background instead of as the model's own memory. */
    if (carried_preamble && carried_preamble[0]) {
        const int pn = snprintf(p, cap, "%s", carried_preamble);
        if (!compose_prompt_advance(cap, n, pn))
            return false;
    }
    return true;
}

/* The kind's constraints, which lead the rest of the prompt. False when they
 * do not fit the cap. */
static bool compose_prompt_kind(const struct unit_opts *o, char *p,
                                size_t cap, int *n)
{
    /* The kind's own constraints lead the rest, because they are the frame
     * the task is read in. A unit that must not edit anything should learn
     * that before it reads a job description full of file names. */
    if (o->kind && o->kind[0]) {
        char heading[128];
        (void)snprintf(heading, sizeof(heading),
                       "# This is a %s unit", o->kind);
        const int kn = append_body(p + *n, cap - (size_t)*n, heading,
                                   engine_prompt_template_body(o->kind,
                                                               "rules"));
        if (!compose_prompt_advance(cap, n, kn))
            return false;
    }
    return true;
}

static char *compose_prompt(const struct unit_opts *o,
                            const struct engine_vendor *v, const char *task,
                            const char *brief, const char *carried_preamble,
                            const char *repair_note)
{
    const size_t cap = ENGINE_MAX_PROMPT_BYTES;
    char *p = zcl_malloc(cap, "engine_unit_prompt");
    if (!p)
        LOG_NULL("engine_unit", "cannot allocate the prompt buffer");
    int n = 0;
    if (!compose_prompt_carried(carried_preamble, p, cap, &n)) {
        free(p);
        LOG_NULL("engine_unit", "the composed prompt does not fit its cap");
    }
    if (!compose_prompt_kind(o, p, cap, &n)) {
        free(p);
        LOG_NULL("engine_unit", "the composed prompt does not fit its cap");
    }
    /* Each section is emitted, then its template body, so a body always
     * lands under the section it belongs to. Composing the whole prompt in
     * one format string is what made that impossible before. */
#define EMIT(expr)                                                            \
    do {                                                                      \
        const int emitted_ = (expr);                                          \
        if (!compose_prompt_advance(cap, &n, emitted_)) {                     \
            free(p);                                                          \
            LOG_NULL("engine_unit",                                           \
                     "the composed prompt does not fit its cap");             \
        }                                                                     \
    } while (0)

    EMIT(snprintf(p + n, cap - (size_t)n, "# Your unit of work\n\n%s\n\n",
                  task));
    EMIT(append_body(p + n, cap - (size_t)n, "## How to approach it",
                     engine_prompt_template_body(o->kind, "task")));

    const int head = compose_territory_head(o, brief, p + n, cap - (size_t)n);
    if (!compose_prompt_advance(cap, &n, head)) {
        free(p);
        LOG_NULL("engine_unit", "the composed prompt does not fit its cap");
    }

    /* The authored half. The brief above is measured and regenerates itself;
     * this does not, and is the only thing in the prompt that somebody wrote
     * down about the territory rather than derived from it. It is kept apart
     * from the brief and labelled as authored so the model can tell which
     * claims a re-run would re-check and which are a standing decision. */
    const char *stance = persona_stance(o->territory);
    if (stance) {
        int sn = snprintf(p + n, cap - (size_t)n,
            "# What %s refuses\n\n"
            "This one is authored, not measured. It is a standing decision\n"
            "about what this territory must never become — the kind of thing\n"
            "no call graph can derive — and it holds whether or not the gate\n"
            "would catch a violation. Treat it as a constraint on the change.\n"
            "\n%s\n\n",
            o->territory, stance);
        if (!compose_prompt_advance(cap, &n, sn)) {
            free(p);
            LOG_NULL("engine_unit", "the composed prompt does not fit its cap");
        }
    }

    EMIT(snprintf(p + n, cap - (size_t)n, "# %s\n\n", delivery_text(v)));
    /* Model-neutral: the same instruction for glm, glm-cli and the fixture
     * engine, regardless of which of the two OUTPUT PROTOCOLs above applies.
     * See engine/engine_state.h for why this exists and what reads it. */
    EMIT(snprintf(p + n, cap - (size_t)n, "%s\n", engine_state_protocol_text()));
    EMIT(append_body(p + n, cap - (size_t)n, "## For this kind of unit",
                     engine_prompt_template_body(o->kind, "protocol")));
    EMIT(snprintf(p + n, cap - (size_t)n,
                  "# How this unit will be judged\n\n"));
    EMIT(append_body(p + n, cap - (size_t)n, "## The bar for this kind",
                     engine_prompt_template_body(o->kind, "judging")));
#undef EMIT

    int m = compose_gate_note(o, p + n, cap - (size_t)n);
    if (!compose_prompt_advance(cap, &n, m)) {
        free(p);
        LOG_NULL("engine_unit", "the composed prompt does not fit its cap");
    }
    if (repair_note && repair_note[0]) {
        m = snprintf(p + n, cap - (size_t)n,
            "\n# A previous turn was not usable\n\n%s\n"
            "Send the whole reply again, corrected.\n", repair_note);
        if (!compose_prompt_advance(cap, &n, m)) {
            free(p);
            LOG_NULL("engine_unit", "the composed prompt does not fit its cap");
        }
    }
    engine_utf8_sanitize(p, (size_t)n);
    return p;
}

/* ── dispatch ────────────────────────────────────────────────────────── */

struct dispatch_result {
    struct engine_reply reply;
    struct engine_cli_observation cli_observation;
    enum engine_err     err;
    int                 http_status;
    int                 attempts;
    int64_t             dispatch_latency_ms;
};

/* The chainlog owns the durable sequence; this stack object only keeps the
 * bounded observations until that one record is appended. */
struct invocation_log {
    struct engine_receipt_invocation items[ENGINE_RECEIPT_INVOCATIONS_MAX];
    char session_ids[ENGINE_RECEIPT_INVOCATIONS_MAX]
                    [ENGINE_CLI_SESSION_ID_MAX];
    char resolved_models[ENGINE_RECEIPT_INVOCATIONS_MAX][96];
    size_t count;
    size_t session_count;
    bool totals_ambiguous;
    int64_t cost_micro_usd;
};

static void unit_adopt_cli_cost(struct dispatch_result *dr);
static int64_t unit_cost_micro_usd(const struct engine_usage *usage);

static int64_t reported_counter(bool known, int64_t value)
{
    return known ? value : ENGINE_RECEIPT_UNREPORTED;
}

static bool invocation_log_has_room(const struct invocation_log *log)
{
    if (log->count < ENGINE_RECEIPT_INVOCATIONS_MAX)
        return true;
    LOG_FAIL("engine_unit",
             "refusing provider dispatch %zu: receipt invocation cap is %u",
             log->count + 1u, (unsigned)ENGINE_RECEIPT_INVOCATIONS_MAX);
}

static bool invocation_log_add(struct invocation_log *log, const char *phase,
                               bool ok, struct dispatch_result *dr,
                               int64_t elapsed_ms)
{
    if (!invocation_log_has_room(log))
        return false;
    /* Include every attempt and compaction. A missing price or an overflow
     * makes the entire unit unknown, even if the last dispatch was priced. */
    unit_adopt_cli_cost(dr);
    const int64_t price = unit_cost_micro_usd(&dr->reply.usage);
    if (price < 0 || log->cost_micro_usd < 0 ||
        price > INT64_MAX - log->cost_micro_usd)
        log->cost_micro_usd = ENGINE_RECEIPT_UNREPORTED;
    else
        log->cost_micro_usd += price;
    struct engine_receipt_invocation *in = &log->items[log->count];
    char *resolved_model = log->resolved_models[log->count];
    if (dr->reply.model[0])
        (void)snprintf(resolved_model, 96, "%s", dr->reply.model);
    else if (dr->cli_observation.known)
        (void)snprintf(resolved_model, 96, "%s",
                       dr->cli_observation.resolved_model);
    *in = (struct engine_receipt_invocation) {
        .ordinal = (int64_t)log->count + 1,
        .phase = phase,
        .result = ok ? "ok" : engine_err_name(dr->err),
        .elapsed_ms = elapsed_ms,
        .http_status = dr->http_status,
        .resolved_model = resolved_model[0] ? resolved_model : NULL,
        .prompt_tokens = reported_counter(dr->reply.usage.prompt_tokens_known,
                                           dr->reply.usage.prompt_tokens),
        .completion_tokens = reported_counter(
            dr->reply.usage.completion_tokens_known,
            dr->reply.usage.completion_tokens),
        .cache_read_input_tokens = reported_counter(
            dr->reply.usage.cache_read_input_tokens_known,
            dr->reply.usage.cache_read_input_tokens),
        .cache_creation_input_tokens = reported_counter(
            dr->reply.usage.cache_creation_input_tokens_known,
            dr->reply.usage.cache_creation_input_tokens),
        .reasoning_tokens = reported_counter(
            dr->reply.usage.reasoning_tokens_known,
            dr->reply.usage.reasoning_tokens),
        .total_tokens = reported_counter(dr->reply.usage.total_tokens_known,
                                          dr->reply.usage.total_tokens),
    };
    log->count++;

    /* A repeated structured session id may be a resumed session whose usage
     * is cumulative. Keep both raw observations, but refuse to sum them. */
    if (dr->cli_observation.known && dr->cli_observation.session_id[0]) {
        for (size_t i = 0; i < log->session_count; i++) {
            if (strcmp(log->session_ids[i],
                       dr->cli_observation.session_id) == 0) {
                log->totals_ambiguous = true;
                return true;
            }
        }
        (void)snprintf(log->session_ids[log->session_count],
                       ENGINE_CLI_SESSION_ID_MAX, "%s",
                       dr->cli_observation.session_id);
        log->session_count++;
    }
    return true;
}

/* One HTTPS attempt. The credential is built into a stack buffer here, handed
 * straight to the transport, and wiped before returning: it is never stored,
 * never formatted into a log line, and never reaches a receipt. */
static bool dispatch_https(const struct engine_vendor *v, const char *body,
                           size_t body_len, int timeout_ms,
                           struct dispatch_result *dr)
{
    char auth[ENGINE_SECRET_MAX + 32];
    if (!engine_secret_authorization_header(auth, sizeof(auth))) {
        dr->err = ENGINE_ERR_AUTH;
        return false;
    }
    const struct tls_client_header headers[] = {
        { .name = "Authorization", .value = auth },
    };
    const struct tls_client_request req = {
        .method       = "POST",
        .url          = engine_endpoint(v),
        .content_type = "application/json",
        .body         = body,
        .body_len     = body_len,
        .user_agent   = "z23-engine-unit",
        .timeout_ms   = timeout_ms,
        .headers      = headers,
        .header_count = 1,
        .max_body     = ENGINE_MAX_RESPONSE_BYTES,
    };
    struct tls_client_response resp;
    const bool sent = tls_client_fetch(&req, &resp);
    {
        volatile char *wipe = auth;
        for (size_t i = 0; i < sizeof(auth); i++)
            wipe[i] = 0;
    }
    if (!sent) {
        dr->err = ENGINE_ERR_NETWORK;
        return false;
    }
    dr->http_status = resp.status;
    dr->err = engine_err_of_status(resp.status);
    bool ok = false;
    if (dr->err != ENGINE_OK) {
        char why[512];
        if (engine_response_error_text(resp.body, resp.body_len, why, sizeof(why))) {
            engine_emit(stderr, "engine_unit: %s said: %s\n", v->id, why);
            /* Both vendors measured on 2026-08-30 answer 429 for an empty
             * account. The status alone says "retry"; the body says "never".
             * Believe the body — but only when it makes the failure more
             * terminal. See engine_err_refine(). */
            dr->err = engine_err_refine(dr->err, why);
        }
    } else if (!engine_response_parse(v, resp.body, resp.body_len, &dr->reply)) {
        dr->err = ENGINE_ERR_PARSE;
    } else {
        ok = true;
    }
    tls_client_response_free(&resp);
    return ok;
}


static int fail_setup(const char *why);

/* ── the probe ────────────────────────────────────────────────────────────
 *
 * Every HTTPS vendor in the registry has been UNPROVEN since the day it was
 * added. The decoder is exercised against fixtures and against real ERROR
 * bodies, and both funded paths answered 429 on an empty account, so the
 * question "does this leg work at all" has never had an answer — only an
 * assumption. Everything built on top of it inherits that assumption.
 *
 * This makes one minimal call per vendor and prints what came back. It sends
 * a two-word prompt and asks for a handful of tokens, so the cost is the
 * smallest a vendor will bill. It writes nothing, applies nothing, and
 * touches no worktree: the only thing it produces is a fact.
 *
 * It is still a real call that spends real money, so it needs --yes-dispatch
 * like every other path that does. */
/* Why the selected engine cannot take the options the caller named, or NULL. */
static const char *unit_option_refusal(const struct engine_vendor *v,
                                       const struct unit_opts *o)
{
    if (!engine_accepts_model_override(v, o->model))
        return "selected engine takes no --model: the CLI picks its own "
               "model from its config";
    if (engine_reasoning_effort_explicit(o->reasoning_effort)
        && !v->supports_reasoning_effort)
        return "selected engine accepts no explicit reasoning effort";
    return NULL;
}

/* Say why a structured CLI reply was refused: the CLI's own error message when
 * it sent one (Grok when not signed in), else the head of what it printed. */
static void probe_report_refusal(const char *log, int64_t elapsed_ms)
{
    char why[256];
    if (engine_cli_error_text(log, strlen(log), why, sizeof(why))) {
        printf("CLI REPORTED AN ERROR in %lldms: %s\n",
               (long long)elapsed_ms, why);
        return;
    }
    char excerpt[ENGINE_RESPONSE_EXCERPT_BYTES + 4u];
    (void)engine_response_excerpt(log, strlen(log), excerpt, sizeof(excerpt));
    printf("MALFORMED SESSION METADATA in %lldms: %s\n",
           (long long)elapsed_ms, excerpt);
}

/* Removes the probe's prompt file, when one was written. */
static void probe_remove_prompt(const char *prompt_file)
{
    if (prompt_file[0]) (void)remove(prompt_file);
}

/* A file-mode row reads its prompt from a file, so the probe writes one under
 * TMPDIR. False after reporting why it could not. */
static bool probe_prompt_file(const char *ask, char *prompt_file, size_t cap)
{
    const char *dir = getenv("TMPDIR");
    if (!dir || !dir[0]) dir = "/tmp";
    if ((size_t)snprintf(prompt_file, cap, "%s/z23-probe-%ld.txt", dir,
                         (long)getpid()) >= cap) {
        printf("TEMP PATH TOO LONG\n");
        return false;
    }
    if (!engine_emit_file(prompt_file, ask, strlen(ask))) {
        printf("COULD NOT WRITE THE PROBE PROMPT\n");
        return false;
    }
    return true;
}

/* A structured reply from a Grok-style CLI: its own observation, or the
 * refusal explaining why there is none. */
static int probe_grok_report(const struct engine_vendor *v, int rc,
                             char *log, int64_t elapsed)
{
    struct engine_cli_observation observation;
    if (!engine_cli_observation_parse(v, log, strlen(log), &observation)) {
        probe_report_refusal(log, elapsed);
        free(log);
        return 1;
    }
    printf("exit %d in %lldms  model=%s turns=%lld session=%s\n", rc,
           (long long)elapsed, observation.resolved_model,
           (long long)observation.turns, observation.session_id);
    free(log);
    return rc == 0 ? 0 : 1;
}

/* The last non-empty line, flattened. A plain CLI prints a transcript;
 * the probe reports that it answered, not what it said. */
static void probe_last_line(char *log, char *tail, size_t tail_cap)
{
    size_t len = strlen(log);
    while (len > 0 && (log[len - 1] == '\n' || log[len - 1] == '\r'))
        log[--len] = '\0';
    const char *last = log;
    for (size_t i = 0; i < len; i++)
        if (log[i] == '\n') last = log + i + 1;
    size_t n = 0;
    for (const char *p = last; *p && n < tail_cap - 1; p++)
        tail[n++] = (*p == '\r') ? ' ' : *p;
}

/* A CLI vendor is probed by running it, because that is what dispatch does.
 * The prompt is written to a temp file for a file-mode row and passed
 * directly for an argument-mode one, so the probe exercises the same seam
 * the real dispatch uses rather than a simplified one. */
static int probe_cli(const struct engine_vendor *v, const char *model_override,
                     const char *reasoning_effort)
{
    if (!v->program || !v->program[0]) {
        printf("NO PROGRAM IN ROW\n");
        return 1;
    }
    char prompt_file[512] = {0};
    const char *ask = "Reply with exactly: ok";
    if (v->cli_prompt == ENGINE_CLI_PROMPT_FILE
        && !probe_prompt_file(ask, prompt_file, sizeof(prompt_file)))
        return 1;
    const struct engine_cli_inputs in = {
        .prompt  = v->cli_prompt == ENGINE_CLI_PROMPT_ARG ? ask : prompt_file,
        .workdir = ".",
        .turns   = "1",
        .model   = model_override ? model_override : v->default_model,
        .reasoning_effort = reasoning_effort,
    };
    const char *argv[ENGINE_CLI_ARGV_MAX];
    if (engine_cli_argv_build(v, &in, argv, ENGINE_CLI_ARGV_MAX) == 0) {
        printf("ARGV REFUSED\n");
        probe_remove_prompt(prompt_file);
        return 1;
    }
    char *log = zcl_malloc(UNIT_PROBE_LOG_BYTES, "engine_unit_probe_log");
    if (!log) {
        printf("NO BUFFER\n");
        probe_remove_prompt(prompt_file);
        return 1;
    }
    const int64_t t0 = clock_now_monotonic_ns();
    bool timed_out = false;
    const int rc = run_cli(v, argv, NULL, log, UNIT_PROBE_LOG_BYTES,
                           UNIT_PROBE_CLI_TIMEOUT_MS, &timed_out);
    const int64_t elapsed = (clock_now_monotonic_ns() - t0) / 1000000;
    probe_remove_prompt(prompt_file);

    if (rc < 0) {
        printf("COULD NOT LAUNCH %s in %lldms\n", v->program,
               (long long)elapsed);
        free(log);
        return 1;
    }
    if (timed_out) {
        printf("TIMED OUT in %lldms\n", (long long)elapsed);
        free(log);
        return 1;
    }
    if (v->report_format == ENGINE_CLI_OUTPUT_GROK_JSON)
        return probe_grok_report(v, rc, log, elapsed);

    char tail[81] = {0};
    probe_last_line(log, tail, sizeof(tail));
    printf("exit %d in %lldms  model=%s  \"%s\"\n", rc, (long long)elapsed,
           in.model ? in.model : "(vendor default)", tail);
    free(log);
    /* An exit code is not evidence a model answered — that is the whole
     * doctrine of this harness — so a non-zero exit is reported and counted,
     * while a zero exit is reported and believed only as far as "it ran". */
    return rc == 0 ? 0 : 1;
}

static int probe_one(const struct engine_vendor *v, const char *model_override,
                     const char *reasoning_effort)
{
    printf("  %-10s %-44s ", v->id, v->display);
    fflush(stdout);

    if (v->wire == ENGINE_WIRE_LOCAL_CLI)
        return probe_cli(v, model_override, reasoning_effort);
    if (v->wire != ENGINE_WIRE_OPENAI_CHAT) {
        printf("SKIPPED (sends nothing)\n");
        return 0;
    }

    char where[128] = {0};
    if (!engine_secret_load(v, NULL, where, sizeof(where))) {
        printf("NO KEY (set %s, or ~/%s at 0600)\n",
               v->key_env ? v->key_env : "?",
               v->key_file_rel ? v->key_file_rel : "?");
        return 0;   /* A missing key is not a failed probe. It is an absent one. */
    }

    const char *model = model_override ? model_override : v->default_model;
    size_t body_len = 0;
    const struct engine_call call = {
        .vendor            = v,
        .model             = model,
        .reasoning_effort  = reasoning_effort,
        .system_prompt     = NULL,
        .user_prompt       = "Reply with the word: ok",
        .max_output_tokens = UNIT_PROBE_OUTPUT_TOKENS,
    };
    char *body = engine_request_alloc(&call, &body_len);
    if (!body) {
        printf("REQUEST BUILD FAILED\n");
        engine_secret_clear();
        return 1;
    }

    const int64_t t0 = clock_now_monotonic_ns();
    struct dispatch_result dr;
    memset(&dr, 0, sizeof(dr));
    bool ok = dispatch_https(v, body, body_len, UNIT_PROBE_TIMEOUT_MS, &dr);
    const int64_t elapsed = (clock_now_monotonic_ns() - t0) / 1000000;
    free(body);
    engine_secret_clear();

    if (ok) {
        /* The reply text is printed truncated and on one line: a probe reports
         * that the leg works, not what the model said. */
        char one_line[81];
        size_t n = 0;
        for (const char *p = dr.reply.text; *p && n < sizeof(one_line) - 1; p++)
            one_line[n++] = (*p == '\n' || *p == '\r') ? ' ' : *p;
        one_line[n] = '\0';
        /* The token counts are printed because they are the unit of cost and
         * the probe is the cheapest place to see whether a vendor reports
         * them at all. "unreported" is a fact about the vendor, not a zero. */
        char spend[64];
        if (dr.reply.usage.tokens_known)
            (void)snprintf(spend, sizeof(spend), "in=%lld out=%lld",
                           (long long)dr.reply.usage.prompt_tokens,
                           (long long)dr.reply.usage.completion_tokens);
        else
            (void)snprintf(spend, sizeof(spend), "tokens unreported");
        printf("HTTP %d in %lldms  model=%s  %s  \"%s\"\n", dr.http_status,
               (long long)elapsed,
               dr.reply.model[0] ? dr.reply.model : model, spend, one_line);
        engine_reply_free(&dr.reply);
        return 0;
    }
    printf("HTTP %d in %lldms  %s\n", dr.http_status, (long long)elapsed,
           engine_err_name(dr.err));
    return 1;
}

static int probe_all(const struct unit_opts *o)
{
    if (!o->yes_dispatch)
        return fail_setup(
            "refusing to probe without --yes-dispatch. A probe is a real call "
            "to a real vendor and it is billed like one");

    printf("engine_unit: probing every vendor with one minimal call\n");
    int failures = 0;
    size_t probed = 0;
    for (size_t i = 0; i < engine_count(); i++) {
        const struct engine_vendor *v = engine_at(i);
        if (o->engine_id && strcmp(v->id, o->engine_id) != 0)
            continue;
        probed++;
        if (!engine_accepts_model_override(v, o->model)) {
            printf("  %s: REFUSED, this engine takes no --model\n", v->id);
            failures++;
            continue;
        }
        failures += probe_one(v, o->model, o->reasoning_effort);
    }
    if (probed == 0) {
        return fail_setup("no engine matched --engine; see --list");
    }
    printf("engine_unit: %zu probed, %d did not answer\n", probed, failures);
    /* A probe that could not reach anyone is a failed probe. It is reported
     * as one rather than as a clean run with sad output. */
    return failures == 0 ? 0 : 1;
}
/* The fixture engine: the same lifecycle with the socket removed. The canned
 * file is read as a RESPONSE BODY and pushed through the identical hardened
 * decoder, so what the fixture proves about the decode path is real. */
static bool dispatch_fixture(const struct engine_vendor *v, const char *path,
                             struct dispatch_result *dr)
{
    if (!path || !path[0]) {
        dr->err = ENGINE_ERR_REFUSED;
        LOG_FAIL("engine_unit", "--engine fixture needs --fixture-reply FILE");
    }
    size_t len = 0;
    char *body = read_file(path, ENGINE_MAX_RESPONSE_BYTES, &len);
    if (!body) {
        dr->err = ENGINE_ERR_REFUSED;
        return false;
    }
    dr->http_status = 200;
    const bool ok = engine_response_parse(v, body, len, &dr->reply);
    free(body);
    dr->err = ok ? ENGINE_OK : ENGINE_ERR_PARSE;
    return ok;
}

/* Where a report CLI is told to leave its final message. Any stale file from
 * an earlier round is removed first, so a CLI that writes nothing can never
 * be read as having said the previous round's words; a stale file that
 * cannot be removed means no path at all. */
static const char *unit_last_message_path(const struct unit_opts *o,
                                          char *buf, size_t cap)
{
    if (!o->state_dir || !o->state_dir[0] ||
        (size_t)snprintf(buf, cap, "%s/last-message.txt", o->state_dir) >= cap)
        return NULL;
    if (unlink(buf) != 0 && errno != ENOENT)
        return NULL;
    return buf;
}

/* The report is exactly the last-message file. A missing file is NULL, which
 * the decoder refuses; stdout is never a stand-in for it. */
static char *unit_last_message_body(const char *path, size_t *len)
{
    return path ? read_file(path, ENGINE_MAX_TEXT_BYTES, len) : NULL;
}

static enum engine_err unit_cli_reply_error(const struct engine_vendor *vendor,
                                            enum engine_prompt_effect effect,
                                            const char *body, size_t len, int rc,
                                            struct engine_reply *reply)
{
    if (effect != ENGINE_PROMPT_EFFECT_REPORT)
        return ENGINE_OK;
    const bool decoded = engine_cli_reply_text(vendor, body, len, reply);
    if (rc != 0)
        return ENGINE_ERR_REFUSED;
    return decoded ? ENGINE_OK : ENGINE_ERR_PARSE;
}

/* Decode the reply once the child has exited. A codex row's report is its
 * last-message file; every other row decodes the captured stdout. */
static enum engine_err unit_cli_finish_reply(const struct engine_vendor *v,
                                             const struct unit_opts *o,
                                             const char *last_message,
                                             const char *log, int rc,
                                             struct engine_reply *reply)
{
    const enum engine_prompt_effect effect = engine_prompt_kind_effect(o->kind);
    if (v->report_format != ENGINE_CLI_OUTPUT_CODEX_LAST_MESSAGE)
        return unit_cli_reply_error(v, effect, log, strlen(log), rc, reply);
    size_t len = 0;
    char *body = effect == ENGINE_PROMPT_EFFECT_REPORT
                     ? unit_last_message_body(last_message, &len) : NULL;
    const enum engine_err err =
        unit_cli_reply_error(v, effect, body, len, rc, reply);
    free(body);
    return err;
}

/* A subscription-backed agent CLI. It edits the worktree itself, so there is
 * no reply text to decode — its "answer" is the diff, which is measured the
 * same way every other engine's is.
 *
 * The predecessor Grok lane's three measured lessons are preserved here:
 * the output contract is stated IN BAND in the prompt file and never as a
 * forced response schema; the permission mode is the one that actually acts
 * headlessly rather than the one that narrates a plan; and a timeout is
 * reported as a timeout. No shell is invoked — zcl_spawn_capture execs argv
 * directly, so the prompt path never passes through metacharacter expansion. */
/* The turn cap a CLI row is given: its own cap when one was set, else the
 * unit's, and never below one. */
static void unit_cli_turn_cap(const struct unit_opts *o, char *buf, size_t cap)
{
    const int turns = (o->cli_turns_set && o->cli_turns > 0)
                          ? o->cli_turns : o->turns;
    (void)snprintf(buf, cap, "%d", turns > 0 ? turns : 1);
}

/* The raw CLI transcript, kept under --state-dir for a later reader. */
static void dispatch_preserve_capture(const struct unit_opts *o,
                                      const char *log, int capture_ordinal)
{
    if (o->state_dir && o->state_dir[0]) {
        char path[1024], capture_hex[65];
        uint8_t capture_root[32];
        zcl_sha3_256((const unsigned char *)log, strlen(log), capture_root);
        zcl_hex_encode(capture_root, sizeof(capture_root), capture_hex);
        if ((size_t)snprintf(path, sizeof(path), "%s/cli-capture-%d-%s.txt",
                             o->state_dir, capture_ordinal, capture_hex) >= sizeof(path) ||
            !engine_emit_file(path, log, strlen(log)))
            engine_emit(stderr, "engine_unit: could not preserve CLI capture\n");
    }
}

/* The model a CLI run is asked for: the caller's, else the vendor default. */
static const char *dispatch_cli_model(const struct engine_vendor *v,
                                      const char *model)
{
    return model && model[0] ? model : v->default_model;
}

/* A CLI run's parsed observation becomes the reply's usage and model. */
static void dispatch_cli_adopt_usage(struct dispatch_result *dr)
{
    if (dr->cli_observation.known) {
        /* The parser validated nonnegative, consistent totals for either
         * cache accounting shape. Normalize the projected input count while
         * retaining the exact raw observation in the receipt. */
        dr->reply.usage.prompt_tokens =
            dr->cli_observation.total_tokens -
            dr->cli_observation.output_tokens;
        dr->reply.usage.completion_tokens =
            dr->cli_observation.output_tokens;
        dr->reply.usage.total_tokens =
            dr->cli_observation.total_tokens;
        dr->reply.usage.cache_read_input_tokens =
            dr->cli_observation.cache_read_input_tokens;
        dr->reply.usage.cache_creation_input_tokens =
            dr->cli_observation.cache_creation_input_tokens;
        dr->reply.usage.reasoning_tokens =
            dr->cli_observation.reasoning_tokens;
        dr->reply.usage.prompt_tokens_known = true;
        dr->reply.usage.completion_tokens_known = true;
        dr->reply.usage.total_tokens_known = true;
        dr->reply.usage.cache_read_input_tokens_known = true;
        dr->reply.usage.cache_creation_input_tokens_known = true;
        dr->reply.usage.reasoning_tokens_known =
            dr->cli_observation.reasoning_tokens >= 0;
        dr->reply.usage.tokens_known = true;
        (void)snprintf(dr->reply.model, sizeof(dr->reply.model), "%s",
                       dr->cli_observation.resolved_model);
    }
}

static bool dispatch_cli(const struct engine_vendor *v, const char *prompt_path,
                         const char *prompt_text, const char *model,
                         const char *workdir, int timeout_ms,
                         const struct unit_opts *o, int capture_ordinal,
                         struct dispatch_result *dr)
{
    /* Which of the two the vendor wants is a row, not a branch here. */
    const char *prompt = (v->cli_prompt == ENGINE_CLI_PROMPT_ARG)
                             ? prompt_text : prompt_path;
    if (!prompt || !prompt[0]) {
        dr->err = ENGINE_ERR_REFUSED;
        if (v->cli_prompt == ENGINE_CLI_PROMPT_ARG)
            LOG_FAIL("engine_unit",
                     "%s takes its prompt as an argument and none was composed",
                     v->id);
        LOG_FAIL("engine_unit",
                 "a CLI engine reads its prompt from a file: pass --state-dir "
                 "so one can be written");
    }
    char turn_cap[32];
    unit_cli_turn_cap(o, turn_cap, sizeof(turn_cap));
    char last_message_buf[1024];
    const char *last_message = unit_last_message_path(
        o, last_message_buf, sizeof(last_message_buf));
    if (!last_message && engine_prompt_kind_effect(o->kind) ==
                             ENGINE_PROMPT_EFFECT_REPORT) {
        dr->err = ENGINE_ERR_REFUSED;
        LOG_FAIL("engine_unit",
                 "a report unit needs a fresh last-message file under "
                 "--state-dir; it could not be named or cleared");
    }
    const struct engine_cli_inputs in = {
        .prompt  = prompt,
        .workdir = workdir,
        .turns   = turn_cap,
        .model   = dispatch_cli_model(v, model),
        .reasoning_effort = o->reasoning_effort,
        .resume_session_id = o->resume_session_id,
        .read_only = engine_prompt_kind_effect(o->kind) ==
                     ENGINE_PROMPT_EFFECT_REPORT,
        .last_message_path = last_message,
    };
    const char *argv[ENGINE_CLI_ARGV_MAX];
    if (engine_cli_argv_build(v, &in, argv, ENGINE_CLI_ARGV_MAX) == 0) {
        dr->err = ENGINE_ERR_REFUSED;
        LOG_FAIL("engine_unit", "could not build an argument vector for %s",
                 v->id);
    }
    char *log = zcl_malloc(UNIT_GATE_LOG_BYTES, "engine_unit_cli_log");
    if (!log) {
        dr->err = ENGINE_ERR_REFUSED;
        LOG_FAIL("engine_unit", "cannot allocate the CLI transcript buffer");
    }
    log[0] = '\0';
    bool timed_out = false;
    const int rc = run_cli(
        v, argv, engine_cli_launch_cwd(v, &in), log, UNIT_GATE_LOG_BYTES,
        timeout_ms, &timed_out);
    dispatch_preserve_capture(o, log, capture_ordinal);
    engine_emit(stderr, "engine_unit: %s child_exit=%d timeout=%s\n",
                v->id, rc, timed_out ? "yes" : "no");
    if (rc < 0) {
        free(log);
        dr->err = ENGINE_ERR_NETWORK;
        LOG_FAIL("engine_unit", "could not launch %s", v->program);
    }
    if (timed_out) {
        free(log);
        dr->err = ENGINE_ERR_TIMEOUT;
        return false;
    }
    if (!engine_cli_observation_parse(v, log, strlen(log),
                                      &dr->cli_observation)) {
        free(log);
        dr->err = ENGINE_ERR_PARSE;
        return false;
    }
    dispatch_cli_adopt_usage(dr);
    /* Edit delivery retains its diff-and-gate exit policy. A report needs
     * a successful child exit; parsed usage remains available on failure. */
    dr->http_status = 0;
    dr->err = unit_cli_finish_reply(v, o, last_message, log, rc, &dr->reply);
    free(log);
    return dr->err == ENGINE_OK;
}

/* ── applying a reply ────────────────────────────────────────────────── */

static bool ensure_parent_dirs(const char *root, const char *rel)
{
    char path[1024];
    if ((size_t)snprintf(path, sizeof(path), "%s/%s", root, rel) >= sizeof(path))
        LOG_FAIL("engine_unit", "path too long to create: %s", rel);
    for (char *p = path + strlen(root) + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (unit_mkdir(path, 0755) != 0 && errno != EEXIST) {
            *p = '/';
            LOG_FAIL("engine_unit", "cannot create a directory under the worktree");
        }
        *p = '/';
    }
    return true;
}

/* Read a whole file into a heap buffer, or return NULL (including "does not
 * exist" — a new file has nothing to shrink from, see
 * engine_patch_is_drastic_shrink()). The caller frees. */
static char *read_whole_file_alloc(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    const long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) {
        fclose(f);
        return NULL;
    }
    char *buf = zcl_malloc((size_t)sz + 1, "engine_unit_shrink_check");
    if (!buf) {
        fclose(f);
        return NULL;
    }
    const size_t got = sz > 0 ? fread(buf, 1, (size_t)sz, f) : 0;
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        return NULL;
    }
    buf[sz] = '\0';
    if (out_len)
        *out_len = (size_t)sz;
    return buf;
}

/* Refuses a whole-file reply that overwrote an existing file with under half
 * its own line count — the shape of a model that meant to change a few
 * lines and instead sent a truncated or reconstructed-from-memory body. A
 * unit's next turn cannot read the tree back to notice this on its own (see
 * engine/engine_state.h), so the harness catches it before the damage lands
 * on disk. Returns NULL when every entry is fine, else a message naming the
 * first offending path and its old/new line counts (a pointer into a static
 * buffer, valid until the next call). */
static const char *patch_shrink_reason(const char *root,
                                       const struct engine_patch *p)
{
    static char why[512];
    for (size_t i = 0; i < p->count; i++) {
        const struct engine_patch_entry *e = &p->entries[i];
        if (e->remove)
            continue;
        char path[1024];
        if ((size_t)snprintf(path, sizeof(path), "%s/%s", root, e->path)
            >= sizeof(path))
            continue;
        size_t old_len = 0;
        char *old = read_whole_file_alloc(path, &old_len);
        if (!old)
            continue;                       /* a new file: nothing to shrink from */
        const size_t old_lines = engine_patch_count_lines(old, old_len);
        free(old);
        const size_t new_lines =
            engine_patch_count_lines(e->content, e->content_len);
        if (engine_patch_is_drastic_shrink(old_lines, new_lines)) {
            (void)snprintf(why, sizeof(why),
                          "%s: the reply's whole-file body has %zu line(s), "
                          "under half of the %zu line(s) the file has now. "
                          "Send a unified-diff hunk for the part you meant "
                          "to change instead of reconstructing the whole "
                          "file from memory.",
                          e->path, new_lines, old_lines);
            return why;
        }
    }
    return NULL;
}

static bool apply_patch(const char *root, const struct engine_patch *p)
{
    for (size_t i = 0; i < p->count; i++) {
        const struct engine_patch_entry *e = &p->entries[i];
        char path[1024];
        if ((size_t)snprintf(path, sizeof(path), "%s/%s", root, e->path)
            >= sizeof(path))
            LOG_FAIL("engine_unit", "refusing an over-long target path");
        if (e->remove) {
            if (unlink(path) != 0 && errno != ENOENT)
                LOG_FAIL("engine_unit", "cannot remove a file the unit deleted");
            engine_emit(stdout, "    delete %s\n", e->path);
            continue;
        }
        if (!ensure_parent_dirs(root, e->path))
            return false;
        FILE *f = fopen(path, "wb");
        if (!f)
            LOG_FAIL("engine_unit", "cannot write a file the unit produced");
        const size_t wrote = e->content_len
                                 ? fwrite(e->content, 1, e->content_len, f)
                                 : 0;
        const bool ok = (wrote == e->content_len) && (fclose(f) == 0);
        if (!ok)
            LOG_FAIL("engine_unit", "short write applying %s", e->path);
        engine_emit(stdout, "    write  %s (%zu bytes)\n", e->path,
                    e->content_len);
    }
    return true;
}

/* ── giving the model what it needs to see ──────────────────────────────
 *
 * A brief that names a file by path and quotes a few lines of it is not the
 * same as giving the model the file: the confirmed cmp-capability_closure-
 * glm53/a1 unit was asked to edit two ~1,090-line registries, was shown five
 * quoted lines total, had no shell of its own, and correctly refused to
 * fabricate a ~1,090-line whole-file envelope from memory rather than
 * destroy ~1,090 hand-maintained rows. The task text is opaque to
 * engine_unit — it does not know which of the words in it are meant as file
 * paths — so this scans for tokens that already exist as real files in the
 * worktree and hands their current content back, unasked. */
#define TASK_FILE_CONTEXT_MAX_FILES        6u
#define TASK_FILE_CONTEXT_MAX_TOTAL_BYTES  (32u * 1024u)
#define TASK_FILE_CONTEXT_PER_FILE_BYTES   (12u * 1024u)

static bool byte_is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* Appends, after `text`, a "current contents" section for every distinct
 * path-shaped token in `text` that both looks like a real path
 * (engine_patch_looks_like_a_path()) and exists under `workdir` — up to
 * TASK_FILE_CONTEXT_MAX_FILES files and TASK_FILE_CONTEXT_MAX_TOTAL_BYTES
 * total. Returns a new heap buffer (the caller frees); returns a copy of
 * `text` unchanged (still heap-owned) if nothing matched or allocation
 * failed partway, so a scan that finds nothing never costs the caller its
 * task text. */
/* Pull the next whitespace-delimited token from [*pp, end), strip trailing
 * prose punctuation a real path never ends in, and leave tok empty if what
 * remains is too long or does not look like a path. Always advances *pp
 * past the token (or to end), so the caller's loop makes progress whether
 * or not the token turns out usable. */
static void build_task_next_token(const char **pp, const char *end,
                                  char tok[ENGINE_PATCH_MAX_PATH])
{
    const char *p = *pp;
    while (p < end && byte_is_space(*p)) p++;
    const char *tok_start = p;
    while (p < end && !byte_is_space(*p)) p++;
    size_t tok_len = (size_t)(p - tok_start);
    *pp = p;
    tok[0] = '\0';
    if (tok_len == 0 || tok_len >= ENGINE_PATCH_MAX_PATH)
        return;
    memcpy(tok, tok_start, tok_len);
    tok[tok_len] = '\0';
    while (tok_len > 0 && strchr(",.;:)]\"'!?", tok[tok_len - 1])) {
        tok_len--;
        tok[tok_len] = '\0';
    }
    if (tok_len == 0 || !engine_patch_looks_like_a_path(tok))
        tok[0] = '\0';
}

static bool build_task_seen_contains(
    char seen[][ENGINE_PATCH_MAX_PATH], size_t seen_n, const char *tok)
{
    for (size_t i = 0; i < seen_n; i++)
        if (strcmp(seen[i], tok) == 0) return true;
    return false;
}

/* Append one file's section header and (possibly truncated) content to
 * out[*used..], writing the shared section header first if this is the
 * first file. Returns the byte count actually taken from content, for the
 * caller's running total-bytes budget. */
static size_t build_task_append_file(char *out, size_t cap, size_t *used,
                                     bool *header_written, const char *tok,
                                     const char *content, size_t clen,
                                     size_t bytes_included)
{
    const size_t remaining = TASK_FILE_CONTEXT_MAX_TOTAL_BYTES - bytes_included;
    const size_t limit = remaining < TASK_FILE_CONTEXT_PER_FILE_BYTES
                             ? remaining : TASK_FILE_CONTEXT_PER_FILE_BYTES;
    const size_t take = engine_utf8_head(content, clen, limit);
    if (!*header_written) {
        const int hn = snprintf(out + *used, cap - *used,
            "\n\n# Current contents of files this task names\n\n"
            "Every file below exists in your worktree right now, "
            "exactly as shown. Do not guess, reconstruct from memory, "
            "or ask for it again.\n");
        if (hn > 0)
            *used += (size_t)hn < cap - *used ? (size_t)hn : cap - *used;
        *header_written = true;
    }
    const int hn = snprintf(out + *used, cap - *used,
                            "\n## %s (%zu byte(s)%s)\n", tok, clen,
                            take < clen ? "; truncated below" : "");
    if (hn > 0)
        *used += (size_t)hn < cap - *used ? (size_t)hn : cap - *used;
    if (take > 0 && *used < cap) {
        const size_t room = cap - *used;
        const size_t copy_n = engine_utf8_head(content, take, room);
        memcpy(out + *used, content, copy_n);
        *used += copy_n;
        return copy_n;
    }
    return 0;
}

static char *build_task_with_file_contents(const char *text, size_t text_len,
                                           const char *workdir)
{
    if (!text || text_len > SIZE_MAX - TASK_FILE_CONTEXT_MAX_TOTAL_BYTES - 4096u)
        LOG_NULL("engine_unit", "task is too large for bounded file context");
    const size_t cap = text_len + TASK_FILE_CONTEXT_MAX_TOTAL_BYTES + 4096u;
    char *out = zcl_malloc(cap, "engine_unit_task_context");
    if (!out)
        return NULL;
    memcpy(out, text, text_len);
    size_t used = text_len;

    char seen[TASK_FILE_CONTEXT_MAX_FILES][ENGINE_PATCH_MAX_PATH];
    size_t seen_n = 0;
    size_t files_included = 0;
    size_t bytes_included = 0;
    bool header_written = false;

    const char *p = text;
    const char *end = text + text_len;
    while (p < end && files_included < TASK_FILE_CONTEXT_MAX_FILES
          && bytes_included < TASK_FILE_CONTEXT_MAX_TOTAL_BYTES) {
        char tok[ENGINE_PATCH_MAX_PATH];
        build_task_next_token(&p, end, tok);
        if (!tok[0])
            continue;
        if (build_task_seen_contains(seen, seen_n, tok))
            continue;
        char path[1024];
        if ((size_t)snprintf(path, sizeof(path), "%s/%s", workdir, tok)
            >= sizeof(path))
            continue;
        size_t clen = 0;
        char *content = read_whole_file_alloc(path, &clen);
        if (!content)
            continue;                      /* not a file that exists here */
        if (seen_n < TASK_FILE_CONTEXT_MAX_FILES) {
            memcpy(seen[seen_n], tok, strlen(tok) + 1);
            seen_n++;
        }
        size_t take = build_task_append_file(out, cap - 1, &used,
                                             &header_written, tok, content,
                                             clen, bytes_included);
        free(content);
        files_included++;
        bytes_included += take;
    }
    out[used] = '\0';
    return out;
}

/* ── the gate ────────────────────────────────────────────────────────── */

/* Run the unit's group and READ THE NUMBERS. `t-fast` takes the checkout lock
 * itself, so this must not be wrapped in another one. The cache is disabled
 * for the child: a group served from cache did not execute the new code, and
 * a run that proves nothing must not be given the chance to look green. */
/* The gate log's first actionable line, and its last 40 lines, formatted for
 * the next turn's prompt. "Actionable" matches the convention
 * zcl_devloop_distill_first_error() (tools/dev/devloop.h) already uses for a
 * dev-loop capsule: a compiler diagnostic (`: error:`) or a test failure
 * (`FAIL`, `Assertion`, `EXPECT`) — reimplemented here rather than linked,
 * because engine_unit is compiled straight from source with a small, fixed
 * source list (see ENGINE_UNIT_SRCS) for the TLS-client isolation reason
 * explained at the top of this file, and devloop.c is not on it. */
/* The first line of the log naming a failure: the needles are tried in order
 * on each line and the first line that matches any of them is copied. */
static void gate_first_actionable(const char *log, size_t log_len, char *first,
                                  size_t first_cap)
{
    static const char *const needles[] = { ": error:", "FAIL", "Assertion",
                                           "EXPECT" };
    size_t i = 0;
    while (i < log_len && !first[0]) {
        size_t line_start = i;
        while (i < log_len && log[i] != '\n')
            i++;
        const size_t line_len = i - line_start;
        for (size_t k = 0; k < sizeof(needles) / sizeof(needles[0]); k++) {
            const size_t nl = strlen(needles[k]);
            if (line_len < nl)
                continue;
            for (size_t s = 0; s + nl <= line_len; s++) {
                if (memcmp(log + line_start + s, needles[k], nl) == 0) {
                    const size_t n = engine_utf8_head(log + line_start,
                                                      line_len, first_cap - 1);
                    memcpy(first, log + line_start, n);
                    first[n] = '\0';
                    break;
                }
            }
            if (first[0])
                break;
        }
        if (i < log_len)
            i++;
    }
}

/* The last 40 lines, trailing newline(s) stripped first so an empty
 * final line does not count as one of the 40. */
static void gate_log_tail_bounds(const char *log, size_t log_len,
                                 size_t *start_out, size_t *end_out)
{
    size_t end = log_len;
    while (end > 0 && (log[end - 1] == '\n' || log[end - 1] == '\r'))
        end--;
    size_t start = end;
    int lines_seen = 0;
    while (start > 0 && lines_seen < 40) {
        start--;
        if (log[start] == '\n')
            lines_seen++;
    }
    if (start > 0 && log[start] == '\n')
        start++;
    *start_out = start;
    *end_out = end;
}

static void gate_feedback_from_log(const char *log, size_t log_len, char *out,
                                   size_t out_cap)
{
    if (!out || out_cap == 0)
        return;
    out[0] = '\0';
    if (!log || log_len == 0)
        return;

    char first[240] = {0};
    gate_first_actionable(log, log_len, first, sizeof(first));
    size_t start = 0;
    size_t end = 0;
    gate_log_tail_bounds(log, log_len, &start, &end);

    const int hn = snprintf(out, out_cap,
        "First actionable line: %s\n\nLast lines of the gate log:\n",
        first[0] ? first : "(none found)");
    size_t used = (hn > 0 && (size_t)hn < out_cap) ? (size_t)hn : out_cap - 1;
    if (hn > 0 && (size_t)hn < out_cap && end > start) {
        start += engine_utf8_tail_start(log + start, end - start,
                                        out_cap - 1 - used);
        memcpy(out + used, log + start, end - start);
        used += end - start;
    }
    engine_utf8_sanitize(out, used);
    out[used] = '\0';
}

static size_t gate_capture_text(char *log, size_t length)
{
    for (size_t i = 0; i < length; i++)
        if (log[i] == '\0')
            log[i] = '?';
    log[length] = '\0';
    engine_redact_inplace(log);
    return strlen(log);
}

static const char *gate_capture_incomplete(
    const struct zcl_spawn_binary_observation *observation)
{
    if (observation->overflow)
        return "engine_unit: INCOMPLETE gate capture: output exceeds the bounded log buffer.\n";
    if (observation->timed_out)
        return "engine_unit: INCOMPLETE gate capture: deadline expired.\n";
    if (!observation->exit_observed)
        return "engine_unit: INCOMPLETE gate capture: child exit status unavailable.\n";
    return "engine_unit: INCOMPLETE gate capture: stream EOF unavailable.\n";
}

static bool gate_capture_retire(const char *path)
{
    if (!path || unlink(path) == 0 || errno == ENOENT)
        return true;
    LOG_FAIL("engine_unit", "cannot retire the previous gate artifact");
}

static bool gate_capture_save(const char *path, const char *text, size_t length,
                               struct engine_gate_reading *reading)
{
    if (!path || engine_emit_file(path, text, length))
        return true;
    memset(reading, 0, sizeof(*reading));
    if (unlink(path) != 0 && errno != ENOENT)
        LOG_WARN("engine_unit", "cannot remove an incomplete gate artifact");
    LOG_FAIL("engine_unit", "cannot persist the gate evidence");
}

static bool run_gate(const struct unit_opts *o, const char *workdir,
                     struct engine_gate_reading *reading, bool *timed_out,
                     const char *log_path, char *feedback_out,
                     size_t feedback_cap)
{
    memset(reading, 0, sizeof(*reading));
    *timed_out = false;
    if (!gate_capture_retire(log_path))
        return false;
    /* `t-fast-exact`, not `t-fast`. The convenience target's ONLY= is a
     * SUBSTRING selector, and a substring quietly widens the gate: the first
     * live run of this harness asked for `engine` and ran two groups, because
     * `condition_engine` contains it. Widening is the harmless direction here,
     * but the reverse — a name that matches a sibling and never the group the
     * unit was judged on — is the hollow green this whole module exists to
     * catch. The exact selector cannot do either. */
    char only[256];
    (void)snprintf(only, sizeof(only), "ONLY=%s", o->group);
    const char *const argv[] = { "make", "-C", workdir, "t-fast-exact", only,
                                 NULL };

    char *log = zcl_malloc(UNIT_GATE_LOG_BYTES + 1u, "engine_unit_gate_log");
    if (!log)
        LOG_FAIL("engine_unit", "cannot allocate the gate log buffer");
    if (unit_environment_set("ZCL_TEST_CACHE", "0") != 0) {
        free(log);
        LOG_FAIL("engine_unit", "cannot disable the test cache for the gate");
    }
    const int gate_s = o->gate_timeout_s > 0 ? o->gate_timeout_s : o->timeout_s;
    const int64_t started = clock_now_monotonic_ns();
    /* Merged stderr, not zcl_spawn_capture()/run(): the gate's SUITE VERDICT
     * line is on stdout, but a build that never reaches test_parallel writes
     * its only diagnostics — the compiler's errors and make's own
     * "*** [target] Error N" — to stderr. A stdout-only capture of a failing
     * build silently returns a log that stops at the last successful line
     * (typically "build-epoch-session: acquired ..."), with no error text
     * and no verdict, so a compile failure looked identical to an unlaunched
     * child. Merging stderr into the same log is what lets a model's next
     * repair turn see what actually broke. */
    struct zcl_spawn_binary_observation observation = {0};
    (void)zcl_spawn_capture_binary_merged(
        argv, log, UNIT_GATE_LOG_BYTES, gate_s * 1000, &observation);
    *timed_out = observation.timed_out;
    const int64_t elapsed_ms = (clock_now_monotonic_ns() - started) / 1000000;

    /* Nonzero child exits can carry genuine failed-suite evidence. Only a
     * complete byte span can attest a result; its exit code is not a grade. */
    const bool complete = observation.eof && observation.exit_observed &&
                          !observation.overflow && !observation.timed_out;
    const bool read_ok = complete &&
        engine_gate_read(log, observation.output_len, reading);
    size_t text_length = observation.output_len;
    if (!complete) {
        const char *refusal = gate_capture_incomplete(&observation);
        text_length = strlen(refusal);
        memcpy(log, refusal, text_length);
    }
    /* Grade original bytes first. Text artifacts and repair feedback need
     * visible NULs and redaction over the entire captured span. An incomplete
     * capture stores a refusal, never a prefix that could replay as PASS. */
    text_length = gate_capture_text(log, text_length);
    const bool saved = gate_capture_save(log_path, log, text_length, reading);
    if (feedback_out)
        gate_feedback_from_log(log, text_length, feedback_out, feedback_cap);
    free(log);

    /* A child killed by the deadline is a TIMEOUT, and saying so is the whole
     * point: an operator who sees FAIL raises nothing, and an operator who
     * sees TIMEOUT raises the clock. The binary capture
     * reports that directly via *timed_out; the elapsed-time fallback stays
     * as a second signal for a child that exited exactly at the deadline
     * without a verdict. */
    if (!*timed_out && elapsed_ms >= (int64_t)gate_s * 1000
        && !reading->saw_verdict_line)
        *timed_out = true;
    return read_ok && saved;
}

/* ── receipt ─────────────────────────────────────────────────────────── */

static bool receipt_push_null(struct json_value *doc, const char *key)
{
    struct json_value value;
    json_init(&value);
    json_set_null(&value);
    const bool ok = json_push_kv(doc, key, &value);
    json_free(&value);
    return ok;
}

static bool receipt_push_counter(struct json_value *doc, const char *key,
                                 bool known, int64_t value)
{
    return known ? json_push_kv_int(doc, key, value)
                 : receipt_push_null(doc, key);
}

static bool receipt_push_changed(struct json_value *doc, size_t changed,
                                  bool known)
{
    if (!known)
        return receipt_push_null(doc, "files_changed");
    return json_push_kv_int(doc, "files_changed", (int64_t)changed);
}

/* Template digest and the three build stamps of this binary. A missing
 * template is null. The stamps are whatever this binary was built with,
 * including the literal "unknown" when a stamp was not baked in. */
static void unit_template_hex(const char *kind, char hex[65])
{
    hex[0] = '\0';
    if (!kind || !kind[0])
        return;
    uint8_t digest[32];
    engine_prompt_template_sha3(kind, digest);
    zcl_hex_encode(digest, 32, hex);
}

static bool receipt_push_run_identity(struct json_value *doc,
                                      const char *template_hex,
                                      int provider_requests)
{
    bool ok = template_hex && template_hex[0]
                  ? json_push_kv_str(doc, "template_sha3", template_hex)
                  : receipt_push_null(doc, "template_sha3");
    ok = ok && json_push_kv_str(doc, "tool_source_id",
                                zcl_build_source_id_sha256());
    ok = ok && json_push_kv_str(doc, "tool_mutation",
                                zcl_build_source_mutation_sha256());
    ok = ok && json_push_kv_str(doc, "tool_cas", zcl_build_source_cas_sha3());
    return ok && json_push_kv_int(doc, "provider_requests", provider_requests);
}

/* Compactions and the run identity share one operand so write_receipt keeps
 * its exact decision count. */
static bool receipt_push_compactions(struct json_value *doc, int compactions,
                                     const char *template_hex,
                                     int provider_requests)
{
    return json_push_kv_int(doc, "compactions", (int64_t)compactions) &&
           receipt_push_run_identity(doc, template_hex, provider_requests);
}

static const char *receipt_resolved_model(
    const struct engine_cli_observation *observation, const char *model)
{
    if (observation && observation->known)
        return observation->resolved_model;
    if (model && model[0])
        return model;
    return NULL;
}

static bool unit_report_has_text(const struct engine_reply *reply)
{
    if (!reply->text)
        return false;
    for (size_t i = 0; i < reply->text_len; i++) {
        if (!strchr(" \t\r\n\v\f", reply->text[i]))
            return true;
    }
    return false;
}

static bool unit_should_gate(enum engine_prompt_effect effect, bool refused,
                             bool no_group, size_t changed)
{
    return !refused && effect != ENGINE_PROMPT_EFFECT_REPORT &&
           !no_group && changed > 0;
}

static bool unit_no_edit_feedback(enum engine_prompt_effect effect,
                                  bool refused, size_t changed)
{
    return !refused && effect != ENGINE_PROMPT_EFFECT_REPORT && changed == 0;
}

static const char *unit_kind_failure(const struct engine_vendor *vendor,
                                     const char *kind)
{
    if (!engine_prompt_kind_is_complete(kind))
        return "that --kind has no usable prompt template; "
               "run --list for the kinds this build declares";
    if (engine_prompt_kind_effect(kind) == ENGINE_PROMPT_EFFECT_REPORT &&
        vendor->wire == ENGINE_WIRE_LOCAL_CLI &&
        vendor->report_format != ENGINE_CLI_OUTPUT_GROK_JSON &&
        vendor->report_format != ENGINE_CLI_OUTPUT_CLAUDE_JSON &&
        vendor->report_format != ENGINE_CLI_OUTPUT_CODEX_LAST_MESSAGE)
        return "selected CLI engine has no supported report decoder";
    return NULL;
}

static bool unit_turn_finished(enum engine_verdict verdict, int turn, int limit)
{
    return engine_verdict_is_terminal(verdict) ||
           verdict == ENGINE_VERDICT_REPORT_EDITED || turn == limit;
}

static enum engine_verdict unit_turn_verdict(
    enum engine_prompt_effect effect, bool refused, const struct engine_reply *reply,
    const struct engine_gate_reading *gate, size_t changed, bool timed_out,
    bool group_required, char *feedback, size_t cap, bool *have_feedback)
{
    if (refused)
        return ENGINE_VERDICT_REFUSED;
    if (effect == ENGINE_PROMPT_EFFECT_REPORT && changed == 0 &&
        !unit_report_has_text(reply)) {
        (void)snprintf(feedback, cap,
                      "Your last report was empty. Return a nonblank actual "
                      "report without editing the worktree; an empty reply "
                      "cannot be recorded as REPORTED.");
        *have_feedback = true;
        return ENGINE_VERDICT_NO_CHANGE;
    }
    if (unit_no_edit_feedback(effect, refused, changed)) {
        (void)snprintf(feedback, cap,
                      "Your last reply reported success but the diff was "
                      "empty: nothing changed in the worktree, so the "
                      "gate was not run. That is recorded as a FAILURE "
                      "regardless of what the gate would have said.");
        *have_feedback = true;
    }
    return engine_verdict_of_effect(effect, gate, changed, timed_out,
                                    group_required);
}

/* tokens_used is input + output for this dispatch, pushed only when both are
 * known. Non-additive totals stay unstated rather than summed. */
static bool receipt_push_tokens_used(struct json_value *doc,
                                     const struct engine_usage *usage,
                                     const struct engine_cli_observation *observation,
                                     bool totals_ambiguous)
{
    int64_t input = 0;
    int64_t output = 0;
    if (observation && observation->known) {
        if (totals_ambiguous)
            return true;
        input = observation->input_tokens;
        output = observation->output_tokens;
    } else {
        if (!usage->prompt_tokens_known || !usage->completion_tokens_known)
            return true;
        input = usage->prompt_tokens;
        output = usage->completion_tokens;
    }
    if (input < 0 || output < 0 || input > INT64_MAX - output)
        return true;
    return json_push_kv_int(doc, "tokens_used", input + output);
}

/* Compactions, wall time and tokens_used share one operand so write_receipt
 * keeps its decision count (its complexity pin may not rise). */
static bool receipt_push_run_totals(struct json_value *doc, int compactions,
                                    const char *template_hex, int attempts,
                                    int64_t wall_ms,
                                    const struct engine_usage *usage,
                                    const struct engine_cli_observation *observation,
                                    bool totals_ambiguous)
{
    return receipt_push_compactions(doc, compactions, template_hex, attempts) &&
           json_push_kv_int(doc, "wall_ms", wall_ms) &&
           receipt_push_tokens_used(doc, usage, observation, totals_ambiguous);
}

/* The fields a parsed CLI observation supplies. Its counters are reported
 * only when the run's totals are not ambiguous. */
static bool receipt_push_observed(struct json_value *doc,
                                  const struct engine_cli_observation *observation,
                                  bool totals_ambiguous)
{
    return json_push_kv_str(doc, "resolved_model",
                            observation->resolved_model) &&
        json_push_kv_str(doc, "session_id", observation->session_id) &&
        json_push_kv_str(doc, "request_id", observation->request_id) &&
        json_push_kv_str(doc, "stop_reason", observation->stop_reason) &&
        json_push_kv_int(doc, "turns", observation->turns) &&
        receipt_push_counter(doc, "input_tokens", !totals_ambiguous,
                             observation->input_tokens) &&
        receipt_push_counter(doc, "cache_read_input_tokens", !totals_ambiguous,
                         observation->cache_read_input_tokens) &&
        receipt_push_counter(doc, "cache_creation_input_tokens", !totals_ambiguous,
                         observation->cache_creation_input_tokens) &&
        receipt_push_counter(doc, "output_tokens", !totals_ambiguous,
                             observation->output_tokens) &&
        receipt_push_counter(doc, "reasoning_tokens", !totals_ambiguous,
                         observation->reasoning_tokens) &&
        receipt_push_counter(doc, "total_tokens", !totals_ambiguous,
                             observation->total_tokens);
}

/* The fields written when no observation was parsed: the model the reply
 * named, nulls for what only an observation carries, and the usage counters. */
static bool receipt_push_fallback(struct json_value *doc,
                                  const char *reply_resolved_model,
                                  const struct engine_usage *usage)
{
    bool ok = true;
    if (reply_resolved_model && reply_resolved_model[0])
        ok = json_push_kv_str(doc, "resolved_model",
                              reply_resolved_model);
    else
        ok = receipt_push_null(doc, "resolved_model");
    static const char *const unknown_keys[] = {
        "session_id", "request_id", "stop_reason", "turns",
    };
    for (size_t i = 0;
         ok && i < sizeof(unknown_keys) / sizeof(unknown_keys[0]); i++)
        ok = receipt_push_null(doc, unknown_keys[i]);
    if (ok)
        ok = receipt_push_counter(doc,"input_tokens",
                usage->prompt_tokens_known,usage->prompt_tokens) &&
             receipt_push_counter(doc,"cache_read_input_tokens",
                usage->cache_read_input_tokens_known,
                usage->cache_read_input_tokens) &&
             receipt_push_counter(doc,"cache_creation_input_tokens",
                usage->cache_creation_input_tokens_known,
                usage->cache_creation_input_tokens) &&
             receipt_push_counter(doc,"output_tokens",
                usage->completion_tokens_known,usage->completion_tokens) &&
             receipt_push_counter(doc,"reasoning_tokens",
                usage->reasoning_tokens_known,usage->reasoning_tokens) &&
             receipt_push_counter(doc,"total_tokens",
                usage->total_tokens_known,usage->total_tokens);
    return ok;
}

static const char *receipt_requested_model(const struct unit_opts *o,
                                           const struct engine_vendor *v)
{
    return o->model ? o->model : (v->default_model ? v->default_model : "");
}

/* Raw observations remain in the invocation chain and captured provider
 * output. Compatibility fields must not look like per-run deltas. */
static const struct engine_usage *receipt_usage_view(
    const struct engine_usage *usage, bool totals_ambiguous,
    struct engine_usage *additive_usage)
{
    if (!totals_ambiguous)
        return usage;
    *additive_usage = *usage;
    additive_usage->tokens_known = false;
    additive_usage->prompt_tokens_known = false;
    additive_usage->completion_tokens_known = false;
    additive_usage->cache_read_input_tokens_known = false;
    additive_usage->cache_creation_input_tokens_known = false;
    additive_usage->reasoning_tokens_known = false;
    additive_usage->total_tokens_known = false;
    additive_usage->cost_known = false;
    return additive_usage;
}

static bool receipt_push_identity(struct json_value *doc,
                                  const struct unit_opts *o,
                                  const struct engine_vendor *v,
                                  bool needs_operator, bool totals_ambiguous)
{
    return json_push_kv_str(doc, "schema", "zcl.engine_unit.v1") &&
        json_push_kv_str(doc, "accounting_scope", "terminal_dispatch") &&
        json_push_kv_str(doc, "usage_scope", totals_ambiguous
            ? "non_additive_observation" : "terminal_dispatch") &&
        json_push_kv_bool(doc, "resumed_session", o->resume_session_id != NULL) &&
        json_push_kv_bool(doc, "needs_operator", needs_operator) &&
        json_push_kv_str(doc, "engine", v->id) &&
        json_push_kv_str(doc, "model", receipt_requested_model(o, v)) &&
        json_push_kv_str(doc, "requested_model", receipt_requested_model(o, v));
}

static bool receipt_push_labels(struct json_value *doc,
                                const struct unit_opts *o,
                                size_t files_changed,
                                bool files_changed_known)
{
    return json_push_kv_str(doc, "reasoning_effort",
                            o->reasoning_effort ? o->reasoning_effort :
                            ENGINE_REASONING_EFFORT_PROVIDER_DEFAULT) &&
        json_push_kv_str(doc, "territory", o->territory ? o->territory : "") &&
        json_push_kv_str(doc, "group", o->group ? o->group : "") &&
        receipt_push_changed(doc, files_changed, files_changed_known);
}

static bool receipt_push_dispatch(struct json_value *doc,
                                  const struct engine_gate_reading *g,
                                  const struct engine_usage *usage,
                                  int attempts,
                                  int64_t dispatch_latency_ms,
                                  int64_t proof_latency_ms)
{
    return json_push_kv_int(doc, "groups_ran", g->groups_ran) &&
        json_push_kv_int(doc, "groups_failed", g->groups_failed) &&
        json_push_kv_bool(doc, "cached", g->cached_mode) &&
        json_push_kv_bool(doc, "cost_usd_known", usage->cost_known) &&
        json_push_kv_real(doc, "cost_usd", usage->cost_usd) &&
        json_push_kv_int(doc, "attempts", attempts) &&
        json_push_kv_int(doc, "dispatch_failures",
                         attempts > 0 ? attempts - 1 : 0) &&
        json_push_kv_int(doc, "dispatch_latency_ms", dispatch_latency_ms) &&
        json_push_kv_int(doc, "proof_latency_ms", proof_latency_ms);
}

static bool receipt_push_outcome(struct json_value *doc,
                                 enum engine_verdict verdict,
                                 size_t state_bytes, bool state_updated)
{
    return json_push_kv_str(doc, "verdict", engine_verdict_name(verdict)) &&
        json_push_kv_int(doc, "state_bytes", (int64_t)state_bytes) &&
        json_push_kv_bool(doc, "state_updated", state_updated);
}

static bool receipt_push_source(struct json_value *doc,
                                const struct engine_cli_observation *observation,
                                const char *reply_resolved_model,
                                const struct engine_usage *usage,
                                bool totals_ambiguous)
{
    if (observation && observation->known)
        return receipt_push_observed(doc, observation, totals_ambiguous);
    return receipt_push_fallback(doc, reply_resolved_model, usage);
}

static void receipt_emit(const struct unit_opts *o, const char *text)
{
    engine_emit(stdout, "%s", text);
    if (o->state_dir && o->state_dir[0]) {
        char path[1024];
        if ((size_t)snprintf(path, sizeof(path), "%s/receipt.json",
                             o->state_dir) < sizeof(path))
            (void)engine_emit_file(path, text, strlen(text));
    }
}

static void write_receipt(const struct unit_opts *o,
                          const struct engine_vendor *v,
                          const struct engine_usage *usage,
                          const struct engine_cli_observation *observation,
                          const char *reply_resolved_model,
                          const struct engine_gate_reading *g,
                          size_t files_changed, bool files_changed_known,
                          int attempts,
                          int64_t dispatch_latency_ms,
                          int64_t proof_latency_ms,
                          int64_t wall_ms,
                          enum engine_verdict verdict,
                          size_t state_bytes, bool state_updated,
                          int compactions, bool needs_operator,
                          bool totals_ambiguous)
{
    char text[8192];
    char template_hex[65];
    unit_template_hex(o->kind, template_hex);
    struct engine_usage additive_usage;
    usage = receipt_usage_view(usage, totals_ambiguous, &additive_usage);
    struct json_value doc;
    json_init(&doc);
    json_set_object(&doc);
    bool ok = receipt_push_identity(&doc, o, v, needs_operator,
                                    totals_ambiguous) &&
        receipt_push_labels(&doc, o, files_changed, files_changed_known) &&
        receipt_push_dispatch(&doc, g, usage, attempts, dispatch_latency_ms,
                              proof_latency_ms) &&
        receipt_push_outcome(&doc, verdict, state_bytes, state_updated) &&
        receipt_push_run_totals(&doc, compactions, template_hex, attempts,
                                wall_ms, usage, observation, totals_ambiguous) &&
        receipt_push_counter(&doc,"prompt_tokens",
                             usage->prompt_tokens_known,
                             usage->prompt_tokens) &&
        receipt_push_counter(&doc,"completion_tokens",
                             usage->completion_tokens_known,
                             usage->completion_tokens) &&
        receipt_push_source(&doc, observation, reply_resolved_model, usage,
                            totals_ambiguous);
    const size_t n = ok ? json_write(&doc, text, sizeof(text) - 2u) :
                          sizeof(text);
    json_free(&doc);
    if (!ok || n >= sizeof(text) - 2u)
        return;
    text[n] = '\n';
    text[n + 1u] = '\0';
    receipt_emit(o, text);
}

/* The outcome block of one unit's receipt: what the gate ran, its verdict,
 * and the retries it took to get there. */
static struct engine_receipt_outcome
unit_receipt_outcome(const struct engine_gate_reading *g,
                     enum engine_verdict verdict, int attempts,
                     size_t files_changed, bool files_changed_known)
{
    return (struct engine_receipt_outcome) {
        .applied = files_changed_known && files_changed > 0,
        .groups_ran = g->groups_ran,
        .groups_failed = g->groups_failed,
        .gate_pass = engine_verdict_is_pass(verdict),
        .retries = attempts > 0 ? attempts - 1 : 0,
        .lines_changed = files_changed_known
                             ? (int64_t)files_changed
                             : ENGINE_RECEIPT_UNREPORTED,
        .lint_rc = ENGINE_RECEIPT_UNREPORTED,
    };
}

/* Copies the token counts the vendor reported. A count it did not report is
 * recorded as ENGINE_RECEIPT_UNREPORTED, never synthesized. */
static void unit_receipt_fill_tokens(struct engine_receipt *r,
                                     const struct engine_usage *usage)
{
    r->prompt_tokens = usage->prompt_tokens_known ? usage->prompt_tokens
                                                  : ENGINE_RECEIPT_UNREPORTED;
    r->completion_tokens = usage->completion_tokens_known
        ? usage->completion_tokens : ENGINE_RECEIPT_UNREPORTED;
    r->cache_read_input_tokens = usage->cache_read_input_tokens_known
        ? usage->cache_read_input_tokens : ENGINE_RECEIPT_UNREPORTED;
    r->cache_creation_input_tokens = usage->cache_creation_input_tokens_known
        ? usage->cache_creation_input_tokens : ENGINE_RECEIPT_UNREPORTED;
    r->reasoning_tokens = usage->reasoning_tokens_known
        ? usage->reasoning_tokens : ENGINE_RECEIPT_UNREPORTED;
    r->total_tokens = usage->total_tokens_known ? usage->total_tokens
                                                : ENGINE_RECEIPT_UNREPORTED;
}

/* The turn count and the bounded invocation list. A resumed session may
 * report its counters cumulatively, so its totals are marked ambiguous. */
static void unit_receipt_fill_invocations(
    struct engine_receipt *r, const struct unit_opts *o,
    const struct engine_cli_observation *observation,
    const struct invocation_log *invocations)
{
    r->turns = observation && observation->known
        ? observation->turns : ENGINE_RECEIPT_UNREPORTED;
    r->invocations = invocations ? invocations->items : NULL;
    r->invocations_count = invocations ? invocations->count : 0;
    r->invocation_totals_ambiguous =
        o->resume_session_id != NULL ||
        (invocations && invocations->totals_ambiguous);
    if (r->invocations_count && !r->invocation_totals_ambiguous &&
        invocations->cost_micro_usd >= 0) {
        r->cost_known = true;
        r->cost_micro_usd = (uint64_t)invocations->cost_micro_usd;
    }
}

/* The sequence, not the one-run snapshot above. One JSON line appended to
 * <state-dir>/engine_receipts.chainlog; see engine/engine_receipt.h. */
static bool append_unit_receipt(const struct unit_opts *o,
                                const struct engine_vendor *v,
                                const struct engine_usage *usage,
                                const struct engine_cli_observation *observation,
                                const char *resolved_model,
                                const struct engine_gate_reading *g,
                                size_t files_changed, bool files_changed_known,
                                int attempts,
                                int64_t dispatch_latency_ms,
                                int64_t proof_latency_ms,
                                int64_t cumulative_proof_ms,
                                int64_t unit_elapsed_ms,
                                int http_status,
                                enum engine_verdict verdict,
                                const char *task_sha3,
                                const char *start_head,
                                const struct invocation_log *invocations)
{
    if (!o->state_dir || !o->state_dir[0])
        return true;
    char path[1024];
    if ((size_t)snprintf(path, sizeof(path), "%s/%s",
                         o->state_dir, ENGINE_RECEIPT_FILENAME) >= sizeof(path))
        return false;

    char template_hex[65] = {0};
    if (o->kind && o->kind[0]) {
        uint8_t digest[32];
        engine_prompt_template_sha3(o->kind, digest);
        zcl_hex_encode(digest, 32, template_hex);
    }

    struct engine_receipt r = {
        .ts = clock_now_wall_ms() / 1000,
        .engine = v->id,
        .attempt_id = o->attempt_id,
        .requested_model = o->model ? o->model
                                    : (v->default_model ? v->default_model : ""),
        .resolved_model = receipt_resolved_model(observation, resolved_model),
        .reasoning_effort = o->reasoning_effort ? o->reasoning_effort
                              : ENGINE_REASONING_EFFORT_PROVIDER_DEFAULT,
        .kind = o->kind,
        .template_sha3 = template_hex[0] ? template_hex : NULL,
        .rules_shown = NULL,
        .rules_count = 0,
        .task_sha3 = task_sha3,
        .group = o->group,
        .cumulative_proof_ms = cumulative_proof_ms,
        .unit_elapsed_ms = unit_elapsed_ms,
        .dispatch_ms = dispatch_latency_ms,
        .proof_ms = proof_latency_ms,
        .wall_ms = dispatch_latency_ms + proof_latency_ms,
        .http_status = http_status,
        .worktree_head = start_head[0] ? start_head : NULL,
        .outcome = unit_receipt_outcome(g, verdict, attempts, files_changed,
                                        files_changed_known),
    };
    unit_receipt_fill_tokens(&r, usage);
    unit_receipt_fill_invocations(&r, o, observation, invocations);
    return engine_receipt_append(path, &r, NULL);
}

static bool receipt_plan_fits(const struct unit_opts *o,
                              const struct engine_vendor *v,
                              const char *task_sha3, size_t invocation_count)
{
    struct engine_receipt_invocation worst[ENGINE_RECEIPT_INVOCATIONS_MAX];
    char resolved_model[96];
    memset(resolved_model, 'm', sizeof(resolved_model) - 1u);
    resolved_model[sizeof(resolved_model) - 1u] = '\0';
    for (size_t i = 0; i < invocation_count; i++) {
        worst[i] = (struct engine_receipt_invocation) {
            .ordinal = INT64_MAX,
            .phase = "compaction",
            .result = "receipt_capacity_worst_case",
            .elapsed_ms = INT64_MAX,
            .http_status = INT64_MAX,
            .resolved_model = resolved_model,
            .prompt_tokens = INT64_MAX,
            .completion_tokens = INT64_MAX,
            .cache_read_input_tokens = INT64_MAX,
            .cache_creation_input_tokens = INT64_MAX,
            .reasoning_tokens = INT64_MAX,
            .total_tokens = INT64_MAX,
        };
    }
    char template_hex[65] = {0};
    if (o->kind && o->kind[0]) {
        uint8_t digest[32];
        engine_prompt_template_sha3(o->kind, digest);
        zcl_hex_encode(digest, 32, template_hex);
    }
    const struct engine_receipt plan = {
        .ts = INT64_MAX,
        .worktree_head = "ffffffffffffffffffffffffffffffffffffffff",
        .engine = v->id,
        .attempt_id = o->attempt_id,
        .requested_model = o->model ? o->model
                                    : (v->default_model ? v->default_model : ""),
        .resolved_model = resolved_model,
        .reasoning_effort = o->reasoning_effort ? o->reasoning_effort
                              : ENGINE_REASONING_EFFORT_PROVIDER_DEFAULT,
        .kind = o->kind,
        .template_sha3 = template_hex[0] ? template_hex : NULL,
        .task_sha3 = task_sha3,
        .group = o->group,
        .prompt_tokens = INT64_MAX,
        .completion_tokens = INT64_MAX,
        .cache_read_input_tokens = INT64_MAX,
        .cache_creation_input_tokens = INT64_MAX,
        .reasoning_tokens = INT64_MAX,
        .total_tokens = INT64_MAX,
        .turns = INT64_MAX,
        .invocations = worst,
        .invocations_count = invocation_count,
        .cumulative_proof_ms = INT64_MAX,
        .unit_elapsed_ms = INT64_MAX,
        .dispatch_ms = INT64_MAX,
        .proof_ms = INT64_MAX,
        .wall_ms = INT64_MAX,
        .http_status = INT64_MAX,
        .outcome = {
            .groups_ran = INT64_MAX,
            .groups_failed = INT64_MAX,
            .retries = INT64_MAX,
            .lines_changed = INT64_MAX,
            .lint_rc = INT64_MAX,
        },
    };
    return engine_receipt_fits(&plan);
}

/* ── the owner's fleet ledger ─────────────────────────────────────────────
 *
 * The same numbers as the receipt above, in the one place the owner can ask
 * the whole fleet at once (docs/agent/FLEET_LEDGER.md).
 *
 * This program does NOT open the ledger. The ledger lives under a datadir,
 * every row is signed by the node's delegated online key, and the boundary
 * at the top of this file is that nothing here reaches either — a dispatcher
 * that handles a vendor's response over TLS is the last process that should
 * be holding a signing key. So the numbers are handed to the program whose
 * job that already is, as an argv with no shell, and only when the operator
 * named that program's absolute path on the command line. Left unnamed, this
 * run behaves byte for byte as it did before the ledger existed.
 *
 * Every value on that argv is an integer this program measured or a name
 * from a closed table. No model output reaches it, and a value the vendor
 * did not report is left OFF the line entirely rather than sent as zero,
 * because absent and zero are different facts and the ledger stores them
 * as different facts. */

/* Which provider a vendor row spends against, or NULL for one that spends
 * nothing the owner is billed for. Closed on both sides: an id this table
 * does not name records no row at all, because a row filed under the wrong
 * provider is worse than a row that is missing. */
static const char *unit_ledger_provider(const char *engine_id)
{
    if (!engine_id)
        return NULL;
    if (strcmp(engine_id, "grok") == 0 || strcmp(engine_id, "grok-cli") == 0)
        return "grok";
    if (strcmp(engine_id, "glm") == 0 || strcmp(engine_id, "glm-cli") == 0)
        return "glm";
    /* The Claude rows name their own ledger subject: a priced CLI run is
     * the cost-per-task evidence, so it must not vanish for want of a map. */
    if (strcmp(engine_id, "claude-haiku") == 0 ||
        strcmp(engine_id, "claude-sonnet") == 0)
        return engine_id;
    /* The GPT CLI rows spend against the ledger's existing codex subject. */
    if (strcmp(engine_id, "openai") == 0 || strcmp(engine_id, "gpt-luna") == 0 ||
        strcmp(engine_id, "gpt-sol") == 0 || strcmp(engine_id, "gpt-astra") == 0 ||
        strcmp(engine_id, "gpt-6.2-sol") == 0)
        return "codex";
    return NULL; /* `fixture` spends nothing; an unknown id names nothing */
}

/* The CLI observation carries the vendor's own total_cost_usd; the HTTP path
 * already fills the usage cost from the response. Without this the receipt
 * and the ledger row call a priced CLI run "cost unknown". */
static void unit_adopt_cli_cost(struct dispatch_result *dr)
{
    if (!dr->cli_observation.known || !dr->cli_observation.cost_known ||
        dr->reply.usage.cost_known)
        return;
    dr->reply.usage.cost_usd = dr->cli_observation.cost_usd;
    dr->reply.usage.cost_known = true;
}

/* USD to whole micro-dollars, rounded to nearest. Unknown, negative,
 * non-finite or a value that would not fit an int64 is "not said". */
static int64_t unit_cost_micro_usd(const struct engine_usage *usage)
{
    if (!usage || !usage->cost_known || !isfinite(usage->cost_usd) ||
        usage->cost_usd < 0.0 || usage->cost_usd > 9.0e12)
        return ENGINE_RECEIPT_UNREPORTED;
    return (int64_t)(usage->cost_usd * 1e6 + 0.5);
}

/* One `--key=value` argument, or nothing at all when the value is absent.
 * ENGINE_RECEIPT_UNREPORTED is this program's own word for "the vendor did
 * not say", and it must not be laundered into a measurement. */
static void unit_ledger_pair(const char *key, int64_t value, char (*slots)[48],
                             const char **argv, size_t *n, size_t cap)
{
    if (value == ENGINE_RECEIPT_UNREPORTED || value < 0 || *n + 1 >= cap)
        return;
    char *slot = slots[*n];
    if ((size_t)snprintf(slot, sizeof(slots[0]), "--%s=%lld", key,
                         (long long)value) >= sizeof(slots[0]))
        return;
    argv[(*n)++] = slot;
}

/* Appends the measured counters to the ledger argv, in ledger order. A
 * counter the provider did not report is recorded as UNREPORTED. */
static void unit_ledger_measures(const struct engine_usage *usage,
                                 const struct engine_cli_observation *obs,
                                 int64_t wall_ms, char (*slots)[48],
                                 const char **argv, size_t *n, size_t cap)
{
    const bool tok = usage && usage->tokens_known;
    /* tokens_in is the whole input side: on the CLI path prompt_tokens is
     * total minus output, so it INCLUDES cached input (read and write). */
    unit_ledger_pair("tokens_in", tok ? usage->prompt_tokens
                                      : ENGINE_RECEIPT_UNREPORTED,
                     slots, argv, n, cap);
    unit_ledger_pair("tokens_out", tok ? usage->completion_tokens
                                       : ENGINE_RECEIPT_UNREPORTED,
                     slots, argv, n, cap);
    const bool seen = obs && obs->known;
    unit_ledger_pair("tokens_cached",
                     seen ? obs->cache_read_input_tokens
                          : ENGINE_RECEIPT_UNREPORTED,
                     slots, argv, n, cap);
    unit_ledger_pair("tokens_reasoning",
                     seen ? obs->reasoning_tokens : ENGINE_RECEIPT_UNREPORTED,
                     slots, argv, n, cap);
    unit_ledger_pair("cost_micro_usd", unit_cost_micro_usd(usage), slots, argv,
                     n, cap);
    unit_ledger_pair("wall_ms", wall_ms, slots, argv, n, cap);
    unit_ledger_pair("turns", seen ? obs->turns : ENGINE_RECEIPT_UNREPORTED,
                     slots, argv, n, cap);
}

static void unit_ledger_row(const struct unit_opts *o,
                            const struct engine_vendor *v,
                            const struct engine_usage *usage,
                            const struct engine_cli_observation *obs,
                            int64_t wall_ms, const char *task_sha3)
{
    if (!o->fleet_ledger_bin || !o->fleet_ledger_bin[0])
        return;
    if (o->fleet_ledger_bin[0] != '/')
        return; /* an absolute path, so PATH order cannot choose the program */
    const char *provider = unit_ledger_provider(v ? v->id : NULL);
    if (!provider)
        return;

    char subject[64];
    char note[64];
    if ((size_t)snprintf(subject, sizeof(subject), "--subject=%s", provider) >=
        sizeof(subject))
        return;
    /* The task's own content digest is the task id: it names the unit
     * without carrying a byte of it. */
    if ((size_t)snprintf(note, sizeof(note), "--note=%.32s",
                         task_sha3 ? task_sha3 : "") >= sizeof(note))
        return;

    const char *argv[16];
    /* Indexed by argv position (not pair count), so sized to argv. */
    char slots[16][48];
    size_t n = 0;
    argv[n++] = o->fleet_ledger_bin;
    argv[n++] = "fleet";
    argv[n++] = "ledger";
    argv[n++] = "add";
    argv[n++] = "--kind=usage";
    argv[n++] = subject;
    argv[n++] = note;
    const size_t fixed = n;
    unit_ledger_measures(usage, obs, wall_ms, slots, argv, &n,
                         sizeof(argv) / sizeof(argv[0]));
    if (n == fixed)
        return; /* nothing was measured, so there is nothing to record */
    argv[n] = NULL;

    /* The row is a record, not evidence: a box with no filed delegation, or
     * no ledger at all, refuses it, and that must not change this unit's
     * verdict. The output is discarded for the same reason the ledger is
     * private — it is the owner's data and this program's stdout is a
     * transcript somebody reads. */
    char sink[256];
    (void)zcl_spawn_capture(argv, sink, sizeof(sink), 10000);
}

/* Reads a predecessor attempt's state.txt into out, trailing newlines
 * stripped. False when it cannot be opened or left nothing behind. */
static bool attempt_read_sibling(const char *sibling, char *out,
                                 size_t out_cap)
{
    FILE *f = fopen(sibling, "rb");
    if (!f)
        return false;
    /* Read past the cap by up to three bytes to recognize a split scalar. */
    char text[ENGINE_STATE_MAX_BYTES + 3u];
    const size_t rd = fread(text, 1, sizeof(text), f);
    (void)fclose(f);
    size_t len = engine_utf8_head(text, rd, out_cap - 1);
    memcpy(out, text, len);
    out[len] = '\0';
    engine_utf8_sanitize(out, len);
    while (len > 0 && (out[len - 1] == '\n' || out[len - 1] == '\r'))
        out[--len] = '\0';
    if (len == 0)
        return false; /* the sibling ran but left nothing behind */
    return true;
}

/* ── carried state across attempts ───────────────────────────────────────
 *
 * A caller who repeats a unit that did not land runs this program again with
 * a FRESH --state-dir, and the harness that drives that (not this program)
 * is free to name it however it likes. But when it follows the shape this
 * comment assumes — .../a<N>, one directory per attempt, N counting up from
 * 1 — a sibling a<N-1>/state.txt is the one thing that should survive the
 * boundary: the model's own account of what it tried and why, not the
 * transcript, not the gate log, not the diff. Any other directory shape
 * (a custom name, attempt "a1" with nothing before it, a missing sibling)
 * is not an error. It just means there is nothing to carry forward, and a
 * unit dispatched standalone — no repeated attempts at all — is the common
 * case that looks exactly like that. */
static bool load_attempt_state(const char *state_dir, char *out,
                               size_t out_cap, char *label, size_t label_cap)
{
    if (!state_dir || !state_dir[0])
        return false;
    const char *base = strrchr(state_dir, '/');
    base = base ? base + 1 : state_dir;
    if (base[0] != 'a' || base[1] < '1' || base[1] > '9')
        return false;
    long n = 0;
    const char *p = base + 1;
    while (*p >= '0' && *p <= '9') {
        n = n * 10 + (*p - '0');
        p++;
    }
    if (*p != '\0' || n <= 1)
        return false;

    char sibling[1024];
    const int sn = snprintf(sibling, sizeof(sibling), "%.*sa%ld/state.txt",
                            (int)(base - state_dir), state_dir, n - 1);
    if (sn < 0 || (size_t)sn >= sizeof(sibling))
        return false;

    if (!attempt_read_sibling(sibling, out, out_cap))
        return false;
    char digits[32];
    (void)snprintf(digits, sizeof(digits), "%ld", n - 1);
    (void)snprintf(label, label_cap, "%s", digits);
    return true;
}

/* Combine the attempt-carried and turn-carried state into the one preamble
 * compose_prompt() prepends, in that order — a previous ATTEMPT's account
 * came first chronologically and stays first here, with this run's own
 * latest turn immediately after it, closest to the task it is about to
 * re-read. Returns the number of bytes written, snprintf semantics. */
static size_t build_carried_preamble(char *buf, size_t cap,
                                     bool have_attempt_state,
                                     const char *attempt_state,
                                     const char *attempt_label,
                                     bool have_turn_state,
                                     const char *turn_state)
{
    size_t n = 0;
    if (have_attempt_state && n < cap)
        n += engine_state_format_preamble(buf + n, cap - n, attempt_state,
                                          attempt_label);
    if (have_turn_state && n < cap)
        n += engine_state_format_preamble(buf + n, cap - n, turn_state, NULL);
    return n;
}

/* ── the lifecycle ───────────────────────────────────────────────────── */

/* Dispatch, with the per-vendor retry budget and the breaker in front of it.
 * Returns the reply on success; sets *err to the last classified failure. */
static bool dispatch_with_retries(const struct engine_vendor *v,
                                  const struct unit_opts *o,
                                  const char *body, size_t body_len,
                                  const char *prompt_path, const char *prompt_text,
                                  const char *workdir,
                                  struct dispatch_result *dr,
                                  struct invocation_log *invocations)
{
    struct engine_breaker breaker = {0};
    const int budget = v->max_retries < 0 ? 0 : v->max_retries;
    const int64_t started_ns = clock_now_monotonic_ns();
    for (int attempt = 0; attempt <= budget; attempt++) {
        if (!invocation_log_has_room(invocations)) {
            dr->err = ENGINE_ERR_REFUSED;
            return false;
        }
        engine_reply_free(&dr->reply);
        memset(&dr->reply, 0, sizeof(dr->reply));
        memset(&dr->cli_observation, 0, sizeof(dr->cli_observation));
        dr->err = ENGINE_OK;
        dr->http_status = 0;
        dr->attempts = attempt + 1;
        const int64_t now = clock_now_monotonic_ns() / 1000000;
        if (engine_breaker_is_open(&breaker, now)) {
            dr->err = ENGINE_ERR_REFUSED;
            LOG_FAIL("engine_unit",
                     "refusing to dispatch: %d consecutive failures opened the "
                     "circuit on %s", breaker.consecutive_failures, v->id);
        }
        bool ok = false;
        const int64_t attempt_started_ns = clock_now_monotonic_ns();
        switch (v->wire) {
        case ENGINE_WIRE_OPENAI_CHAT:
            ok = dispatch_https(v, body, body_len, o->timeout_s * 1000, dr);
            break;
        case ENGINE_WIRE_LOCAL_CLI:
            ok = dispatch_cli(v, prompt_path, prompt_text, o->model,
                              workdir, o->timeout_s * 1000, o,
                              (int)invocations->count + 1, dr);
            break;
        case ENGINE_WIRE_LOCAL_FIXTURE:
            ok = dispatch_fixture(v, o->fixture_reply, dr);
            break;
        }
        const int64_t attempt_elapsed_ms =
            (clock_now_monotonic_ns() - attempt_started_ns) / 1000000;
        if (!invocation_log_add(invocations, "turn", ok, dr,
                                attempt_elapsed_ms)) {
            dr->err = ENGINE_ERR_REFUSED;
            return false;
        }
        engine_breaker_record(&breaker, ok ? ENGINE_OK : dr->err, now);
        dr->dispatch_latency_ms =
            (clock_now_monotonic_ns() - started_ns) / 1000000;
        if (ok)
            return true;
        if (!engine_err_should_retry(dr->err)) {
            LOG_FAIL("engine_unit", "%s dispatch failed: %s (not retryable)",
                     v->id, engine_err_name(dr->err));
        }
        if (attempt == budget)
            break;
        const int wait = engine_err_backoff_ms(attempt);
        engine_emit(stderr, "engine_unit: %s -> %s; retry %d/%d in %dms\n",
                    v->id, engine_err_name(dr->err), attempt + 1, budget, wait);
        (void)usleep((unsigned)wait * 1000u);
    }
    LOG_FAIL("engine_unit", "%s dispatch failed after %d attempt(s): %s", v->id,
             budget + 1, engine_err_name(dr->err));
}

static bool template_object_store(const char *workspace, const char *kind)
{
    if (!kind || !kind[0])
        return true;
    uint8_t *wire = NULL;
    size_t wire_len = 0;
    if (!engine_prompt_template_serialize(kind, &wire, &wire_len))
        LOG_FAIL("engine_unit", "cannot serialize selected template object");
    uint8_t root[32], expected[32];
    zcl_sha3_256(wire, wire_len, root);
    engine_prompt_template_sha3(kind, expected);
    bool stored = memcmp(root, expected, sizeof(root)) == 0 &&
        vcs_object_store_init(workspace) &&
        vcs_object_put_addressed(workspace, root, wire, wire_len);
    uint8_t *readback = NULL;
    size_t readback_len = 0;
    stored = stored && vcs_object_load_raw_bounded(
        workspace, root, ENGINE_PROMPT_TEMPLATE_MAX_BYTES,
        &readback, &readback_len) == 0;
    if (stored) {
        zcl_sha3_256(readback, readback_len, expected);
        stored = readback_len == wire_len &&
            memcmp(root, expected, sizeof(root)) == 0 &&
            memcmp(wire, readback, wire_len) == 0;
    }
    free(readback);
    free(wire);
    if (!stored)
        LOG_FAIL("engine_unit", "selected template CAS write/readback refused; "
                 "refusing before provider dispatch");
    return true;
}

static bool dispatch_workspace_prepare(const struct unit_opts *o, char *out,
                                       size_t out_len)
{
    if (!worktree_prepare(o, out, out_len))
        LOG_FAIL("engine_unit", "cannot prepare isolated dispatch workspace");
    if (!template_object_store(out, o->kind))
        LOG_FAIL("engine_unit", "cannot bind selected template in workspace");
    return true;
}

/* The typed-contract preflight on the TASK BYTES. Legacy and OK print one
 * status line and return. REFUSED does not return: the dry-run preview prints
 * the reason and ends with the WOULD BE REFUSED verdict (exit 0, as every
 * other preview verdict), the real path fails through fail_setup (exit 2).
 * It exits from here, not from main(), because main() is at its complexity
 * pin and a refusal that is a branch in main() is a pin that rose. Nothing
 * it touches is an effect: no credential, workspace, state or provider. */
static void contract_gate_or_exit(char *task, size_t task_len, bool dry_run)
{
    struct engine_contract c;
    char why[ENGINE_CONTRACT_REASON_BYTES];
    const enum engine_contract_result r =
        engine_contract_check(task, task_len, &c, why, sizeof(why));
    if (r == ENGINE_CONTRACT_LEGACY)
        engine_emit(stdout, "  contract:   none (legacy task; obligations "
                            "not checked)\n");
    else if (r == ENGINE_CONTRACT_OK)
        engine_emit(stdout, "  contract:   v%u phase=%s actor=%s "
                            "execution=%s evidence=%zu (assertions "
                            "consistent; not proven)\n",
                    c.version, c.phase, c.actor,
                    c.execution == ENGINE_CONTRACT_EXEC_SOURCE_ONLY
                        ? "source-only" : "may-execute",
                    c.evidence_count);
    if (r != ENGINE_CONTRACT_REFUSED)
        return;
    free(task);
    if (dry_run) {
        engine_emit(stdout, "  %s\n\n[task contract: WOULD BE REFUSED]\n", why);
        exit(0);
    }
    exit(fail_setup(why));
}

/* A row marked no_thinking gets the request's thinking field disabled for
 * this run. An operator who exported ZCL_ENGINE_NO_THINKING themselves
 * (0 keeps thinking on) is obeyed, so only an unset variable is filled. */
static bool unit_no_thinking_setup(const struct engine_vendor *v)
{
    if (!v->no_thinking || getenv("ZCL_ENGINE_NO_THINKING"))
        return true;
    return unit_environment_set("ZCL_ENGINE_NO_THINKING", "1") == 0;
}

/* Option refusals, then the per-run environment for the chosen row. One
 * helper rather than a second branch in main(), whose complexity is pinned
 * by the ratchet. */
static const char *unit_vendor_refusal(const struct engine_vendor *v,
                                       const struct unit_opts *o)
{
    const char *why = unit_option_refusal(v, o);
    if (why)
        return why;
    if (!unit_no_thinking_setup(v))
        return "cannot turn thinking off for this engine: setenv "
               "ZCL_ENGINE_NO_THINKING failed; export "
               "ZCL_ENGINE_NO_THINKING=0 to keep thinking on";
    return NULL;
}

/* The state main's phases share: what was a pile of locals in main(). */
struct unit_run {
    struct unit_opts o;
    const struct engine_vendor *v;
    size_t invocation_capacity_needed;
    char *task;
    size_t task_len;
    char task_sha3_hex[65];
    char *brief;
    char attempt_state[ENGINE_STATE_MAX_BYTES];
    char attempt_label[32];
    bool have_attempt_state;
    char carried_preamble[2u * ENGINE_STATE_MAX_BYTES + 512u];
    char *prompt;
    char workdir[1024];
    char start_head[41];
    char turn_state[ENGINE_STATE_MAX_BYTES];
    bool have_turn_state;
    bool state_updated_last;
    int compactions;
    char gate_tail[4096];
    bool have_gate_tail;
    struct dispatch_result dr;
    struct invocation_log invocations;
    struct engine_gate_reading gate;
    bool timed_out;
    size_t changed;
    enum engine_verdict verdict;
    int64_t proof_latency_ms;
    int64_t cumulative_proof_ms;
    char *delivered;
    char prompt_path[1024];
    bool dispatch_failed;
    bool changed_known;
    enum engine_prompt_effect effect;
    int64_t unit_started_ns;
};

/* Every setup check answers -1 to go on, or the exit code to stop with. */
static int unit_early_modes(struct unit_opts *o)
{
    if (!engine_reasoning_effort_valid(o->reasoning_effort))
        return fail_setup("--reasoning-effort must be provider_default, low, "
                          "medium, high, or xhigh");
    if (o->list) {
        list_engines();
        return 0;
    }
    /* Before --engine is required: a bare --probe covers every vendor, and
     * naming one narrows it rather than being the way in. */
    if (o->probe) {
        if (o->resume_session_id)
            return fail_setup("--resume is not valid on --probe");
        if (o->cli_turns_set)
            return fail_setup("--max-turns is not valid on --probe");
        return probe_all(o);
    }
    return -1;
}

static const char *unit_cli_turns_failure(const struct unit_opts *o,
                                          const struct engine_vendor *v)
{
    if (!o->cli_turns_set)
        return NULL;
    if (o->cli_turns < 1 || o->cli_turns > 256)
        return "--max-turns must be between 1 and 256";
    if (!engine_cli_accepts_turns(v))
        return "selected engine does not consume --max-turns";
    return NULL;
}

static int unit_pick_vendor(struct unit_run *u)
{
    struct unit_opts *o = &u->o;
    /* An unnamed engine resolves to the registry default rather than being a
     * usage error. The choice is still SAID OUT LOUD below: an operator who
     * did not pick an engine should learn which one they got from the run,
     * not from reading the table. */
    const struct engine_vendor *v = o->engine_id ? engine_by_id(o->engine_id)
                                                 : engine_default();
    if (!v)
        return fail_setup(o->engine_id ? "unknown --engine; see --list"
                                       : "this build has no default engine");
    u->v = v;
    const char *option_why = unit_vendor_refusal(v, o);
    if (option_why)
        return fail_setup(option_why);
    if (!engine_resume_session_id_valid(o->resume_session_id))
        return fail_setup("--resume needs a canonical lowercase hexadecimal "
                          "UUID");
    if (o->resume_session_id && !v->resume_argv)
        return fail_setup("selected engine accepts no --resume session");
    const char *turns_why = unit_cli_turns_failure(o, v);
    if (turns_why)
        return fail_setup(turns_why);
    if (!o->engine_id)
        engine_emit(stdout, "engine_unit: no --engine given, using %s (%s)\n",
                    v->id, v->display);
    return -1;
}

static int unit_check_required(const struct unit_opts *o)
{
    if (!o->task_path)
        return fail_setup("need --task FILE");
    if (!o->group && !o->no_group)
        return fail_setup("need --group NAME, or --no-group if this unit "
                          "truly cannot have one");
    if (o->turns < 1 || o->turns > 10)
        return fail_setup("--rounds must be between 1 and 10");
    return -1;
}

static int unit_check_capacity(struct unit_run *u)
{
    const struct engine_vendor *v = u->v;
    const size_t retry_attempts =
        (size_t)(v->max_retries < 0 ? 0 : v->max_retries) + 1u;
    const size_t possible_compactions =
        v->wire == ENGINE_WIRE_LOCAL_CLI ? 0u : (size_t)u->o.turns - 1u;
    u->invocation_capacity_needed =
        (size_t)u->o.turns * retry_attempts + possible_compactions;
    if (u->invocation_capacity_needed > ENGINE_RECEIPT_INVOCATIONS_MAX) {
        char why[192];
        (void)snprintf(why, sizeof(why),
                       "--rounds and %s's retry budget could require %zu "
                       "provider calls; receipt cap is %u",
                       v->id, u->invocation_capacity_needed,
                       (unsigned)ENGINE_RECEIPT_INVOCATIONS_MAX);
        return fail_setup(why);
    }
    return -1;
}

static int unit_check_timeouts(const struct unit_opts *o)
{
    if (o->timeout_s < 1 || o->timeout_s > UNIT_MAX_TIMEOUT)
        return fail_setup("--timeout is outside its permitted range");
    if (o->gate_timeout_s != 0
        && (o->gate_timeout_s < 1 || o->gate_timeout_s > UNIT_MAX_TIMEOUT))
        return fail_setup("--gate-timeout is outside its permitted range");
    return -1;
}

static int unit_setup_check(struct unit_run *u)
{
    int rc = unit_early_modes(&u->o);
    if (rc >= 0)
        return rc;
    rc = unit_pick_vendor(u);
    if (rc >= 0)
        return rc;
    rc = unit_check_required(&u->o);
    if (rc >= 0)
        return rc;
    rc = unit_check_capacity(u);
    if (rc >= 0)
        return rc;
    return unit_check_timeouts(&u->o);
}

static void unit_release(struct unit_run *u)
{
    free(u->prompt);
    free(u->task);
    free(u->brief);
}

static int unit_read_task(struct unit_run *u)
{
    u->task = read_file(u->o.task_path, UNIT_MAX_TASK_BYTES, &u->task_len);
    if (!u->task)
        return 2;
    uint8_t digest[32];
    zcl_sha3_256((const unsigned char *)u->task, u->task_len, digest);
    zcl_hex_encode(digest, 32, u->task_sha3_hex);
    return -1;
}

static int unit_resolve_kind(struct unit_run *u)
{
    struct unit_opts *o = &u->o;
    /* --kind wins over the task file's own header; see
     * engine_prompt_kind_from_header(). A kind that names no complete
     * template is refused HERE, before a prompt is composed and long before
     * money is spent, because the defect it produces — a section heading
     * with nothing under it — is invisible to the shape audit. */
    if (!o->kind || !o->kind[0])
        o->kind = engine_prompt_kind_from_header(u->task);
    if (o->kind && o->kind[0]) {
        const char *kind_failure = unit_kind_failure(u->v, o->kind);
        if (kind_failure) {
            free(u->task);
            return fail_setup(kind_failure);
        }
        engine_emit(stdout, "  kind:       %s\n", o->kind);
    } else {
        engine_emit(stdout,
                    "  kind:       none declared (no template bodies; pass "
                    "--kind or add a `kind:` header to the task file)\n");
    }
    return -1;
}

static int unit_load_territory(struct unit_run *u)
{
    const struct unit_opts *o = &u->o;
    /* Fail-closed: a named territory must resolve, or the unit does not go
     * out. Dispatching with an unresolvable label is what this replaces. */
    if (o->territory && o->territory[0]) {
        char why[512] = { 0 };
        u->brief = territory_brief_fetch(o->territory, why, sizeof(why));
        if (!u->brief) {
            free(u->task);
            return fail_setup(why);
        }
        /* Say whether a stance was found. Silence here made "this territory
         * has no authored stance" indistinguishable from "nobody looked",
         * and most territories have none. */
        const char *stance = persona_stance(o->territory);
        engine_emit(stdout, "  territory:  %s (brief: %zu bytes, stance: %s)\n",
                    o->territory, strlen(u->brief),
                    stance ? "authored" : "none");
    }
    return -1;
}

static void unit_load_carry(struct unit_run *u)
{
    /* Cross-attempt carry: see load_attempt_state() above main(). Loaded
     * before the very first prompt (including the --dry-run preview) so a
     * preview shows exactly what would be dispatched. */
    u->have_attempt_state =
        load_attempt_state(u->o.state_dir, u->attempt_state,
                           sizeof(u->attempt_state),
                           u->attempt_label, sizeof(u->attempt_label));
    if (u->have_attempt_state)
        engine_emit(stdout,
                    "  state:      carrying %zu byte(s) from attempt %s\n",
                    strlen(u->attempt_state), u->attempt_label);

    (void)build_carried_preamble(u->carried_preamble,
                                 sizeof(u->carried_preamble),
                                 u->have_attempt_state, u->attempt_state,
                                 u->attempt_label, false, NULL);
}

static int unit_load_inputs(struct unit_run *u)
{
    int rc = unit_read_task(u);
    if (rc >= 0)
        return rc;
    rc = unit_resolve_kind(u);
    if (rc >= 0)
        return rc;
    /* Task contract preflight: the ONE call, after the kind check and before
     * anything is composed or any effect. Obligations come ONLY from the
     * task bytes. `brief` (territory) and `carried_preamble` (state carried
     * from a predecessor attempt) do not exist yet here and are never
     * parsed for contract lines: a predecessor must not be able to add or
     * remove an obligation by writing `contract:`/`evidence:` into its
     * state. A refusal exits inside the call. */
    contract_gate_or_exit(u->task, u->task_len, u->o.dry_run);
    rc = unit_load_territory(u);
    if (rc >= 0)
        return rc;
    unit_load_carry(u);
    u->prompt = compose_prompt(&u->o, u->v, u->task, u->brief,
                               u->carried_preamble, NULL);
    if (!u->prompt) {
        free(u->task);
        free(u->brief);
        return 2;
    }
    return -1;
}

static void unit_dry_run(const struct unit_run *u)
{
    const struct engine_vendor *v = u->v;
    /* Print exactly what this vendor would be handed, not what an
     * HTTP vendor would be handed. A preview that shows the rules while
     * the delivery omits them is worse than no preview: it is the thing
     * an operator checks in order to be reassured. */
    char *shown = engine_prompt_compose(v->wire, u->prompt, NULL);
    engine_emit(stdout, "%s\n", shown ? shown : u->prompt);
    /* The preview ends with the same verdict the dispatch path
     * applies, so an operator sees a refusal here rather than
     * discovering it after paying for a run. */
    struct engine_prompt_audit audit;
    bool shaped = shown
                  && engine_prompt_audit_text(v->wire, shown, &audit);
    uint8_t shape[32];
    engine_prompt_shape_sha3(shape);
    engine_emit(stdout,
                "\n[prompt shape %02x%02x%02x%02x%02x%02x%02x%02x: "
                "%zu of %zu required section(s) present — %s]\n",
                shape[0], shape[1], shape[2], shape[3],
                shape[4], shape[5], shape[6], shape[7],
                shaped ? audit.present : (size_t)0,
                shaped ? audit.required : (size_t)0,
                shaped ? "would dispatch"
                       : "WOULD BE REFUSED");
    free(shown);
}

static int unit_preflight_gate(struct unit_run *u)
{
    /* The opt-in. Deliberately checked AFTER --dry-run so composing a prompt
     * is free, and BEFORE anything that costs money or writes a file. */
    if (!u->o.yes_dispatch) {
        unit_release(u);
        return fail_setup(
            "refusing to dispatch without --yes-dispatch. This spends money "
            "and writes code; it is opted into per run, never defaulted on");
    }
    if (!u->o.state_dir || !u->o.state_dir[0]) {
        unit_release(u);
        return fail_setup("--state-dir is required so every provider call "
                          "can reach the authoritative receipt chain");
    }
    if (!receipt_plan_fits(&u->o, u->v, u->task_sha3_hex,
                           u->invocation_capacity_needed)) {
        unit_release(u);
        return fail_setup("the complete worst-case invocation receipt would "
                          "exceed its 16 KiB bound; refusing before dispatch");
    }
    return -1;
}

static int unit_preflight_workspace(struct unit_run *u)
{
    char where[128] = {0};
    if (!engine_secret_load(u->v, u->o.key_file, where, sizeof(where))) {
        unit_release(u);
        return fail_setup("no usable API key; see --help");
    }
    engine_emit(stdout, "engine_unit: %s\n", u->v->display);
    engine_emit(stdout, "  credential: %s\n", where);

    if (!state_dir_prepare(&u->o)) {
        unit_release(u);
        engine_secret_clear();
        return 2;
    }
    if (!dispatch_workspace_prepare(&u->o, u->workdir, sizeof(u->workdir))) {
        unit_release(u);
        engine_secret_clear();
        return 2;
    }
    if (u->o.state_dir && u->o.state_dir[0] && !worktree_start_head(u->workdir, u->start_head))
        LOG_WARN("engine_unit", "worktree start commit unavailable for the attempt receipt");
    return -1;
}

static void unit_augment_task(struct unit_run *u)
{
    /* task_sha3_hex above is the operator-authored task's own identity and
     * is deliberately computed BEFORE this: augmenting the task with file
     * contents that exist only in this worktree must never change what a
     * unit's task hashes as. */
    char *augmented =
        build_task_with_file_contents(u->task, u->task_len, u->workdir);
    if (augmented) {
        free(u->task);
        u->task = augmented;
        u->task_len = strlen(u->task);
    }
}

static void unit_loop_init(struct unit_run *u)
{
    /* The first observation after external resume may already include usage
     * from an earlier process. Preserve it, but never infer a dispatch delta. */
    u->invocations.totals_ambiguous = u->o.resume_session_id != NULL;
    u->verdict = ENGINE_VERDICT_REFUSED;
    u->effect = engine_prompt_kind_effect(u->o.kind);
    u->unit_started_ns = clock_now_monotonic_ns();
}

static void unit_refuse(struct unit_run *u)
{
    u->dispatch_failed = true;
    u->verdict = ENGINE_VERDICT_REFUSED;
}

static bool unit_needs_compaction(const struct unit_run *u)
{
    const size_t carried_len = strlen(u->carried_preamble);
    const size_t gate_tail_len = u->have_gate_tail ? strlen(u->gate_tail)
                                                   : 0;
    /* Rough but conservative: task and the territory brief are the
     * two unbounded inputs left once carried state and gate
     * feedback are accounted for; the fixed margin in
     * engine_state_needs_compaction() covers the template bodies,
     * headings and protocol text this estimate does not itemise. */
    const size_t base_len = u->task_len + (u->brief ? strlen(u->brief) : 0);
    return u->v->wire != ENGINE_WIRE_LOCAL_CLI
           && engine_state_needs_compaction(carried_len, gate_tail_len,
                                            base_len,
                                            ENGINE_MAX_PROMPT_BYTES);
}

static bool unit_compaction_dispatch(const struct unit_run *u,
                                     const char *comp_prompt,
                                     struct dispatch_result *cdr,
                                     bool *compacted)
{
    const struct engine_vendor *v = u->v;
    if (v->wire == ENGINE_WIRE_OPENAI_CHAT) {
        const struct engine_call ccall = {
            .vendor            = v,
            .model             = u->o.model,
            .reasoning_effort  = u->o.reasoning_effort,
            .system_prompt     = NULL,
            .user_prompt       = comp_prompt,
            .max_output_tokens = 2048,
        };
        size_t cbody_len = 0;
        char *cbody = engine_request_alloc(&ccall, &cbody_len);
        if (!cbody)
            return false;
        *compacted = dispatch_https(v, cbody, cbody_len,
                                    u->o.timeout_s * 1000, cdr);
        free(cbody);
        return true;
    }
    if (v->wire == ENGINE_WIRE_LOCAL_FIXTURE) {
        *compacted = dispatch_fixture(v, u->o.fixture_reply, cdr);
        return true;
    }
    return false;
}

static void unit_compaction_absorb(struct unit_run *u, int turn,
                                   bool compacted,
                                   const struct dispatch_result *cdr)
{
    if (!compacted) {
        engine_emit(stderr,
                    "engine_unit: turn %d needed compaction and "
                    "the compaction dispatch itself failed; "
                    "continuing with the uncompacted state\n",
                    turn);
        return;
    }
    size_t extracted_len = 0;
    if (engine_state_extract(cdr->reply.text,
                             cdr->reply.text_len, u->turn_state,
                             sizeof(u->turn_state),
                             &extracted_len))
        u->have_turn_state = true;
    u->compactions++;
    engine_emit(stdout,
                "  compaction: turn %d's prompt would have "
                "exceeded the budget; compacted to %zu "
                "byte(s) of state\n",
                turn, extracted_len);
    (void)build_carried_preamble(
        u->carried_preamble, sizeof(u->carried_preamble),
        u->have_attempt_state, u->attempt_state, u->attempt_label,
        u->have_turn_state, u->turn_state);
}

/* True when the turn loop must stop. */
static bool unit_compact(struct unit_run *u, int turn)
{
    char comp_prompt[2u * ENGINE_STATE_MAX_BYTES + 8192u];
    (void)engine_state_compaction_prompt(
        comp_prompt, sizeof(comp_prompt),
        u->have_turn_state ? u->turn_state
                           : (u->have_attempt_state ? u->attempt_state
                                                    : NULL),
        u->have_gate_tail ? u->gate_tail : NULL);
    struct dispatch_result cdr = {0};
    bool compacted = false;
    const int64_t compaction_started_ns = clock_now_monotonic_ns();
    if (!invocation_log_has_room(&u->invocations)) {
        u->dispatch_failed = true;
        return true;
    }
    const bool compaction_dispatched =
        unit_compaction_dispatch(u, comp_prompt, &cdr, &compacted);
    const int64_t compaction_elapsed_ms =
        (clock_now_monotonic_ns() - compaction_started_ns) /
        1000000;
    if (compaction_dispatched &&
        !invocation_log_add(&u->invocations, "compaction", compacted,
                            &cdr, compaction_elapsed_ms)) {
        engine_reply_free(&cdr.reply);
        u->dispatch_failed = true;
        return true;
    }
    unit_compaction_absorb(u, turn, compacted, &cdr);
    engine_reply_free(&cdr.reply);
    return false;
}

/* True when the turn loop must stop. */
static bool unit_prepare_turn(struct unit_run *u, int turn)
{
    engine_reply_free(&u->dr.reply);
    memset(&u->dr, 0, sizeof(u->dr));
    u->gate = (struct engine_gate_reading){0};
    u->timed_out = false;

    /* This turn's prompt: fold the compaction check into what it
     * would carry BEFORE composing it, since compose_prompt() itself
     * only knows how to refuse an over-long result, not shrink it. */
    (void)build_carried_preamble(u->carried_preamble,
                                 sizeof(u->carried_preamble),
                                 u->have_attempt_state, u->attempt_state,
                                 u->attempt_label, u->have_turn_state,
                                 u->turn_state);
    if (unit_needs_compaction(u) && unit_compact(u, turn))
        return true;

    if (u->dispatch_failed)
        return true;

    free(u->prompt);
    u->prompt = compose_prompt(&u->o, u->v, u->task, u->brief,
                               u->carried_preamble,
                               u->have_gate_tail ? u->gate_tail : NULL);
    if (!u->prompt) {
        unit_refuse(u);
        return true;
    }
    return false;
}

static void unit_audit_why(const struct engine_prompt_audit *audit, char *why,
                           size_t cap)
{
    if (audit->missing)
        snprintf(why, cap,
                 "the composed prompt has no '%s' section",
                 audit->missing);
    else if (audit->misplaced)
        snprintf(why, cap,
                 "the composed prompt carries '%s' out of order",
                 audit->misplaced);
    else
        snprintf(why, cap,
                 "the composed prompt repeats '%s', which this "
                 "engine already receives on its own channel",
                 audit->repeated ? audit->repeated : "a section");
}

/* True when the turn loop must stop. */
static bool unit_deliver(struct unit_run *u)
{
    const struct engine_vendor *v = u->v;
    /* A CLI vendor reads this file and nothing else, so for a wire with
     * no system channel of its own the rules have to be IN it. This is
     * also the archived record of the dispatch, so it must be exactly
     * what was delivered — an archive that differs from the delivery is
     * an archive nobody can check a run against.
     *
     * A refusal here refuses the DISPATCH. Falling back to writing the
     * prompt without the rules would be the original defect restored on
     * an error path, which is where defects prefer to live. */
    size_t delivered_len = 0;
    u->delivered = engine_prompt_compose(v->wire, u->prompt, &delivered_len);
    if (!u->delivered) {
        free(u->prompt);
        u->prompt = NULL;
        engine_emit(stderr,
                    "engine_unit: the composed prompt could not be "
                    "prepared for this engine; refusing dispatch\n");
        unit_refuse(u);
        return true;
    }

    /* The prompt is checked against the declared shape before it is
     * delivered. A prompt whose rules block, task, output protocol or
     * judging section is missing is not a weaker prompt — it is a
     * different job, and the work that comes back is evidence about
     * something nobody asked for. Refusing costs one run; dispatching
     * costs money and produces a receipt that means nothing. */
    struct engine_prompt_audit audit;
    if (!engine_prompt_audit_text(v->wire, u->delivered, &audit)) {
        char why[256];
        unit_audit_why(&audit, why, sizeof(why));
        free(u->delivered);
        u->delivered = NULL;
        free(u->prompt);
        u->prompt = NULL;
        engine_emit(stderr, "engine_unit: %s\n", why);
        unit_refuse(u);
        return true;
    }

    memset(u->prompt_path, 0, sizeof(u->prompt_path));
    if (u->o.state_dir && u->o.state_dir[0]
        && (size_t)snprintf(u->prompt_path, sizeof(u->prompt_path),
                            "%s/prompt.txt", u->o.state_dir)
               < sizeof(u->prompt_path))
        (void)engine_emit_file(u->prompt_path, u->delivered, delivered_len);
    /* NOT freed here: a CLI vendor whose row takes the prompt as an
     * ARGUMENT hands these exact bytes to exec, so they have to outlive
     * the dispatch. The file above stays the archived record either
     * way. */
    return false;
}

/* True when the request body could not be built and the turn is refused. */
static bool unit_body_refused(struct unit_run *u, char **body,
                              size_t *body_len)
{
    /* Only an HTTP dialect has a request document. A CLI engine reads
     * the prompt from the file written above and a fixture reads a
     * canned reply, so building a body for either would produce a
     * document nothing sends — and, for a vendor row with no default
     * model, a body with a null model field in it. Build it where it is
     * used and nowhere else. */
    if (u->v->wire != ENGINE_WIRE_OPENAI_CHAT)
        return false;
    const struct engine_call call = {
        .vendor            = u->v,
        .model             = u->o.model,
        .reasoning_effort  = u->o.reasoning_effort,
        .system_prompt     = engine_system_rules(),
        .user_prompt       = u->prompt,
        .max_output_tokens = 65536,
    };
    *body = engine_request_alloc(&call, body_len);
    if (*body)
        return false;
    free(u->delivered);
    u->delivered = NULL;
    free(u->prompt);
    u->prompt = NULL;
    engine_emit(stderr,
                "engine_unit: could not build the request body\n");
    unit_refuse(u);
    return true;
}

/* True when the turn loop must stop. */
static bool unit_send(struct unit_run *u)
{
    size_t body_len = 0;
    char *body = NULL;
    if (unit_body_refused(u, &body, &body_len))
        return true;
    free(u->prompt);
    u->prompt = NULL;

    const bool got = dispatch_with_retries(u->v, &u->o, body, body_len,
                                           u->prompt_path, u->delivered,
                                           u->workdir, &u->dr,
                                           &u->invocations);
    free(body);
    free(u->delivered);
    u->delivered = NULL;
    if (!got) {
        unit_refuse(u);
        return true;
    }
    return false;
}

static void unit_report_reply(const struct unit_run *u)
{
    const struct engine_reply *reply = &u->dr.reply;
    /* Archive the raw completion before any envelope parsing touches
     * it. A FAIL(NO-CHANGE) verdict alone cannot say whether the model
     * proposed nothing, proposed something the envelope parser refused,
     * or never came back with the shape this harness expects —
     * reply.txt lets a human read exactly what the model said and
     * answer that by hand. */
    if (u->o.state_dir && u->o.state_dir[0]) {
        char reply_path[1024];
        if ((size_t)snprintf(reply_path, sizeof(reply_path),
                             "%s/reply.txt", u->o.state_dir)
                   < sizeof(reply_path))
            (void)engine_emit_file(reply_path,
                                   reply->text ? reply->text : "",
                                   reply->text_len);
    }

    if (reply->usage.tokens_known || reply->usage.cost_known)
        engine_emit(stdout,
                    "  spend:      prompt=%lld completion=%lld "
                    "cost_usd=%s%.6f\n",
                    (long long)reply->usage.prompt_tokens,
                    (long long)reply->usage.completion_tokens,
                    reply->usage.cost_known ? "" : "unreported:",
                    reply->usage.cost_usd);
    else
        engine_emit(stdout, "  spend:      not reported by %s\n", u->v->id);
}

static bool unit_cost_capped(const struct unit_run *u)
{
    /* For an engine that edits in place the cap is checked after those
     * edits exist. REFUSED here skips the apply and the gate, and nothing
     * reverts the worktree: it keeps the edits for the caller to inspect
     * or discard. */
    if (u->o.max_cost_usd > 0.0 && u->dr.reply.usage.cost_known
        && u->dr.reply.usage.cost_usd > u->o.max_cost_usd) {
        engine_emit(stderr,
                    "engine_unit: the reported spend exceeded "
                    "--max-cost-usd; a CLI engine may have edited the "
                    "worktree in place, and those edits were not "
                    "reverted\n");
        return true;
    }
    return false;
}

static void unit_parse_refused(struct unit_run *u, int turn,
                               const char *applied_path)
{
    if (applied_path[0])
        (void)engine_emit_file(applied_path,
            "PARSE_REFUSED\nthe envelope parser rejected this "
            "reply (a marker rule was violated or an "
            "envelope was left open); see reply.txt for the exact text "
            "and stderr of this run for which check fired.\n",
            strlen("PARSE_REFUSED\nthe envelope parser rejected "
                   "this reply (a marker rule was violated or an "
                   "envelope was left open); see reply.txt for "
                   "the exact text and stderr of this run for "
                   "which check fired.\n"));
    engine_emit(stderr,
                "engine_unit: turn %d's reply was refused by the "
                "envelope parser; nothing was applied\n", turn);
    (void)snprintf(u->gate_tail, sizeof(u->gate_tail),
                  "Your last reply was refused by the envelope "
                  "parser (a marker rule was violated or an "
                  "envelope was left open); nothing from it was "
                  "applied. See the output protocol again and "
                  "send the whole reply, corrected.");
    u->have_gate_tail = true;
}

static void unit_note_parsed(const char *applied_path,
                             const struct engine_patch *patch)
{
    char desc[4096];
    const size_t n =
        engine_patch_describe(patch, desc, sizeof(desc));
    char header[128];
    const int hn = snprintf(header, sizeof(header),
                            "PARSED %zu file(s)\n",
                            patch->count);
    char buf[4096 + 128];
    size_t used = 0;
    if (hn > 0 && (size_t)hn < sizeof(buf)) {
        memcpy(buf, header, (size_t)hn);
        used = (size_t)hn;
    }
    if (n > 0 && used + n < sizeof(buf)) {
        memcpy(buf + used, desc, n);
        used += n;
    } else if (patch->count == 0) {
        static const char none[] =
            "(the reply proposed no changes)\n";
        if (used + sizeof(none) - 1 < sizeof(buf)) {
            memcpy(buf + used, none, sizeof(none) - 1);
            used += sizeof(none) - 1;
        }
    }
    (void)engine_emit_file(applied_path, buf, used);
}

static void unit_shrink_refused(struct unit_run *u, int turn,
                                const char *applied_path, const char *shrink)
{
    if (applied_path[0]) {
        char msg[768];
        const int mn = snprintf(msg, sizeof(msg),
            "SHRINK_REFUSED\n%s\n", shrink);
        if (mn > 0)
            (void)engine_emit_file(applied_path, msg,
                (size_t)mn < sizeof(msg) ? (size_t)mn
                                          : sizeof(msg) - 1);
    }
    engine_emit(stderr,
               "engine_unit: turn %d's reply was refused "
               "before apply: %s\n", turn, shrink);
    (void)snprintf(u->gate_tail, sizeof(u->gate_tail),
                  "Your last reply was refused before "
                  "anything was written: %s", shrink);
    u->have_gate_tail = true;
}

/* Returns true when the apply itself failed; *refused is set when the reply
 * was turned away before anything was written. */
static bool unit_apply(struct unit_run *u, int turn, bool *refused)
{
    /* Apply. A CLI engine has already edited the worktree; an API
     * engine's reply carries file bodies. Either way the NEXT step
     * measures the diff. */
    if (u->v->delivery != ENGINE_DELIVERS_ENVELOPE)
        return false;
    struct engine_patch patch;
    char applied_path[1024] = {0};
    if (u->o.state_dir && u->o.state_dir[0])
        (void)snprintf(applied_path, sizeof(applied_path),
                      "%s/applied.txt", u->o.state_dir);

    if (!engine_patch_parse(u->dr.reply.text, u->dr.reply.text_len,
                            &patch)) {
        unit_parse_refused(u, turn, applied_path);
        *refused = true;
        return false;
    }
    engine_emit(stdout, "  reply:      %zu file(s) proposed\n",
               patch.count);
    if (applied_path[0])
        unit_note_parsed(applied_path, &patch);
    bool apply_failed = false;
    const char *shrink = patch_shrink_reason(u->workdir, &patch);
    if (shrink) {
        unit_shrink_refused(u, turn, applied_path, shrink);
        *refused = true;
        engine_patch_free(&patch);
    } else if (!apply_patch(u->workdir, &patch)) {
        apply_failed = true;
    }
    engine_patch_free(&patch);
    return apply_failed;
}

static void unit_add_proof_ms(struct unit_run *u)
{
    if (u->cumulative_proof_ms >= 0 && u->proof_latency_ms >= 0 &&
        u->cumulative_proof_ms <= INT64_MAX - u->proof_latency_ms)
        u->cumulative_proof_ms += u->proof_latency_ms;
    else
        u->cumulative_proof_ms = ENGINE_RECEIPT_UNREPORTED;
}

static void unit_run_proof(struct unit_run *u)
{
    char gate_log[1024] = {0};
    if (u->o.state_dir && u->o.state_dir[0])
        (void)snprintf(gate_log, sizeof(gate_log), "%s/gate.log",
                      u->o.state_dir);
    u->gate_tail[0] = '\0';
    const int64_t proof_started_ns = clock_now_monotonic_ns();
    (void)run_gate(&u->o, u->workdir, &u->gate, &u->timed_out,
                  gate_log[0] ? gate_log : NULL, u->gate_tail,
                  sizeof(u->gate_tail));
    /* A concurrent worktree rewrote the build-epoch lease out from
     * under this run (see env_epoch_race in engine/engine_verdict.h):
     * the harness raced itself, not a fault in the model's reply.
     * Retry the SAME gate once, on the SAME diff, before this is
     * ever turned into a verdict — a race that clears on retry must
     * never cost the unit a REFUSED that reads as the model's
     * fault. */
    if (u->gate.env_epoch_race) {
        engine_emit(stdout,
                    "  gate:       build-epoch race detected "
                    "(environment, not the model); retrying the "
                    "gate once\n");
        (void)run_gate(&u->o, u->workdir, &u->gate, &u->timed_out,
                      gate_log[0] ? gate_log : NULL, u->gate_tail,
                      sizeof(u->gate_tail));
    }
    u->proof_latency_ms =
        (clock_now_monotonic_ns() - proof_started_ns) / 1000000;
    unit_add_proof_ms(u);
    u->have_gate_tail = u->gate_tail[0] != '\0';
    engine_emit(stdout,
                "  gate:       verdict_line=%s mode=%s groups_ran=%ld "
                "groups_failed=%ld\n",
                u->gate.saw_verdict_line ? "yes" : "NO",
                u->gate.cached_mode ? "cached" : "cold", u->gate.groups_ran,
                u->gate.groups_failed);
}

static void unit_record_state(struct unit_run *u, int turn)
{
    /* Extract this turn's state independent of the envelope, per
     * engine/engine_state.h. A CLI wire never decodes reply text, so
     * there is nothing to extract from it — the model's own state, if
     * it left one anywhere the CLI printed, is not read here; that is a
     * scoping call, not an oversight: see the CLI OUTPUT PROTOCOL text,
     * which tells it to edit the worktree and print nothing. */
    size_t extracted_len = 0;
    if (u->dr.reply.text
        && engine_state_extract(u->dr.reply.text, u->dr.reply.text_len,
                                u->turn_state, sizeof(u->turn_state),
                                &extracted_len)) {
        u->have_turn_state = true;
        u->state_updated_last = true;
    } else {
        u->state_updated_last = false;
        /* Carried forward unchanged: turn_state/have_turn_state are
         * simply left as they were. */
    }
    if (u->o.state_dir && u->o.state_dir[0]) {
        char state_path[1024];
        if ((size_t)snprintf(state_path, sizeof(state_path),
                             "%s/state.txt", u->o.state_dir)
                   < sizeof(state_path))
            (void)engine_emit_file(state_path,
                                   u->have_turn_state ? u->turn_state : "",
                                   u->have_turn_state ? strlen(u->turn_state)
                                                      : 0);
    }
    engine_emit(stdout, "  state:      %zu byte(s), %s\n",
               u->have_turn_state ? strlen(u->turn_state) : 0,
               u->state_updated_last ? "updated by the model"
                                     : "not updated by the model");
    engine_emit(stdout, "  turn %d/%d:   %s\n", turn, u->o.turns,
               engine_verdict_name(u->verdict));
}

/* The stages of one turn after the reply is in hand. True when the loop must
 * stop. */
static bool unit_judge(struct unit_run *u, int turn, bool refused)
{
    u->changed_known = true;
    engine_emit(stdout,
                "  diff:       %zu changed path(s) in the worktree\n",
                u->changed);

    u->proof_latency_ms = 0;
    /* REPORT success is determined by effect, not by an unrelated gate.
     * In particular, do not spend a group run after observing a report
     * edit that is already a failure. */
    if (unit_should_gate(u->effect, refused, u->o.no_group, u->changed))
        unit_run_proof(u);

    u->verdict = unit_turn_verdict(u->effect, refused, &u->dr.reply,
                                   &u->gate, u->changed, u->timed_out,
                                   !u->o.no_group, u->gate_tail,
                                   sizeof(u->gate_tail), &u->have_gate_tail);
    unit_record_state(u, turn);
    return unit_turn_finished(u->verdict, turn, u->o.turns);
}

/* One pass of the turn loop. True when the loop must stop. */
static bool unit_turn(struct unit_run *u, int turn)
{
    u->changed_known = false;
    if (turn > 1 && unit_prepare_turn(u, turn))
        return true;
    if (unit_deliver(u) || unit_send(u))
        return true;
    unit_report_reply(u);
    if (unit_cost_capped(u)) {
        unit_refuse(u);
        return true;
    }
    bool refused = false;
    if (unit_apply(u, turn, &refused)) {
        unit_refuse(u);
        return true;
    }
    if (!worktree_changed_files(u->workdir, &u->changed)) {
        engine_emit(stderr,
                    "engine_unit: refusing verdict because git status "
                    "could not establish a complete changed-file count\n");
        unit_refuse(u);
        return true;
    }
    return unit_judge(u, turn, refused);
}

static int unit_finish(struct unit_run *u)
{
    const int64_t unit_elapsed_ms =
        (clock_now_monotonic_ns() - u->unit_started_ns) / 1000000;
    const bool needs_operator =
        u->have_turn_state
        && engine_state_next_is_operator(u->turn_state,
                                         strlen(u->turn_state));
    if (needs_operator)
        engine_emit(stdout,
                    "engine_unit: needs_operator=true — the unit's state "
                    "block names its next step as an operator action; see "
                    "state.txt\n");
    write_receipt(&u->o, u->v, &u->dr.reply.usage, &u->dr.cli_observation,
                  u->dr.reply.model,
                  &u->gate, u->changed, u->changed_known,
                  u->dr.attempts, u->dr.dispatch_latency_ms,
                  u->proof_latency_ms,
                  unit_elapsed_ms,
                  u->verdict,
                  u->have_turn_state ? strlen(u->turn_state) : 0,
                  u->state_updated_last, u->compactions, needs_operator,
                  u->invocations.totals_ambiguous);
    const bool durable_receipt = append_unit_receipt(
        &u->o, u->v, &u->dr.reply.usage, &u->dr.cli_observation,
        u->dr.reply.model, &u->gate,
        u->changed, u->changed_known, u->dr.attempts,
        u->dr.dispatch_latency_ms,
        u->proof_latency_ms,
        u->cumulative_proof_ms, unit_elapsed_ms, u->dr.http_status,
        u->verdict, u->task_sha3_hex, u->start_head, &u->invocations);
    if (!durable_receipt)
        engine_emit(stderr,
                    "engine_unit: authoritative invocation receipt was "
                    "refused; this run cannot claim complete accounting\n");
    unit_ledger_row(&u->o, u->v, &u->dr.reply.usage, &u->dr.cli_observation,
                    u->dr.dispatch_latency_ms + u->proof_latency_ms,
                    u->task_sha3_hex);
    if (durable_receipt)
        engine_emit(stdout, "engine_unit: %s\n",
                    engine_verdict_name(u->verdict));
    else
        engine_emit(stdout, "engine_unit: RECEIPT_REFUSED (gate verdict %s)\n",
                    engine_verdict_name(u->verdict));
    engine_emit(stdout, "  review the diff before anything else: git -C %s diff\n",
                u->workdir);
    engine_reply_free(&u->dr.reply);
    engine_secret_clear();
    free(u->prompt);
    free(u->delivered);
    free(u->task);
    free(u->brief);
    return durable_receipt && !u->dispatch_failed &&
                   engine_verdict_is_terminal(u->verdict) ? 0 : 1;
}

int main(int argc, char **argv)
{
    struct unit_run u = {0};
    if (!parse_args(argc, argv, &u.o))
        return 2;
    int rc = unit_setup_check(&u);
    if (rc >= 0)
        return rc;
    rc = unit_load_inputs(&u);
    if (rc >= 0)
        return rc;
    if (u.o.dry_run) {
        unit_dry_run(&u);
        unit_release(&u);
        return 0;
    }
    rc = unit_preflight_gate(&u);
    if (rc >= 0)
        return rc;
    rc = unit_preflight_workspace(&u);
    if (rc >= 0)
        return rc;
    unit_augment_task(&u);

    /* ── the turn loop ────────────────────────────────────────────────────
     *
     * A unit gets up to --turns tries at the SAME worktree: turn 2 sees
     * whatever turn 1 already wrote, because a repair is a continuation of
     * one piece of work, not a fresh one. What used to start each of those
     * turns blind is fixed here: every turn after the first carries forward
     * the model's own <state> block (engine/engine_state.h) plus the
     * previous gate's feedback, instead of nothing at all. The loop stops
     * on a terminal verdict (PASS or REPORTED), or after the last turn; a
     * unit that never reaches one still gets judged and receipted there.
     */
    unit_loop_init(&u);
    for (int turn = 1; turn <= u.o.turns; turn++)
        if (unit_turn(&u, turn))
            break;
    return unit_finish(&u);
}
