/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: `z23-lint run` — the C23 lint driver behind `make lint`, `lint-fast` and `lint-land`.
 *
 *   z23-lint run [--jobs N] [--land-prologue] [--bin-dir DIR] [--list] [--print-command GATE]
 *                [--changed-files=PATH | --base=COMMIT] GATE...
 *
 * Runs each gate's command from the compiled table gate_commands.def (a gate
 * absent there asks gates.def) with fork/execvp and no shell, up to --jobs at
 * a time, the long poles first (the list and its dispatch are run_drive.c's),
 * and prints the PASS/FAIL verdict lines, `lint timing` table and FAIL
 * logs the land queue and fleet readers parse. A changed-path scope
 * (--changed-files, or --base derived from the worktree) reaches only gates
 * the table marks per-file-deterministic (LINT_ROW_FILES) whose own source
 * matches the merge-base; every other gate, and any scope-free run, stays
 * whole-tree. Env: ZCL_LINT_JOBS,
 * ZCL_LINT_BUDGET_SEC, ZCL_LINT_TIMING_DIR, ZCL_LINT_VERBOSE,
 * ZCL_LINT_INVENTORY_TOOL, ZCL_HOST_JOBS (nested sweep worker counts).
 * Exit: 0 every gate passed, 1 a gate failed (all still run) or the
 * inventory pregeneration failed, 2 misuse.
 */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lintc.h"
#include "lintc_commands.h"
#include "lintc_env.h"
#include "run_priv.h"
#if defined(_WIN32)
#include "platform/logical_cpu.h"
#include <io.h>
#include <windows.h>
#endif

enum { DEFAULT_JOBS = 8, DEFAULT_BUDGET = 75, DEFAULT_HOST = 8 };

static struct lr_table g_table;

/* Land scheduling only. Membership still comes from LINT_LAND_GATES. */
static const char k_land_pro[] = "check-kpi-floor check-cyclomatic-complexity"
                                 " check-hardening-ratchet check-raw-malloc check-no-operator-paths";
static const char k_serial_pro[] = " check-git-hooks-installed check-build-epoch-integrity ";
/* Indexed readers need a stable depfile set after the build-producing gates. */
static const char k_serial_epi[] = " check-codeindex-coverage check-cookbook check-hotswap-candidates-ledger ";
/* The long-pole list is the scheduler's: the lint_run tests link the driver
 * without this file and prove that order there. */
extern const char lr_poles[];

static const char *g_run_changed;
static char g_run_diff[8192];
static int g_run_diff_ok;

static int resolve_default(void *ctx, const char *gate, char *cmd, size_t cap)
{
    const struct lr_table_row *row = lr_table_find(ctx, gate);
    if (!row)
        return lint_gate_command(gate, cmd, cap);
    int n = snprintf(cmd, cap, "%s", row->cmd);
    return n < 0 || (size_t)n >= cap ? 2 : 0;
}

/* Append --changed-files only for a per-file gate whose source matches the
 * base. Other gates, and a gate whose own source differs, stay whole-tree. */
static int resolve_with_changed(void *ctx, const char *gate, char *cmd, size_t cap)
{
    int rc = resolve_default(ctx, gate, cmd, cap);
    if (rc != 0 || !g_run_changed || !g_run_changed[0])
        return rc;
    if (!lint_fast_gate_narrow(gate, 1)
        && !lint_fast_gate_narrow_names(gate, 1,
                                        g_run_diff_ok ? g_run_diff : NULL))
        return 0;
    return lint_fast_append_changed(cmd, cap, g_run_changed);
}

static bool all_digits(const char *s)
{
    if (!*s)
        return false;
    for (; *s; s++) {
        if (!isdigit((unsigned char)*s))
            return false;
    }
    return true;
}

/* V parsed as a small decimal; DFLT when unset, empty or not all digits. */
static int env_int(const char *v, int dflt)
{
    return (v && all_digits(v) && strlen(v) < 9) ? atoi(v) : dflt;
}

/* `${NAME:-value}`: set only when unset or empty. */
static void env_default(const char *name, const char *value)
{
    const char *v = getenv(name);
    if (!v || !*v)
        (void)lct_env_set(name, value, 1);
}

static bool wants(char *const *gates, int n, const char *name)
{
    for (int i = 0; i < n; i++) {
        if (strcmp(gates[i], name) == 0)
            return true;
    }
    return false;
}

static int clamp(int v, int lo, int hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

/* Nested sweeps get a bounded share (3/8 and 5/8 of the host). Standalone
 * linking owns its capped native default; the driver never injects one. */
static void setup_env(char *const *gates, int n, const char *bin_dir)
{
#if defined(_WIN32)
    /* Both shares saturate at 32 logical processors. Bound before multiplying. */
    uint32_t online = platform_logical_cpu_count();
    int host = online > 32 ? 32 : (int)online;
#else
    long host = sysconf(_SC_NPROCESSORS_ONLN);
#endif
    char buf[24];
    int sweep = env_int(getenv("ZCL_HOST_JOBS"), host > 0 ? (int)host : DEFAULT_HOST);
    if (wants(gates, n, "check-clang-portability")
        || wants(gates, n, "check-windows-cross-syntax")) {
        (void)snprintf(buf, sizeof buf, "%d", clamp(sweep * 3 / 8, 4, 12));
        env_default("ZCL_CC_JOBS", buf);
        (void)snprintf(buf, sizeof buf, "%d", clamp(sweep * 5 / 8, 6, 20));
        env_default("ZCL_WIN_CROSS_JOBS", buf);
    } else {
        env_default("ZCL_CC_JOBS", "1");
    }
    env_default("ZCL_FUZZ_REPLAY_JOBS", "1");
    (void)lct_env_set("ZCL_LINT_PRODUCTION_SCAN", "1", 1);
    (void)lct_env_set("ZCL_LINT_BIN_DIR", bin_dir, 1);
}

#if defined(_WIN32) && (defined(_UCRT) || defined(_MSC_VER))
#if defined(__MINGW32__)
/* MinGW declares the type but omits this UCRT thread-local setter. */
_CRTIMP _invalid_parameter_handler __cdecl
_set_thread_local_invalid_parameter_handler(_invalid_parameter_handler handler);
#endif

static void __cdecl invalid_standard_fd(const wchar_t *, const wchar_t *,
                                       const wchar_t *, unsigned int, uintptr_t)
{
}
#endif

static bool standard_open(int fd)
{
#if defined(_WIN32)
    DWORD flags;
    HANDLE h = GetStdHandle(fd == STDERR_FILENO ? STD_ERROR_HANDLE : STD_OUTPUT_HANDLE);
    if (!h || h == INVALID_HANDLE_VALUE || !GetHandleInformation(h, &flags))
        return false;
    /* A valid OS slot can outlive the CRT descriptor. */
#if defined(_UCRT) || defined(_MSC_VER)
    _invalid_parameter_handler previous =
        _set_thread_local_invalid_parameter_handler(invalid_standard_fd);
#endif
    intptr_t native = _get_osfhandle(fd);
#if defined(_UCRT) || defined(_MSC_VER)
    _set_thread_local_invalid_parameter_handler(previous);
#endif
    return (HANDLE)native == h;
#else
    return fcntl(fd, F_GETFD) >= 0;
#endif
}

/* Run PLAN with the driver's stdout parked, so the generator's own stdout
 * lands on stderr beside its diagnostics and can never pass for a verdict
 * line. A stdout that cannot be parked or put back fails the run: the
 * generator then does not start, or its own status is kept. */
static int run_parked(const struct lr_plan *plan)
{
    int rc;
    (void)fflush(NULL);
    /* With stderr closed the parked copy would take its descriptor, and the
     * generator's stdout would stay on the driver's own. stderr cannot say
     * so, so stdout does: nothing else is printed on it from here on. */
    if (!standard_open(STDERR_FILENO)) {
        (void)fputs("z23-lint run: cannot park stdout for inventory generation: "
                    "stderr is closed\n", stdout);
        return 1;
    }
#if defined(_WIN32)
    DWORD original_flags;
    if (!standard_open(STDOUT_FILENO) ||
        !GetHandleInformation(GetStdHandle(STD_OUTPUT_HANDLE), &original_flags)) {
        (void)fputs("z23-lint run: cannot park stdout for inventory generation: "
                    "stdout is closed\n", stderr);
        return 1;
    }
#endif
    int saved = dup(STDOUT_FILENO);
    if (saved < 0) {
        (void)fprintf(stderr, "z23-lint run: cannot park stdout for inventory generation: %s\n",
                      strerror(errno));
        return 1;
    }
#if defined(_WIN32)
    if (!SetHandleInformation((HANDLE)_get_osfhandle(saved), HANDLE_FLAG_INHERIT, 0)) {
        (void)fprintf(stderr, "z23-lint run: cannot protect saved stdout (error %lu)\n",
                      (unsigned long)GetLastError());
        (void)close(saved);
        return 1;
    }
#endif
    rc = dup2(STDERR_FILENO, STDOUT_FILENO) < 0 ? -1 : lr_run_plan(plan);
    if (rc < 0)
        (void)fprintf(stderr, "z23-lint run: cannot send inventory generation stdout to stderr: %s\n",
                      strerror(errno));
#if defined(_WIN32)
    if (fflush(stdout) != 0 && rc == 0)
        rc = 1;
#endif
    if (dup2(saved, STDOUT_FILENO) < 0) {
        (void)fprintf(stderr, "z23-lint run: cannot put stdout back after inventory generation: %s\n",
                      strerror(errno));
        rc = rc < 0 ? rc : 1;
    }
#if defined(_WIN32)
    else if (!SetHandleInformation((HANDLE)_get_osfhandle(STDOUT_FILENO),
                                   HANDLE_FLAG_INHERIT, original_flags)) {
        (void)fprintf(stderr, "z23-lint run: cannot restore stdout inheritance (error %lu)\n",
                      (unsigned long)GetLastError());
        rc = 1;
    }
#endif
    (void)close(saved);
    return rc < 0 ? 1 : rc;
}

/* Generate the capability inventory once before concurrent readers. */
static int pregen_inventory(const char *tool, char *const *gates, int n)
{
    char cmd[LR_PATH + 64], err[LR_ERR];
    struct lr_plan plan;
    if (!wants(gates, n, "check-capability-inventory-generated")
        && !wants(gates, n, "check-kpi-floor")
        && !wants(gates, n, "check-generated-artifact-contradictions"))
        return 0;
    (void)fputs("z23-lint run: generating build/gen/CAPABILITY_INVENTORY.jsonl before the gate pool\n", stderr);
    if (tool && *tool) {
        (void)lr_mkdir_p("build/gen");
        (void)snprintf(cmd, sizeof cmd, "\"%s\" build/gen/CAPABILITY_INVENTORY.jsonl .", tool);
    } else {
        (void)snprintf(cmd, sizeof cmd, "make -s --no-print-directory docs-capability-inventory");
    }
    if (lr_parse_command(cmd, NULL, &plan, err, sizeof err) != 0) {
        (void)fprintf(stderr, "z23-lint run: cannot generate the capability inventory (%s): %s\n",
                      cmd, err);
        return 1;
    }
    return run_parked(&plan);
}

/* Table gates absent from this run are named (non-fatal). */
static void note_unrequested(char *const *gates, int n)
{
    for (int i = 0; i < g_table.n; i++) {
        if (!wants(gates, n, g_table.rows[i].name))
            (void)fprintf(stderr, "z23-lint run: note \xe2\x80\x94 table gate '%s' not in "
                          "this run's gate list\n", g_table.rows[i].name);
    }
}

static int list_gates(void)
{
    const char *names[LR_TABLE_ROWS];
    for (int i = 0; i < g_table.n; i++)
        names[i] = g_table.rows[i].name;
    qsort(names, (size_t)g_table.n, sizeof names[0], lintc_strcmp_ptr);
    for (int i = 0; i < g_table.n; i++)
        puts(names[i]);
    return 0;
}

static int print_command(const char *gate)
{
    char cmd[LR_CMD];
    if (resolve_default(&g_table, gate, cmd, sizeof cmd) != 0)
        return 1;
    puts(cmd);
    return 0;
}

static int usage(int rc)
{
    (void)fputs("usage: z23-lint run [--jobs N] [--land-prologue] [--bin-dir DIR] [--list] "
                "[--print-command GATE] [--changed-files=PATH] "
                "[--base=COMMIT] GATE...\n",
                rc ? stderr : stdout);
    return rc;
}

struct run_args {
    int jobs;
    const char *bin_dir;
    char *gates[LR_MAX_GATES];
    int n;
    int mode;               /* 0 run, 1 list, 2 print-command, 3 help */
    const char *print_gate;
    const char *changed;
    const char *base;       /* --base=<commit>: derive the changed set here */
    const char *fast_pro;
};

static const char k_nomatch[] = "";

/* Value of `--opt V` or `--opt=V` at argv[*i]; NULL when missing. */
static const char *opt_value(int argc, char **argv, int *i, const char *opt)
{
    size_t n = strlen(opt);
    if (strcmp(argv[*i], opt) == 0)
        return *i + 1 < argc ? argv[++*i] : NULL;
    if (strncmp(argv[*i], opt, n) == 0 && argv[*i][n] == '=')
        return argv[*i] + n + 1;
    return k_nomatch;
}

static int parse_jobs(struct run_args *a, const char *v)
{
    if (!v || !all_digits(v) || strlen(v) > 6 || atoi(v) < 1) {
        (void)fprintf(stderr, "z23-lint run: --jobs must be a positive integer (got '%s')\n",
                      v ? v : "");
        return 2;
    }
    a->jobs = clamp(atoi(v), 1, LR_MAX_JOBS);
    return 0;
}

/* The two scope options, --changed-files and --base: each needs a value and
 * neither may be given beside the other. */
static int parse_scope(struct run_args *a, const char *v, int base)
{
    if (!v || !v[0]) {
        (void)fprintf(stderr, "z23-lint run: %s needs %s\n",
                      base ? "--base" : "--changed-files",
                      base ? "a commit" : "a path");
        return 2;
    }
    if (base ? a->changed != NULL : a->base != NULL) {
        (void)fprintf(stderr, "z23-lint run: --base and --changed-files are exclusive\n");
        return 2;
    }
    if (base)
        a->base = v;
    else
        a->changed = v;
    return 0;
}

static int parse_one(struct run_args *a, int argc, char **argv, int *i)
{
    const char *v;
    if ((v = opt_value(argc, argv, i, "--jobs")) != k_nomatch)
        return parse_jobs(a, v);
    if ((v = opt_value(argc, argv, i, "--bin-dir")) != k_nomatch) {
        a->bin_dir = v;
        return v ? 0 : 2;
    }
    if ((v = opt_value(argc, argv, i, "--changed-files")) != k_nomatch)
        return parse_scope(a, v, 0);
    if ((v = opt_value(argc, argv, i, "--base")) != k_nomatch)
        return parse_scope(a, v, 1);
    if (strcmp(argv[*i], "--land-prologue") == 0)
        a->fast_pro = k_land_pro;
    else if (strcmp(argv[*i], "--list") == 0)
        a->mode = 1;
    else if (strcmp(argv[*i], "--help") == 0 || strcmp(argv[*i], "-h") == 0)
        a->mode = 3;
    else if (strcmp(argv[*i], "--print-command") == 0 && *i + 1 < argc) {
        a->print_gate = argv[++*i];
        a->mode = 2;
    } else if (strncmp(argv[*i], "check-", 6) == 0) {
        if (a->n >= LR_MAX_GATES) {
            (void)fprintf(stderr, "z23-lint run: too many gates (at most %d)\n", LR_MAX_GATES);
            return 2;
        }
        a->gates[a->n++] = argv[*i];
    } else {
        (void)fprintf(stderr, "z23-lint run: unknown argument '%s'\n", argv[*i]);
        return 2;
    }
    return 0;
}

static int parse_args(struct run_args *a, int argc, char **argv)
{
    for (int i = 0; i < argc; i++) {
        int rc = parse_one(a, argc, argv, &i);
        if (rc != 0)
            return rc;
    }
    return 0;
}

/* The changed-path scope for this run: --changed-files names it directly,
 * --base derives it (tracked diff plus untracked paths). No scope, or a
 * derivation that fails, means whole-tree — never a partial scan. */
static const char *run_scope(const struct run_args *a)
{
    static char scope[LR_PATH];
    if (!a->base)
        return a->changed;
    if (lint_changed_scope_from_base(a->base, scope, sizeof scope) == 0)
        return scope;
    (void)fprintf(stderr, "z23-lint run: no changed set from --base=%s; "
                          "running whole-tree\n", a->base);
    return NULL;
}

/* Room for the artifact directory. The report appends "/last-run.json.<pid>.tmp"
 * to it inside its own LR_PATH buffers, so it cannot use a whole LR_PATH. */
enum { STATE_MAX = LR_PATH - 32 };

/* COPY takes SRC under FORMAT (its one %s), or names NAME as longer than
 * COPY has room for: 0 taken, 2 refused. A path that was cut would put a
 * run's artifacts, or a gate's rewritten command, somewhere else than was
 * asked. */
static int copy_under(char *copy, size_t cap, const char *src, const char *format,
                      const char *name)
{
    int n = snprintf(copy, cap, format, src);
    if (n >= 0 && (size_t)n < cap)
        return 0;
    (void)fprintf(stderr, "z23-lint run: %s is longer than %d characters\n",
                  name, (int)cap + 1 - (int)strlen(format));
    return 2;
}

/* The artifact directory: ZCL_LINT_TIMING_DIR, else .cache/lint-timing under
 * the checkout. 0, or 2 after naming the one that does not fit. */
static int timing_dir(const char *cwd, char *state, size_t cap)
{
    const char *dir = getenv("ZCL_LINT_TIMING_DIR");
    if (dir && *dir)
        return copy_under(state, cap, dir, "%s", "ZCL_LINT_TIMING_DIR");
    return copy_under(state, cap, cwd, "%s/.cache/lint-timing", "the checkout path");
}

/* Without Make's prepared source list the Windows sweep runs a nested
 * Make query. Keep it, and any table overrides, behind the epoch probes. */
static bool can_overlap_epoch(void)
{
    const char *sources = getenv("ZCL_WCS_NODE_C23_SRCS_FILE");
    return sources && *sources && !g_run_changed &&
           !lr_table_find(&g_table, "check-windows-cross-syntax") &&
           !lr_table_find(&g_table, "check-clang-portability");
}

static int start_run(const struct run_args *a)
{
    char state[STATE_MAX + 1], lint_bin[LR_PATH], cwd[PATH_MAX];
    struct lr_opts o;
    const char *inv = getenv("ZCL_LINT_INVENTORY_TOOL");
    char inv_copy[LR_PATH] = "";
    if (!getcwd(cwd, sizeof cwd)) {
        (void)fprintf(stderr, "z23-lint run: cannot read the checkout path: %s\n",
                      strerror(errno));
        return 2;
    }
    if (inv && copy_under(inv_copy, sizeof inv_copy, inv, "%s", "ZCL_LINT_INVENTORY_TOOL") != 0)
        return 2;
    (void)lct_env_unset("ZCL_LINT_INVENTORY_TOOL");
    if (timing_dir(cwd, state, sizeof state) != 0
        || copy_under(lint_bin, sizeof lint_bin, a->bin_dir, "%s/z23-lint", "--bin-dir") != 0)
        return 2;
    g_run_changed = run_scope(a);
    g_run_diff_ok = 0;
    g_run_diff[0] = '\0';
    if (g_run_changed && g_run_changed[0]) {
        char base[80];
        if (lint_fast_merge_base(base, sizeof base))
            g_run_diff_ok = lint_fast_diff_names(base, g_run_diff,
                                                 sizeof g_run_diff);
    }
    o = (struct lr_opts){ a->jobs, state, lint_bin, a->bin_dir,
                          env_int(getenv("ZCL_LINT_BUDGET_SEC"), DEFAULT_BUDGET),
                          getenv("ZCL_LINT_VERBOSE") && !strcmp(getenv("ZCL_LINT_VERBOSE"), "1"),
                          stdout, stderr, resolve_with_changed, &g_table,
                          k_serial_pro, k_serial_epi, lr_poles, can_overlap_epoch(), a->fast_pro };
    setup_env(a->gates, a->n, a->bin_dir);
    note_unrequested(a->gates, a->n);
    if (lr_inventory_prerequisite(inv_copy, a->bin_dir, a->gates, a->n))
        return lr_execute_with_prerequisite(&o, a->gates, a->n,
                                             "check-capability-inventory-generated");
    if (pregen_inventory(inv_copy, a->gates, a->n) != 0)
        return 1;
    return lr_execute(&o, a->gates, a->n);
}

int lint_run_main(int argc, char **argv)
{
    struct run_args a = { .jobs = env_int(getenv("ZCL_LINT_JOBS"), DEFAULT_JOBS), .bin_dir = "build/bin" };
    int rc = parse_args(&a, argc, argv);
    if (rc != 0)
        return rc;
    a.jobs = clamp(a.jobs, 1, LR_MAX_JOBS);
    if (a.mode == 3)
        return usage(0);
    if (lr_table_load(&g_table) != 0) {
        (void)fputs("z23-lint run: the compiled gate table gate_commands.def is oversized "
                    "or duplicated beyond its capacity\n", stderr);
        return 2;
    }
    if (a.mode == 1)
        return list_gates();
    if (a.mode == 2)
        return print_command(a.print_gate);
    if (a.n == 0) {
        (void)fputs("z23-lint run: no gates given\n", stderr);
        return 2;
    }
    return start_run(&a);
}
