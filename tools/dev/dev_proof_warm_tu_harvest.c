/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Post-land trusted origin/main warm-TU harvest orchestration. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#elif !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif
#include "dev_proof_warm_tu_harvest.h"
#include <stdio.h>

#if defined(__linux__)
#include "dev_proof.h"
#include "dev_proof_rootless_engine.h"
#include "devloop.h"
#include "platform/time_compat.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define HARVEST_TARGET_ENV "ZCL_DEV_WARM_HARVEST_TARGET"
#define HARVEST_TARGET_DEFAULT "dev-proof-bundle-prefork"
#define HARVEST_PLAN_TARGET "dev-proof-plan"
#define HARVEST_EPOCHS 2u
#define HARVEST_JOBS_MAX 64u
#define HARVEST_DIR_FLAGS (O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
#define HARVEST_PLAN_MS 120000
#define HARVEST_BUILD_MS 1800000
#define HARVEST_GIT_MS 60000

struct harvest_ctx {
    const char *store, *worktree, *state, *oid, *compiler;
    uint8_t system_id[32];
    struct zcl_dev_proof_build_identity_v1 build;
    struct zcl_dev_rootless_engine_policy engine;
    char epochs[HARVEST_EPOCHS][160];
    size_t epoch_count;
    struct zcl_dev_warm_tu_ledger observed;
    char recipes_dir[PATH_MAX], obs_path[PATH_MAX + 64];
    struct zcl_dev_warm_tu_harvest_report report;
    struct zcl_frame scratch;
    bool polluted;
    unsigned jobs;
};

static bool fail(char *why, size_t cap, const char *code)
{
    if (why && cap) (void)snprintf(why, cap, "%s", code);
    return false;
}

/* The driver runs outside candidate confinement: ZCL_DEV_PROOF_ROOTLESS
 * marks a confined proof child, while a set warm store alone must not make
 * the trusted driver refuse itself. */
static bool harvest_driver_unconfined(void)
{
    const char *confined = getenv("ZCL_DEV_PROOF_ROOTLESS");
    return !confined || strcmp(confined, "1") != 0;
}

static bool harvest_oid_ok(const char *oid)
{
    size_t len = oid ? strlen(oid) : 0;
    if (len != 40 && len != 64) return false;
    for (size_t i = 0; i < len; ++i)
        if (!((oid[i] >= '0' && oid[i] <= '9') ||
              (oid[i] >= 'a' && oid[i] <= 'f'))) return false;
    return true;
}

static int harvest_walk_dir(const char *path, bool create)
{
    if (!path || path[0] != '/' || !path[1] || strlen(path) >= PATH_MAX)
        return -1;
    char parts[PATH_MAX];
    memcpy(parts, path + 1, strlen(path));
    int dir = open("/", HARVEST_DIR_FLAGS);
    for (char *part = parts, *slash; dir >= 0 && part; part = slash) {
        slash = strchr(part, '/');
        if (slash) *slash++ = 0;
        int next = -1;
        if (*part && strcmp(part, ".") && strcmp(part, "..")) {
            if (create && mkdirat(dir, part, 0700) != 0 && errno != EEXIST) {
                (void)close(dir);
                return -1;
            }
            next = openat(dir, part, HARVEST_DIR_FLAGS);
        } else errno = EINVAL;
        int saved = errno;
        (void)close(dir);
        errno = saved;
        dir = next;
    }
    return dir;
}

/* Open one file below a walked parent, never following a leaf symlink. */
static int harvest_open_file(const char *path, int flags, mode_t mode)
{
    const char *leaf = strrchr(path, '/');
    char parent[PATH_MAX];
    if (!leaf || !leaf[1]) return -1;
    size_t len = (size_t)(leaf - path);
    if (!len || len >= sizeof(parent)) return -1;
    memcpy(parent, path, len);
    parent[len] = 0;
    int dir = harvest_walk_dir(parent, false);
    if (dir < 0) return -1;
    int fd = openat(dir, leaf + 1, flags | O_NOFOLLOW | O_CLOEXEC, mode);
    int saved = errno;
    (void)close(dir);
    errno = saved;
    return fd;
}

static bool harvest_fd_private(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0700;
}

/* A canonical absolute directory owned by this effective uid at 0700. */
static bool harvest_dir_private(const char *path, bool create)
{
    int dir = harvest_walk_dir(path, create);
    if (dir < 0) return false;
    bool ok = harvest_fd_private(dir);
    (void)close(dir);
    return ok;
}

static bool harvest_result_ok(const struct zcl_devloop_process_result *r)
{
    return r->exit_code == 0 && !r->timed_out && !r->term_signal &&
        !r->cancelled && !r->output_truncated;
}

static bool harvest_git(const char *wt, const char *const args[],
    struct zcl_devloop_process_result *out)
{
    const char *argv[8] = {"git", "--no-pager", NULL};
    size_t n = 2;
    for (size_t i = 0; args && args[i] && n + 1 < sizeof(argv) / sizeof(argv[0]); ++i)
        argv[n++] = args[i];
    argv[n] = NULL;
    if (!zcl_devloop_process_run(wt, argv, HARVEST_GIT_MS, out) ||
        out->output_len >= sizeof(out->output))
        return false;
    out->output[out->output_len] = 0;
    return harvest_result_ok(out);
}

/* HEAD must equal the accepted origin/main tip with zero dirty or untracked
 * files: recipes are trusted only for the exact published tip bytes. */
static bool harvest_tip_clean(const char *wt, const char *oid,
    char *why, size_t cap)
{
    struct zcl_devloop_process_result head = {0}, status = {0};
    const char *rev[] = {"rev-parse", "HEAD", NULL};
    const char *clean[] = {"status", "--porcelain=v1", "--untracked-files=normal", NULL};
    if (!harvest_git(wt, rev, &head) || !harvest_git(wt, clean, &status))
        return fail(why, cap, "warm_harvest_worktree_git_failed");
    char *end = strchr(head.output, '\n');
    if (end) *end = 0;
    if (strcmp(head.output, oid) != 0)
        return fail(why, cap, "warm_harvest_worktree_head_mismatch");
    for (size_t i = 0; i < status.output_len; ++i)
        if (status.output[i] != '\n' && status.output[i] != ' ' &&
            status.output[i] != '\t')
            return fail(why, cap, "warm_harvest_worktree_dirty");
    return true;
}

static bool harvest_epoch_ok(const char *epoch)
{
    char absolute[PATH_MAX];
    if (!epoch || !*epoch || strlen(epoch) + 1 >= sizeof(absolute)) return false;
    (void)snprintf(absolute, sizeof(absolute), "/%s", epoch);
    return zcl_action_root_builtin_dir_canonical(absolute);
}

/* DEV_OBJ_DIR/TEST_OBJ_DIR plan lines name the epoch spellings that key the
 * producer ledgers, exactly as the warm bundle bridge reads them. */
static bool harvest_plan_epochs(const char *wt, char epochs[HARVEST_EPOCHS][160])
{
    static const char *const keys[] = {"DEV_OBJ_DIR=", "TEST_OBJ_DIR="};
    char path[PATH_MAX], line[512];
    int n = snprintf(path, sizeof(path), "%s/" ZCL_DEV_PROOF_PLAN_REL, wt);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    FILE *file = fopen(path, "r");
    if (!file) return false;
    size_t found = 0;
    bool ok = true;
    while (ok && fgets(line, sizeof(line), file)) {
        line[strcspn(line, "\r\n")] = 0;
        for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); ++k) {
            if (strncmp(line, keys[k], strlen(keys[k])) != 0) continue;
            if (found >= HARVEST_EPOCHS ||
                strlen(line + strlen(keys[k])) >= 160 ||
                snprintf(epochs[found], 160, "%s", line + strlen(keys[k])) >= 160 ||
                !harvest_epoch_ok(epochs[found]))
                ok = false;
            else ++found;
        }
    }
    int err = ferror(file);
    int closed = fclose(file);
    return closed == 0 && !err && ok && found;
}

static bool harvest_make(const char *wt, const char *const argv[],
    int timeout_ms, char *why, size_t cap)
{
    struct zcl_devloop_process_result result = {0};
    if (!zcl_devloop_process_run(wt, argv, timeout_ms, &result))
        return fail(why, cap, "warm_harvest_make_spawn_failed");
    if (!harvest_result_ok(&result)) {
        if (result.output_len && result.output_len < sizeof(result.output)) {
            result.output[result.output_len] = 0;
            fprintf(stderr, "warm TU harvest make: %s\n", result.output);
        }
        return fail(why, cap, result.timed_out ? "warm_harvest_make_timeout" :
            "warm_harvest_make_failed");
    }
    return true;
}

/* The pinned canonical compiler: the last word of CC, already spelled at its
 * realpath, matching what the producer and zcc observations both record. */
static bool harvest_compiler(char compiler[PATH_MAX])
{
    const char *cc = getenv("CC");
    if (cc) {
        const char *driver = strrchr(cc, ' ');
        if (driver) cc = driver + 1;
    }
    return cc && cc[0] == '/' && !strpbrk(cc, " \t") && strlen(cc) < PATH_MAX &&
        realpath(cc, compiler) != NULL && !strcmp(compiler, cc);
}

/* The bundle target is policy input, never trust input: every delta row is
 * still recompiled and sealed by the producer against the trusted tree. */
static const char *harvest_target(char *why, size_t cap)
{
    const char *target = getenv(HARVEST_TARGET_ENV);
    if (!target || !*target) return HARVEST_TARGET_DEFAULT;
    size_t len = strlen(target);
    if (len > 64) return NULL;
    for (size_t i = 0; i < len; ++i) {
        char c = target[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '%')) {
            (void)fail(why, cap, "warm_harvest_target_invalid");
            return NULL;
        }
    }
    return target;
}

static unsigned harvest_jobs_clamp(unsigned jobs)
{
    if (!jobs) return 1;
    return jobs > HARVEST_JOBS_MAX ? HARVEST_JOBS_MAX : jobs;
}

/* Canonical, private, euid-owned store and canonical worktree and state. */
static bool harvest_gate_paths(struct harvest_ctx *h, const char *store,
    const char *worktree, const char *state, char *why, size_t cap)
{
    int n;
    if (store[0] != '/' || !zcl_action_root_builtin_dir_canonical(store))
        return fail(why, cap, "warm_harvest_store_not_canonical");
    if (!harvest_dir_private(store, false))
        return fail(why, cap, "warm_harvest_store_not_private");
    if (worktree[0] != '/' || !zcl_action_root_builtin_dir_canonical(worktree))
        return fail(why, cap, "warm_harvest_worktree_not_canonical");
    if (state[0] != '/' || !zcl_action_root_builtin_dir_canonical(state))
        return fail(why, cap, "warm_harvest_state_not_canonical");
    n = snprintf(h->recipes_dir, sizeof(h->recipes_dir), "%s/tu-recipes", store);
    if (n < 0 || (size_t)n >= sizeof(h->recipes_dir))
        return fail(why, cap, "warm_harvest_store_path_long");
    return true;
}

static bool harvest_gate(struct harvest_ctx *h, const char *store,
    const char *worktree, const char *state, const char *oid,
    unsigned jobs, char *why, size_t cap)
{
    const char *armed = getenv("ZCL_DEV_PROOF_WARM_STORE");
    if (!store || !worktree || !state || !oid || !why || !cap)
        return fail(why, cap, "warm_harvest_arguments");
    if (!harvest_oid_ok(oid)) return fail(why, cap, "warm_harvest_oid_invalid");
    if (!harvest_driver_unconfined()) return fail(why, cap, "warm_harvest_driver_confined");
    if (!armed || strcmp(armed, store) != 0)
        return fail(why, cap, "warm_harvest_store_not_armed");
    if (!harvest_gate_paths(h, store, worktree, state, why, cap)) return false;
    h->store = store;
    h->worktree = worktree;
    h->state = state;
    h->oid = oid;
    h->jobs = harvest_jobs_clamp(jobs);
    return true;
}

/* Synthesize the exact candidate policy the next proof would grant and keep
 * it for every producer call: recipe_policy_safe then proves the store and
 * the canonical compiler share no path with any candidate grant. */
static bool harvest_policy(struct harvest_ctx *h, char *why, size_t cap)
{
    char logs[PATH_MAX];
    int n = snprintf(logs, sizeof(logs), "%s/logs", h->state);
    if (n < 0 || (size_t)n >= sizeof(logs) ||
        !zcl_action_root_builtin_dir_canonical(logs))
        return fail(why, cap, "warm_harvest_logs_missing");
    char policy_why[256] = {0};
    if (!zcl_dev_rootless_build_policy(h->worktree, logs, NULL, h->state,
        &h->engine, policy_why, sizeof(policy_why))) {
        fprintf(stderr, "warm TU harvest policy: %s\n", policy_why);
        return fail(why, cap, "warm_harvest_policy_failed");
    }
    return true;
}

/* Verify the tip, build the proof plan, capture the build identity, and
 * read the epoch set that keys the producer ledgers. */
static bool harvest_prepare(struct harvest_ctx *h, char *why, size_t cap)
{
    char compiler[PATH_MAX];
    const char *plan[] = {"/usr/bin/env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
        "-u", "MAKEOVERRIDES", "make", "--no-print-directory",
        HARVEST_PLAN_TARGET, NULL};
    if (!harvest_tip_clean(h->worktree, h->oid, why, cap)) return false;
    if (!harvest_policy(h, why, cap)) return false;
    if (!harvest_compiler(compiler))
        return fail(why, cap, "warm_harvest_compiler_not_canonical");
    h->polluted = true;
    if (!harvest_make(h->worktree, plan, HARVEST_PLAN_MS, why, cap)) return false;
    if (!harvest_plan_epochs(h->worktree, h->epochs))
        return fail(why, cap, "warm_harvest_plan_epochs");
    h->epoch_count = 0;
    for (size_t i = 0; i < HARVEST_EPOCHS; ++i)
        if (h->epochs[i][0]) ++h->epoch_count;
    if (!zcl_dev_proof_build_identity_v1_capture(h->worktree, &h->build,
        why, cap))
        return fail(why, cap, "warm_harvest_build_identity");
    if (!zcl_dev_rootless_warm_build_system_id(&h->build, h->system_id))
        return fail(why, cap, "warm_harvest_build_system_id");
    h->compiler = zcl_frame_strndup(&h->scratch, compiler, PATH_MAX, "compiler");
    return h->compiler != NULL;
}

/* Seed every prior verified TU into the worktree first: Make then compiles
 * only the delta and the observation ledger names exactly those rows. */
static void harvest_seed(struct harvest_ctx *h)
{
    for (size_t i = 0; i < h->epoch_count; ++i) {
        struct zcl_dev_warm_tu_producer producer = {h->store, h->worktree,
            h->epochs[i], h->compiler, h->system_id, &h->engine.policy};
        (void)zcl_dev_warm_tu_seed_produced(&producer);
    }
}

static bool harvest_obs_create(struct harvest_ctx *h)
{
    static atomic_uint sequence;
    unsigned serial = atomic_fetch_add_explicit(&sequence, 1, memory_order_relaxed);
    int n = snprintf(h->obs_path, sizeof(h->obs_path), "%s/.obs-%ld-%u.jsonl",
        h->recipes_dir, (long)getpid(), serial);
    if (n < 0 || (size_t)n >= sizeof(h->obs_path)) return false;
    int fd = harvest_open_file(h->obs_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0600 && st.st_nlink == 1 && fsync(fd) == 0;
    return close(fd) == 0 && ok;
}

static bool harvest_build_make(struct harvest_ctx *h, char *why, size_t cap)
{
    char jobs[16], ledger_env[PATH_MAX + 40];
    const char *target = harvest_target(why, cap);
    if (!target) return false;
    (void)snprintf(jobs, sizeof(jobs), "-j%u", h->jobs);
    int n = snprintf(ledger_env, sizeof(ledger_env), "ZCC_OBSERVE_LEDGER=%s",
        h->obs_path);
    if (n < 0 || (size_t)n >= sizeof(ledger_env))
        return fail(why, cap, "warm_harvest_obs_path_long");
    const char *argv[] = {"/usr/bin/env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
        "-u", "MAKEOVERRIDES", ledger_env, "ZCC_KEEP_SYSTEM_DEPS=1", "make",
        "--no-print-directory", jobs, target, "ZCL_TEST_WERROR=1", NULL};
    return harvest_make(h->worktree, argv, HARVEST_BUILD_MS, why, cap);
}

/* One exclusive producer lock spans seed and observation so a concurrent
 * harvest or bootstrap serializes against a half-seeded tree; the merge
 * below takes its own lock, so this one is released first. */
static bool harvest_observe(struct harvest_ctx *h, char *why, size_t cap)
{
    int dir = harvest_walk_dir(h->recipes_dir, true);
    if (dir < 0 || !harvest_fd_private(dir))
        return fail(why, cap, "warm_harvest_recipes_dir");
    int rc;
    do { rc = flock(dir, LOCK_EX); } while (rc != 0 && errno == EINTR);
    bool ok = rc == 0;
    if (ok) harvest_seed(h);
    if (ok && !harvest_obs_create(h)) {
        (void)fail(why, cap, "warm_harvest_obs_create");
        ok = false;
    }
    if (ok) {
        h->polluted = true;
        ok = harvest_build_make(h, why, cap);
    }
    (void)flock(dir, LOCK_UN);
    (void)close(dir);
    return ok;
}

/* The observation ledger stays private and parse-clean; skipped lines mean
 * tampering or truncation, so the whole harvest fails closed. */
static bool harvest_obs_load(struct harvest_ctx *h, char *why, size_t cap)
{
    int fd = harvest_open_file(h->obs_path, O_RDONLY, 0);
    if (fd < 0) return fail(why, cap, "warm_harvest_obs_open");
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
        (st.st_mode & 07777) == 0600 && st.st_nlink == 1;
    (void)close(fd);
    if (!ok) return fail(why, cap, "warm_harvest_obs_not_private");
    if (!zcl_dev_warm_tu_ledger_load(h->obs_path, &h->observed))
        return fail(why, cap, "warm_harvest_obs_ledger");
    if (h->observed.skipped) return fail(why, cap, "warm_harvest_obs_skipped");
    return true;
}

/* Strip `<cwd>/` and `<epoch>/` from one published output spelling; the
 * producer revalidates every resulting path. */
static bool harvest_epoch_path(const char *path, const char *cwd,
    const char *epoch, char out[PATH_MAX])
{
    size_t len = strlen(cwd);
    if (path && path[0] == '/') {
        if (strncmp(path, cwd, len) || path[len] != '/') return false;
        path += len + 1;
    }
    len = strlen(epoch);
    if (!path || strncmp(path, epoch, len) || path[len] != '/') return false;
    int n = snprintf(out, PATH_MAX, "%s", path + len + 1);
    return n > 0 && (size_t)n < PATH_MAX;
}

/* The worktree-relative source spelling, refusing a foreign absolute path. */
static bool harvest_source_path(const char *cwd, const char *path,
    char out[PATH_MAX])
{
    size_t len = strlen(cwd);
    if (path && path[0] == '/') {
        if (strncmp(path, cwd, len) || path[len] != '/') return false;
        path += len + 1;
    }
    if (!path || !*path) return false;
    int n = snprintf(out, PATH_MAX, "%s", path);
    return n > 0 && (size_t)n < PATH_MAX;
}

static void harvest_row_argv(const struct zcl_dev_warm_tu_ledger_entry *row,
    const char **argv, const char *object, const char *dep)
{
    for (size_t i = 0; i < row->argc; ++i) {
        argv[i] = row->argv[i];
        if (i && !strcmp(row->argv[i - 1], "-o")) argv[i] = object;
        if (i && !strcmp(row->argv[i - 1], "-MF")) argv[i] = dep;
    }
}

/* One ledger row as a fresh recipe for epoch i: the published spellings
 * become the unit and the recorded -o/-MF operands relocate to the
 * epoch-joined outputs, because a driver-side zcc observation records its
 * private staging spellings. This is munging only: the producer revalidates
 * every spelling, the driver pin, and the rederived action root. */
static bool harvest_row_recipe(struct harvest_ctx *h, size_t i,
    const struct zcl_dev_warm_tu_ledger_entry *row,
    struct zcl_dev_warm_tu_recipe *recipe)
{
    char object[PATH_MAX], dep[PATH_MAX], source[PATH_MAX];
    char joined[PATH_MAX * 2];
    if (!row->keep_system_deps || row->argc < 2 || row->argc > 256)
        return false;
    const char *epoch = h->epochs[i];
    if (!harvest_epoch_path(row->published_object, row->cwd, epoch, object) ||
        !harvest_epoch_path(row->published_depfile, row->cwd, epoch, dep) ||
        !harvest_source_path(row->cwd, row->source, source))
        return false;
    const char **argv = zcl_frame_calloc(&h->scratch, row->argc + 1,
        sizeof(*argv), "row argv");
    char *unit_object = zcl_frame_strndup(&h->scratch, object, PATH_MAX, "unit object");
    char *unit_dep = zcl_frame_strndup(&h->scratch, dep, PATH_MAX, "unit depfile");
    char *unit_source = zcl_frame_strndup(&h->scratch, source, PATH_MAX, "unit source");
    if (snprintf(joined, sizeof(joined), "%s/%s", epoch, object) >= (int)sizeof(joined))
        return false;
    char *argv_object = zcl_frame_strndup(&h->scratch, joined, PATH_MAX, "argv output");
    if (snprintf(joined, sizeof(joined), "%s/%s", epoch, dep) >= (int)sizeof(joined))
        return false;
    char *argv_dep = zcl_frame_strndup(&h->scratch, joined, PATH_MAX, "argv depfile");
    if (!argv || !unit_object || !unit_dep || !unit_source || !argv_object || !argv_dep)
        return false;
    harvest_row_argv(row, argv, argv_object, argv_dep);
    const struct zcl_dev_warm_tu_epoch_unit unit = {epoch, unit_object, unit_dep,
        unit_source};
    *recipe = (struct zcl_dev_warm_tu_recipe){unit, argv, row->argc};
    return true;
}

/* Observed rows under one epoch become fresh recipes; a row naming another
 * epoch or another driver is out of scope and simply stays cold. */
static bool harvest_delta_recipes(struct harvest_ctx *h, size_t i,
    struct zcl_dev_warm_tu_recipe **delta_out, size_t *count_out)
{
    struct zcl_dev_warm_tu_recipe *delta = zcl_frame_calloc(&h->scratch,
        h->observed.count, sizeof(*delta), "harvest delta recipes");
    if (!delta && h->observed.count) return false;
    size_t count = 0;
    for (size_t r = 0; r < h->observed.count; ++r) {
        struct zcl_dev_warm_tu_recipe recipe;
        if (harvest_row_recipe(h, i, &h->observed.entries[r], &recipe) &&
            !strcmp(h->observed.entries[r].argv[0], h->compiler))
            delta[count++] = recipe;
    }
    *delta_out = delta;
    *count_out = count;
    return true;
}

static bool harvest_delta_has(const struct zcl_dev_warm_tu_recipe *delta,
    size_t count, const char *object)
{
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(delta[i].unit.object, object)) return true;
    return false;
}

/* A kept row must have both seeded outputs present: a hit planted them, so
 * a row that missed is pruned from the carry-forward set instead. */
static bool harvest_outputs_present(const struct harvest_ctx *h,
    const char *epoch, const struct zcl_dev_warm_tu_epoch_unit *unit)
{
    char object[PATH_MAX], dep[PATH_MAX];
    int a = snprintf(object, sizeof(object), "%s/%s/%s", h->worktree, epoch,
        unit->object);
    int b = snprintf(dep, sizeof(dep), "%s/%s/%s", h->worktree, epoch,
        unit->depfile);
    return a > 0 && (size_t)a < sizeof(object) && b > 0 && (size_t)b < sizeof(dep) &&
        access(object, F_OK) == 0 && access(dep, F_OK) == 0;
}

static bool harvest_kept_rows(struct harvest_ctx *h, size_t i,
    const struct zcl_dev_warm_tu_ledger *prior,
    const struct zcl_dev_warm_tu_recipe *delta, size_t delta_count,
    struct zcl_dev_warm_tu_ledger_entry **kept_out, size_t *kept_count)
{
    struct zcl_dev_warm_tu_ledger_entry *kept = zcl_frame_calloc(
        &h->scratch, prior->count, sizeof(*kept), "harvest kept rows");
    if (!kept && prior->count) return false;
    size_t count = 0;
    for (size_t r = 0; r < prior->count; ++r) {
        struct zcl_dev_warm_tu_recipe recipe;
        if (!harvest_row_recipe(h, i, &prior->entries[r], &recipe) ||
            harvest_delta_has(delta, delta_count, recipe.unit.object) ||
            !harvest_outputs_present(h, h->epochs[i], &recipe.unit))
            continue;
        kept[count++] = prior->entries[r];
    }
    *kept_out = kept;
    *kept_count = count;
    return true;
}

/* Recipe capture owns fresh outputs: the discovery build's objects for the
 * delta must go so only the driver-observed seal remains. */
static void harvest_unlink_outputs(const struct harvest_ctx *h, const char *epoch,
    const struct zcl_dev_warm_tu_recipe *delta, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        char object[PATH_MAX], dep[PATH_MAX];
        if (snprintf(object, sizeof(object), "%s/%s/%s", h->worktree, epoch,
                delta[i].unit.object) < (int)sizeof(object))
            (void)unlink(object);
        if (snprintf(dep, sizeof(dep), "%s/%s/%s", h->worktree, epoch,
                delta[i].unit.depfile) < (int)sizeof(dep))
            (void)unlink(dep);
    }
}

static bool harvest_epoch_merge(struct harvest_ctx *h, size_t i,
    char *why, size_t cap)
{
    struct zcl_dev_warm_tu_ledger prior = {0};
    struct zcl_dev_warm_tu_recipe *delta = NULL;
    struct zcl_dev_warm_tu_ledger_entry *kept = NULL;
    size_t delta_count = 0, kept_count = 0;
    const char *epoch = h->epochs[i];
    struct zcl_dev_warm_tu_producer producer = {h->store, h->worktree, epoch,
        h->compiler, h->system_id, &h->engine.policy};
    bool ok = harvest_delta_recipes(h, i, &delta, &delta_count);
    if (ok && !zcl_dev_warm_tu_producer_ledger(h->store, h->system_id, epoch, &prior))
        memset(&prior, 0, sizeof(prior));
    if (ok) ok = harvest_kept_rows(h, i, &prior, delta, delta_count,
        &kept, &kept_count);
    if (ok && (kept_count || delta_count)) {
        harvest_unlink_outputs(h, epoch, delta, delta_count);
        ok = zcl_dev_warm_tu_produce_merge(&producer, kept, kept_count, delta,
            delta_count, h->jobs);
        if (!ok) {
            fprintf(stderr, "warm TU harvest merge failed for %s (%zu kept, "
                "%zu delta)\n", epoch, kept_count, delta_count);
            zcl_dev_warm_tu_ledger_free(&prior);
            return fail(why, cap, "warm_harvest_produce_merge");
        }
        ++h->report.epochs_harvested;
        h->report.tu_retained += kept_count;
        h->report.tu_compiled += delta_count;
    }
    zcl_dev_warm_tu_ledger_free(&prior);
    return ok;
}

/* The landing worktree is queue-owned: remove the build outputs this
 * harvest created so the next one starts from a pristine tree again. */
static void harvest_cleanup(struct harvest_ctx *h)
{
    if (h->obs_path[0]) (void)unlink(h->obs_path);
    if (h->polluted && h->worktree) {
        struct zcl_devloop_process_result clean = {0};
        const char *argv[] = {"clean", "-fdxq", NULL};
        (void)harvest_git(h->worktree, argv, &clean);
    }
    zcl_dev_warm_tu_ledger_free(&h->observed);
    zcl_frame_free(&h->scratch);
}

static bool harvest_run(struct harvest_ctx *h, const char *store,
    const char *worktree, const char *state, const char *oid, unsigned jobs,
    char *why, size_t cap)
{
    if (!harvest_gate(h, store, worktree, state, oid, jobs, why, cap) ||
        !harvest_prepare(h, why, cap) || !harvest_observe(h, why, cap) ||
        !harvest_obs_load(h, why, cap))
        return false;
    for (size_t i = 0; i < h->epoch_count; ++i)
        if (!harvest_epoch_merge(h, i, why, cap)) return false;
    return true;
}

#endif /* __linux__ */

bool zcl_dev_warm_tu_harvest_main(
    const char *store, const char *main_worktree, const char *state_dir,
    const char *expected_origin_main_oid, unsigned jobs,
    struct zcl_dev_warm_tu_harvest_report *out, char *why, size_t why_cap)
{
#if !defined(__linux__)
    (void)store; (void)main_worktree; (void)state_dir;
    (void)expected_origin_main_oid; (void)jobs;
    if (out) *out = (struct zcl_dev_warm_tu_harvest_report){0};
    if (why && why_cap) (void)snprintf(why, why_cap, "%s",
        "warm_tu_harvest_unsupported_win32");
    return false;
#else
    struct harvest_ctx h = {0};
    int64_t started = platform_time_monotonic_us();
    bool ok = harvest_run(&h, store, main_worktree, state_dir,
        expected_origin_main_oid, jobs, why, why_cap);
    h.report.elapsed_ms = (uint64_t)((platform_time_monotonic_us() - started) / 1000);
    if (out) *out = h.report;
    harvest_cleanup(&h);
    return ok;
#endif
}
