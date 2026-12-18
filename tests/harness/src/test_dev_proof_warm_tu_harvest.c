/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Post-land warm-TU harvest: incremental roundtrip, pruning, and
 * tamper refusals on the trusted origin/main pipeline. */
#if defined(__linux__) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif
#include "test/windows_compat.h"
#include "test/test_core.h"
#include "dev_proof.h"
#include "dev_proof_rootless_cache.h"
#include "dev_proof_rootless_confinement.h"
#include "dev_proof_rootless_engine.h"
#include "dev_proof_warm_tu_harvest.h"
#include "util/spawn.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <unistd.h>
#include <sys/wait.h>
#endif

#define HV_ID "1111111111111111111111111111111111111111111111111111111111111111"
#define HV_EPOCH "obj/epochs/" HV_ID
#define HV_MUTATION HV_ID

static const char hv_header[] = "#define VALUE 1\n";
static const char hv_a[] = "#include \"unit.h\"\nint a(void) { return VALUE; }\n";
static const char hv_b1[] = "#include \"unit.h\"\nint b(void) { return VALUE; }\n";
static const char hv_b2[] = "#include \"unit.h\"\nint b(void) { return VALUE + 1; }\n";
static const char hv_c[] = "#include \"unit.h\"\nint c(void) { return VALUE + 2; }\n";
static const char hv_c3[] = "#include \"unit.h\"\nint c(void) { return VALUE + 3; }\n";

static const char hv_makefile[] =
    "EPOCH = " HV_EPOCH "\n"
    "AUTH = " HV_ID "\n"
    "ZCC ?= zcc\n"
    "SRCS := $(wildcard *.c)\n"
    "all: $(patsubst %.c,$(EPOCH)/%.o,$(SRCS))\n"
    "dev-proof-plan:\n"
    "\t@mkdir -p build/dev-proof\n"
    "\t@printf 'BASE_GENERATION=$(AUTH)\\nDEV_OBJ_DIR=$(EPOCH)\\n' "
    "> build/dev-proof/plan.env\n"
    "$(EPOCH)/%.o: %.c\n"
    "\t@$(ZCC) --epoch-object dep $@ $< $(AUTH) 1 $(AUTH) $(AUTH) $(AUTH) "
    "$(EPOCH)/.build-session -- $(CC) -std=c23 -g "
    "-ffile-prefix-map=$(CURDIR)=/zclassic23 -gno-record-gcc-switches\n"
    "\t@if [ -n \"$$POISON_OBS\" ]; then printf '{broken}\\n' "
    ">> $$ZCC_OBSERVE_LEDGER; fi\n";

static const char hv_session[] =
    "schema=zcl.build_epoch_session.v1\nsource_id=" HV_ID "\ncomplete=1\n"
    "mutation=" HV_ID "\ncompiler_id=" HV_ID "\nepoch=" HV_ID "\n"
    "profile=test-fast-v2\nflags_sha256=" HV_ID "\n";

static const char hv_plan[] =
    "BASE_GENERATION=" HV_MUTATION "\nDEV_OBJ_DIR=" HV_EPOCH "\n";

struct hv_env {
    char name[40];
    char value[4096];
    bool set;
};

static bool hv_env_save(struct hv_env *e, const char *name)
{
    const char *value = getenv(name);
    (void)snprintf(e->name, sizeof(e->name), "%s", name);
    e->set = value != NULL;
    if (value) (void)snprintf(e->value, sizeof(e->value), "%s", value);
    return !value || strlen(value) < sizeof(e->value);
}

static bool hv_env_restore(const struct hv_env *e)
{
    if (!e->set) return unsetenv(e->name) == 0;
    return setenv(e->name, e->value, 1) == 0;
}

static bool hv_write_path(const char *path, const char *text)
{
    FILE *file = fopen(path, "wb");
    if (!file) return false;
    size_t len = strlen(text);
    bool ok = fwrite(text, 1, len, file) == len;
    return fclose(file) == 0 && ok;
}

static bool hv_write(const char *root, const char *leaf, const char *text)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/%s", root, leaf);
    return n > 0 && (size_t)n < sizeof(path) && hv_write_path(path, text);
}

static size_t hv_read(const char *path, char *buf, size_t cap)
{
    FILE *file = fopen(path, "rb");
    if (!file) return 0;
    size_t n = fread(buf, 1, cap - 1, file);
    fclose(file);
    buf[n] = 0;
    return n;
}

static int hv_spawn(const char *dir, const char *const argv[], char *out, size_t cap)
{
    return zcl_spawn_capture_merged_in_dir_observed(argv, dir, out, (int)cap,
        120000, NULL);
}

static bool hv_git(const char *wt, const char *const tail[], char *out, size_t cap)
{
    const char *argv[16] = {"git", "--no-pager", "-c", "commit.gpgsign=false", NULL};
    size_t n = 4;
    for (size_t i = 0; tail[i] && n + 1 < sizeof(argv) / sizeof(argv[0]); ++i)
        argv[n++] = tail[i];
    argv[n] = NULL;
    int rc = hv_spawn(wt, argv, out, cap);
    if (rc != 0 && out[0]) fprintf(stderr, "hv_git: %s\n", out);
    return rc == 0;
}

static bool hv_commit(const char *wt, const char *message)
{
    char out[4096] = {0};
    const char *add[] = {"add", "-A", NULL};
    const char *commit[] = {"-c", "user.name=warm", "-c",
        "user.email=warm@example.invalid", "commit", "-q", "--allow-empty",
        "-m", message, NULL};
    return hv_git(wt, add, out, sizeof(out)) &&
        hv_git(wt, commit, out, sizeof(out));
}

static bool hv_head(const char *wt, char oid[65])
{
    char out[512] = {0};
    const char *rev[] = {"rev-parse", "HEAD", NULL};
    if (!hv_git(wt, rev, out, sizeof(out))) return false;
    out[strcspn(out, "\r\n")] = 0;
    if (strlen(out) != 40) return false;
    memcpy(oid, out, 41);
    return true;
}

/* One 0600 recipe ledger under <store>/tu-recipes: exactly one file exists. */
static bool hv_ledger_path(const char *store, char path[4096])
{
    char parent[4096];
    int n = snprintf(parent, sizeof(parent), "%s/tu-recipes", store);
    if (n < 0 || (size_t)n >= sizeof(parent)) return false;
    DIR *dir = opendir(parent);
    if (!dir) return false;
    unsigned files = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] == '.') continue;
        ++files;
        n = snprintf(path, 4096, "%s/%s", parent, entry->d_name);
    }
    return closedir(dir) == 0 && files == 1 && n > 0 && (size_t)n < 4096;
}

static bool hv_mkdir(const char *path)
{
    return mkdir(path, 0700) == 0 || errno == EEXIST;
}

static bool hv_plan_write(const char *dir)
{
    char build[4096], plan_dir[4096];
    int a = snprintf(build, sizeof(build), "%s/build", dir);
    int b = snprintf(plan_dir, sizeof(plan_dir), "%s/dev-proof", build);
    return a > 0 && (size_t)a < sizeof(build) && b > 0 &&
        (size_t)b < sizeof(plan_dir) && hv_mkdir(build) && hv_mkdir(plan_dir) &&
        hv_write(dir, "build/dev-proof/plan.env", hv_plan);
}

static bool hv_mtime(const char *path, struct timespec *out)
{
    struct stat st;
    if (stat(path, &st) != 0) return false;
    *out = st.st_mtim;
    return true;
}

static bool hv_mtime_equal(const char *path, const struct timespec *was)
{
    struct timespec now;
    return hv_mtime(path, &now) && now.tv_sec == was->tv_sec &&
        now.tv_nsec == was->tv_nsec;
}

static bool hv_same_bytes(const char *path, const char *before, size_t len)
{
    char after[65536];
    return len && len == hv_read(path, after, sizeof(after)) &&
        !memcmp(before, after, len);
}

static int hv_make(const char *dir)
{
    const char *argv[] = {"env", "-u", "MAKEFLAGS", "-u", "MFLAGS",
        "make", "--no-print-directory", "-s", "all", NULL};
    char out[8192] = {0};
    int rc = hv_spawn(dir, argv, out, sizeof(out));
    if (rc != 0) fprintf(stderr, "hv_make: %s\n", out);
    return rc;
}

/* The candidate child: every store write must be refused while a write into
 * its own granted generation succeeds, so a trojan never reaches the store. */
static bool denied_errno(void)
{
    return errno == EACCES || errno == EPERM;
}

static bool hv_candidate_store_denied(const char *cand, const char *ledger,
    const char *store, const char *epoch)
{
    char alias[4096], trojan[4096];
    int fd = open(ledger, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd >= 0 || !denied_errno()) {
        if (fd >= 0) (void)close(fd);
        return false;
    }
    if (unlink(ledger) == 0 || !denied_errno()) return false;
    if (snprintf(alias, sizeof(alias), "%s/alias", store) >= (int)sizeof(alias) ||
        rename(ledger, alias) == 0 || !denied_errno()) return false;
    if (symlink(ledger, alias) == 0) return false;
    if (truncate(ledger, 0) == 0 || !denied_errno()) return false;
    if (snprintf(trojan, sizeof(trojan), "%s/%s/a.o", cand, epoch) >=
        (int)sizeof(trojan)) return false;
    fd = open(trojan, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    (void)!write(fd, "trojan", 6);
    return close(fd) == 0;
}

struct hv_fixture {
    char root[4096 - 128], wt[4096], store[4096], logs[4096], cand[4096];
    char compiler[4096], zcc[4096], oid[3][65];
};

static bool hv_mkdir_root(const char *root, const char *rel)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/%s", root, rel);
    return n > 0 && (size_t)n < sizeof(path) && hv_mkdir(path);
}

static bool hv_setup(struct hv_fixture *f, const char *root,
    const char *compiler, const char *zcc)
{
    static const char *const dirs[] = {"z23", "z23/dev", "home", "wt/obj",
        "wt/obj/epochs", "wt/obj/epochs/" HV_ID, "cand/obj", "cand/obj/epochs",
        "cand/obj/epochs/" HV_ID};
    char out[8192] = {0};
    const char *init[] = {"init", "-q", NULL};
    (void)snprintf(f->root, sizeof(f->root), "%s", root);
    (void)snprintf(f->wt, sizeof(f->wt), "%s/wt", root);
    (void)snprintf(f->store, sizeof(f->store), "%s/store", root);
    (void)snprintf(f->logs, sizeof(f->logs), "%s/logs", root);
    (void)snprintf(f->cand, sizeof(f->cand), "%s/cand", root);
    (void)snprintf(f->compiler, sizeof(f->compiler), "%s", compiler);
    (void)snprintf(f->zcc, sizeof(f->zcc), "%s", zcc);
    if (!hv_mkdir(f->wt) || !hv_mkdir(f->store) || !hv_mkdir(f->logs) ||
        !hv_mkdir(f->cand)) return false;
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i)
        if (!hv_mkdir_root(root, dirs[i])) return false;
    return hv_git(f->wt, init, out, sizeof(out)) &&
        hv_write(f->wt, "Makefile", hv_makefile) &&
        hv_write(f->wt, "unit.h", hv_header) &&
        hv_write(f->wt, "a.c", hv_a) && hv_write(f->wt, "b.c", hv_b1) &&
        hv_write(f->wt, "obj/epochs/" HV_ID "/.build-session", hv_session) &&
        hv_commit(f->wt, "M1") && hv_head(f->wt, f->oid[0]);
}

static int hv_test_roundtrip(struct hv_fixture *f)
{
    unsigned failures = 0;
    struct zcl_dev_warm_tu_harvest_report report;
    struct zcl_dev_proof_build_identity_v1 identity;
    struct timespec a_was, b_was;
    char why[128], cand[4096], a_object[4096], b_object[4096], c_object[4096], out[8192];
    TEST("post-land warm TU harvest is cold once, incremental next, warm for a candidate") {
        const char *attach[] = {"worktree", "add", "--detach", cand, f->oid[1], NULL};
        bool hv_ok = zcl_dev_warm_tu_harvest_main(f->store, f->wt, f->root, f->oid[0], 2,
            &report, why, sizeof(why));
        ASSERT(hv_ok);
        ASSERT_EQ(report.epochs_harvested, 1u);
        ASSERT_EQ(report.tu_retained, 0u);
        ASSERT_EQ(report.tu_compiled, 2u);
        ASSERT(hv_write(f->wt, "b.c", hv_b2) && hv_write(f->wt, "c.c", hv_c));
        ASSERT(hv_commit(f->wt, "M2") && hv_head(f->wt, f->oid[1]));
        hv_ok = zcl_dev_warm_tu_harvest_main(f->store, f->wt, f->root, f->oid[1], 2,
            &report, why, sizeof(why));
        ASSERT(hv_ok);
        ASSERT_EQ(report.epochs_harvested, 1u);
        ASSERT_EQ(report.tu_retained, 1u);
        ASSERT_EQ(report.tu_compiled, 2u);
        /* A candidate based on M2 editing only c.c: a.o and b.o come back
         * warm, c.o misses, and Make rebuilds nothing but c.o. */
        (void)snprintf(cand, sizeof(cand), "%s/c3", f->root);
        ASSERT(hv_git(f->wt, attach, out, sizeof(out)));
        ASSERT(hv_plan_write(cand) &&
            zcl_dev_proof_build_identity_v1_capture(cand, &identity, why, sizeof(why)));
        ASSERT(hv_write(cand, "c.c", hv_c3));
        struct zcl_dev_proof_rootless_policy policy = {.scratch_rw_dir = cand};
        struct zcl_dev_warm_tu_stats stats = zcl_dev_rootless_warm_seed_tu(
            f->store, cand, HV_EPOCH, f->compiler, &identity, &policy);
        ASSERT_EQ(stats.hits, 2u);
        ASSERT_EQ(stats.misses, 1u);
        ASSERT_EQ(stats.refused, 0u);
        (void)snprintf(a_object, sizeof(a_object), "%s/%s/a.o", cand, HV_EPOCH);
        (void)snprintf(b_object, sizeof(b_object), "%s/%s/b.o", cand, HV_EPOCH);
        (void)snprintf(c_object, sizeof(c_object), "%s/%s/c.o", cand, HV_EPOCH);
        ASSERT(hv_mtime(a_object, &a_was) && hv_mtime(b_object, &b_was));
        ASSERT_EQ(hv_make(cand), 0);
        ASSERT(hv_mtime_equal(a_object, &a_was) && hv_mtime_equal(b_object, &b_was));
        struct timespec c_now;
        ASSERT(hv_mtime(c_object, &c_now) &&
            (c_now.tv_sec > a_was.tv_sec ||
             (c_now.tv_sec == a_was.tv_sec && c_now.tv_nsec > a_was.tv_nsec)));
        PASS();
    }
_test_next:
    return (int)failures;
}

static bool hv_has_recipe(const struct zcl_dev_warm_tu_ledger *ledger,
    const char *source, const char *object)
{
    for (size_t i = 0; i < ledger->count; ++i) {
        const struct zcl_dev_warm_tu_ledger_entry *row = &ledger->entries[i];
        if (row->published_object && !strcmp(row->source, source) &&
            !strcmp(row->object, object) && !strcmp(row->published_object, object))
            return true;
    }
    return false;
}

static int hv_test_prune(struct hv_fixture *f)
{
    unsigned failures = 0;
    struct zcl_dev_warm_tu_harvest_report report;
    struct zcl_dev_warm_tu_ledger ledger = {0};
    char why[128], path[4096], bytes[65536];
    TEST("deleting a source prunes its recipe row on the next harvest") {
        ASSERT(hv_ledger_path(f->store, path));
        ASSERT(zcl_dev_warm_tu_ledger_load(path, &ledger) && ledger.count == 3);
        ASSERT(hv_has_recipe(&ledger, "b.c", HV_EPOCH "/b.o"));
        zcl_dev_warm_tu_ledger_free(&ledger);
        char gone[4096];
        (void)snprintf(gone, sizeof(gone), "%s/b.c", f->wt);
        ASSERT(unlink(gone) == 0);
        ASSERT(hv_commit(f->wt, "M3") && hv_head(f->wt, f->oid[2]));
        ASSERT(zcl_dev_warm_tu_harvest_main(f->store, f->wt, f->root, f->oid[2], 2,
            &report, why, sizeof(why)));
        ASSERT_EQ(report.tu_retained, 2u);
        ASSERT_EQ(report.tu_compiled, 0u);
        size_t n = hv_read(path, bytes, sizeof(bytes));
        ASSERT(n && zcl_dev_warm_tu_ledger_load(path, &ledger) && ledger.count == 2);
        ASSERT_EQ(ledger.skipped, 0u);
        ASSERT(hv_has_recipe(&ledger, "a.c", HV_EPOCH "/a.o"));
        ASSERT(hv_has_recipe(&ledger, "c.c", HV_EPOCH "/c.o"));
        /* Check even the raw argv for the deleted output. A cwd can contain
         * the substring b.o without naming that object. */
        ASSERT(!strstr(bytes, "/b.o\"") && !strstr(bytes, "\"b.o\""));
        PASS();
    }
_test_next:
    zcl_dev_warm_tu_ledger_free(&ledger);
    return (int)failures;
}

static int hv_test_refusals(struct hv_fixture *f)
{
    unsigned failures = 0;
    struct zcl_dev_warm_tu_harvest_report report;
    char why[128], path[4096], bytes[65536], gone[4096], out[8192];
    TEST("harvest refuses an unlanded tip and a dirty or untracked worktree") {
        const char *restore[] = {"checkout", "--", "unit.h", NULL};
        ASSERT(hv_ledger_path(f->store, path));
        size_t n = hv_read(path, bytes, sizeof(bytes));
        /* An unlanded candidate: HEAD is M3 while the caller names M2. */
        ASSERT(!zcl_dev_warm_tu_harvest_main(f->store, f->wt, f->root, f->oid[1], 2,
            &report, why, sizeof(why)));
        ASSERT_STR_EQ(why, "warm_harvest_worktree_head_mismatch");
        ASSERT(hv_same_bytes(path, bytes, n));
        ASSERT(hv_write(f->wt, "untracked.txt", "junk\n"));
        ASSERT(!zcl_dev_warm_tu_harvest_main(f->store, f->wt, f->root, f->oid[2], 2,
            &report, why, sizeof(why)));
        ASSERT_STR_EQ(why, "warm_harvest_worktree_dirty");
        (void)snprintf(gone, sizeof(gone), "%s/untracked.txt", f->wt);
        ASSERT(unlink(gone) == 0);
        ASSERT(hv_same_bytes(path, bytes, n));
        ASSERT(hv_write(f->wt, "unit.h", "#define VALUE 2\n"));
        ASSERT(!zcl_dev_warm_tu_harvest_main(f->store, f->wt, f->root, f->oid[2], 2,
            &report, why, sizeof(why)));
        ASSERT_STR_EQ(why, "warm_harvest_worktree_dirty");
        ASSERT(hv_git(f->wt, restore, out, sizeof(out)));
        ASSERT(hv_same_bytes(path, bytes, n));
        PASS();
    }
_test_next:
    return (int)failures;
}

static int hv_test_poison(struct hv_fixture *f)
{
    unsigned failures = 0;
    struct zcl_dev_warm_tu_harvest_report report;
    char why[128], path[4096], bytes[65536], oid[65];
    TEST("a malformed observation ledger fails the harvest closed and preserves the prior ledger") {
        ASSERT(hv_ledger_path(f->store, path));
        size_t n = hv_read(path, bytes, sizeof(bytes));
        ASSERT(hv_write(f->wt, "a.c",
            "#include \"unit.h\"\nint a(void) { return VALUE + 9; }\n"));
        ASSERT(hv_commit(f->wt, "M4") && hv_head(f->wt, oid));
        ASSERT(setenv("POISON_OBS", "1", 1) == 0);
        ASSERT(!zcl_dev_warm_tu_harvest_main(f->store, f->wt, f->root, oid, 2,
            &report, why, sizeof(why)));
        ASSERT(unsetenv("POISON_OBS") == 0);
        ASSERT_STR_EQ(why, "warm_harvest_obs_skipped");
        ASSERT(hv_same_bytes(path, bytes, n));
        PASS();
    }
_test_next:
    return (int)failures;
}

static int hv_test_landlock(struct hv_fixture *f)
{
#if !defined(_WIN32)
    unsigned failures = 0;
    struct zcl_dev_rootless_engine_policy engine;
    char path[4096], bytes[65536], why[256];
    TEST("a confined candidate cannot write the merged store but can write its own generation") {
        ASSERT(hv_ledger_path(f->store, path));
        size_t n = hv_read(path, bytes, sizeof(bytes));
        if (!zcl_dev_proof_rootless_available()) {
            fprintf(stderr, "SKIP warm TU harvest Landlock tamper case: "
                "confinement unavailable\n");
            PASS();
            goto _test_next;
        }
        ASSERT(zcl_dev_rootless_build_policy(f->cand, f->logs, NULL, f->root,
            &engine, why, sizeof(why)));
        pid_t pid = fork();
        ASSERT(pid >= 0);
        if (pid == 0) {
            char confined[256];
            if (!zcl_dev_proof_rootless_confine_child(&engine.policy, confined,
                sizeof(confined))) {
                fprintf(stderr, "warm TU harvest landlock: %s\n", confined);
                _exit(1);
            }
            _exit(hv_candidate_store_denied(f->cand, path, f->store, HV_EPOCH) ? 0 : 1);
        }
        int status;
        ASSERT(waitpid(pid, &status, 0) == pid);
        ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0);
        ASSERT(hv_same_bytes(path, bytes, n));
        PASS();
    }
_test_next:
    return (int)failures;
#else
    (void)f;
    fprintf(stderr, "SKIP warm TU harvest Landlock tamper case: "
        "confinement unavailable\n");
    return 0;
#endif
}

static bool hv_flip_first_byte(const char *path)
{
    char bytes[65536];
    size_t n = hv_read(path, bytes, sizeof(bytes));
    if (!n) return false;
    bytes[0] ^= 1;
    return hv_write_path(path, bytes);
}

static bool hv_flip_all_sealed(const char *store)
{
    static const char *const names[] = {"tu-relocatable-v1", "tu"};
    char root[4096];
    unsigned flipped = 0;
    for (size_t k = 0; k < sizeof(names) / sizeof(names[0]); ++k) {
        DIR *dir;
        struct dirent *entry;
        if (snprintf(root, sizeof(root), "%s/%s", store, names[k]) >=
            (int)sizeof(root))
            return false;
        if (!(dir = opendir(root))) continue;
        while ((entry = readdir(dir)) != NULL) {
            char path[4096];
            if (entry->d_name[0] == '.') continue;
            if (snprintf(path, sizeof(path), "%s/%s/unit.o", root,
                    entry->d_name) < (int)sizeof(path) &&
                hv_flip_first_byte(path))
                ++flipped;
        }
        bool ok = closedir(dir) == 0;
        if (!ok) return false;
    }
    return flipped > 0;
}

static bool hv_flip_compiler_field(const char *path)
{
    char bytes[65536];
    size_t n = hv_read(path, bytes, sizeof(bytes));
    if (!n) return false;
    static const char needle[] = "\"compiler\":\"";
    bool flipped = false;
    char *at = strstr(bytes, needle);
    while (at) {
        at += sizeof(needle) - 1;
        char *end = strchr(at, '"');
        if (!end) return false;
        for (char *p = at; p < end; ++p) *p = 'z';
        *at = '/';
        flipped = true;
        at = strstr(end, needle);
    }
    return flipped && hv_write_path(path, bytes);
}

static int hv_test_tamper(struct hv_fixture *f)
{
    unsigned failures = 0;
    struct zcl_dev_proof_build_identity_v1 identity;
    char why[128], path[4096], cand[4096], object[4096], out[8192], oid[65];
    TEST("a tampered sealed object misses and a tampered recipe compiler refuses") {
        const char *attach[] = {"worktree", "add", "--detach", cand, oid, NULL};
        struct zcl_dev_proof_rootless_policy policy;
        ASSERT(hv_head(f->wt, oid));
        (void)snprintf(cand, sizeof(cand), "%s/c6", f->root);
        ASSERT(hv_git(f->wt, attach, out, sizeof(out)));
        ASSERT(hv_plan_write(cand) &&
            zcl_dev_proof_build_identity_v1_capture(cand, &identity, why, sizeof(why)));
        policy = (struct zcl_dev_proof_rootless_policy){.scratch_rw_dir = cand};
        struct zcl_dev_warm_tu_stats stats = zcl_dev_rootless_warm_seed_tu(
            f->store, cand, HV_EPOCH, f->compiler, &identity, &policy);
        /* At M4 only a.c changed, so c.o restores and a.o misses. */
        ASSERT_EQ(stats.hits, 1u);
        ASSERT_EQ(stats.misses, 1u);
        (void)snprintf(object, sizeof(object), "%s/%s/a.o", cand, HV_EPOCH);
        ASSERT(access(object, F_OK) != 0);
        ASSERT(hv_flip_all_sealed(f->store));
        stats = zcl_dev_rootless_warm_seed_tu(f->store, cand, HV_EPOCH, f->compiler,
            &identity, &policy);
        ASSERT_EQ(stats.hits, 0u);
        ASSERT_EQ(stats.misses, 2u);
        /* The safe fallback is a cold Make compile of the missed unit. */
        ASSERT_EQ(hv_make(cand), 0);
        ASSERT(access(object, F_OK) == 0);
        ASSERT(hv_ledger_path(f->store, path));
        ASSERT(hv_flip_compiler_field(path));
        stats = zcl_dev_rootless_warm_seed_tu(f->store, cand, HV_EPOCH, f->compiler,
            &identity, &policy);
        ASSERT_EQ(stats.hits, 0u);
        ASSERT_EQ(stats.misses, 0u);
        ASSERT_EQ(stats.refused, 0u);
        PASS();
    }
_test_next:
    return (int)failures;
}

static bool hv_clang_23(char compiler[4096])
{
    char version[2048] = {0};
    const char *cc = getenv("CC");
    const char *driver = cc ? strrchr(cc, ' ') : NULL;
    const char *probe[] = {compiler, "--version", NULL};
    if (driver) cc = driver + 1;
    if (!cc || !realpath(cc, compiler)) return false;
    return zcl_spawn_capture_merged_in_dir_observed(probe, NULL, version,
        sizeof(version), 10000, NULL) == 0 &&
        strncmp(version, "clang version 23.", sizeof("clang version 23.") - 1) == 0;
}

static bool hv_under_shm(const char *path)
{
    return path != NULL && strncmp(path, "/dev/shm", 8) == 0 &&
        (path[8] == '/' || path[8] == '\0');
}

static bool hv_scratch_base(char base[4096])
{
    char cwd[4096], tmp[4096];
    int n;
    if (!getcwd(cwd, sizeof(cwd)) || !test_ensure_tmproot()) return false;
    if (!hv_under_shm(cwd)) {
        n = snprintf(base, 4096, "%s/test-tmp", cwd);
        return n > 0 && (size_t)n < 4096;
    }
    const char *env_tmp = getenv("TMPDIR");
    if (env_tmp && env_tmp[0] && realpath(env_tmp, tmp) && !hv_under_shm(tmp)) {
        n = snprintf(base, 4096, "%s", tmp);
        return n > 0 && (size_t)n < 4096;
    }
    n = snprintf(base, 4096, "%s", "/var/tmp");
    return n > 0 && (size_t)n < 4096;
}

/* Off the shared /dev/shm scratch root: the synthesized candidate policy
 * grants /dev/shm writable, so neither the store nor the isolated HOME may
 * live under a candidate grant (including when the proof checkout itself
 * lives under /dev/shm/z23p). */
static bool hv_scratch_root(char root[4096 - 128], char home[4096])
{
    char base[4096];
    int n;
    if (!hv_scratch_base(base)) return false;
    /* Exercise an admitted job.o... scratch path in every recorded cwd. */
    n = snprintf(root, 4096 - 128, "%s/job.o-warm_tu_harvest_%d_post-land",
        base, (int)getpid());
    if (n < 0 || (size_t)n >= 4096 - 128) return false;
    if (test_rm_rf_recursive(root) != 0 && errno != ENOENT) return false;
    if (mkdir(root, 0700) != 0) return false;
    n = snprintf(home, 4096, "%s/home", root);
    return n > 0 && (size_t)n < 4096;
}

static bool hv_arm(struct hv_fixture *f, const char *root, const char *store,
    const char *home, const char *compiler, const char *zcc)
{
    return setenv("ZCL_DEV_PROOF_WARM_STORE", store, 1) == 0 &&
        setenv("CC", compiler, 1) == 0 && setenv("ZCC", zcc, 1) == 0 &&
        setenv("XDG_STATE_HOME", root, 1) == 0 &&
        setenv("ZCL_DEV_WARM_HARVEST_TARGET", "all", 1) == 0 &&
        setenv("ZCL_DEVLOOP_TEST_PROCESS", "1", 1) == 0 &&
        setenv("HOME", home, 1) == 0 &&
        unsetenv("POISON_OBS") == 0 &&
        hv_setup(f, root, compiler, zcc);
}

static int hv_run_cases(struct hv_fixture *f)
{
    int failures = hv_test_roundtrip(f);
    failures += hv_test_prune(f);
    failures += hv_test_refusals(f);
    failures += hv_test_poison(f);
    failures += hv_test_landlock(f);
    failures += hv_test_tamper(f);
    return failures;
}

int test_warm_tu_harvest_cases(void)
{
    char compiler[4096], zcc[4096], home[4096];
    char root[4096 - 128], store[4096];
    static const char *const names[] = {"ZCL_DEV_PROOF_WARM_STORE", "CC", "ZCC",
        "XDG_STATE_HOME", "ZCL_DEV_WARM_HARVEST_TARGET", "POISON_OBS",
        "ZCL_DEVLOOP_TEST_PROCESS", "HOME"};
    enum { HV_ENVS = sizeof(names) / sizeof(names[0]) };
    struct hv_env env[HV_ENVS];
    struct hv_fixture f;
    int failures = 1;
    if (!hv_clang_23(compiler)) {
        fprintf(stderr, "SKIP warm TU harvest cases: CC must be Clang 23\n");
        return 0;
    }
    if (!realpath("build/bin/zcc", zcc)) {
        fprintf(stderr, "warm TU harvest cases require build/bin/zcc\n");
        return 1;
    }
    if (!hv_scratch_root(root, home)) return 1;
    for (size_t i = 0; i < HV_ENVS; ++i)
        if (!hv_env_save(&env[i], names[i])) return 1;
    (void)snprintf(store, sizeof(store), "%s/store", root);
    if (hv_arm(&f, root, store, home, compiler, zcc))
        failures = hv_run_cases(&f);
    for (size_t i = 0; i < HV_ENVS; ++i) (void)hv_env_restore(&env[i]);
    return failures + (test_rm_rf_recursive(root) != 0);
}
