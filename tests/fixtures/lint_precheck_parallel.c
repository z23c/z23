/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Exercise the production precheck entry point against linked Git fixtures.
 * Gates rendezvous on pipes so the assertions need no elapsed-time threshold. */
#define _POSIX_C_SOURCE 200809L
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "lint/lintc/lintc.h"
#include "lint/lintc/lintc_commands.h"
#include "lint/lintc/precheck_base.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum { BASES = 6, LANES = 4, BARRIER_MS = 8000 };

struct fixture {
    char root[PATH_MAX];
    char repo[PATH_MAX];
    char sha[BASES][72];
    char lane[LANES][PATH_MAX];
};

static int gate_ready = -1, gate_release = -1, gate_lane;
static bool gate_expect_base, interrupt_lane;
static const char *gate_sha;

#define REQUIRE(expr) do { \
    if (!(expr)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expr); \
        return false; \
    } \
} while (0)

static bool suffix(char *out, size_t cap, const char *path, const char *end)
{
    int n = snprintf(out, cap, "%s%s", path, end);
    return n >= 0 && (size_t)n < cap;
}

static int barrier_gate(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    if (gate_ready < 0)
        return 0;
    char cwd[PATH_MAX], expected[80], byte;
    if (!getcwd(cwd, sizeof cwd) || !suffix(expected, sizeof expected, "base-", gate_sha))
        return 1;
    const char *name = strrchr(cwd, '/') + 1;
    bool base = strncmp(name, "base-", 5) == 0;
    if (base != gate_expect_base) {
        if (!base)
            return 0;
        byte = 0; /* Any base child during a cached run is a failure. */
    } else {
        byte = base && strcmp(name, expected) != 0 ? 0 : (char)(gate_lane + 1);
    }
    if (write(gate_ready, &byte, 1) != 1)
        return 1;
    struct pollfd release = { .fd = gate_release, .events = POLLIN };
    return poll(&release, 1, BARRIER_MS + 2000) != 1 || read(gate_release, &byte, 1) != 0;
}

static int interrupted_gate(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof cwd)) {
        bool base = strncmp(strrchr(cwd, '/') + 1, "base-", 5) == 0;
        if (base != interrupt_lane)
            raise(SIGTERM);
    }
    return 1;
}

const struct lint_gate *lint_gate_table(size_t *count)
{
    static const struct lint_gate gates[] = {
        { "check-fixture-first", barrier_gate, NULL, 0 },
        { "check-fixture-second", barrier_gate, NULL, 0 },
        { "check-fixture-interrupted", interrupted_gate, NULL, 0 },
    };
    *count = sizeof gates / sizeof gates[0];
    return gates;
}

static bool fixture_repo(struct fixture *f)
{
    const char *init[] = { "init", "-q", "--initial-branch=main", f->repo, NULL };
    const char *commit[] = {
        "-c", "user.name=Precheck Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgSign=false", "-c", "core.hooksPath=/dev/null",
        "commit", "-qm", "fixture", "--allow-empty", NULL,
    };
    const char *head[] = { "rev-parse", "HEAD", NULL };
    REQUIRE(suffix(f->repo, sizeof f->repo, f->root, "/repo"));
    REQUIRE(precheck_base_git(NULL, init, NULL, 0) == 0);
    for (int i = 0; i < BASES; i++) {
        REQUIRE(precheck_base_git(f->repo, commit, NULL, 0) == 0);
        REQUIRE(precheck_base_git(f->repo, head, f->sha[i], sizeof f->sha[i]) == 0);
    }
    const char *ref[] = { "update-ref", "refs/remotes/origin/main", f->sha[BASES - 1], NULL };
    REQUIRE(precheck_base_git(f->repo, ref, NULL, 0) == 0);
    return true;
}

static bool fixture_lanes(struct fixture *f)
{
    static const int bases[LANES] = { 0, 1, 2, 2 };
    for (int i = 0; i < LANES; i++) {
        char end[] = "/lane0";
        end[5] += (char)i;
        REQUIRE(suffix(f->lane[i], sizeof f->lane[i], f->root, end));
        const char *add[] = { "worktree", "add", "-q", "--detach", f->lane[i],
                              f->sha[bases[i]], NULL };
        REQUIRE(precheck_base_git(f->repo, add, NULL, 0) == 0);
    }
    return true;
}

static bool select_cache(const struct fixture *f, const char *end)
{
    char path[PATH_MAX];
    return suffix(path, sizeof path, f->root, end) && setenv("ZCL_PRECHECK_CACHE", path, 1) == 0;
}

static bool open_base(const char *lane, struct precheck_base *b)
{
    char cwd[PATH_MAX], why[200];
    REQUIRE(getcwd(cwd, sizeof cwd) != NULL);
    REQUIRE(chdir(lane) == 0);
    int rc = precheck_base_open(b, why, sizeof why);
    if (rc != 0)
        fprintf(stderr, "fixture base open: %s\n", why);
    REQUIRE(chdir(cwd) == 0);
    return rc == 0;
}

static pid_t start_precheck(const char *lane, const char *sha, int id,
                            bool expect_base, const int ready[2], const int release[2])
{
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    (void)alarm(25);
    close(ready[0]);
    close(release[1]);
    gate_ready = ready[1];
    gate_release = release[0];
    gate_sha = sha;
    gate_lane = id;
    gate_expect_base = expect_base;
    char *args[] = { id == 0 ? "--gates=check-fixture-first" : "--gates=check-fixture-second",
                     "--jobs=2", "--json" };
    if (chdir(lane) != 0)
        _exit(2);
    int rc = lint_precheck_main(3, args);
    fflush(stdout);
    _exit(rc);
}

static bool pair_arrived(int fd)
{
    unsigned seen = 0;
    for (int i = 0; i < 2; i++) {
        char byte = 0;
        struct pollfd ready = { .fd = fd, .events = POLLIN };
        REQUIRE(poll(&ready, 1, BARRIER_MS) == 1);
        REQUIRE(read(fd, &byte, 1) == 1 && (byte == 1 || byte == 2));
        seen |= 1u << (unsigned)byte;
    }
    REQUIRE(seen == 6);
    return true;
}

static bool tree_lock_is(const char *tree, bool available)
{
    char path[PATH_MAX];
    REQUIRE(suffix(path, sizeof path, tree, ".lock"));
    int fd = open(path, O_RDWR);
    REQUIRE(fd >= 0);
    int rc = flock(fd, LOCK_EX | LOCK_NB);
    int error = errno;
    close(fd);
    REQUIRE(available ? rc == 0 : rc != 0 && error == EWOULDBLOCK);
    return true;
}

static bool child_ok(pid_t pid)
{
    int status;
    REQUIRE(pid > 0 && waitpid(pid, &status, 0) == pid);
    REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    return true;
}

static bool run_pair(const struct fixture *f, int first_lane, int first_base,
                     int second_base, bool expect_base, const char *locked_tree)
{
    int ready[2], release[2];
    REQUIRE(pipe(ready) == 0);
    if (pipe(release) != 0) {
        close(ready[0]);
        close(ready[1]);
        REQUIRE(false);
    }
    fflush(NULL);
    pid_t first = start_precheck(f->lane[first_lane], f->sha[first_base], 0,
                                 expect_base, ready, release);
    pid_t second = start_precheck(f->lane[first_lane + 1], f->sha[second_base], 1,
                                  expect_base, ready, release);
    close(ready[1]);
    close(release[0]);
    bool arrived = pair_arrived(ready[0]);
    bool lock = arrived && (!locked_tree || tree_lock_is(locked_tree, !expect_base));
    close(release[1]);
    bool first_ok = child_ok(first);
    bool second_ok = child_ok(second);
    char unexpected;
    bool clean = read(ready[0], &unexpected, 1) == 0;
    close(ready[0]);
    REQUIRE(arrived && lock && first_ok && second_ok && clean);
    return true;
}

static bool parallel_cases(const struct fixture *f)
{
    REQUIRE(select_cache(f, "/overlap-cache"));
    REQUIRE(run_pair(f, 0, 0, 1, true, NULL));
    struct precheck_base base;
    REQUIRE(open_base(f->lane[2], &base));
    precheck_base_close(&base);
    const char *remove[] = { "worktree", "remove", "--force", base.tree, NULL };
    REQUIRE(precheck_base_git(f->repo, remove, NULL, 0) == 0);
    REQUIRE(run_pair(f, 2, 2, 2, true, base.tree));
#if !defined(__linux__)
    if (!base.cache_results) {
        puts("precheck parallel: cached lane test skipped without running-image identity");
        return true;
    }
#endif
    int cached;
    REQUIRE(precheck_base_lookup(&base, "check-fixture-first", &cached) == 0 && cached == 0);
    REQUIRE(precheck_base_lookup(&base, "check-fixture-second", &cached) == 0 && cached == 0);
    REQUIRE(run_pair(f, 2, 2, 2, false, base.tree));
    puts("precheck parallel: cold distinct and same-SHA base readers, both results cached, lock-free lane readers");
    return true;
}

static bool interrupted_case(const struct fixture *f)
{
    char cwd[PATH_MAX];
    REQUIRE(getcwd(cwd, sizeof cwd) && chdir(f->lane[0]) == 0);
    char *args[] = { "--gates=check-fixture-interrupted" };
    int base_rc = lint_precheck_main(1, args);
    interrupt_lane = true;
    int lane_rc = lint_precheck_main(1, args);
    REQUIRE(chdir(cwd) == 0);
    REQUIRE(base_rc == 2 && lane_rc == 2);
    puts("precheck parallel: interrupted base and lane gates fail closed");
    return true;
}

static bool checkout_base(const struct fixture *f, int index, struct precheck_base *b)
{
    const char *checkout[] = { "checkout", "-q", "--detach", f->sha[index], NULL };
    REQUIRE(precheck_base_git(f->repo, checkout, NULL, 0) == 0);
    REQUIRE(open_base(f->repo, b));
    REQUIRE(strcmp(f->sha[index], b->sha) == 0);
    return true;
}

static bool stamp_age(const char *tree, int index)
{
    char path[PATH_MAX];
    struct timespec times[] = { { index + 1, 0 }, { index + 1, 0 } };
    REQUIRE(suffix(path, sizeof path, tree, "/.ready"));
    REQUIRE(utimensat(AT_FDCWD, path, times, 0) == 0);
    return true;
}

static bool lru_population(const struct fixture *f, struct precheck_base bases[BASES])
{
    for (int i = 0; i < BASES; i++) {
        REQUIRE(checkout_base(f, i, &bases[i]));
        if (i != 0)
            precheck_base_close(&bases[i]);
        REQUIRE(stamp_age(bases[i].tree, i));
    }
    REQUIRE(tree_lock_is(bases[0].tree, false));
    REQUIRE(access(bases[0].tree, F_OK) == 0);
    REQUIRE(access(bases[1].tree, F_OK) != 0);
    REQUIRE(access(bases[2].tree, F_OK) != 0);
    for (int i = 3; i < BASES; i++)
        REQUIRE(access(bases[i].tree, F_OK) == 0);
    return true;
}

static bool lru_cases(const struct fixture *f)
{
    struct precheck_base bases[BASES] = { { .lock_fd = -1 } }, next;
    REQUIRE(select_cache(f, "/lru-cache"));
    bool populated = lru_population(f, bases);
    precheck_base_close(&bases[0]);
    REQUIRE(populated);
    REQUIRE(checkout_base(f, 1, &next));
    precheck_base_close(&next);
    REQUIRE(access(bases[0].tree, F_OK) != 0);
    REQUIRE(access(bases[1].tree, F_OK) == 0);
    REQUIRE(access(bases[2].tree, F_OK) != 0);
    for (int i = 3; i < BASES; i++)
        REQUIRE(access(bases[i].tree, F_OK) == 0);
    puts("precheck parallel: four-tree eviction preserves a pinned oldest tree");
    return true;
}

static bool fixture_init(struct fixture *f)
{
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp)
        tmp = "test-tmp";
    char path[PATH_MAX];
    REQUIRE(realpath(tmp, path) != NULL);
    REQUIRE(suffix(f->root, sizeof f->root, path, "/precheck-parallel.XXXXXX"));
    REQUIRE(mkdtemp(f->root) != NULL);
    return true;
}

int main(void)
{
    struct fixture f;
    if (!fixture_init(&f))
        return 1;
    bool ok = fixture_repo(&f) && fixture_lanes(&f) && parallel_cases(&f) &&
        interrupted_case(&f) && lru_cases(&f);
    if (rap_rm_rf(f.root) != 0) {
        fprintf(stderr, "precheck parallel: cannot clean fixture %s\n", f.root);
        return 1;
    }
    return ok ? 0 : 1;
}
