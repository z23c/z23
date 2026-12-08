/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Purpose: Verify the rootless proof child's kernel-enforced access. */
#if defined(__linux__) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 600
#endif
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "test/windows_compat.h"
#include "test/test_core.h"

#include "dev_proof_budget.h"
#include "dev_proof_rootless_confinement.h"
#if defined(__linux__)
#include "lint_gate_selftests.h"
#endif

#if !defined(_WIN32)
#if defined(__linux__) || defined(__APPLE__)
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__linux__)
#include <poll.h>
#include <sys/prctl.h>
#include <termios.h>
#endif

enum proof_root {
    SCRATCH, EXTRA, CACHE, SIGNER, MMR, LAND, ROOT_COUNT
};

struct proof_fixture {
    char base[PATH_MAX];
    char dir[ROOT_COUNT][PATH_MAX + 32];
    char file[ROOT_COUNT][PATH_MAX + 48];
    char fresh[ROOT_COUNT][PATH_MAX + 48];
    char link[PATH_MAX + 32];
    char linked_dir[PATH_MAX + 48];
    char nested[PATH_MAX + 48];
    char traversal[PATH_MAX + 64];
};

static bool write_fixture_file(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0700);
    if (fd < 0) return false;
    ssize_t n = write(fd, "x", 1);
    return close(fd) == 0 && n == 1;
}

static bool setup_fixture(struct proof_fixture *fx, const char *base)
{
    static const char *const dirs[] = {
        "scratch", "extra", "verified_cache", "signer_keys", "mmr_store", "land"
    };
    if (!realpath(base, fx->base)) return false;
    for (size_t i = 0; i < ROOT_COUNT; ++i) {
        snprintf(fx->dir[i], sizeof(fx->dir[i]), "%s/%s", fx->base, dirs[i]);
        snprintf(fx->file[i], sizeof(fx->file[i]), "%s/%s", fx->dir[i],
                 i == SIGNER ? "signer.key" : "existing");
        snprintf(fx->fresh[i], sizeof(fx->fresh[i]), "%s/new", fx->dir[i]);
        if (mkdir(fx->dir[i], 0700) != 0 || !write_fixture_file(fx->file[i]))
            return false;
    }
    snprintf(fx->link, sizeof(fx->link), "%s/link", fx->base);
    snprintf(fx->linked_dir, sizeof(fx->linked_dir), "%s/scratch", fx->link);
    snprintf(fx->nested, sizeof(fx->nested), "%s/nested", fx->dir[SCRATCH]);
    snprintf(fx->traversal, sizeof(fx->traversal), "%s/../scratch", fx->dir[SCRATCH]);
    return symlink(fx->base, fx->link) == 0 && mkdir(fx->nested, 0700) == 0;
}

static bool denied(int error)
{
#if defined(__APPLE__)
    if (error == EPERM) return true;
#endif
    return error == EACCES;
}

static bool denied_open(const char *path, int flags)
{
    int fd = open(path, flags, 0600);
    if (fd < 0) return denied(errno);
    close(fd);
    return false;
}

static bool read_fixture_file(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    char byte = 0;
    ssize_t n = read(fd, &byte, 1);
    return close(fd) == 0 && n == 1 && byte == 'x';
}

static int enter_policy(const struct proof_fixture *fx, bool exec, bool extra)
{
    const char *const ro[] = { fx->dir[CACHE] };
    struct zcl_dev_proof_rootless_policy policy = {
        .scratch_rw_dir = fx->dir[SCRATCH],
        .extra_rw_dir = extra ? fx->dir[EXTRA] : NULL,
        .ro_dirs = ro, .ro_count = sizeof(ro) / sizeof(ro[0]), .allow_exec = exec,
    };
    char why[256];
    if (!zcl_dev_proof_rootless_confine_child(&policy, why, sizeof(why))) {
        fprintf(stderr, "proof child confinement: %s\n", why);
        return 10;
    }
#if defined(__linux__)
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 11;
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) return 12;
#endif
    return 0;
}

static int allowed_operations(const struct proof_fixture *fx, bool extra)
{
    if (!read_fixture_file(fx->file[CACHE])) return 20;
    for (size_t i = SCRATCH; i <= (extra ? EXTRA : SCRATCH); ++i) {
        if (!write_fixture_file(fx->fresh[i])) return 21;
        if (!read_fixture_file(fx->fresh[i])) return 22;
        if (unlink(fx->fresh[i]) != 0) return 23;
    }
    return 0;
}

static int refused_operations(const struct proof_fixture *fx)
{
    if (!denied_open(fx->file[CACHE], O_WRONLY)) return 30;
    if (!denied_open(fx->file[CACHE], O_RDONLY | O_TRUNC)) return 31;
    if (!denied_open(fx->fresh[CACHE], O_WRONLY | O_CREAT | O_EXCL)) return 32;
    if (unlink(fx->file[CACHE]) != -1 || !denied(errno)) return 33;
    if (!denied_open(fx->file[MMR], O_WRONLY)) return 34;
    if (!denied_open(fx->fresh[MMR], O_WRONLY | O_CREAT | O_EXCL)) return 35;
    if (!denied_open(fx->file[SIGNER], O_RDONLY)) return 36;
    if (truncate(fx->file[CACHE], 0) != -1 || !denied(errno)) return 37;
    if (!denied_open(fx->fresh[EXTRA], O_WRONLY | O_CREAT | O_EXCL)) return 38;
    return 0;
}

static int exec_probe(const char *path)
{
    char *const args[] = { (char *)path, NULL };
    char *const env[] = { NULL };
    execve(path, args, env);
    return errno;
}

static int enforcement_child(const struct proof_fixture *fx)
{
    int rc = enter_policy(fx, true, false);
    if (rc != 0) return rc;
    rc = allowed_operations(fx, false);
    if (rc != 0) return rc;
    rc = refused_operations(fx);
    if (rc != 0) return rc;
    /* A text fixture with +x reaches the format check only if exec is allowed. */
    if (exec_probe(fx->file[SCRATCH]) != ENOEXEC) return 40;
    if (exec_probe(fx->file[CACHE]) != ENOEXEC) return 41;
    return denied(exec_probe(fx->file[SIGNER])) ? 0 : 42;
}

#if defined(__linux__)
static bool pty_transfer(int from, int to)
{
    char byte = 0;
    struct pollfd ready = { .fd = to, .events = POLLIN };
    return write(from, "z", 1) == 1 && poll(&ready, 1, 1000) == 1 &&
           (ready.revents & POLLIN) && read(to, &byte, 1) == 1 && byte == 'z';
}

static int pty_denials(const struct proof_fixture *fx)
{
    if (!denied_open("/dev/tty", O_RDONLY | O_NOCTTY)) return 78;
    if (!denied_open("/dev/pts", O_RDONLY | O_DIRECTORY)) return 79;
    if (!denied_open(P_tmpdir, O_RDONLY | O_DIRECTORY)) return 80;
    if (!denied_open(fx->file[SIGNER], O_RDONLY)) return 81;
    if (!denied_open("/etc/shadow", O_RDONLY)) return 82;
    const char *home = getenv("HOME");
    if (home && *home && !denied_open(home, O_RDONLY | O_DIRECTORY)) return 83;
    return 0;
}

static int publish_staged_object(const struct proof_fixture *fx)
{
    int parent = open(fx->dir[SCRATCH], O_RDONLY | O_DIRECTORY);
    if (parent < 0) return 85;
    int staging = openat(parent, "nested", O_RDONLY | O_DIRECTORY);
    if (staging < 0) return 86;
    int fd = openat(staging, "unit.o", O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0 || close(fd) != 0) return 87;
    if (renameat(staging, "unit.o", parent, "unit.o") != 0) {
        int error = errno;
        fprintf(stderr, "Landlock staged object renameat: errno=%d (%s)\n",
                error, strerror(error));
        return 88;
    }
    if (renameat(parent, "unit.o", AT_FDCWD, fx->fresh[MMR]) != -1 ||
        errno != EACCES) return 89;
    return close(staging) == 0 && close(parent) == 0 ? 0 : 90;
}

static int pty_child(const struct proof_fixture *fx)
{
    int rc = enter_policy(fx, true, false);
    if (rc != 0) return rc;
    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) return 70;
    if (grantpt(master) != 0) return 71;
    if (unlockpt(master) != 0) return 72;
    const char *name = ptsname(master);
    if (!name || strncmp(name, "/dev/pts/", sizeof("/dev/pts/") - 1) != 0) return 73;
    int slave = open(name, O_RDWR | O_NOCTTY);
    if (slave < 0) return 74;
    struct termios term;
    if (tcgetattr(slave, &term) != 0) return 75;
    cfmakeraw(&term);
    if (tcsetattr(slave, TCSANOW, &term) != 0) return 76;
    if (!pty_transfer(master, slave) || !pty_transfer(slave, master)) return 77;
    rc = pty_denials(fx);
    if (rc != 0) return rc;
    rc = refused_operations(fx);
    return rc != 0 ? rc : publish_staged_object(fx);
}
#endif

static int open_fd_count(void)
{
    DIR *dir = opendir("/dev/fd");
    if (!dir) return -1;
    int count = 0;
    errno = 0;
    for (struct dirent *ent = readdir(dir); ent; ent = readdir(dir))
        if (ent->d_name[0] != '.') ++count;
    int error = errno;
    return closedir(dir) == 0 && !error ? count : -1;
}

static int invalid_child(const struct proof_fixture *fx)
{
    const char *const empty_ro[] = { "" };
    const char *const null_ro[] = { NULL };
    const char *const late_link[] = { fx->dir[CACHE], fx->linked_dir };
    const char *const overlap[] = { fx->nested };
    const char *const upper[] = { fx->base };
    const char *const file[] = { fx->file[CACHE] };
    const struct zcl_dev_proof_rootless_policy cases[] = {
        { .scratch_rw_dir = NULL },
        { .scratch_rw_dir = "" },
        { .scratch_rw_dir = "relative" },
        { .scratch_rw_dir = fx->traversal },
        { .scratch_rw_dir = fx->link },
        { .scratch_rw_dir = fx->linked_dir },
        { .scratch_rw_dir = fx->file[SCRATCH] },
        { .scratch_rw_dir = fx->dir[SCRATCH], .ro_count = 1 },
        { .scratch_rw_dir = fx->dir[SCRATCH], .extra_rw_dir = "" },
        { .scratch_rw_dir = fx->dir[SCRATCH], .ro_dirs = empty_ro, .ro_count = 1 },
        { .scratch_rw_dir = fx->dir[SCRATCH], .ro_dirs = null_ro, .ro_count = 1 },
        { .scratch_rw_dir = fx->dir[SCRATCH], .ro_dirs = late_link, .ro_count = 2 },
        { .scratch_rw_dir = fx->dir[SCRATCH], .ro_dirs = overlap, .ro_count = 1 },
        { .scratch_rw_dir = fx->dir[SCRATCH], .ro_dirs = upper, .ro_count = 1 },
        { .scratch_rw_dir = fx->dir[SCRATCH], .ro_dirs = file, .ro_count = 1 },
    };
    int before = open_fd_count();
    if (before < 0) return 49;
    char why[256] = "";
    if (zcl_dev_proof_rootless_confine_child(NULL, why, sizeof(why))) return 50;
    if (!why[0] || open_fd_count() != before) return 51;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        why[0] = '\0';
        if (zcl_dev_proof_rootless_confine_child(&cases[i], why, sizeof(why)) ||
            !why[0] || open_fd_count() != before)
            return 52 + (int)i;
    }
    return 0;
}

static int run_child(int (*fn)(const struct proof_fixture *),
                     const struct proof_fixture *fx)
{
    uid_t uid = getuid();
    uid_t euid = geteuid();
    pid_t child = fork();
    if (child < 0) return -1;
    if (child == 0) _exit(getuid() == uid && geteuid() == euid ? fn(fx) : 99);
    int status;
    pid_t reaped;
    do {
        reaped = waitpid(child, &status, 0);
    } while (reaped < 0 && errno == EINTR);
    if (reaped != child) return -1;
    return WIFEXITED(status) ? WEXITSTATUS(status) : -WTERMSIG(status);
}

static int exec_attempt(const struct proof_fixture *fx)
{
    return denied(exec_probe(fx->file[SCRATCH])) ? 0 : 43;
}

static int noexec_child(const struct proof_fixture *fx)
{
    int rc = enter_policy(fx, false, true);
    if (rc != 0) return rc;
    rc = allowed_operations(fx, true);
    if (rc != 0) return rc;
#if defined(__linux__)
    /* Specifically the exec attempt, never an earlier file operation, must
     * encounter the inherited seccomp filter. */
    return run_child(exec_attempt, fx) == -SIGSYS ? 0 : 44;
#else
    return exec_attempt(fx);
#endif
}

static int check_backend(void)
{
    int failures = 0;
    TEST("rootless proof kernel backend is available to the current UID") {
#if defined(__linux__)
        ASSERT_EQ(zcl_dev_proof_rootless_backend(), ZCL_DEV_PROOF_ROOTLESS_LANDLOCK);
        ASSERT_STR_EQ(zcl_dev_proof_rootless_backend_name(ZCL_DEV_PROOF_ROOTLESS_LANDLOCK),
                      "landlock");
#else
        ASSERT_EQ(zcl_dev_proof_rootless_backend(), ZCL_DEV_PROOF_ROOTLESS_SEATBELT);
        ASSERT_STR_EQ(zcl_dev_proof_rootless_backend_name(ZCL_DEV_PROOF_ROOTLESS_SEATBELT),
                      "seatbelt");
#endif
        ASSERT(zcl_dev_proof_rootless_available());
        PASS();
    }
_test_next:;
    return failures;
}

static int check_child(const char *name, int (*fn)(const struct proof_fixture *),
                       int expected)
{
    int failures = 0;
    char base[PATH_MAX] = "";
    TEST(name) {
        struct proof_fixture fx;
        test_make_tmpdir(base, sizeof(base), "dev_proof_rootless", "child");
        ASSERT(setup_fixture(&fx, base));
        ASSERT_EQ(run_child(fn, &fx), expected);
        /* Check the coordinator still has its original access and contents. */
        ASSERT(read_fixture_file(fx.file[SIGNER]));
        ASSERT(read_fixture_file(fx.file[CACHE]));
        ASSERT(write_fixture_file(fx.fresh[MMR]));
        PASS();
    }
_test_next:;
    if (base[0]) (void)test_rm_rf_recursive(base);
    return failures;
}

static int watched_exec(const struct proof_fixture *fx, const char *const argv[],
                        const struct zcl_dev_proof_rootless_policy *policy)
{
    const struct zcl_dev_proof_budget budget = zcl_dev_proof_budget_make(3000, 1000);
    struct zcl_dev_proof_step step = {0};
    char log[PATH_MAX + 16];
    snprintf(log, sizeof(log), "%s/step.log", fx->base);
    if (!zcl_dev_proof_step_start_confined(&step, fx->dir[SCRATCH], log, argv,
                                          &budget, policy))
        return 60;
    size_t first_failed = zcl_dev_proof_steps_wait(&step, 1);
    /* A completed nonzero exit is reported at index zero. */
    if (!step.finished || first_failed != (step.report.rc == 0 ? 1u : 0u))
        return 61;
    return step.report.rc;
}

static int watched_exec_child(const struct proof_fixture *fx)
{
    static const char *const toolchains[] = {
        "/bin", "/lib", "/lib64", "/usr", "/etc",
#if defined(__APPLE__)
        "/System",
#endif
    };
    char canonical[sizeof(toolchains) / sizeof(toolchains[0])][PATH_MAX];
    const char *ro[sizeof(toolchains) / sizeof(toolchains[0])];
    size_t count = 0;
    for (size_t i = 0; i < sizeof(toolchains) / sizeof(toolchains[0]); ++i)
        if (realpath(toolchains[i], canonical[i])) ro[count++] = canonical[i];
    const struct zcl_dev_proof_rootless_policy policy = {
        .scratch_rw_dir = fx->dir[SCRATCH], .extra_rw_dir = fx->dir[EXTRA],
        .ro_dirs = ro, .ro_count = count, .allow_exec = true,
    };
    const char *argv[] = {"/bin/sh", "-c",
        "printf work > \"$1\" && printf scratch > \"$2\" || exit 1\n"
        "shift 2\n"
        "for protected do\n"
        "    if (: < \"$protected\") || (: > \"$protected\"); then exit 1; fi\n"
        "done",
        "sh", fx->fresh[SCRATCH], fx->fresh[EXTRA], fx->file[SIGNER],
        fx->file[MMR], fx->file[LAND], NULL};
    return watched_exec(fx, argv, &policy);
}

static int watched_exec_bad_policy(const struct proof_fixture *fx)
{
    const struct zcl_dev_proof_rootless_policy policy = {
        .scratch_rw_dir = fx->link, .allow_exec = true,
    };
    const char *argv[] = {"/bin/sh", "-c", "exit 0", NULL};
    return watched_exec(fx, argv, &policy);
}
#endif
#endif /* !_WIN32 */

int test_dev_proof_rootless_confinement(void)
{
#if defined(__linux__) || defined(__APPLE__)
    int failures = check_backend();
    failures += check_child("same-UID proof child has only its scoped file access",
                            enforcement_child, 0);
#if defined(__linux__)
    failures += t_git_hooks_rootless_checkout();
    failures += check_child("Landlock PTYs and staged publication preserve scoped denials",
                            pty_child, 0);
#endif
    failures += check_child("allow_exec=false leaves reads and scratch writes usable",
                            noexec_child, 0);
    failures += check_child("invalid paths fail closed without leaking grants",
                            invalid_child, 0);
    failures += check_child("watched exec keeps verifier state outside grants",
                            watched_exec_child, 0);
    failures += check_child("watched exec refuses a failed confinement setup",
                            watched_exec_bad_policy, 126);
    return failures;
#else
    return zcl_dev_proof_rootless_backend() == ZCL_DEV_PROOF_ROOTLESS_NONE &&
           !zcl_dev_proof_rootless_available() ? 0 : 1;
#endif
}
