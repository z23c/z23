/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#if !defined(_WIN32)
#define _POSIX_C_SOURCE 200809L
#endif
#include "zq_types.h"
#include <errno.h>
#include <inttypes.h>
#include <string.h>
#if !defined(_WIN32)
#include <dirent.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

static const char *const areas[5] = {
    "z23.sh", "post quantum", "Apple", "apps", "tests"
};

#if !defined(_WIN32)
static bool join_path(char *out, size_t cap, const char *root, const char *leaf)
{
    int n = snprintf(out, cap, "%s/%s", root, leaf);
    return n >= 0 && (size_t)n < cap;
}

static void lane_child(const char *path, int fd[2])
{
    (void)close(fd[0]);
    if (dup2(fd[1], STDOUT_FILENO) < 0) _exit(127);
    (void)close(fd[1]);
    int nullfd = open("/dev/null", O_WRONLY);
    if (nullfd < 0 || dup2(nullfd, STDERR_FILENO) < 0) _exit(127);
    (void)close(nullfd);
    execlp("git", "git", "--no-optional-locks", "-C", path,
           "status", "--porcelain", "--untracked-files=normal", (char *)NULL);
    _exit(127);
}

static int read_status(int fd)
{
    char buffer[512];
    bool dirty = false;
    ssize_t got;
    do {
        got = read(fd, buffer, sizeof(buffer));
        if (got > 0) dirty = true;
    } while (got > 0 || (got < 0 && errno == EINTR));
    return got == 0 ? (int)dirty : -1;
}

/* These are worktree observations, never a worker lease or readiness claim. */
static int lane_status(const char *path)
{
    int fd[2];
    if (pipe(fd) != 0) return -1;
    pid_t pid = fork();
    if (pid == 0) lane_child(path, fd);
    (void)close(fd[1]);
    if (pid < 0) { (void)close(fd[0]); return -1; }
    int observed = read_status(fd[0]);
    (void)close(fd[0]);
    int status = 0;
    pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    if (observed < 0 || waited != pid || !WIFEXITED(status) || WEXITSTATUS(status)) return -1;
    return observed;
}

static int inspect_lane(const char *root, const char *name)
{
    char path[4096], marker[4096];
    struct stat st;
    if (!join_path(path, sizeof(path), root, name)) return -1;
    if (!join_path(marker, sizeof(marker), path, ".git")) return -1;
    if (lstat(path, &st) != 0 || !S_ISDIR(st.st_mode)) return -1;
    if (lstat(marker, &st) != 0) return -1;
    return lane_status(path);
}

static void record_lane(struct zq_scan *s, const char *name, int state)
{
    if (state < 0) return;
    if (s->lane_count < 8) {
        snprintf(s->lane_names[s->lane_count++], ZQ_TEXT, "%.*s (%s)",
                 ZQ_TEXT - 12, name, state ? "dirty" : "clean");
    }
    if (state == 1 && s->working < UINT_MAX) ++s->working;
    if (state == 0 && s->ready < UINT_MAX) ++s->ready;
}
static void scan_lanes(struct zq_scan *s, const char *root)
{
    if (!root || !*root) return;
    DIR *dir = opendir(root);
    if (!dir) return;
    s->lanes_known = true;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') continue;
        int state = inspect_lane(root, entry->d_name);
        record_lane(s, entry->d_name, state);
    }
    (void)closedir(dir);
}

static unsigned coverage(const char *repo, const char *const indicators[2])
{
    char path[4096];
    struct stat st;
    unsigned result = 0;
    for (unsigned i = 0; i < 2; ++i) {
        if (!join_path(path, sizeof(path), repo, indicators[i])) continue;
        if (stat(path, &st) == 0 && S_ISREG(st.st_mode)) result += 50;
    }
    return result;
}

/* Coverage counts existing regular source/fixture indicators, not completion
 * or test execution. Keep these exact paths visible for reproduction. */
static void scan_repo(struct zq_scan *s, const char *repo)
{
    static const char *const indicators[5][2] = {
        {"tools/scripts/install_z23.sh", "tools/z23_app_macos_install.c"},
        {"contexts/commons/packages/zpq/src/zpq.c", "contexts/commons/packages/zpq/tests/test_zpq.c"},
        {"platform/packaging/macos/Z23Apps-Info.plist", "tools/scripts/macos_acceptance.sh"},
        {"apps/z23wallet/README.md", "apps/z23wallet/size/budget.tsv"},
        {"tests/harness/src/accepted_work_fixture.c", "tests/harness/src/action_root_codec_checks.c"}
    };
    char path[4096];
    struct stat st;
    for (unsigned i = 0; i < 5; ++i) s->progress[i] = 101;
    if (!repo || !*repo || stat(repo, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    if (!join_path(path, sizeof(path), repo, ".git") || stat(path, &st) != 0) return;
    s->repo_known = true;
    for (unsigned i = 0; i < 5; ++i) s->progress[i] = coverage(repo, indicators[i]);
}

static void zq_scan_host_posix(struct zq_scan *s, const char *repo, const char *lanes, bool demo)
{
    memset(s, 0, sizeof(*s));
    if (demo) {
        memcpy(s->host, "citadel.local", sizeof "citadel.local");
        s->disk_known = true;
        s->repo_known = true;
        s->disk_gb = 768;
        s->cpu = 32;
        s->working = 2;
        s->ready = 3;
        s->lanes_known = true;
        s->lane_count = 2;
        memcpy(s->lane_names[0], "citadel-web (dirty)", sizeof "citadel-web (dirty)");
        memcpy(s->lane_names[1], "c23-forge (dirty)", sizeof "c23-forge (dirty)");
        for (unsigned i = 0; i < 5; ++i) s->progress[i] = (i + 1) * 20;
        return;
    }
    if (gethostname(s->host, sizeof s->host - 1)) memcpy(s->host, "unknown", sizeof "unknown");
    struct statvfs fs;
    if (repo && statvfs(repo, &fs) == 0 && fs.f_frsize > 0) {
        /* Divide before multiplying to avoid overflow for large filesystems. */
        uint64_t blocks = (uint64_t)fs.f_bavail;
        uint64_t unit = (uint64_t)fs.f_frsize;
        s->disk_gb = blocks / 1073741824 * unit +
                     blocks % 1073741824 * unit / 1073741824;
        s->disk_known = true;
    }
    long cpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (cpu > 0 && (unsigned long)cpu <= UINT_MAX) s->cpu = (unsigned)cpu;
    scan_repo(s, repo);
    scan_lanes(s, lanes);
}
#endif

void zq_scan_host(struct zq_scan *s, const char *repo, const char *lanes, bool demo)
{
#if defined(_WIN32)
    (void)repo;
    (void)lanes;
    (void)demo;
    memset(s, 0, sizeof(*s));
    errno = ENOSYS;
#else
    zq_scan_host_posix(s, repo, lanes, demo);
#endif
}

void zq_next(struct zq_scan *scan, const struct zq_state *state)
{
    const char *next = "No observed lanes; inspect lane discovery before choosing work.";
    if (!scan->disk_known) next = "Check available disk space before starting work.";
    else if (scan->disk_gb < 60) next = "Low disk space: review retained output before starting work.";
    else {
        for (unsigned i = 0; i < state->count && i < ZQ_ORDERS; ++i) {
            if (!state->orders[i].done) {
                (void)snprintf(scan->next, sizeof(scan->next), "%s", state->orders[i].text);
                return;
            }
        }
        if (scan->working) next = "Inspect a dirty lane and its native ownership before resuming.";
        else if (scan->ready) next = "Inspect a clean lane and its native ownership before choosing work.";
    }
    (void)snprintf(scan->next, sizeof(scan->next), "%s", next);
}

void zq_json_string(FILE *out, const char *text)
{
    (void)fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p == '"' || *p == '\\') (void)fprintf(out, "\\%c", *p);
        else if (*p < 0x20) (void)fprintf(out, "\\u%04x", (unsigned)*p);
        else (void)fputc(*p, out);
    }
    (void)fputc('"', out);
}

static void report_json(FILE *out, const struct zq_state *s, const struct zq_scan *scan)
{
    (void)fputs("{\"hero\":", out);
    zq_json_string(out, s->hero);
    (void)fprintf(out, ",\"xp\":%u,\"disk_gib\":", s->xp);
    if (scan->disk_known) (void)fprintf(out, "%" PRIu64, scan->disk_gb);
    else (void)fputs("null", out);
    (void)fputs(",\"cpu\":", out);
    if (scan->cpu) (void)fprintf(out, "%u", scan->cpu);
    else (void)fputs("null", out);
    (void)fprintf(out, ",\"working\":%u,\"ready\":%u,\"lane_basis\":\"observed dirty/clean git worktrees; errors omitted\",\"indicator_coverage\":{", scan->working, scan->ready);
    for (unsigned i = 0; i < 5; ++i) {
        if (i) (void)fputc(',', out);
        zq_json_string(out, areas[i]);
        (void)fputc(':', out);
        if (scan->repo_known && scan->progress[i] <= 100) (void)fprintf(out, "%u", scan->progress[i]);
        else (void)fputs("null", out);
    }
    (void)fputs("},\"coverage_basis\":\"two on-disk indicators per area; not completion or test results; demo illustrative\",\"next\":", out);
    zq_json_string(out, scan->next);
    (void)fputs(",\"orders\":[", out);
    for (unsigned i = 0; i < s->count && i < ZQ_ORDERS; ++i) {
        if (i) (void)fputc(',', out);
        (void)fputs("{\"text\":", out);
        zq_json_string(out, s->orders[i].text);
        (void)fprintf(out, ",\"done\":%s}", s->orders[i].done ? "true" : "false");
    }
    (void)fputs("]}\n", out);
}

void zq_report(FILE *out, const struct zq_state *s, const struct zq_scan *scan, bool json)
{
    if (json) { report_json(out, s, scan); return; }
    (void)fprintf(out, "%s | XP %u\nDisk: ", s->hero, s->xp);
    if (scan->disk_known) (void)fprintf(out, "%" PRIu64 " GiB available", scan->disk_gb);
    else (void)fputs("unknown", out);
    if (scan->cpu) (void)fprintf(out, " | CPU: %u online\n", scan->cpu);
    else (void)fputs(" | CPU: unknown\n", out);
    (void)fprintf(out, "Lanes observed: %u dirty, %u clean (errors omitted; not leases)\n", scan->working, scan->ready);
    (void)fputs("Source indicator coverage (not completion or test results):\n", out);
    for (unsigned i = 0; i < 5; ++i) {
        (void)fprintf(out, "  %s: ", areas[i]);
        if (scan->repo_known && scan->progress[i] <= 100) (void)fprintf(out, "%u%%\n", scan->progress[i]);
        else (void)fputs("unknown\n", out);
    }
    (void)fprintf(out, "Next: %s\n", scan->next);
    for (unsigned i = 0; i < s->count && i < ZQ_ORDERS; ++i)
        (void)fprintf(out, "[%c] %s\n", s->orders[i].done ? 'x' : ' ', s->orders[i].text);
}
