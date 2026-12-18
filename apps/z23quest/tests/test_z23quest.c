/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#define _POSIX_C_SOURCE 200809L
#include "zq_types.h"
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if !defined(_WIN32)
#include <sys/wait.h>
#endif
#if defined(_WIN32)
#include <direct.h>
#include <process.h>
#endif

/* mkdtemp(3) is POSIX-only. Windows fills the same trailing XXXXXX
 * template and creates it with _mkdir, which fails if the name exists.
 * POSIX returns mkdtemp(templ) unchanged. */
static char *zq_mkdtemp(char *templ)
{
#if defined(_WIN32)
    static unsigned seq;
    static const char digits[] = "abcdefghijklmnopqrstuvwxyz0123456789";
    size_t len;
    if (!templ) {
        errno = EINVAL;
        return NULL;
    }
    len = strlen(templ);
    if (len < 6u || memcmp(templ + (len - 6u), "XXXXXX", 6u) != 0) {
        errno = EINVAL;
        return NULL;
    }
    for (int attempt = 0; attempt < 64; attempt++) {
        unsigned v = (unsigned)_getpid() * 747796405u + seq * 2891336453u;
        seq++;
        for (int i = 0; i < 6; i++) {
            templ[len - 6u + (size_t)i] = digits[v % 36u];
            v /= 36u;
        }
        if (_mkdir(templ) == 0) return templ;
        if (errno != EEXIST) return NULL;
    }
    errno = EEXIST;
    return NULL;
#else
    return mkdtemp(templ);
#endif
}

static void clean_line(char *line, unsigned row)
{
    static const char *const forbidden[] = {
        "Progress Quest", "pq-cli", "SRD", "CC BY", "astrology"
    };
    size_t n = strlen(line); assert(n && line[n-1] == '\n');
    line[n-1] = 0;
    assert(!strchr(line, '\033')); assert(!strchr(line, '\t'));
    assert(zq_width(line) == 80);
    for (unsigned i = 0; i < sizeof forbidden / sizeof forbidden[0]; ++i)
        assert(!strstr(line, forbidden[i]));
    assert(!strncmp(line, row ? "╠" : "╔", 3) ||
           !strncmp(line, "║", 3) || !strncmp(line, "╚", 3));
}
static void alignment(const struct zq_state *s, const struct zq_scan *scan)
{
    for (enum zq_view view = ZQ_BOARD; view <= ZQ_PARTY; ++view) {
        FILE *f = tmpfile(); assert(f);
        zq_render(f, s, scan, "bad\xe0\x81\x1b[2J\n\t\xe4\xb8\xad path", view);
        rewind(f);
        char line[4096]; unsigned lines = 0;
        while (fgets(line, sizeof line, f)) clean_line(line, lines++);
        assert(lines > 15); assert(!ferror(f)); assert(fclose(f) == 0);
    }
}
static void screens(void)
{
    struct zq_state s = {.hero = "Rhett", .xp = 240};
    struct zq_scan scan;
    assert(zq_derive(&s)); zq_scan_host(&scan, NULL, NULL, true);
    zq_next(&scan, &s); alignment(&s, &scan);
    memcpy(s.hero, "Z23 Sovereign", sizeof "Z23 Sovereign"); assert(zq_derive(&s));
    s.count = ZQ_ORDERS;
    for (unsigned i = 0; i < s.count; ++i)
        memset(s.orders[i].text, 'A', ZQ_TEXT-1);
    zq_next(&scan, &s); alignment(&s, &scan);
    for (unsigned i = 0; i < s.count; ++i) s.orders[i].done = true;
    zq_next(&scan, &s); alignment(&s, &scan);
    zq_scan_host(&scan, "/nonexistent/zq", "/nonexistent/zq", false);
    assert(!scan.disk_known && !scan.repo_known && !scan.lanes_known);
    zq_next(&scan, &s); assert(strstr(scan.next, "disk")); alignment(&s, &scan);
}
static void abilities(void)
{
    struct zq_state s = {.hero = "Rhett"}; assert(zq_derive(&s));
    unsigned sum = 0;
    for (unsigned i = 0; i < 6; ++i) {
        unsigned score = s.sheet.attribute[i]; sum += score;
        int delta = (int)score - 10;
        int expected = delta >= 0 ? delta / 2 : (delta - 1) / 2;
        assert(s.sheet.modifier[i] == expected);
    }
    assert(sum == 72);
    struct zq_state again = s; assert(zq_derive(&again));
    assert(!memcmp(s.sheet.id.root, again.sheet.id.root, 32));
    assert(character_ability_modifier(7) == -2);
}
static void steering(void)
{
    struct zq_state s = {0};
    assert(!zq_steer(NULL, 1)); assert(!zq_steer(&s, 0));
    assert(!zq_steer(&s, 4)); assert(!zq_steer(&s, UINT_MAX));
    for (unsigned choice = 1; choice <= 3; ++choice) {
        unsigned before = s.xp;
        assert(zq_steer(&s, choice)); assert(s.steer == choice);
        assert(s.xp == before + 5); assert(zq_steer(&s, choice));
        assert(s.xp == before + 5);
    }
    s.xp = UINT_MAX - 4;
    assert(!zq_steer(&s, 1)); assert(s.steer == 3 && s.xp == UINT_MAX - 4);
    assert(zq_steer(&s, 3)); assert(s.xp == UINT_MAX - 4);
    s.xp = UINT_MAX - 5; assert(zq_steer(&s, 2)); assert(s.xp == UINT_MAX);
}
static void progress(void)
{
    struct zq_state s = {0}; struct zq_scan scan = {0};
    assert(zq_boss_percent(&s) == 0); assert(zq_drift(&s, &scan) == 0);
    s.count = 4;
    memcpy(s.orders[0].text, "First encounter", sizeof "First encounter");
    memcpy(s.orders[1].text, "Second encounter", sizeof "Second encounter");
    memcpy(s.orders[2].text, "Third encounter", sizeof "Third encounter");
    memcpy(s.orders[3].text, "Fourth encounter", sizeof "Fourth encounter");
    assert(!strcmp(zq_boss_name(&s), "First encounter"));
    assert(zq_drift(&s, &scan) == 60);
    assert(zq_complete(&s, "First")); assert(zq_boss_percent(&s) == 25);
    assert(!strcmp(zq_boss_name(&s), "Second encounter"));
    scan.working = 3; assert(zq_drift(&s, &scan) == 80);
    scan.working = 4; assert(zq_drift(&s, &scan) == 100);
    assert(zq_complete(&s, "Second")); assert(zq_complete(&s, "Third"));
    assert(zq_complete(&s, "Fourth")); assert(zq_boss_percent(&s) == 100);
    scan.working = 1; assert(zq_drift(&s, &scan) == 0);
}
static void write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "w"); assert(f);
    assert(fputs(text, f) >= 0); assert(fclose(f) == 0);
}
static void old_state(const char *path)
{
    struct zq_state s = {.steer = 3};
    write_text(path, "{\"version\":1,\"hero\":\"Legacy\",\"xp\":7,\"orders\":[]}");
    assert(zq_load(path, &s)); assert(!strcmp(s.hero, "Legacy"));
    assert(s.xp == 7 && s.steer == 0 && s.count == 0);
    write_text(path, "{\"version\":1,\"hero\":\"Legacy\",\"xp\":7,\"orders\":[],\"steer\":4}");
    assert(!zq_load(path, &s)); assert(s.steer == 0 && s.xp == 7);
}
static void same_orders(const struct zq_state *a, const struct zq_state *b)
{
    assert(a->count == b->count);
    for (unsigned i = 0; i < a->count; ++i) {
        assert(!strcmp(a->orders[i].text, b->orders[i].text));
        assert(a->orders[i].done == b->orders[i].done);
    }
}
static void persistence(const char *dir)
{
    char path[4096]; snprintf(path, sizeof path, "%s/character.json", dir);
    struct zq_state s = {0}, loaded = {0};
    assert(zq_load(path, &s)); assert(!strcmp(s.hero, "Rhett"));
    assert(zq_order_add(&s, "Fix \"quoted\" C23 \\ build", path));
    assert(zq_steer(&s, 2)); assert(zq_save(path, &s)); assert(zq_load(path, &loaded));
    assert(!strcmp(s.orders[0].text, loaded.orders[0].text));
    assert(loaded.steer == 2 && loaded.xp == s.xp);
    unsigned before = s.xp;
    assert(zq_complete(&s, "quoted")); assert(s.xp == before + 25);
    assert(!zq_complete(&s, "quoted"));
    assert(zq_order_add(&s, "Verify build one", path));
    assert(zq_order_add(&s, "Verify build two", path));
    assert(!zq_complete(&s, "Verify")); assert(!zq_complete(&s, ""));
    assert(zq_save(path, &s)); assert(zq_load(path, &loaded));
    assert(loaded.count == s.count && loaded.orders[2].done);
    assert(zq_complete(&s, "build one"));
    assert(!strcmp(s.orders[0].text, "Verify build one"));
    assert(s.orders[0].done && !s.orders[1].done && s.orders[2].done);
    assert(!strcmp(zq_boss_name(&s), "Verify build two"));
    assert(zq_save(path, &s)); assert(zq_load(path, &loaded));
    same_orders(&s, &loaded);
    assert(zq_complete(&s, "build two"));
    assert(!strcmp(s.orders[0].text, "Verify build two"));
    assert(!strcmp(s.orders[1].text, "Verify build one"));
    assert(zq_save(path, &s)); assert(zq_load(path, &loaded));
    same_orders(&s, &loaded);
    struct stat st; assert(stat(path, &st) == 0); assert((st.st_mode & 0777) == 0600);
    old_state(path); write_text(path, "{bad}"); assert(!zq_load(path, &loaded));
    assert(unlink(path) == 0);
    snprintf(path, sizeof path, "%s/orders.log", dir); assert(unlink(path) == 0);
}
static int zq_lstat(const char *path, struct stat *st)
{
#if defined(_WIN32)
    return stat(path, st);
#else
    return lstat(path, st);
#endif
}

static void git_init(const char *path)
{
#if defined(_WIN32)
    (void)path;
    assert(0);
#else
    assert(mkdir(path, 0700) == 0);
    pid_t pid = fork(); assert(pid >= 0);
    if (!pid) {
        int fd = open("/dev/null", O_WRONLY); if (fd < 0) _exit(126);
        if (dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0) _exit(126);
        close(fd);
        execlp("git", "git", "-C", path, "init", "--quiet", (char *)NULL);
        _exit(127);
    }
    int status; pid_t waited;
    do { waited = waitpid(pid, &status, 0); } while (waited < 0 && errno == EINTR);
    assert(waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
#endif
}
static void remove_fixture(const char *path)
{
    DIR *dir = opendir(path); assert(dir);
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        char child[4096]; int n = snprintf(child, sizeof child, "%s/%s", path, entry->d_name);
        assert(n > 0 && (size_t)n < sizeof child);
        struct stat st; assert(zq_lstat(child, &st) == 0);
        if (S_ISDIR(st.st_mode)) remove_fixture(child);
        else assert(unlink(child) == 0);
    }
    assert(closedir(dir) == 0); assert(rmdir(path) == 0);
}
static void lanes(const char *dir)
{
    char clean[4096], dirty[4096], file[4096];
    snprintf(clean, sizeof clean, "%s/clean", dir); git_init(clean);
    snprintf(dirty, sizeof dirty, "%s/dirty", dir); git_init(dirty);
    int n = snprintf(file, sizeof file, "%s/untracked.txt", dirty);
    assert(n > 0 && (size_t)n < sizeof file); write_text(file, "untracked\n");
    struct zq_scan scan; zq_scan_host(&scan, clean, dir, false);
    assert(scan.repo_known && scan.lanes_known && scan.disk_known);
    assert(scan.working == 1 && scan.ready == 1 && scan.lane_count == 2);
    bool saw_clean = false, saw_dirty = false;
    for (unsigned i = 0; i < scan.lane_count; ++i) {
        saw_clean |= !strcmp(scan.lane_names[i], "clean (clean)");
        saw_dirty |= !strcmp(scan.lane_names[i], "dirty (dirty)");
    }
    assert(saw_clean && saw_dirty);
    struct zq_state s = {.hero = "Fixture"}; assert(zq_derive(&s));
    zq_next(&scan, &s); alignment(&s, &scan);
    remove_fixture(clean); remove_fixture(dirty);
}
int main(void)
{
    abilities(); steering(); progress(); screens();
    const char *root = getenv("TMPDIR"); assert(root && *root);
    char dir[4096]; int n = snprintf(dir, sizeof dir, "%s/z23quest-XXXXXX", root);
    assert(n > 0 && (size_t)n < sizeof dir); assert(zq_mkdtemp(dir));
    persistence(dir); lanes(dir); assert(rmdir(dir) == 0);
    puts("PASS: deterministic abilities, backward-compatible state, steering, completion, boss HP and drift");
    puts("PASS: all five views have 80-column lines and clean screen text across empty, long and completed orders");
    puts("PASS: local Git fixtures distinguish untracked dirty and empty clean lanes with exact names");
    return 0;
}
