/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Acceptance cases for shm_scratch_dead_bytes. Every fixture lives
 *          under test_make_tmpdir and reaches the producer only through
 *          ZCL_HOST_GC_RAM_SCRATCH_DIR. Called from test_fleet_objectives. */

#include "test/test_core.h"

#include "command/native_fleet_objectives.h"

#include <stdio.h>
#include <string.h>

#define FOXS_ID "shm_scratch_dead_bytes"

#if defined(__linux__)
#include "test/test_scratch_reap.h"

#include <fcntl.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* UCRT has no setenv/unsetenv. _putenv_s copies, and an empty value drops it. */
static int fos_setenv(const char *k, const char *v)
{
#if defined(_WIN32)
    return _putenv_s(k, v) == 0 ? 0 : -1;
#else
    return setenv(k, v, 1);
#endif
}

static int fos_unsetenv(const char *k)
{
#if defined(_WIN32)
    return _putenv_s(k, "") == 0 ? 0 : -1;
#else
    return unsetenv(k);
#endif
}

#define FOXS_NOW ((int64_t)1796592000)
#define FOXS_SMALL_BYTES 8192u
#define FOXS_PAYLOAD_BYTES 32768u
#define FOXS_OUTSIDE_BYTES 131072u

static bool foxs_path(char *out, size_t cap, const char *parent, const char *name)
{
    int n = snprintf(out, cap, "%s/%s", parent, name);
    return n > 0 && (size_t)n < cap;
}

static bool foxs_write(const char *path, size_t bytes)
{
    char block[4096];
    FILE *fp = fopen(path, "wb");
    memset(block, 's', sizeof(block));
    if (!fp)
        return false;
    while (bytes > 0) {
        size_t chunk = bytes < sizeof(block) ? bytes : sizeof(block);
        if (fwrite(block, 1, chunk, fp) != chunk) {
            (void)fclose(fp);
            return false;
        }
        bytes -= chunk;
    }
    return fclose(fp) == 0;
}

static bool foxs_touch(const char *path)
{
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    return fd >= 0 && close(fd) == 0;
}

static bool foxs_age(const char *path, int64_t seconds)
{
    struct timespec times[2];
    times[0].tv_sec = (time_t)(FOXS_NOW - seconds);
    times[0].tv_nsec = 0;
    times[1] = times[0];
    return utimensat(AT_FDCWD, path, times, AT_SYMLINK_NOFOLLOW) == 0;
}

static bool foxs_parent(const char *base, const char *name, char *out, size_t cap)
{
    return foxs_path(out, cap, base, name) && mkdir(out, 0700) == 0;
}

static bool foxs_root(const char *parent, const char *name, size_t payload,
                      char *out, size_t cap)
{
    char path[1024];
    if (!foxs_path(out, cap, parent, name) || mkdir(out, 0700) != 0 ||
        !foxs_path(path, sizeof(path), out, TSR_LOCK_NAME) || !foxs_touch(path))
        return false;
    if (payload > 0 &&
        (!foxs_path(path, sizeof(path), out, "evidence") ||
         !foxs_write(path, payload)))
        return false;
    return foxs_age(out, 3600);
}

static int foxs_hold_lock(const char *root)
{
    char path[1024];
    if (!foxs_path(path, sizeof(path), root, TSR_LOCK_NAME))
        return -1;
    int fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || flock(fd, LOCK_EX | LOCK_NB) != 0) {
        if (fd >= 0)
            (void)close(fd);
        return -1;
    }
    return fd;
}

static struct zcl_objective_value foxs_measure(const char *root)
{
    const char *variable = "ZCL_HOST_GC_RAM_SCRATCH_DIR";
    const char *old = getenv(variable);
    char saved[4096] = "";
    struct zcl_objectives_options options = {.now = FOXS_NOW};
    if (old)
        (void)snprintf(saved, sizeof(saved), "%s", old);
    (void)fos_setenv(variable, root);
    struct zcl_objective_value value = zcl_objectives_measure(&options, FOXS_ID);
    if (old)
        (void)fos_setenv(variable, saved);
    else
        (void)fos_unsetenv(variable);
    return value;
}

static bool foxs_status(const struct zcl_objective_value *value, const char *want)
{
    const struct zcl_objective_row *rows;
    size_t count = zcl_objectives_catalog(&rows);
    char status[512];
    for (size_t i = 0; i < count; i++) {
        if (strcmp(rows[i].id, FOXS_ID) != 0)
            continue;
        zcl_objectives_status(&rows[i], value, status, sizeof(status));
        return strcmp(status, want) == 0;
    }
    return false;
}

static bool foxs_exists(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0;
}

static int foxs_missing_case(const char *base)
{
    int failures = 0;
    TEST("objectives: missing shm scratch root measures zero and is met") {
        char root[1024];
        ASSERT(foxs_path(root, sizeof(root), base, "missing"));
        struct zcl_objective_value value = foxs_measure(root);
        ASSERT(value.measured);
        ASSERT_EQ(value.value, 0);
        ASSERT(foxs_status(&value, "met"));
        PASS();
    }
_test_next:;
    return failures;
}

static int foxs_empty_case(const char *base)
{
    int failures = 0;
    TEST("objectives: empty shm scratch root measures zero and is met") {
        char root[1024];
        ASSERT(foxs_parent(base, "empty", root, sizeof(root)));
        struct zcl_objective_value value = foxs_measure(root);
        ASSERT(value.measured);
        ASSERT_EQ(value.value, 0);
        ASSERT(foxs_status(&value, "met"));
        PASS();
    }
_test_next:;
    return failures;
}

static int foxs_live_case(const char *base)
{
    int failures = 0;
    TEST("objectives: a held runner lock excludes live shm scratch") {
        char parent[1024], root[1024];
        ASSERT(foxs_parent(base, "live", parent, sizeof(parent)));
        ASSERT(foxs_root(parent, "runner", FOXS_SMALL_BYTES, root, sizeof(root)));
        int fd = foxs_hold_lock(root);
        ASSERT(fd >= 0);
        ASSERT(foxs_age(root, 3600));
        struct zcl_objective_value value = foxs_measure(parent);
        ASSERT(close(fd) == 0);
        ASSERT(value.measured);
        ASSERT_EQ(value.value, 0);
        ASSERT(foxs_status(&value, "met"));
        PASS();
    }
_test_next:;
    return failures;
}

static int foxs_dead_case(const char *base)
{
    int failures = 0;
    TEST("objectives: unlocked old shm scratch measures its allocated payload") {
        char parent[1024], root[1024], evidence[1100];
        ASSERT(foxs_parent(base, "dead", parent, sizeof(parent)));
        ASSERT(foxs_root(parent, "runner", FOXS_SMALL_BYTES, root, sizeof(root)));
        ASSERT(foxs_path(evidence, sizeof(evidence), root, "evidence"));
        ASSERT(foxs_age(root, 3600));
        struct zcl_objective_value value = foxs_measure(parent);
        ASSERT(value.measured);
        ASSERT(value.value >= FOXS_SMALL_BYTES);
        ASSERT(foxs_status(&value, "unmet"));
        ASSERT(foxs_exists(evidence));
        PASS();
    }
_test_next:;
    return failures;
}

static int foxs_keep_case(const char *base)
{
    int failures = 0;
    TEST("objectives: a fresh keep marker excludes dead-locked evidence") {
        char parent[1024], root[1024], keep[1100];
        ASSERT(foxs_parent(base, "kept", parent, sizeof(parent)));
        ASSERT(foxs_root(parent, "runner", FOXS_SMALL_BYTES, root, sizeof(root)));
        ASSERT(foxs_path(keep, sizeof(keep), root, TSR_KEEP_NAME));
        ASSERT(foxs_touch(keep));
        ASSERT(foxs_age(keep, 60));
        ASSERT(foxs_age(root, 3600));
        struct zcl_objective_value value = foxs_measure(parent);
        ASSERT(value.measured);
        ASSERT_EQ(value.value, 0);
        ASSERT(foxs_status(&value, "met"));
        PASS();
    }
_test_next:;
    return failures;
}

static int foxs_symlink_case(const char *base)
{
    int failures = 0;
    TEST("objectives: scratch symlinks never escape or double-count a root") {
        char parent[1024], root[1024], outside[1100], alias[1100], escape[1100];
        ASSERT(foxs_parent(base, "links", parent, sizeof(parent)));
        ASSERT(foxs_root(parent, "runner", FOXS_PAYLOAD_BYTES, root, sizeof(root)));
        ASSERT(foxs_path(outside, sizeof(outside), base, "outside-evidence"));
        ASSERT(foxs_write(outside, FOXS_OUTSIDE_BYTES));
        ASSERT(foxs_path(alias, sizeof(alias), parent, "alias"));
        ASSERT(foxs_path(escape, sizeof(escape), root, "escape"));
        ASSERT(symlink("runner", alias) == 0);
        ASSERT(symlink(outside, escape) == 0);
        ASSERT(foxs_age(root, 3600));
        struct zcl_objective_value value = foxs_measure(parent);
        ASSERT(value.measured);
        ASSERT(value.value >= FOXS_PAYLOAD_BYTES);
        ASSERT(value.value < 2 * FOXS_PAYLOAD_BYTES);
        ASSERT(foxs_status(&value, "unmet"));
        ASSERT(foxs_exists(outside));
        PASS();
    }
_test_next:;
    return failures;
}

static int foxs_disabled_case(void)
{
    int failures = 0;
    TEST("objectives: an empty shm scratch root variable is unmeasured") {
        struct zcl_objective_value value = foxs_measure("");
        ASSERT(!value.measured);
        ASSERT(strstr(value.reason, "disabled") != NULL);
        PASS();
    }
_test_next:;
    return failures;
}

int fox_shm_cases(void)
{
    int failures = 0;
    char base[1024];
    test_make_tmpdir(base, sizeof(base), "fleet_objectives", "shm");
    failures += foxs_missing_case(base);
    failures += foxs_empty_case(base);
    failures += foxs_live_case(base);
    failures += foxs_dead_case(base);
    failures += foxs_keep_case(base);
    failures += foxs_symlink_case(base);
    failures += foxs_disabled_case();
    (void)test_rm_rf_recursive(base);
    return failures;
}

#else

int fox_shm_cases(void)
{
    int failures = 0;
    TEST("objectives: shm scratch measurement names an unsupported host") {
        struct zcl_objective_value value = zcl_objectives_measure(NULL, FOXS_ID);
        ASSERT(!value.measured);
        ASSERT_STR_EQ(value.reason, "not supported on this host");
        PASS();
    }
_test_next:;
    return failures;
}

#endif
