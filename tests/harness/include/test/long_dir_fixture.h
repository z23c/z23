/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Stage actual nested test paths beyond Darwin's single-call path
 * limit. Only fixture setup and cleanup use relative names. The operation
 * under test receives the complete path. */
#ifndef TEST_LONG_DIR_FIXTURE_H
#define TEST_LONG_DIR_FIXTURE_H

#include <fcntl.h>
#include <stdbool.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enum { TEST_LONG_PATH_CAP = 1100, TEST_LONG_DIR_STEP = 199 };
struct test_long_dir {
    char path[TEST_LONG_PATH_CAP];
    unsigned depth;
#ifndef _WIN32
    int fd[2 + TEST_LONG_PATH_CAP / TEST_LONG_DIR_STEP];
#endif
};

/* Always call test_long_dir_close after this, including on partial failure. */
static inline bool test_long_dir_open(struct test_long_dir *dir, const char *root,
                                      size_t target)
{
    size_t used = strlen(root);
    *dir = (struct test_long_dir){0};
#ifndef _WIN32
    dir->fd[0] = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir->fd[0] < 0) return false;
#endif
    if (!used || target >= sizeof(dir->path) || used + 2 > target) return false;
    memcpy(dir->path, root, used + 1);
    while (used < target) {
        size_t left = target - used;
        size_t span = left > TEST_LONG_DIR_STEP + 1 ? TEST_LONG_DIR_STEP : left; /* never leave a lone slash */
        dir->path[used++] = '/';
        char *name = dir->path + used;
        memset(name, 'd', span - 1);
        used += span - 1;
        dir->path[used] = '\0';
#ifdef _WIN32
        if (mkdir(dir->path, 0700) != 0) { name[-1] = '\0'; return false; }
        ++dir->depth;
#else
        int parent = dir->fd[dir->depth];
        if (mkdirat(parent, name, 0700) != 0) { name[-1] = '\0'; return false; }
        int child = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        dir->fd[++dir->depth] = child;
        if (child < 0) return false;
#endif
    }
    return true;
}

static inline bool test_long_dir_close(struct test_long_dir *dir)
{
    bool ok = true;
    while (dir->depth) {
        char *slash = strrchr(dir->path, '/');
#ifdef _WIN32
        if (rmdir(dir->path) != 0) ok = false;
#else
        int child = dir->fd[dir->depth];
        if (child >= 0 && close(child) != 0) ok = false;
        if (unlinkat(dir->fd[dir->depth - 1], slash + 1, AT_REMOVEDIR) != 0) ok = false;
#endif
        --dir->depth;
        *slash = '\0';
    }
#ifndef _WIN32
    if (dir->fd[0] >= 0 && close(dir->fd[0]) != 0) ok = false;
#endif
    return ok;
}

#endif
