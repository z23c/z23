/* purpose: Select and authenticate research profile datadirs. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "main_research.h"
#include "main_cli_modes.h"
#include "util/util.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(_WIN32)
#include "platform/file_metadata.h"
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#endif

bool main_research_path(int argc, char **argv,
                        const struct main_research_selection *selection,
                        char *arg, size_t capacity)
{
    (void)argc;
    const char *parent = NULL;
    if (selection->datadir_index) {
        parent = argv[selection->datadir_index];
        if (parent[1] == '-') parent++;
        parent += 9;
    } else {
        parent = getenv("HOME");
    }
    if (!parent || !*parent || !selection->profile->base ||
        !selection->profile->base->strDataDir ||
        (selection->profile->id != CHAIN_RESEARCH_IRONWOOD &&
         selection->profile->id != CHAIN_RESEARCH_IRONWOOD_RELEASE2))
        return false;
    int n = snprintf(arg, capacity, selection->datadir_index
                     ? "-datadir=%s/%s" : "-datadir=%s/.zclassic-c23-%s",
                     parent, selection->profile->base->strDataDir);
    if (n < 0 || (size_t)n >= capacity)
        return false;
#if defined(_WIN32)
    return false;
#else
    struct stat st;
    if (lstat(arg + 9, &st) == 0)
        return S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode);
    return errno == ENOENT;
#endif
}

static const char main_research_marker[] = ".z23-research-profile";
static const char main_research_pending[] = ".z23-research-profile.pending";
#if !defined(_WIN32)
static const char main_research_identity_ironwood[] = "z23-research-profile:ironwood:v1\n";
static const char main_research_identity_release2[] =
    "z23-research-profile:ironwood-release2:v1\n";

static const char *main_research_identity_value(const struct chain_research_descriptor *profile)
{
    if (!profile) return NULL;
    if (profile->id == CHAIN_RESEARCH_IRONWOOD)
        return main_research_identity_ironwood;
    if (profile->id == CHAIN_RESEARCH_IRONWOOD_RELEASE2)
        return main_research_identity_release2;
    return NULL;
}

static bool main_research_dir_recoverable(int dirfd)
{
    int copy = dup(dirfd);
    if (copy < 0) return false;
    DIR *dir = fdopendir(copy);
    if (!dir) { close(copy); return false; }
    bool empty = true;
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") && strcmp(entry->d_name, "..") &&
            strcmp(entry->d_name, main_research_pending)) {
            empty = false;
            break;
        }
    }
    if (errno) empty = false;
    closedir(dir);
    return empty;
}

static bool main_research_value_valid(int dirfd, const char *name, const char *expected)
{
    if (!expected) return false;
    size_t len = strlen(expected);
    if (len >= 64) return false;
    int fd = openat(dirfd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) { close(fd); return false; }
    char value[64];
    ssize_t n = read(fd, value, sizeof(value));
    close(fd);
    return n == (ssize_t)len && memcmp(value, expected, (size_t)n) == 0;
}

static bool main_research_recover(int dirfd, const char *expected)
{
    if (!main_research_dir_recoverable(dirfd)) return false;
    struct stat pending;
    if (fstatat(dirfd, main_research_pending, &pending, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT;
    return S_ISREG(pending.st_mode) &&
        main_research_value_valid(dirfd, main_research_pending, expected);
}

static bool main_research_publish(int dirfd, const char *expected)
{
    if (!expected) return false;
    int fd = openat(dirfd, main_research_pending,
                    O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    size_t len = strlen(expected);
    bool ok = write(fd, expected, len) == (ssize_t)len &&
              fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (ok && linkat(dirfd, main_research_pending, dirfd, main_research_marker, 0) != 0)
        ok = false;
    if (ok && unlinkat(dirfd, main_research_pending, 0) != 0) ok = false;
    return ok && fsync(dirfd) == 0;
}

static bool main_research_private(int dirfd, struct stat *st)
{
    if ((st->st_mode & 0777) != 0700 && fchmod(dirfd, 0700) != 0)
        return false;
    return fstat(dirfd, st) == 0 && (st->st_mode & 0777) == 0700;
}

static bool main_research_identity_open(const char *path, const char *expected)
{
    if (mkdir(path, 0700) != 0 && errno != EEXIST)
        return false;
    int dirfd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dirfd < 0) return false;
    struct stat private_dir;
    if (fstat(dirfd, &private_dir) != 0 || !S_ISDIR(private_dir.st_mode) ||
        private_dir.st_uid != geteuid()) {
        close(dirfd);
        return false;
    }
    if (flock(dirfd, LOCK_EX | LOCK_NB) != 0) { close(dirfd); return false; }
    bool marked = main_research_value_valid(dirfd, main_research_marker, expected);
    if (!marked && !main_research_recover(dirfd, expected)) { close(dirfd); return false; }
    if (!main_research_private(dirfd, &private_dir)) {
        close(dirfd);
        return false;
    }
    if (marked) { close(dirfd); return true; }
    if (unlinkat(dirfd, main_research_pending, 0) != 0 && errno != ENOENT) {
        close(dirfd);
        return false;
    }
    if (fsync(dirfd) != 0) { close(dirfd); return false; }
    bool ok = main_research_publish(dirfd, expected);
    close(dirfd);
    return ok;
}

bool main_research_identity(const char *path,
                            const struct chain_research_descriptor *profile)
{
    const char *expected = main_research_identity_value(profile);
    return expected && main_research_identity_open(path, expected);
}
#endif

#if defined(_WIN32)
static bool main_research_marker_absent(const char *dir, const char *name)
{
    char path[4200];
    int n = snprintf(path, sizeof(path), "%s/%s", dir, name);
    struct platform_file_metadata metadata;
    return n > 0 && (size_t)n < sizeof(path) &&
        platform_file_metadata_read(path, &metadata) == PLATFORM_FILE_METADATA_MISSING;
}

static bool main_research_unselected_dir_ok(const char *dir)
{
    char fallback[4096];
    if (!dir || !*dir) {
        GetDefaultDataDir(fallback, sizeof(fallback));
        dir = fallback;
    }
    return *dir && main_research_marker_absent(dir, main_research_marker) &&
        main_research_marker_absent(dir, main_research_pending);
}

bool main_research_parsed_dir_ok(const struct main_research_selection *selection)
{
    return selection->profile || main_research_unselected_dir_ok(GetArg("-datadir", ""));
}
#endif

bool main_research_unselected_ok(int argc, char **argv)
{
    if (is_cli_mode(argc, argv)) return true;
#if defined(_WIN32)
    char dir[4096];
    (void)ArgvDataDir(argc, (const char *const *)argv, dir, sizeof(dir));
    return main_research_unselected_dir_ok(dir);
#else
    char dir[4096], marker[4200];
    if (!ArgvDataDir(argc, (const char *const *)argv, dir, sizeof(dir)))
        GetDefaultDataDir(dir, sizeof(dir));
    int n = snprintf(marker, sizeof(marker), "%s/%s", dir, main_research_marker);
    if (n < 0 || (size_t)n >= sizeof(marker)) return false;
    struct stat st;
    if (lstat(marker, &st) == 0 || errno != ENOENT) return false;
    n = snprintf(marker, sizeof(marker), "%s/%s", dir, main_research_pending);
    if (n < 0 || (size_t)n >= sizeof(marker)) return false;
    if (lstat(marker, &st) == 0) return false;
    return errno == ENOENT;
#endif
}
