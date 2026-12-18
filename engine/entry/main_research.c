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
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#include "platform/file_metadata.h"
#include "platform/os_proc.h"
#include "platform/windows_path.h"
#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/file.h>
#endif

#if defined(_WIN32)
bool main_research_native_datadir(int argc, char **argv, struct main_research_selection *selection)
{
    int index = selection->datadir_index;
    if (!index) return true;
    char *option = selection->original_datadir_arg;
    if (!os_proc_windows_argument_utf8(argc, index, option, sizeof(selection->original_datadir_arg)))
        return false;
    const char *prefix = argv[index][1] == '-' ? "--datadir=" : "-datadir=";
    return !strncmp(option, prefix, strlen(prefix));
}

static bool main_research_pin(struct main_research_selection *selection, const char *parent,
                              const char *path)
{
    if (strlen(path) >= MAX_ARG_LEN) return false;
    if (!platform_directory_path_pin_parent(parent, &selection->pin)) {
        fprintf(stderr, "Research profile needs a local parent folder controlled by your Windows account.\n");
        return false;
    }
    const char *leaf = strrchr(path, '/') + 1;
    struct platform_directory_transaction dir;
    platform_directory_transaction_init(&dir);
    enum platform_directory_result found = platform_directory_path_pin_child(
        &selection->pin, leaf, false, &dir);
    platform_directory_transaction_close(&dir);
    selection->directory_missing = found == PLATFORM_DIRECTORY_MISSING;
    return found == PLATFORM_DIRECTORY_OK || selection->directory_missing;
}
#endif

static const char *main_research_parent(char **argv, const struct main_research_selection *selection,
                                        char *home, size_t capacity)
{
    if (selection->datadir_index) {
        const char *option = argv[selection->datadir_index];
#if defined(_WIN32)
        if (*selection->original_datadir_arg) option = selection->original_datadir_arg;
#endif
        return option + (option[1] == '-' ? 10 : 9);
    }
#if defined(_WIN32)
    wchar_t wide[4096];
    DWORD length = GetEnvironmentVariableW(L"HOME", wide, 4096);
    if (!length) length = GetEnvironmentVariableW(L"USERPROFILE", wide, 4096);
    return length && length < 4096 && platform_windows_copy_utf8(wide, home, capacity) ? home : NULL;
#else
    (void)home;
    (void)capacity;
    return getenv("HOME");
#endif
}

bool main_research_path(int argc, char **argv,
                        struct main_research_selection *selection,
                        char *arg, size_t capacity)
{
    (void)argc;
    char home[4096];
    const char *parent = main_research_parent(argv, selection, home, sizeof(home));
    if (!parent || !*parent || !selection->profile->base ||
        !selection->profile->base->strDataDir ||
        (selection->profile->id != CHAIN_RESEARCH_IRONWOOD &&
         selection->profile->id != CHAIN_RESEARCH_IRONWOOD_RELEASE2))
        return false;
#if defined(_WIN32)
    char canonical[4096];
    if (!platform_directory_canonical_real(parent, canonical, sizeof(canonical)))
        return false;
    parent = canonical;
#endif
    int n = snprintf(arg, capacity, selection->datadir_index
                     ? "-datadir=%s/%s" : "-datadir=%s/.zclassic-c23-%s",
                     parent, selection->profile->base->strDataDir);
    if (n < 0 || (size_t)n >= capacity)
        return false;
#if defined(_WIN32)
    /* ParseParameters must retain the entire selected path. Otherwise boot
     * would authenticate one directory and open the truncated one. */
    return main_research_pin(selection, canonical, arg + 9);
#else
    struct stat st;
    if (lstat(arg + 9, &st) == 0)
        return S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode);
    return errno == ENOENT;
#endif
}

static const char main_research_marker[] = ".z23-research-profile";
static const char main_research_pending[] = ".z23-research-profile.pending";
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

#if !defined(_WIN32)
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

#else
static bool main_research_match(struct platform_directory_child *file, const char *expected)
{
    char bytes[64];
    size_t len = strlen(expected);
    struct platform_directory_child_info info;
    return len <= sizeof(bytes) && platform_directory_child_exact_name(file) &&
           platform_directory_child_info(file, &info) &&
           info.current_user_only && info.link_count == 1 && info.size == len &&
           platform_directory_child_read_exact(file, bytes, len, 0) &&
           !memcmp(bytes, expected, len);
}

static enum platform_directory_result main_research_marked(
    struct platform_directory_transaction *dir, const char *expected)
{
    struct platform_directory_child marker;
    platform_directory_child_init(&marker);
    enum platform_directory_result result = platform_directory_child_open_result(
        dir, main_research_marker, false, false, &marker, NULL);
    if (result == PLATFORM_DIRECTORY_OK && !main_research_match(&marker, expected))
        result = PLATFORM_DIRECTORY_REFUSED;
    platform_directory_child_close(&marker);
    return result;
}

static bool main_research_stage(struct platform_directory_transaction *dir,
                                struct platform_directory_child *pending,
                                const char *expected, bool created)
{
    if (!platform_directory_child_try_lock(pending)) return false;
    enum platform_directory_result marked = main_research_marked(dir, expected);
    if (marked == PLATFORM_DIRECTORY_OK) {
        /* Another process published between the empty-directory check and
         * our open. Only remove a redundant file this process created. */
        return !created || platform_directory_child_remove_retained(dir, pending);
    }
    if (marked != PLATFORM_DIRECTORY_MISSING ||
        !platform_directory_transaction_empty_except(dir, main_research_pending))
        return false;
    if (created) {
        struct platform_directory_child_info info;
        if (!platform_directory_child_info(pending, &info) || !info.current_user_only ||
            info.link_count != 1 || info.size != 0 ||
            !platform_directory_child_write_exact(pending, expected, strlen(expected), 0))
            return false;
    }
    if (!main_research_match(pending, expected)) return false;
    /* The move rechecks that the name still identifies the retained file,
     * flushes its bytes, refuses replacement, and flushes the directory. */
    return platform_directory_child_move_between(dir, pending, dir, main_research_marker, true)
           == PLATFORM_DIRECTORY_OK;
}

bool main_research_identity_in(struct platform_directory_transaction *dir,
                               const struct chain_research_descriptor *profile)
{
    const char *expected = main_research_identity_value(profile);
    if (!expected) return false;
    struct platform_directory_child pending;
    platform_directory_child_init(&pending);
    enum platform_directory_result marked = main_research_marked(dir, expected);
    bool ok = marked == PLATFORM_DIRECTORY_OK;
    if (marked == PLATFORM_DIRECTORY_MISSING &&
        platform_directory_transaction_empty_except(dir, main_research_pending)) {
        bool created = false;
        if (platform_directory_child_open_result(dir, main_research_pending, true, true,
                                                 &pending, &created) == PLATFORM_DIRECTORY_OK)
            ok = main_research_stage(dir, &pending, expected, created);
    }
    platform_directory_child_close(&pending);
    return ok;
}
#endif

#if !defined(_WIN32)
bool main_research_identity(const char *path,
                            const struct chain_research_descriptor *profile)
{
    const char *expected = main_research_identity_value(profile);
    return expected && main_research_identity_open(path, expected);
}
#endif

bool main_research_bind_storage(const char *path, struct main_research_selection *selection)
{
#if defined(_WIN32)
    const char *separator = strrchr(path, '/');
    struct platform_directory_transaction dir;
    platform_directory_transaction_init(&dir);
    /* If the directory appeared after the config check, retry startup so
     * its configuration is read before this profile is admitted. */
    bool ok = separator && platform_directory_path_pin_child(&selection->pin,
        separator + 1, selection->directory_missing, &dir) == PLATFORM_DIRECTORY_OK &&
        main_research_identity_in(&dir, selection->profile);
    platform_directory_transaction_close(&dir);
    return ok;
#else
    return main_research_identity(path, selection->profile);
#endif
}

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

bool main_research_parsed_dir_ok(const struct main_research_selection *selection,
                                 const char *selected_path)
{
    const char *parsed = GetArg("-datadir", "");
    return selection->profile ? !strcmp(parsed, selected_path) : main_research_unselected_dir_ok(parsed);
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
