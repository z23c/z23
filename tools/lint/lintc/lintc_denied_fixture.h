/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: isolate lint selftest fixtures and make a selected file unreadable
 * while keeping its type observable. Never operate on a real input tree. */
#ifndef LINTC_DENIED_FIXTURE_H
#define LINTC_DENIED_FIXTURE_H

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include "lintc.h"

#if defined(_WIN32)
#include <direct.h>
#include "lintc_scan.h"
#include "platform/directory_compat.h"
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "platform/temp_directory.h"

/* Ordinary mkdtemp and fopen inherit ACLs the transaction port must
 * refuse. Both the unique tree and its contents need private creation. */
typedef struct platform_directory_transaction lint_fixture_dir;

static inline int lint_fixture_private_root(lint_fixture_dir *owned,
                                            const char *base, const char *prefix,
                                            char *out, size_t cap)
{
    char parent[4096], resolved[4096];
    int n = snprintf(parent, sizeof parent, "%s/z23-lint-private", base);
    if (n < 0 || (size_t)n >= sizeof parent || csr_mkdirs(base) ||
        !platform_private_directory_ensure(parent) ||
        !platform_directory_canonical_real(parent, resolved, sizeof resolved) ||
        !platform_temp_directory_create_under(resolved, prefix, out, cap))
        return die("z23-lint: cannot create private fixture under %s\n", base);
    for (char *p = out; *p; p++)
        if (*p == '\\') *p = '/';
    lint_fixture_dir dir;
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1];
    platform_directory_transaction_init(&dir);
    platform_directory_transaction_init(owned);
    bool ok = platform_directory_transaction_parent(out, &dir, leaf) &&
        platform_directory_transaction_open_child_namespace(&dir, leaf, false,
            owned) == PLATFORM_DIRECTORY_OK;
    platform_directory_transaction_close(&dir);
    return ok ? 0 : die("z23-lint: cannot retain private fixture %s\n", out);
}

static inline FILE *lint_fixture_output(const char *path, bool append)
{
    struct platform_directory_transaction parent;
    struct platform_directory_child file;
    struct platform_directory_child_info info;
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1];
    platform_directory_transaction_init(&parent);
    platform_directory_child_init(&file);
    int fd = -1;
    if (platform_directory_transaction_parent(path, &parent, leaf) &&
        platform_directory_child_open_result(&parent, leaf, true, true, &file,
                                              NULL) == PLATFORM_DIRECTORY_OK &&
        platform_directory_child_exact_name(&file) &&
        platform_directory_child_info(&file, &info) &&
        info.current_user_only && info.link_count == 1)
        fd = platform_directory_child_duplicate_fd(file.native,
                _O_WRONLY | (append ? _O_APPEND : 0));
    platform_directory_child_close(&file);
    platform_directory_transaction_close(&parent);
    if (fd < 0) return NULL;
    FILE *f = append || !_chsize_s(fd, 0)
        ? _fdopen(fd, append ? "ab" : "wb") : NULL;
    if (!f) _close(fd);
    return f;
}

typedef struct { HANDLE file; int locked; } lint_denial;

static inline int lint_fixture_restore(lint_denial held)
{
    int ok = !held.locked || UnlockFile(held.file, 0, 0, 1, 0);
    return CloseHandle(held.file) && ok ? 0 : -1;
}

static inline int lint_fixture_mkdir(const char *path)
{
    return _mkdir(path);
}

static inline int lint_fixture_root(void)
{
    return 0; /* Sharing rules apply regardless of token elevation. */
}

/* Deny competing data reads (or directory enumeration), not metadata
 * queries. Releasing the handle restores access without changing ACLs. */
static inline int lint_fixture_deny(const char *path, int dir, lint_denial *held)
{
    wchar_t wide[32768];
    if (!lint_path_spelling_ok(path) || !platform_windows_wide_path(path, wide))
        return -1;
    held->locked = 0;
    held->file = CreateFileW(wide, dir ? FILE_LIST_DIRECTORY : FILE_READ_DATA,
                            0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT |
                            (dir ? FILE_FLAG_BACKUP_SEMANTICS : 0), NULL);
    return held->file == INVALID_HANDLE_VALUE ? -1 : 0;
}

/* Unlike POSIX, opening a directory as a file fails immediately on UCRT.
 * A one-byte lock on the synthetic oracle also exercises the later read
 * failure. Prove the second stream really opens and fails on data. */
static inline int lint_fixture_read_fails(const char *path, lint_denial *held)
{
    wchar_t wide[32768];
    if (!lint_path_spelling_ok(path) || !platform_windows_wide_path(path, wide))
        return -1;
    held->file = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (held->file == INVALID_HANDLE_VALUE)
        return -1;
    held->locked = LockFile(held->file, 0, 0, 1, 0);
    if (held->locked) {
        FILE *probe = fopen(path, "r");
        if (probe) {
            errno = 0;
            int denied = fgetc(probe) == EOF && errno == EACCES && ferror(probe);
            if (fclose(probe) == 0 && denied)
                return 0;
        }
    }
    if (lint_fixture_restore(*held) != 0)
        fprintf(stderr, "cannot release read-error probe for %s\n", path);
    return -1;
}

static inline int lint_fixture_list_denied(const char *path)
{
    struct dirent **names = NULL;
    int n = lint_scan_names(path, &names);
    if (n < 0)
        return errno == EACCES && !names;
    for (int i = 0; i < n; i++)
        free(names[i]);
    free(names);
    return 0;
}
#else
#include <unistd.h>

typedef int lint_fixture_dir;

static inline FILE *lint_fixture_output(const char *path, bool append)
{
    return fopen(path, append ? "a" : "w");
}

typedef struct { const char *path; mode_t mode; } lint_denial;

static inline int lint_fixture_mkdir(const char *path)
{
    return mkdir(path, 0755);
}

static inline int lint_fixture_root(void)
{
    return geteuid() == 0;
}

static inline int lint_fixture_deny(const char *path, int dir, lint_denial *held)
{
    *held = (lint_denial){ path, dir ? 0755 : 0644 };
    return chmod(path, 0);
}

static inline int lint_fixture_restore(lint_denial held)
{
    return chmod(held.path, held.mode);
}

static inline int lint_fixture_list_denied(const char *path)
{
    DIR *probe = opendir(path);
    if (!probe)
        return errno == EACCES;
    closedir(probe);
    return 0;
}
#endif

static inline int lint_fixture_write(const char *path, const char *text)
{
#if defined(_WIN32)
    FILE *f = lint_fixture_output(path, false);
    if (!f) return die("z23-lint: cannot open fixture %s\n", path);
    int bad = fputs(text, f) < 0;
    if (fclose(f)) bad = 1;
    return bad ? die("z23-lint: cannot write fixture %s\n", path) : 0;
#else
    return csr_write(path, text);
#endif
}

static inline int lint_fixture_unlink(const char *path, bool optional)
{
#if defined(_WIN32)
    lint_fixture_dir dir;
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1];
    platform_directory_transaction_init(&dir);
    bool ok = platform_directory_transaction_parent(path, &dir, leaf) &&
              platform_directory_child_unlink(&dir, leaf, optional);
    platform_directory_transaction_close(&dir);
#else
    bool ok = unlink(path) == 0 || (optional && errno == ENOENT);
#endif
    return ok ? 0 : die("z23-lint: cannot remove fixture file %s\n", path);
}

static inline int lint_fixture_cleanup(lint_fixture_dir *owned, const char *path)
{
#if defined(_WIN32)
    bool ok = platform_directory_transaction_remove_retained(owned, 0);
    platform_directory_transaction_close(owned);
    if (!ok)
        return die("z23-lint: cannot remove private fixture %s\n", path);
    return 0;
#else
    (void)owned;
    return rap_rm_rf(path);
#endif
}

static inline int lint_fixture_denied(const char *path, int dir)
{
    struct stat st;
    if (stat(path, &st) != 0 || !(dir ? S_ISDIR(st.st_mode) : S_ISREG(st.st_mode)))
        return 0;
    errno = 0;
    if (dir)
        return lint_fixture_list_denied(path);
    FILE *f = fopen(path, "r");
    if (!f)
        return errno == EACCES;
    fclose(f);
    return 0;
}
#endif
