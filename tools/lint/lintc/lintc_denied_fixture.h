/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: make one synthetic lint fixture unreadable while keeping its
 * file type observable. Only used inside the selftest's own scratch tree. */
#ifndef LINTC_DENIED_FIXTURE_H
#define LINTC_DENIED_FIXTURE_H

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>

#if defined(_WIN32)
#include <direct.h>
#include "lintc_scan.h"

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
