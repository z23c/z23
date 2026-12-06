/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: Persist the faucet lifetime and record when it expires.
 */
#include "zf.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <io.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

static const char zf_expiry_file[] = "faucet_expiry.state";
static const char zf_tombstone_file[] = "faucet_destroyed.flag";

#ifdef _WIN32
static HANDLE zf_lock_handle = INVALID_HANDLE_VALUE;
#else
static int zf_lock_handle = -1;
#endif

bool zf_state_path(char out[ZF_PATH_CAP], const char *dir, const char *name)
{
    int n = snprintf(out, ZF_PATH_CAP, "%s/%s", dir, name);
    return *dir && n > 0 && n < ZF_PATH_CAP;
}

static bool zf_make_state_dir(const char *dir)
{
#ifdef _WIN32
    if (CreateDirectoryA(dir, NULL)) return true;
    DWORD attrs = GetFileAttributesA(dir);
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) &&
           !(attrs & FILE_ATTRIBUTE_REPARSE_POINT);
#else
    if (!mkdir(dir, 0700)) return true;
    struct stat st;
    return errno == EEXIST && !lstat(dir, &st) && S_ISDIR(st.st_mode);
#endif
}

bool zf_state_lock(const char *dir)
{
    char path[ZF_PATH_CAP];
    if (!zf_state_path(path, dir, "faucet.lock") || !zf_make_state_dir(dir)) return false;
#ifdef _WIN32
    if (zf_lock_handle != INVALID_HANDLE_VALUE) return false;
    zf_lock_handle = CreateFileA(path, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    return zf_lock_handle != INVALID_HANDLE_VALUE;
#else
    if (zf_lock_handle >= 0) return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
    if (fcntl(fd, F_SETLK, &lock) != 0) {
        close(fd);
        return false;
    }
    zf_lock_handle = fd;
    return true;
#endif
}

void zf_state_unlock(void)
{
#ifdef _WIN32
    if (zf_lock_handle != INVALID_HANDLE_VALUE) CloseHandle(zf_lock_handle);
    zf_lock_handle = INVALID_HANDLE_VALUE;
#else
    if (zf_lock_handle >= 0) close(zf_lock_handle);
    zf_lock_handle = -1;
#endif
}

#ifdef _WIN32
static HANDLE zf_atomic_create_windows(char *temp, size_t cap, const char *path)
{
    static unsigned sequence;
    for (unsigned tries = 0; tries < 16; ++tries) {
        int n = snprintf(temp, cap, "%s.tmp.%lu.%u", path, GetCurrentProcessId(), ++sequence);
        if (n < 0 || (size_t)n >= cap) break;
        HANDLE handle = CreateFileA(temp, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (handle != INVALID_HANDLE_VALUE || GetLastError() != ERROR_FILE_EXISTS) return handle;
    }
    return INVALID_HANDLE_VALUE;
}
#endif

static FILE *zf_atomic_temp(char *temp, size_t cap, const char *path)
{
#ifdef _WIN32
    HANDLE handle = zf_atomic_create_windows(temp, cap, path);
    if (handle == INVALID_HANDLE_VALUE) return NULL;
    int fd = _open_osfhandle((intptr_t)handle, _O_BINARY | _O_WRONLY);
    if (fd < 0) CloseHandle(handle);
    FILE *file = fd < 0 ? NULL : _fdopen(fd, "wb");
    if (!file && fd >= 0) _close(fd);
#else
    int n = snprintf(temp, cap, "%s.tmp.XXXXXX", path);
    if (n < 0 || (size_t)n >= cap) return NULL;
    int fd = mkstemp(temp);
    if (fd < 0) return NULL;
    FILE *file = fdopen(fd, "wb");
    if (!file) close(fd);
#endif
    if (!file) remove(temp);
    return file;
}

#ifndef _WIN32
static bool zf_sync_state_parent(const char *path)
{
    char dir[ZF_PATH_CAP];
    const char *slash = strrchr(path, '/');
    if (!slash || !zf_copy(dir, sizeof(dir), path, (size_t)(slash - path))) return false;
    int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    close(fd);
    return ok;
}
#endif

static bool zf_atomic_publish(const char *temp, const char *path, bool replace)
{
#ifdef _WIN32
    DWORD flags = MOVEFILE_WRITE_THROUGH;
    if (replace) flags |= MOVEFILE_REPLACE_EXISTING;
    return MoveFileExA(temp, path, flags) != 0;
#else
    int rc = replace ? rename(temp, path) : link(temp, path);
    return rc == 0 && zf_sync_state_parent(path);
#endif
}

bool zf_atomic_write(const char *path, zf_file_writer write_file, const void *context,
                     bool replace)
{
    char temp[ZF_PATH_CAP + 48];
    FILE *file = zf_atomic_temp(temp, sizeof(temp), path);
    if (!file) return false;
    bool ok = write_file(file, context) && fflush(file) == 0;
#ifdef _WIN32
    if (ok) ok = _commit(_fileno(file)) == 0;
#else
    if (ok) ok = fsync(fileno(file)) == 0;
#endif
    if (fclose(file)) ok = false;
    if (ok) ok = zf_atomic_publish(temp, path, replace);
    remove(temp);
    return ok;
}

/* 0 means absent. Permission and I/O failures are treated separately. */
static int zf_state_presence(const char *path)
{
#ifdef _WIN32
    if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) return 1;
    DWORD error = GetLastError();
    return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND ? 0 : -1;
#else
    struct stat st;
    if (!lstat(path, &st)) return 1;
    return errno == ENOENT ? 0 : -1;
#endif
}

static bool zf_read_state_time(FILE *file, const char *key, int64_t *out)
{
    char line[64];
    if (!fgets(line, sizeof(line), file)) return false;
    size_t len = strlen(line), prefix = strlen(key);
    if (len <= prefix || line[len - 1] != '\n' || strncmp(line, key, prefix)) return false;
    line[len - 1] = '\0';
    uint64_t value;
    if (!zf_parse_u64(line + prefix, INT64_MAX, &value)) return false;
    *out = (int64_t)value;
    return true;
}

static bool zf_read_expiry(const char *path, struct zf_expiry *ex, int64_t now)
{
    FILE *file = fopen(path, "rb");
    if (!file) return false;
    bool ok = zf_read_state_time(file, "launch=", &ex->launch_unix) &&
              zf_read_state_time(file, "expires=", &ex->expires_unix) &&
              fgetc(file) == EOF && !ferror(file);
    if (fclose(file)) ok = false;
    return ok && ex->launch_unix <= now && ex->expires_unix > ex->launch_unix &&
           ex->expires_unix - ex->launch_unix <= ZF_MAX_TTL_DAYS * ZF_SECS_PER_DAY;
}

static bool zf_write_expiry(FILE *file, const void *context)
{
    const struct zf_expiry *ex = context;
    return fprintf(file, "launch=%" PRId64 "\nexpires=%" PRId64 "\n",
                   ex->launch_unix, ex->expires_unix) > 0;
}

bool zf_expiry_init(struct zf_expiry *ex, const char *state_dir, int ttl_days, int64_t now)
{
    *ex = (struct zf_expiry){0};
    char path[ZF_PATH_CAP];
    if (!zf_copy(ex->state_dir, sizeof(ex->state_dir), state_dir, strlen(state_dir)) ||
        !zf_state_path(path, state_dir, zf_tombstone_file)) return false;
    int present = zf_state_presence(path);
    ex->destroyed = present == 1;
    if (present != 0 || now < 0 || !zf_state_path(path, state_dir, zf_expiry_file)) return false;
    present = zf_state_presence(path);
    if (present == 1) return zf_read_expiry(path, ex, now);
    if (present < 0 || !zf_make_state_dir(state_dir)) return false;
    if (ttl_days < 1) ttl_days = 1;
    if (ttl_days > ZF_MAX_TTL_DAYS) ttl_days = ZF_MAX_TTL_DAYS;
    int64_t ttl = ttl_days * ZF_SECS_PER_DAY;
    if (now > INT64_MAX - ttl) return false;
    ex->launch_unix = now;
    ex->expires_unix = now + ttl;
    return zf_atomic_write(path, zf_write_expiry, ex, false);
}

bool zf_expiry_expired(const struct zf_expiry *ex, int64_t now)
{
    return ex->destroyed || now >= ex->expires_unix;
}

int64_t zf_expiry_remaining(const struct zf_expiry *ex, int64_t now)
{
    if (zf_expiry_expired(ex, now)) return 0;
    if (now < ex->launch_unix) now = ex->launch_unix;
    return ex->expires_unix - now;
}

static bool zf_write_tombstone(FILE *file, const void *context)
{
    const int64_t *now = context;
    return fprintf(file, "destroyed_unix=%" PRId64 "\nreason=ttl_expired\n", *now) > 0;
}

bool zf_expiry_self_destruct(struct zf_expiry *ex, int64_t now, void *secret, size_t len)
{
    zf_cleanse(secret, len);
    ex->destroyed = true;
    char path[ZF_PATH_CAP];
    if (!zf_state_path(path, ex->state_dir, zf_tombstone_file)) return false;
    return zf_state_presence(path) == 1 || zf_atomic_write(path, zf_write_tombstone, &now, false);
}

void zf_expiry_format_countdown(int64_t remaining, char *out, size_t cap)
{
    if (remaining <= 0) {
        snprintf(out, cap, "EXPIRED");
        return;
    }
    snprintf(out, cap, "%" PRId64 "d %02" PRId64 "h %02" PRId64 "m %02" PRId64 "s",
             remaining / ZF_SECS_PER_DAY, remaining / 3600 % 24, remaining / 60 % 60, remaining % 60);
}
