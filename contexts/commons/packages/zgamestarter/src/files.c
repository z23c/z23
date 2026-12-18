/* SPDX-License-Identifier: Apache-2.0 */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "internal.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>

static bool dot_entry(const char *name)
{
    return !strcmp(name, ".") || !strcmp(name, "..");
}

#ifndef _WIN32
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

struct target { int root, src; };

static bool empty_dir(int fd)
{
    int copy = dup(fd);
    if (copy < 0) return false;
    DIR *d = fdopendir(copy);
    if (!d) {
        close(copy);
        return false;
    }
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(d)) && dot_entry(entry->d_name)) {}
    bool empty = !entry && !errno;
    return closedir(d) == 0 && empty;
}

/* Resolve one component per descriptor, including the final directory. */
static int walk(const char *path)
{
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(*path == '/' ? "/" : ".", flags);
    while (fd >= 0) {
        path += strspn(path, "/");
        size_t n = strcspn(path, "/");
        if (!n) break;
        char part[256];
        if (n >= sizeof part || (n == 2 && !memcmp(path, "..", 2))) {
            close(fd);
            return -1;
        }
        memcpy(part, path, n);
        part[n] = 0;
        path += n;
        int next = openat(fd, part, flags);
        if (next < 0 && errno == ENOENT && !path[strspn(path, "/")]) {
            if (mkdirat(fd, part, 0700) == 0) next = openat(fd, part, flags);
        }
        close(fd);
        fd = next;
    }
    return fd;
}

static bool prepare(struct target *t, const char *dir)
{
    t->src = -1;
    t->root = walk(dir);
    if (t->root < 0 || !empty_dir(t->root)) return false;
    if (mkdirat(t->root, "src", 0700)) return false;
    t->src = openat(t->root, "src", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return t->src >= 0;
}

static FILE *create_file(struct target *t, const char *name)
{
    bool src = !strncmp(name, "src/", 4);
    int fd = openat(src ? t->src : t->root, src ? name + 4 : name,
                    O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) return NULL;
    FILE *f = fdopen(fd, "wb");
    if (!f) close(fd);
    return f;
}

static void finish(struct target *t)
{
    if (t->src >= 0) close(t->src);
    if (t->root >= 0) close(t->root);
}

#else
#include <windows.h>
#include <fcntl.h>
#include <io.h>

struct target {
    char root[MAX_PATH];
    HANDLE pins[MAX_PATH];
    size_t count;
};

/* Hold each directory without write/delete sharing until all files close. */
static bool pin(struct target *t, const char *path)
{
    HANDLE h = CreateFileA(path, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL,
                           OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS |
                           FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return false;
    t->pins[t->count++] = h;
    BY_HANDLE_FILE_INFORMATION info;
    return GetFileInformationByHandle(h, &info) &&
           (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
           !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
}

static DWORD local_path(char *p, const char *dir)
{
    /* Reject parent references before path normalization and device paths. */
    if (strstr(dir, "..") || strpbrk(dir, "*?")) return 0;
    DWORD n = GetFullPathNameA(dir, MAX_PATH, p, NULL);
    if (n < 4 || n >= MAX_PATH - 16 || p[1] != ':' || p[2] != '\\') return 0;
    if (strchr(p + 2, ':')) return 0;
    if (p[n-1] == '\\') p[--n] = 0;
    return n;
}

static bool walk(struct target *t, const char *dir)
{
    char *p = t->root;
    DWORD n = local_path(p, dir);
    if (!n) return false;
    for (DWORD i = 3; i <= n; ++i) {
        if (p[i] && p[i] != '\\') continue;
        if (p[i-1] == '.' || p[i-1] == ' ') return false;
        char saved = p[i];
        p[i] = 0;
        if (!saved && !CreateDirectoryA(p, NULL) && GetLastError() != ERROR_ALREADY_EXISTS)
            return false;
        if (!pin(t, p)) return false;
        p[i] = saved;
    }
    return true;
}

static bool prepare(struct target *t, const char *dir)
{
    t->count = 0;
    if (!walk(t, dir)) return false;
    char path[MAX_PATH];
    snprintf(path, sizeof path, "%s\\*", t->root);
    WIN32_FIND_DATAA data;
    HANDLE h = FindFirstFileA(path, &data);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool more = true;
    while (more && dot_entry(data.cFileName)) more = FindNextFileA(h, &data);
    bool empty = !more && GetLastError() == ERROR_NO_MORE_FILES;
    FindClose(h);
    snprintf(path, sizeof path, "%s\\src", t->root);
    return empty && CreateDirectoryA(path, NULL) && pin(t, path);
}

static FILE *create_file(struct target *t, const char *name)
{
    char path[MAX_PATH];
    int n = snprintf(path, sizeof path, "%s\\%s", t->root, name);
    if (n < 0 || (size_t)n >= sizeof path) return NULL;
    int fd = _open(path, _O_CREAT | _O_EXCL | _O_WRONLY | _O_BINARY, 0600);
    if (fd < 0) return NULL;
    FILE *f = _fdopen(fd, "wb");
    if (!f) _close(fd);
    return f;
}

static void finish(struct target *t)
{
    while (t->count) CloseHandle(t->pins[--t->count]);
}
#endif

enum zgs_status zgs_write(const char *dir, const struct zgs_file files[5],
                          struct zgs_scaffold_result *out)
{
    struct target target;
    enum zgs_status status = ZGS_UNSAFE_DEST;
    if (prepare(&target, dir)) {
        status = ZGS_IO_ERROR;
        for (size_t i = 0; i < 5; ++i) {
            FILE *f = create_file(&target, files[i].path);
            if (!f) break;
            size_t size = strlen(files[i].text);
            size_t written = fwrite(files[i].text, 1, size, f);
            if (fclose(f) || written != size) break;
            out->bytes_written += size;
            ++out->files_written;
        }
        if (out->files_written == 5) status = ZGS_OK;
    }
    finish(&target);
    return status;
}
