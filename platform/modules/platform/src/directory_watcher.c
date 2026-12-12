/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Implement recursive native directory change observation. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "platform/directory_watcher.h"
#include "platform/directory_compat.h"
#include "base/safe_alloc.h"

#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define WATCH_SLICE_MS 50u

void platform_directory_watcher_init(struct platform_directory_watcher *w)
{ if (w) w->native = UINTPTR_MAX; }

#if defined(_WIN32)
#include "platform/windows_path.h"

/* The SDK declarations can be hidden at the Windows 10 base target. */
struct zcl_file_notify_extended_information {
    DWORD NextEntryOffset;
    DWORD Action;
    LARGE_INTEGER CreationTime;
    LARGE_INTEGER LastModificationTime;
    LARGE_INTEGER LastChangeTime;
    LARGE_INTEGER LastAccessTime;
    LARGE_INTEGER AllocatedLength;
    LARGE_INTEGER FileSize;
    DWORD FileAttributes;
    DWORD ReparsePointTag;
    LARGE_INTEGER FileId;
    LARGE_INTEGER ParentFileId;
    DWORD FileNameLength;
    WCHAR FileName[1];
};

#define CHECK_EXTENDED_OFFSET(field, offset)                                   \
    static_assert(offsetof(struct zcl_file_notify_extended_information, field) \
                  == (offset), "extended directory notification ABI: " #field)
CHECK_EXTENDED_OFFSET(NextEntryOffset, 0);
CHECK_EXTENDED_OFFSET(Action, 4);
CHECK_EXTENDED_OFFSET(CreationTime, 8);
CHECK_EXTENDED_OFFSET(LastModificationTime, 16);
CHECK_EXTENDED_OFFSET(LastChangeTime, 24);
CHECK_EXTENDED_OFFSET(LastAccessTime, 32);
CHECK_EXTENDED_OFFSET(AllocatedLength, 40);
CHECK_EXTENDED_OFFSET(FileSize, 48);
CHECK_EXTENDED_OFFSET(FileAttributes, 56);
CHECK_EXTENDED_OFFSET(ReparsePointTag, 60);
CHECK_EXTENDED_OFFSET(FileId, 64);
CHECK_EXTENDED_OFFSET(ParentFileId, 72);
CHECK_EXTENDED_OFFSET(FileNameLength, 80);
CHECK_EXTENDED_OFFSET(FileName, 84);
#undef CHECK_EXTENDED_OFFSET

enum { ZCL_READ_DIRECTORY_NOTIFY_EXTENDED_INFORMATION = 2 };
typedef BOOL (WINAPI *read_directory_changes_ex_fn)(
    HANDLE, LPVOID, DWORD, BOOL, DWORD, LPDWORD, LPOVERLAPPED,
    LPOVERLAPPED_COMPLETION_ROUTINE, int);

struct watcher_state {
    HANDLE directory, event;
    OVERLAPPED overlapped;
    alignas(DWORD) unsigned char buffer[65536];
    read_directory_changes_ex_fn read_extended;
    bool pending;
    char *root;
    platform_directory_watcher_descend descend;
    platform_directory_watcher_include_file include_file;
    void *filter_opaque;
};

static read_directory_changes_ex_fn windows_resolve_extended_read(void)
{
    HMODULE module = GetModuleHandleW(L"kernel32.dll");
    FARPROC symbol = module ? GetProcAddress(module, "ReadDirectoryChangesExW")
                            : NULL;
    read_directory_changes_ex_fn read_extended;
    static_assert(sizeof(read_extended) == sizeof(symbol),
                  "Windows function pointer representations must match");
    memcpy(&read_extended, &symbol, sizeof(read_extended));
    return read_extended;
}

static bool windows_extended_unsupported(DWORD error)
{
    return error == ERROR_INVALID_FUNCTION || error == ERROR_NOT_SUPPORTED ||
           error == ERROR_CALL_NOT_IMPLEMENTED || error == ERROR_INVALID_PARAMETER;
}

static bool windows_prepare_read(struct watcher_state *s)
{
    if (!ResetEvent(s->event)) return false;
    s->overlapped = (OVERLAPPED){.hEvent = s->event};
    return true;
}

static bool arm(struct watcher_state *s)
{
    if (s->pending) return true;
    if (!windows_prepare_read(s)) return false;
    DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME |
                   FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE |
                   FILE_NOTIFY_CHANGE_CREATION;
    if (s->read_extended) {
        s->pending = s->read_extended(s->directory, s->buffer,
            (DWORD)sizeof(s->buffer), TRUE, filter, NULL, &s->overlapped, NULL,
            ZCL_READ_DIRECTORY_NOTIFY_EXTENDED_INFORMATION) != 0;
        if (s->pending || !windows_extended_unsupported(GetLastError()))
            return s->pending;
        s->read_extended = NULL;
        if (!windows_prepare_read(s)) return false;
    }
    s->pending = ReadDirectoryChangesW(s->directory, s->buffer,
        (DWORD)sizeof(s->buffer), TRUE, filter, NULL, &s->overlapped, NULL) != 0;
    return s->pending;
}

static bool windows_open_directory(struct watcher_state *s, const char *root)
{
    wchar_t wide[32768];
    if (!platform_windows_wide_path(root, wide)) return false;
    s->directory = CreateFileW(wide, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT |
        FILE_FLAG_OVERLAPPED, NULL);
    BY_HANDLE_FILE_INFORMATION info = {0};
    return s->directory != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandle(s->directory, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0 &&
        (s->event = CreateEventW(NULL, TRUE, FALSE, NULL)) != NULL && arm(s);
}

static bool watcher_open_filtered(
    struct platform_directory_watcher *w, const char *root,
    platform_directory_watcher_descend descend,
    platform_directory_watcher_include_file include_file, void *opaque)
{
    char canonical[32768];
    if (!w || w->native != UINTPTR_MAX ||
        !platform_directory_canonical_real(root, canonical, sizeof(canonical)))
        return false;
    struct watcher_state *s = zcl_calloc(1, sizeof(*s), "directory-watcher-state");
    if (!s) return false;
    s->directory = INVALID_HANDLE_VALUE;
    s->read_extended = windows_resolve_extended_read();
    s->descend = descend;
    s->include_file = include_file;
    s->filter_opaque = opaque;
    struct platform_directory_watcher opened = {.native = (uintptr_t)s};
    if (descend || include_file)
        s->root = zcl_strdup(canonical, "directory-watcher-root");
    if (((descend || include_file) && !s->root) ||
        !windows_open_directory(s, canonical)) {
        platform_directory_watcher_close(&opened);
        return false;
    }
    *w = opened;
    return true;
}

static bool windows_descend_path(struct watcher_state *s, char *relative)
{
    for (char *part = relative, *slash; (slash = strchr(part, '/')); ) {
        *slash = '\0';
        bool allowed = !s->descend || s->descend(part, s->filter_opaque);
        *slash = '/';
        if (!allowed) return false;
        part = slash + 1;
    }
    return true;
}

static DWORD windows_path_attributes(const char *path, DWORD action)
{
    /* A removal's path may already name a different object. */
    if (action == FILE_ACTION_REMOVED || action == FILE_ACTION_RENAMED_OLD_NAME)
        return INVALID_FILE_ATTRIBUTES;
    wchar_t wide[32768];
    return platform_windows_wide_path(path, wide)
        ? GetFileAttributesW(wide) : INVALID_FILE_ATTRIBUTES;
}

static bool windows_match_path(struct watcher_state *s, char *path,
                               char *relative, DWORD action, DWORD attributes)
{
    if (!windows_descend_path(s, relative)) return false;
    if (!attributes) attributes = windows_path_attributes(path, action);
    const char *leaf = strrchr(relative, '/');
    if (leaf) ++leaf;
    else leaf = relative;
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        /* Missing metadata must not hide a file that passes include_file. */
        return (!s->include_file || s->include_file(path, s->filter_opaque)) ||
               (!s->descend || s->descend(leaf, s->filter_opaque));
    }
    if (!(attributes & FILE_ATTRIBUTE_DIRECTORY)) {
        return !s->include_file || s->include_file(path, s->filter_opaque);
    }
    if (action == FILE_ACTION_MODIFIED ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        /* Use named child records for changes that update directory metadata. */
        return false;
    }
    return !s->descend || s->descend(leaf, s->filter_opaque);
}

static enum platform_directory_watch_result windows_match_record(
    struct watcher_state *s, const unsigned char *name, DWORD length,
    DWORD action, DWORD attributes)
{
    const WCHAR *wide = (const void *)name;
    int chars = (int)(length / sizeof(*wide));
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide,
                                     chars, NULL, 0, NULL, NULL);
    if (needed <= 0) return PLATFORM_DIRECTORY_WATCH_ERROR;
    size_t root_len = strlen(s->root);
    char *path = zcl_malloc(root_len + (size_t)needed + 2,
                            "directory-watcher-notification-path");
    if (!path) return PLATFORM_DIRECTORY_WATCH_ERROR;
    memcpy(path, s->root, root_len);
    if (path[root_len - 1] != '\\') path[root_len++] = '/';
    char *relative = path + root_len;
    enum platform_directory_watch_result result = PLATFORM_DIRECTORY_WATCH_ERROR;
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, chars,
                            relative, needed, NULL, NULL) == needed &&
        !memchr(relative, '\0', (size_t)needed)) {
        relative[needed] = '\0';
        for (char *p = path; *p; p++)
            if (*p == '\\') *p = '/';
        result = windows_match_path(s, path, relative, action, attributes)
            ? PLATFORM_DIRECTORY_WATCH_CHANGED : PLATFORM_DIRECTORY_WATCH_TIMEOUT;
    }
    free(path);
    return result;
}

struct windows_notification {
    DWORD next, action, attributes, name_length;
};

static struct windows_notification windows_decode_record(
    const unsigned char *record, size_t header, bool extended)
{
    if (extended) {
        struct zcl_file_notify_extended_information info;
        memcpy(&info, record, header);
        return (struct windows_notification){
            .next = info.NextEntryOffset, .action = info.Action,
            .attributes = info.FileAttributes, .name_length = info.FileNameLength,
        };
    }
    FILE_NOTIFY_INFORMATION info;
    memcpy(&info, record, header);
    return (struct windows_notification){
        .next = info.NextEntryOffset, .action = info.Action,
        .name_length = info.FileNameLength,
    };
}

static bool windows_record_valid(struct windows_notification info,
                                 size_t header, size_t remaining)
{
    if (!info.name_length || info.name_length % sizeof(WCHAR) ||
        info.name_length > remaining - header)
        return false;
    return !info.next || (info.next % sizeof(DWORD) == 0 &&
        info.next >= header + info.name_length && info.next <= remaining - header);
}

static enum platform_directory_watch_result windows_read_notifications(
    struct watcher_state *s, DWORD bytes)
{
    if (bytes == 0) return PLATFORM_DIRECTORY_WATCH_OVERFLOW;
    if (bytes > sizeof(s->buffer)) return PLATFORM_DIRECTORY_WATCH_ERROR;
    if (!s->root) return PLATFORM_DIRECTORY_WATCH_CHANGED;

    const bool extended = s->read_extended != NULL;
    const size_t header = extended
        ? offsetof(struct zcl_file_notify_extended_information, FileName)
        : offsetof(FILE_NOTIFY_INFORMATION, FileName);
    enum platform_directory_watch_result batch = PLATFORM_DIRECTORY_WATCH_TIMEOUT;
    const unsigned char *record = s->buffer;
    size_t remaining = bytes;
    while (remaining >= header) {
        struct windows_notification info = windows_decode_record(record, header, extended);
        if (!windows_record_valid(info, header, remaining))
            return PLATFORM_DIRECTORY_WATCH_ERROR;
        enum platform_directory_watch_result result = windows_match_record(
            s, record + header, info.name_length, info.action, info.attributes);
        if (result == PLATFORM_DIRECTORY_WATCH_ERROR) return result;
        if (result == PLATFORM_DIRECTORY_WATCH_CHANGED) batch = result;
        if (!info.next) return batch;
        record += info.next;
        remaining -= info.next;
    }
    return PLATFORM_DIRECTORY_WATCH_ERROR;
}

static enum platform_directory_watch_result windows_complete(struct watcher_state *s)
{
    DWORD bytes = 0;
    BOOL ok = GetOverlappedResult(s->directory, &s->overlapped, &bytes, FALSE);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    if (error == ERROR_IO_INCOMPLETE) return PLATFORM_DIRECTORY_WATCH_ERROR;
    s->pending = false;
    if (s->read_extended && windows_extended_unsupported(error)) {
        s->read_extended = NULL;
        /* Report the gap if the driver rejects an accepted overlapped read. */
        return arm(s) ? PLATFORM_DIRECTORY_WATCH_OVERFLOW : PLATFORM_DIRECTORY_WATCH_ERROR;
    }
    if (!ok && error != ERROR_NOTIFY_ENUM_DIR) return PLATFORM_DIRECTORY_WATCH_ERROR;

    enum platform_directory_watch_result result = windows_read_notifications(s, ok ? bytes : 0);
    if (!arm(s) && result != PLATFORM_DIRECTORY_WATCH_OVERFLOW)
        return PLATFORM_DIRECTORY_WATCH_ERROR;
    return result;
}

static enum platform_directory_watch_result watcher_wait(
    struct platform_directory_watcher *w, uint32_t timeout,
    platform_directory_watcher_stop stop, void *opaque)
{
    if (!w || w->native == UINTPTR_MAX) return PLATFORM_DIRECTORY_WATCH_ERROR;
    struct watcher_state *s = (struct watcher_state *)w->native;
    ULONGLONG start = GetTickCount64();
    if (!arm(s)) return PLATFORM_DIRECTORY_WATCH_ERROR;
    for (;;) {
        if (stop && stop(opaque)) return PLATFORM_DIRECTORY_WATCH_STOPPED;
        DWORD remaining = 0;
        if (timeout) {
            ULONGLONG elapsed = GetTickCount64() - start;
            if (elapsed >= timeout) return PLATFORM_DIRECTORY_WATCH_TIMEOUT;
            remaining = timeout - (DWORD)elapsed;
        }
        DWORD limit = stop ? WATCH_SLICE_MS : INFINITE - 1;
        DWORD result = WaitForSingleObject(s->event,
                                           remaining < limit ? remaining : limit);
        if (result == WAIT_OBJECT_0) {
            enum platform_directory_watch_result batch = windows_complete(s);
            if (batch != PLATFORM_DIRECTORY_WATCH_TIMEOUT) return batch;
            continue;
        }
        if (result != WAIT_TIMEOUT) return PLATFORM_DIRECTORY_WATCH_ERROR;
        if (!timeout) return PLATFORM_DIRECTORY_WATCH_TIMEOUT;
    }
}

static void watcher_close(struct platform_directory_watcher *w)
{
    if (!w || w->native == UINTPTR_MAX) return;
    struct watcher_state *s = (struct watcher_state *)w->native;
    if (s->pending) {
        if (!CancelIoEx(s->directory, &s->overlapped) &&
            GetLastError() != ERROR_NOT_FOUND)
            (void)CancelIoEx(s->directory, NULL);
        /* Cancellation races with delivery and does not complete the I/O.
         * Keep both the OVERLAPPED and its buffer alive until completion. */
        DWORD bytes;
        (void)GetOverlappedResult(s->directory, &s->overlapped, &bytes, TRUE);
    }
    if (s->event) CloseHandle(s->event);
    if (s->directory != INVALID_HANDLE_VALUE) CloseHandle(s->directory);
    free(s->root);
    free(s);
    platform_directory_watcher_init(w);
}

#elif defined(__linux__)
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

struct watch_item { int wd; char *path; };
struct watcher_state { int fd; struct watch_item *items; size_t count; };

static bool add_tree(struct watcher_state *s, const char *path)
{
    int wd = inotify_add_watch(s->fd, path, IN_CREATE | IN_DELETE | IN_MOVED_FROM |
        IN_MOVED_TO | IN_CLOSE_WRITE | IN_ATTRIB | IN_DELETE_SELF | IN_MOVE_SELF);
    if (wd < 0) return false;
    struct watch_item *items = zcl_realloc(
        s->items, (s->count + 1) * sizeof(*items), "directory-watch-items");
    if (!items) { inotify_rm_watch(s->fd, wd); return false; }
    s->items = items; s->items[s->count].wd = wd;
    s->items[s->count].path = zcl_strdup(path, "directory-watch-path");
    if (!s->items[s->count].path) return false;
    s->count++;
    DIR *dir = opendir(path); if (!dir) return false;
    int dfd = dirfd(dir); struct dirent *entry; bool ok = true;
    while (ok && (entry = readdir(dir)) != NULL) {
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        struct stat st;
        if (fstatat(dfd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) { ok = false; break; }
        if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) continue;
        size_t n = strlen(path) + strlen(entry->d_name) + 2;
        char *child = zcl_malloc(n, "directory-watch-child");
        if (!child) { ok = false; break; }
        (void)snprintf(child, n, "%s/%s", path, entry->d_name);
        ok = add_tree(s, child); free(child);
    }
    closedir(dir); return ok;
}

static bool watcher_open(struct platform_directory_watcher *w, const char *root)
{
    char canonical[PATH_MAX];
    if (!w || w->native != UINTPTR_MAX ||
        !platform_directory_canonical_real(root, canonical, sizeof(canonical))) return false;
    struct watcher_state *s = zcl_calloc(1, sizeof(*s), "directory-watcher-state");
    if (!s) return false;
    s->fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (s->fd < 0 || !add_tree(s, canonical)) {
        struct platform_directory_watcher temp = {.native=(uintptr_t)s};
        platform_directory_watcher_close(&temp); return false;
    }
    w->native = (uintptr_t)s; return true;
}

static bool linux_watch_created_directory(
    struct watcher_state *s, const struct inotify_event *e, bool overflow)
{
    const char *base = NULL;
    for (size_t i=0;i<s->count;i++) if(s->items[i].wd==e->wd){base=s->items[i].path;break;}
    if (base) { size_t z=strlen(base)+strlen(e->name)+2; char *child=zcl_malloc(z,"directory-watch-child");
        if (!child) overflow=true; else { (void)snprintf(child,z,"%s/%s",base,e->name);
            struct stat st; if(lstat(child,&st)==0 && S_ISDIR(st.st_mode)&&!S_ISLNK(st.st_mode)&&!add_tree(s,child)) overflow=true; free(child); } }
    return overflow;
}

static enum platform_directory_watch_result linux_read_notifications(
    struct watcher_state *s)
{
    unsigned char buffer[65536]; ssize_t n = read(s->fd, buffer, sizeof(buffer));
    if (n <= 0) return PLATFORM_DIRECTORY_WATCH_ERROR;
    bool overflow = false;
    for (size_t at = 0; at + sizeof(struct inotify_event) <= (size_t)n;) {
        const struct inotify_event *e = (const void *)(buffer + at);
        if (e->mask & IN_Q_OVERFLOW) overflow = true;
        if ((e->mask & (IN_CREATE | IN_MOVED_TO)) && (e->mask & IN_ISDIR) && e->len) {
            overflow = linux_watch_created_directory(s, e, overflow);
        }
        at += sizeof(*e) + e->len;
    }
    return overflow ? PLATFORM_DIRECTORY_WATCH_OVERFLOW : PLATFORM_DIRECTORY_WATCH_CHANGED;
}

static enum platform_directory_watch_result watcher_wait(
    struct platform_directory_watcher *w, uint32_t timeout,
    platform_directory_watcher_stop stop, void *opaque)
{
    if (!w || w->native == UINTPTR_MAX) return PLATFORM_DIRECTORY_WATCH_ERROR;
    struct watcher_state *s = (struct watcher_state *)w->native;
    uint32_t elapsed = 0;
    for (;;) {
        if (stop && stop(opaque)) return PLATFORM_DIRECTORY_WATCH_STOPPED;
        uint32_t remain = timeout - elapsed, slice = remain < WATCH_SLICE_MS ? remain : WATCH_SLICE_MS;
        struct pollfd p = {.fd=s->fd,.events=POLLIN};
        int rc; do { rc = poll(&p, 1, (int)slice); } while (rc < 0 && errno == EINTR);
        if (rc < 0) return PLATFORM_DIRECTORY_WATCH_ERROR;
        if (rc > 0) {
            return linux_read_notifications(s);
        }
        elapsed += slice; if (elapsed >= timeout) return PLATFORM_DIRECTORY_WATCH_TIMEOUT;
    }
}

static void watcher_close(struct platform_directory_watcher *w)
{
    if (!w || w->native == UINTPTR_MAX) return;
    struct watcher_state *s=(struct watcher_state *)w->native;
    if (s->fd >= 0) close(s->fd);
    for(size_t i=0;i<s->count;i++) free(s->items[i].path);
    free(s->items); free(s); platform_directory_watcher_init(w);
}
#elif defined(__APPLE__)
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

struct watch_item {
    char *path;
    int fd;
    uint32_t generation, next_free;
    bool directory;
};
struct watcher_state {
    int kq;
    pid_t creator_pid;
    struct watch_item *items;
    size_t count;
    uint32_t first_free; /* Slot zero is the permanent root. */
    platform_directory_watcher_descend descend;
    platform_directory_watcher_include_file include_file;
    void *filter_opaque;
};

static bool watch_path(struct watcher_state *s, const char *path,
                       bool directory)
{
    int fd = open(path, O_EVTONLY | O_CLOEXEC);
    if (fd < 0 && errno == EINVAL) fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    struct kevent kev;
    size_t idx = s->first_free ? s->first_free : s->count;
    if (idx > UINT32_MAX) { close(fd); return false; }
    uint32_t generation = s->first_free ? s->items[idx].generation + 1u : 0;
    /* A returned batch can still hold events for a retired subtree, even
     * after both the slot and the descriptor number have been reused. */
    uintptr_t token = ((uintptr_t)generation << 32) | idx;
    EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
           NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_LINK |
           NOTE_RENAME | NOTE_DELETE | NOTE_REVOKE, 0, (void *)token);
    if (kevent(s->kq, &kev, 1, NULL, 0, NULL) < 0) { close(fd); return false; }
    char *copy = zcl_strdup(path, "directory-watch-path");
    if (!copy) { close(fd); return false; }
    if (s->first_free) {
        s->first_free = s->items[idx].next_free;
    } else {
        struct watch_item *items = zcl_realloc(
            s->items, (idx + 1) * sizeof(*items), "directory-watch-items");
        if (!items) { free(copy); close(fd); return false; }
        s->items = items;
        s->count++;
    }
    s->items[idx] = (struct watch_item){
        .path = copy, .fd = fd, .generation = generation, .directory = directory
    };
    return true;
}

static bool watch_dir(struct watcher_state *s, const char *path)
{ return watch_path(s, path, true); }

static bool watch_file(struct watcher_state *s, const char *path)
{ return watch_path(s, path, false); }

static bool add_tree(struct watcher_state *s, const char *path)
{
    struct platform_directory_list dirs = {0}, files = {0};
    if (!watch_dir(s, path) ||
        !platform_directory_list_real_sorted(path, &dirs) ||
        !platform_directory_list_regular_sorted(path, &files)) {
        platform_directory_list_free(&dirs);
        platform_directory_list_free(&files);
        return false;
    }
    bool ok = true;
    for (size_t i = 0; ok && i < dirs.count; i++) {
        if (s->descend &&
            !s->descend(dirs.entries[i].name, s->filter_opaque))
            continue;
        size_t n = strlen(path) + strlen(dirs.entries[i].name) + 2;
        char *child = zcl_malloc(n, "directory-watch-child");
        if (!child) { ok = false; break; }
        (void)snprintf(child, n, "%s/%s", path, dirs.entries[i].name);
        ok = add_tree(s, child);
        free(child);
    }
    for (size_t i = 0; ok && i < files.count; i++) {
        size_t n = strlen(path) + strlen(files.entries[i].name) + 2;
        char *child = zcl_malloc(n, "directory-watch-file");
        if (!child) { ok = false; break; }
        (void)snprintf(child, n, "%s/%s", path, files.entries[i].name);
        if (!s->include_file || s->include_file(child, s->filter_opaque))
            ok = watch_file(s, child);
        free(child);
    }
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
    return ok;
}

static void darwin_rescan_files(
    struct watcher_state *s, const char *path,
    const struct platform_directory_list *files)
{
    for (size_t i = 0; i < files->count; i++) {
        size_t n = strlen(path) + strlen(files->entries[i].name) + 2;
        char *child = zcl_malloc(n, "directory-watch-file");
        if (!child) continue;
        (void)snprintf(child, n, "%s/%s", path, files->entries[i].name);
        if (s->include_file && !s->include_file(child, s->filter_opaque)) {
            free(child);
            continue;
        }
        bool found = false;
        for (size_t j = 0; j < s->count; j++)
            if (s->items[j].fd >= 0 &&
                strcmp(s->items[j].path, child) == 0) {
                found = true;
                break;
            }
        if (!found) (void)watch_file(s, child);
        free(child);
    }
}

static void rescan_children(struct watcher_state *s, const char *path)
{
    struct platform_directory_list dirs = {0}, files = {0};
    if (!platform_directory_list_real_sorted(path, &dirs) ||
        !platform_directory_list_regular_sorted(path, &files)) {
        platform_directory_list_free(&dirs);
        platform_directory_list_free(&files);
        return;
    }
    for (size_t i = 0; i < dirs.count; i++) {
        if (s->descend &&
            !s->descend(dirs.entries[i].name, s->filter_opaque))
            continue;
        size_t n = strlen(path) + strlen(dirs.entries[i].name) + 2;
        char *child = zcl_malloc(n, "directory-watch-child");
        if (!child) continue;
        (void)snprintf(child, n, "%s/%s", path, dirs.entries[i].name);
        bool found = false;
        for (size_t j = 0; j < s->count; j++)
            if (s->items[j].fd >= 0 &&
                strcmp(s->items[j].path, child) == 0) {
                found = true;
                break;
            }
        if (!found) add_tree(s, child);
        free(child);
    }
    darwin_rescan_files(s, path, &files);
    platform_directory_list_free(&dirs);
    platform_directory_list_free(&files);
}

static void invalidate_tree(struct watcher_state *s, const char *path)
{
    size_t path_len = strlen(path);
    for (size_t i = 1; i < s->count; i++) {
        if (s->items[i].fd < 0 ||
            (strcmp(s->items[i].path, path) != 0 &&
             !(strncmp(s->items[i].path, path, path_len) == 0 &&
               s->items[i].path[path_len] == '/')))
            continue;
        close(s->items[i].fd);
        s->items[i].fd = -1;
        free(s->items[i].path);
        s->items[i].path = NULL;
        s->items[i].next_free = s->first_free;
        s->first_free = (uint32_t)i;
    }
}

static void rearm_replaced_path(struct watcher_state *s, size_t idx)
{
    if (idx >= s->count || idx == 0)
        return;
    char *parent = zcl_strdup(s->items[idx].path,
                              "directory-watch-replaced-parent");
    if (!parent)
        return;
    char *slash = strrchr(parent, '/');
    if (slash) {
        invalidate_tree(s, parent);
        *slash = '\0';
        rescan_children(s, parent);
    }
    free(parent);
}

static bool darwin_observe_events(
    struct watcher_state *s, const struct kevent *evs, int n, bool *changed)
{
    for (int i = 0; i < n; i++) {
        if (evs[i].flags & EV_ERROR) return false;
        uintptr_t token = (uintptr_t)evs[i].udata;
        uint32_t idx = (uint32_t)token;
        if (idx >= s->count || s->items[idx].fd < 0 ||
            s->items[idx].generation != token >> 32)
            continue;
        *changed = true;
        if (idx && (evs[i].fflags & (NOTE_RENAME | NOTE_DELETE | NOTE_REVOKE)))
            rearm_replaced_path(s, idx);
        else if ((evs[i].fflags & NOTE_WRITE) && s->items[idx].directory)
            rescan_children(s, s->items[idx].path);
    }
    return true;
}

static bool drain_events(struct watcher_state *s, bool *changed)
{
    struct kevent evs[64];
    for (;;) {
        struct timespec ts = {0, 0};
        int n;
        do { n = kevent(s->kq, NULL, 0, evs, 64, &ts); }
        while (n < 0 && errno == EINTR);
        if (n < 0) return false;
        if (n == 0) return true;
        if (!darwin_observe_events(s, evs, n, changed)) return false;
    }
}

static bool watcher_open_filtered(
    struct platform_directory_watcher *w, const char *root,
    platform_directory_watcher_descend descend,
    platform_directory_watcher_include_file include_file, void *opaque)
{
    char canonical[PATH_MAX];
    if (!w || w->native != UINTPTR_MAX ||
        !platform_directory_canonical_real(root, canonical, sizeof(canonical)))
        return false;
    struct watcher_state *s = zcl_calloc(1, sizeof(*s), "directory-watcher-state");
    if (!s) return false;
    s->descend = descend;
    s->include_file = include_file;
    s->filter_opaque = opaque;
    s->creator_pid = getpid();
    s->kq = kqueue();
    if (s->kq < 0 || !add_tree(s, canonical)) {
        struct platform_directory_watcher temp = {.native = (uintptr_t)s};
        platform_directory_watcher_close(&temp); return false;
    }
    w->native = (uintptr_t)s; return true;
}

static struct watcher_state *darwin_watcher_live(
    const struct platform_directory_watcher *w)
{
    if (!w || w->native == UINTPTR_MAX) return NULL;
    struct watcher_state *s = (struct watcher_state *)w->native;
    /* kqueue is not inherited by fork; its copied number may already name
     * an unrelated descriptor in the child. Never poll that number. */
    return s->creator_pid == getpid() ? s : NULL;
}

static enum platform_directory_watch_result watcher_wait(
    struct platform_directory_watcher *w, uint32_t timeout,
    platform_directory_watcher_stop stop, void *opaque)
{
    struct watcher_state *s = darwin_watcher_live(w);
    if (!s) return PLATFORM_DIRECTORY_WATCH_ERROR;
    uint32_t elapsed = 0;
    bool changed = false;
    for (;;) {
        if (stop && stop(opaque)) return PLATFORM_DIRECTORY_WATCH_STOPPED;
        uint32_t remain = timeout - elapsed;
        uint32_t slice = remain < WATCH_SLICE_MS ? remain : WATCH_SLICE_MS;
        struct timespec ts = { slice / 1000, (slice % 1000) * 1000000L };
        struct kevent evs[64];
        int n;
        do { n = kevent(s->kq, NULL, 0, evs, 64, &ts); }
        while (n < 0 && errno == EINTR);
        if (n < 0) return PLATFORM_DIRECTORY_WATCH_ERROR;
        if (n > 0) {
            if (!darwin_observe_events(s, evs, n, &changed))
                return PLATFORM_DIRECTORY_WATCH_ERROR;
            if (!drain_events(s, &changed)) return PLATFORM_DIRECTORY_WATCH_ERROR;
            if (changed) return PLATFORM_DIRECTORY_WATCH_CHANGED;
        }
        elapsed += slice;
        if (elapsed >= timeout) return PLATFORM_DIRECTORY_WATCH_TIMEOUT;
    }
}

static void watcher_close(struct platform_directory_watcher *w)
{
    if (!w || w->native == UINTPTR_MAX) return;
    struct watcher_state *s = (struct watcher_state *)w->native;
    if (s->creator_pid == getpid() && s->kq >= 0) close(s->kq);
    for (size_t i = 0; i < s->count; i++) {
        if (s->items[i].fd >= 0) close(s->items[i].fd);
        free(s->items[i].path);
    }
    free(s->items); free(s); platform_directory_watcher_init(w);
}
#endif

bool platform_directory_watcher_open(struct platform_directory_watcher *w,
                                     const char *root)
{
#if defined(_WIN32) || defined(__APPLE__)
    return watcher_open_filtered(w, root, NULL, NULL, NULL);
#else
    return watcher_open(w, root);
#endif
}

#if defined(_WIN32) || defined(__APPLE__)
bool platform_directory_watcher_open_filtered(
    struct platform_directory_watcher *w, const char *root,
    platform_directory_watcher_descend descend,
    platform_directory_watcher_include_file include_file, void *opaque)
{
    return watcher_open_filtered(w, root, descend, include_file, opaque);
}
#endif

enum platform_directory_watch_result platform_directory_watcher_wait(
    struct platform_directory_watcher *w, uint32_t timeout,
    platform_directory_watcher_stop stop, void *opaque)
{
    return watcher_wait(w, timeout, stop, opaque);
}

void platform_directory_watcher_close(struct platform_directory_watcher *w)
{
    watcher_close(w);
}
