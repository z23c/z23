/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: POSIX (dirent/fstatat) and retained-handle Win32/NT directory
 * operations — create/ensure a directory and list real, sorted, non-link
 * children with exact regular-file identity and change metadata. */

#if !defined(_WIN32) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif

#include "platform/directory_compat.h"
#include "platform/windows_path.h"
#include "base/safe_alloc.h"

#include "base/safe_alloc.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#endif

static bool directory_arguments_valid(const char *path, const void *out,
                                       size_t capacity)
{
    if (path && path[0] && out && capacity) return true;
    errno = EINVAL;
#if defined(_WIN32)
    SetLastError(ERROR_INVALID_PARAMETER);
#endif
    return false;
}

static int entry_compare(const void *a, const void *b)
{
    const struct platform_directory_entry *ea = a;
    const struct platform_directory_entry *eb = b;
    return strcmp(ea->name, eb->name);
}

/* An empty listing has no array to sort: append_entry() only allocates on the
 * first entry, so `entries` is still NULL when `count` is 0, and qsort()
 * declares its first argument never-null however small the count. Passing the
 * pair through is undefined behaviour that UBSan reports as
 * "null pointer passed as argument 1, which is declared to never be null" —
 * observed under `make t-asan ONLY=dev_land`, where a dependency room that
 * holds no regular file is an ordinary, expected listing rather than an error.
 * One entry is already sorted, so the same guard covers it. */
static void sort_entries(struct platform_directory_list *list)
{
    if (list->count > 1)
        qsort(list->entries, list->count, sizeof(*list->entries),
              entry_compare);
}

static bool append_entry(struct platform_directory_list *list,
                         const char *name,
                         const struct platform_directory_entry *snapshot)
{
    size_t next_count = list->count + 1;
    if (next_count < list->count ||
        next_count > SIZE_MAX / sizeof(*list->entries))
        return false;
    struct platform_directory_entry *next =
        zcl_realloc(list->entries, next_count * sizeof(*next),
                   "platform_directory_entries");
    if (!next) return false;
    list->entries = next;
    size_t name_size = strlen(name) + 1;
    next[list->count] = snapshot ? *snapshot
                                 : (struct platform_directory_entry){0};
    next[list->count].name =
        zcl_malloc(name_size, "platform_directory_entry_name");
    if (!next[list->count].name) return false;
    memcpy(next[list->count].name, name, name_size);
    list->count = next_count;
    return true;
}
static bool directory_consume(size_t *examined, size_t limit, bool *overflow)
{
    if (*examined == limit) {
        if (overflow) *overflow = true;
        return false;
    }
    ++*examined; return true;
}

void platform_directory_list_free(struct platform_directory_list *list)
{
    if (!list) return;
    for (size_t i = 0; i < list->count; ++i)
        free(list->entries[i].name);
    free(list->entries);
    list->entries = NULL;
    list->count = 0;
}

static bool directory_list_has(const struct platform_directory_list *list,
                               const char *name)
{
    for (size_t i = 0; i < list->count; i++)
        if (strcmp(list->entries[i].name, name) == 0) return true;
    return false;
}

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *directory_query_fn)(
    HANDLE, HANDLE, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK, PVOID, ULONG,
    FILE_INFORMATION_CLASS, BOOLEAN, PUNICODE_STRING, BOOLEAN);

static directory_query_fn directory_query_resolve(void)
{
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    FARPROC symbol = module ? GetProcAddress(module, "NtQueryDirectoryFile")
                            : NULL;
    directory_query_fn query = NULL;
    static_assert(sizeof(query) == sizeof(symbol),
                  "Windows function pointer representations must match");
    memcpy(&query, &symbol, sizeof(query));
    return query;
}

static bool windows_ticks_split(LONGLONG ticks, bool directory,
                                int64_t *seconds, uint32_t *nanoseconds)
{
    const uint64_t epoch = UINT64_C(116444736000000000);
    if (directory && ticks < 0) return false;
    uint64_t value = (uint64_t)ticks;
    *seconds = value >= epoch
        ? (int64_t)((value - epoch) / UINT64_C(10000000))
        : -(int64_t)((epoch - value) / UINT64_C(10000000));
    *nanoseconds = (uint32_t)(value % UINT64_C(10000000)) * 100u;
    /* Directory times use floor seconds for ordering across 1970.
     * Leave existing regular-file freshness keys byte-for-byte intact. */
    if (directory && value < epoch && *nanoseconds) --*seconds;
    return true;
}

static char *wide_span_to_utf8(const wchar_t *name, size_t chars)
{
    if (!name || chars > INT_MAX) return NULL;
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name,
                                     (int)chars, NULL, 0, NULL, NULL);
    char *utf8 = needed > 0
        ? zcl_malloc((size_t)needed + 1u, "directory_compat_name") : NULL;
    if (!utf8 || WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name,
                                     (int)chars, utf8, needed, NULL, NULL) !=
                     needed) {
        free(utf8);
        return NULL;
    }
    utf8[needed] = '\0';
    return utf8;
}

static wchar_t *utf8_to_wide(const char *path)
{
    if (!directory_arguments_valid(path, path, 1)) return NULL;
    wchar_t stack[32768];
    if (!platform_windows_wide_path(path, stack)) return NULL;
    size_t n = wcslen(stack) + 1u;
    wchar_t *wide = zcl_malloc(n * sizeof(*wide), "directory_compat_wide");
    if (!wide) return NULL;
    wmemcpy(wide, stack, n);
    return wide;
}

static char *wide_to_utf8(const wchar_t *name)
{
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name, -1,
                                NULL, 0, NULL, NULL);
    if (n <= 0) return NULL;
    char *utf8 = zcl_malloc((size_t)n, "directory_compat_utf8");
    if (!utf8 || !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name, -1,
                                      utf8, n, NULL, NULL)) {
        free(utf8);
        return NULL;
    }
    return utf8;
}

static void set_errno_from_win32(DWORD error)
{
    switch (error) {
    case ERROR_ALREADY_EXISTS: errno = EEXIST; break;
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND: errno = ENOENT; break;
    case ERROR_ACCESS_DENIED: errno = EACCES; break;
    default: errno = EIO; break;
    }
}

int platform_directory_create(const char *path, int mode)
{
    (void)mode;
    if (!directory_arguments_valid(path, path, 1)) return -1;
    wchar_t *wide = utf8_to_wide(path);
    if (!wide) { errno = EINVAL; return -1; }
    BOOL ok = CreateDirectoryW(wide, NULL);
    DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    free(wide);
    if (ok) return 0;
    set_errno_from_win32(error);
    return -1;
}

bool platform_directory_ensure(const char *path, int mode)
{
    if (platform_directory_create(path, mode) != 0 && errno != EEXIST)
        return false;
    wchar_t *wide = utf8_to_wide(path);
    if (!wide) return false;
    HANDLE h = CreateFileW(wide, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                           NULL);
    free(wide);
    if (h == INVALID_HANDLE_VALUE) return false;
    FILE_ATTRIBUTE_TAG_INFO info;
    bool ok = GetFileInformationByHandleEx(h, FileAttributeTagInfo,
                                           &info, sizeof(info)) &&
              (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
              (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(h);
    return ok;
}

enum platform_directory_probe_result platform_directory_probe_real(
    const char *path)
{
    if (!directory_arguments_valid(path, path, 1))
        return PLATFORM_DIRECTORY_PROBE_REFUSED;
    wchar_t *wide = utf8_to_wide(path);
    if (!wide) {
        errno = EINVAL;
        return PLATFORM_DIRECTORY_PROBE_REFUSED;
    }
    HANDLE h = CreateFileW(wide, FILE_READ_ATTRIBUTES,
                           FILE_SHARE_READ | FILE_SHARE_WRITE |
                               FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING,
                           FILE_FLAG_BACKUP_SEMANTICS |
                               FILE_FLAG_OPEN_REPARSE_POINT,
                           NULL);
    free(wide);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            errno = ENOENT;
            return PLATFORM_DIRECTORY_PROBE_MISSING;
        }
        set_errno_from_win32(error);
        return PLATFORM_DIRECTORY_PROBE_REFUSED;
    }
    FILE_ATTRIBUTE_TAG_INFO info;
    bool ok = GetFileInformationByHandleEx(h, FileAttributeTagInfo, &info,
                                            sizeof(info)) &&
              (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
              (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    CloseHandle(h);
    if (ok) return PLATFORM_DIRECTORY_PROBE_OK;
    errno = ENOTDIR;
    return PLATFORM_DIRECTORY_PROBE_REFUSED;
}

static HANDLE open_real_directory_component(const wchar_t *path)
{
    HANDLE directory = CreateFileW(
        path, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    FILE_ATTRIBUTE_TAG_INFO info;
    if (directory == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandleEx(directory, FileAttributeTagInfo, &info,
                                      sizeof(info)) ||
        (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        return INVALID_HANDLE_VALUE;
    }
    return directory;
}

/* Name the opened last component by its normalized DOS path, as UTF-8.
 * Closes the handle. */
static bool canonical_component_utf8(HANDLE component, char *out,
                                     size_t out_size)
{
    wchar_t canonical[32768];
    DWORD count = GetFinalPathNameByHandleW(
        component, canonical, 32768, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(component);
    if (!count || count >= 32768) return false;
    const wchar_t *plain = wcsncmp(canonical, L"\\\\?\\", 4) == 0
                               ? canonical + 4 : canonical;
    int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                     plain, -1, NULL, 0, NULL, NULL);
    return needed > 0 && (size_t)needed <= out_size &&
           WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, plain,
                               -1, out, (int)out_size, NULL, NULL) > 0;
}

static bool windows_canonical_walk(wchar_t *full, char *out, size_t out_size)
{
    wchar_t *body = full;
    if (wcsncmp(full, L"\\\\?\\", 4) == 0)
        body = full + 4;
    if (!body[0] || body[1] != L':' ||
        (body[2] != L'\\' && body[2] != L'/'))
        return false;
    for (wchar_t *p = body + 3; ; ++p) {
        if (*p != L'\\' && *p != L'\0') continue;
        wchar_t saved = *p;
        *p = L'\0';
        HANDLE component = open_real_directory_component(full);
        *p = saved;
        if (component == INVALID_HANDLE_VALUE) return false;
        if (saved == L'\0')
            return canonical_component_utf8(component, out, out_size);
        CloseHandle(component);
    }
}

bool platform_directory_canonical_real(const char *path, char *out,
                                       size_t out_size)
{
    if (!directory_arguments_valid(path, out, out_size)) return false;
    if (out_size > INT_MAX) {
        SetLastError(ERROR_INVALID_PARAMETER);
        errno = EINVAL;
        return false;
    }
    wchar_t *input = utf8_to_wide(path);
    wchar_t full[32768];
    if (!input || !out || !out_size) { free(input); return false; }
    DWORD count = GetFullPathNameW(input, 32768, full, NULL);
    free(input);
    if (!count || count >= 32768 || !full[0])
        return false;
    for (wchar_t *p = full; *p; ++p)
        if (*p == L'/') *p = L'\\';
    /* platform_windows_wide_path extends a drive path with \\?\. The
     * component walk still requires a DOS drive letter; keep the prefix
     * on the buffer so CreateFileW accepts a path longer than MAX_PATH. */
    return windows_canonical_walk(full, out, out_size);
}

static bool windows_find_directories(
    HANDLE find, WIN32_FIND_DATAW *data, struct platform_directory_list *out,
    size_t limit, bool *overflow)
{
    bool ok = true; size_t examined = 0;
    do {
        DWORD attrs = data->dwFileAttributes;
        if (wcscmp(data->cFileName, L".") == 0 || wcscmp(data->cFileName, L"..") == 0)
            continue;
        if (!directory_consume(&examined, limit, overflow)) return false;
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            continue;
        char *name = wide_to_utf8(data->cFileName);
        if (!name || !append_entry(out, name, NULL)) ok = false;
        free(name);
        if (!ok) break;
    } while (FindNextFileW(find, data));
    return ok;
}

static bool windows_finish_real_listing(
    const char *path, HANDLE root_handle, struct platform_directory_list *out,
    size_t limit, bool *overflow)
{
    wchar_t *wide = utf8_to_wide(path);
    if (!wide) { CloseHandle(root_handle); return false; }
    size_t len = wcslen(wide);
    if (len > SIZE_MAX - 3) {
        free(wide);
        CloseHandle(root_handle);
        return false;
    }
    wchar_t *pattern = zcl_realloc(wide, (len + 3) * sizeof(*pattern),
                                   "directory_compat_pattern");
    if (!pattern) {
        free(wide);
        CloseHandle(root_handle);
        return false;
    }
    if (len && pattern[len - 1] != L'/' && pattern[len - 1] != L'\\')
        pattern[len++] = L'\\';
    pattern[len++] = L'*';
    pattern[len] = L'\0';

    WIN32_FIND_DATAW data;
    HANDLE find = FindFirstFileW(pattern, &data);
    free(pattern);
    if (find == INVALID_HANDLE_VALUE) {
        CloseHandle(root_handle);
        return false;
    }
    bool ok = windows_find_directories(find, &data, out, limit, overflow);
    DWORD error = GetLastError();
    FindClose(find);
    CloseHandle(root_handle);
    if (error != ERROR_NO_MORE_FILES) ok = false;
    if (!ok) { platform_directory_list_free(out); return false; }
    sort_entries(out);
    return true;
}

static bool directory_list_real_bounded(const char *path, size_t limit,
                                        struct platform_directory_list *out, bool *overflow)
{
    if (overflow) *overflow = false;
    if (out) *out = (struct platform_directory_list){0};
    if (!directory_arguments_valid(path, out, 1)) return false;
    wchar_t *root = utf8_to_wide(path);
    if (!root) return false;
    HANDLE root_handle = CreateFileW(
        root, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    FILE_ATTRIBUTE_TAG_INFO root_info;
    bool root_ok = root_handle != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandleEx(root_handle, FileAttributeTagInfo,
                                     &root_info, sizeof(root_info)) &&
        (root_info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (root_info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    free(root);
    if (!root_ok) {
        if (root_handle != INVALID_HANDLE_VALUE) CloseHandle(root_handle);
        return false;
    }
    return windows_finish_real_listing(path, root_handle, out, limit, overflow);
}
bool platform_directory_list_real_sorted(const char *path, struct platform_directory_list *out)
{ return directory_list_real_bounded(path, SIZE_MAX, out, NULL); }

static bool windows_root_handle_valid(
    HANDLE root_handle, BY_HANDLE_FILE_INFORMATION *root_info)
{
    return root_handle != INVALID_HANDLE_VALUE &&
        GetFileInformationByHandle(root_handle, root_info) &&
        (root_info->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (root_info->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

static bool windows_append_directory_record(
    FILE_ID_BOTH_DIR_INFO *entry, size_t name_bytes,
    const BY_HANDLE_FILE_INFORMATION *root_info,
    struct platform_directory_list *directories, struct platform_directory_list *files,
    size_t information, size_t offset, const char **failure,
    size_t *failure_information, size_t *failure_offset)
{
    bool ok = true;
    DWORD attrs = entry->FileAttributes;
    bool is_directory =
        (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    bool is_reparse =
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    bool is_dot = is_directory &&
        ((name_bytes == sizeof(wchar_t) &&
          entry->FileName[0] == L'.') ||
         (name_bytes == 2u * sizeof(wchar_t) &&
          entry->FileName[0] == L'.' &&
          entry->FileName[1] == L'.'));
    struct platform_directory_list *selected = is_directory
        ? directories : files;
    if (!is_reparse && !is_dot && selected) {
        char *name = wide_span_to_utf8(
            entry->FileName, name_bytes / sizeof(wchar_t));
        struct platform_directory_entry snapshot = {
            .size = is_directory ? 0 : (uint64_t)entry->EndOfFile.QuadPart,
            .volume = root_info->dwVolumeSerialNumber,
            .file_low = (uint64_t)entry->FileId.QuadPart,
            .file_high = 0,
        };
        snapshot.snapshot_valid =
            windows_ticks_split(entry->LastWriteTime.QuadPart, is_directory,
                                &snapshot.modified_seconds,
                                &snapshot.modified_nanoseconds) &&
            windows_ticks_split(entry->ChangeTime.QuadPart, is_directory,
                                &snapshot.changed_seconds,
                                &snapshot.changed_nanoseconds);
        if (!name || !append_entry(selected, name, &snapshot)) {
            ok = false;
            *failure = "append directory record";
            *failure_information = information;
            *failure_offset = offset;
        }
        free(name);
        if (!ok) return false;
    }
    return ok;
}

static bool windows_scan_directory_records(
    unsigned char *buffer, size_t information,
    const BY_HANDLE_FILE_INFORMATION *root_info,
    struct platform_directory_list *directories, struct platform_directory_list *files,
    const char **failure, size_t *failure_information, size_t *failure_offset)
{
    bool ok = true;
    size_t offset = 0;
    for (;;) {
        const size_t record_bytes =
            offsetof(FILE_ID_BOTH_DIR_INFO, FileName);
        if (information - offset < record_bytes) {
            ok = false;
            *failure = "Windows returned an incomplete folder entry; try opening the folder again";
            *failure_information = information;
            *failure_offset = offset;
            break;
        }
        FILE_ID_BOTH_DIR_INFO *entry =
            (FILE_ID_BOTH_DIR_INFO *)(buffer + offset);
        size_t name_bytes = entry->FileNameLength;
        if ((name_bytes % sizeof(wchar_t)) != 0 ||
            name_bytes > information - offset - record_bytes) {
            ok = false;
            *failure = "Windows returned an unreadable folder entry name; try opening the folder again";
            *failure_information = information;
            *failure_offset = offset;
            break;
        }
        ok = windows_append_directory_record(entry, name_bytes,
            root_info, directories, files, information, offset,
            failure, failure_information, failure_offset);
        if (!ok) break;
        if (entry->NextEntryOffset == 0) break;
        if (entry->NextEntryOffset > information - offset) {
            ok = false;
            *failure = "Windows returned an unreadable next folder entry; try opening the folder again";
            *failure_information = information;
            *failure_offset = offset;
            break;
        }
        offset += entry->NextEntryOffset;
    }
    return ok;
}

static bool windows_query_children(
    directory_query_fn query, HANDLE root_handle,
    const BY_HANDLE_FILE_INFORMATION *root_info,
    struct platform_directory_list *directories, struct platform_directory_list *files,
    bool ok, const char **failure, ULONG *failure_status,
    size_t *failure_information, size_t *failure_offset)
{
    bool restart = true;
    unsigned char buffer[64 * 1024];
    while (ok) {
        IO_STATUS_BLOCK status = {0};
        NTSTATUS result = query(root_handle, NULL, NULL, NULL, &status,
                                buffer, sizeof(buffer),
                                FileIdBothDirectoryInformation, FALSE, NULL,
                                restart ? TRUE : FALSE);
        restart = false;
        if ((ULONG)result == 0x80000006u) break; /* STATUS_NO_MORE_FILES */
        bool partial = (ULONG)result == 0x80000005u; /* BUFFER_OVERFLOW */
        if ((result < 0 && !partial) || status.Information == 0 ||
            status.Information > sizeof(buffer)) {
            ok = false;
            *failure = "Windows could not list the folder contents; check folder access and try again";
            *failure_status = (ULONG)result;
            *failure_information = status.Information;
            break;
        }
        ok = windows_scan_directory_records(buffer, status.Information,
            root_info, directories, files,
            failure, failure_information, failure_offset);
    }
    return ok;
}

typedef NTSTATUS (NTAPI *directory_open_component_fn)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

static HANDLE windows_open_child(directory_open_component_fn create,
                                 HANDLE parent, wchar_t *part, size_t length)
{
    UNICODE_STRING name = {
        .Length = (USHORT)(length * sizeof(*part)),
        .MaximumLength = (USHORT)(length * sizeof(*part)),
        .Buffer = part,
    };
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE,
                               parent, NULL);
    IO_STATUS_BLOCK io = {0};
    HANDLE child = INVALID_HANDLE_VALUE;
    NTSTATUS status = create(&child, FILE_LIST_DIRECTORY | FILE_TRAVERSE |
        FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attributes, &io, NULL,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE |
        FILE_SHARE_DELETE, FILE_OPEN, FILE_DIRECTORY_FILE |
        FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (status < 0) return INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION info;
    if (windows_root_handle_valid(child, &info)) return child;
    CloseHandle(child);
    return INVALID_HANDLE_VALUE;
}

static HANDLE windows_open_directory(const wchar_t *path, DWORD extra_access)
{
    return CreateFileW(path, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES |
        SYNCHRONIZE | extra_access,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);
}

static directory_open_component_fn windows_directory_open_resolve(void)
{
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    FARPROC symbol = module ? GetProcAddress(module, "NtCreateFile") : NULL;
    directory_open_component_fn create = NULL;
    static_assert(sizeof(create) == sizeof(symbol),
                  "Windows function pointer representations must match");
    memcpy(&create, &symbol, sizeof(create));
    return create;
}

static HANDLE windows_walk_nofollow(wchar_t *path,
                                    directory_open_component_fn create)
{
    /* Only normalized DOS drive paths have a local root we can open here. */
    if (!create || wcsncmp(path, L"\\\\?\\", 4) != 0 ||
        wcslen(path) < 7 || path[5] != L':' || path[6] != L'\\')
        return INVALID_HANDLE_VALUE;
    wchar_t drive[8] = {0};
    memcpy(drive, path, 7 * sizeof(*drive));
    HANDLE current = windows_open_directory(drive, FILE_TRAVERSE);
    BY_HANDLE_FILE_INFORMATION info;
    if (!windows_root_handle_valid(current, &info)) {
        if (current != INVALID_HANDLE_VALUE) CloseHandle(current);
        return INVALID_HANDLE_VALUE;
    }
    for (wchar_t *part = path + 7; *part;) {
        size_t length = wcscspn(part, L"\\");
        if (!length) { part++; continue; }
        HANDLE child = windows_open_child(create, current, part, length);
        CloseHandle(current);
        if (child == INVALID_HANDLE_VALUE) return child;
        current = child;
        part += length;
    }
    return current;
}

static HANDLE windows_open_nofollow(wchar_t *path,
                                    directory_open_component_fn create)
{
    if (wcsncmp(path, L"\\\\?\\", 4) == 0)
        return windows_walk_nofollow(path, create);
    wchar_t full[32768];
    DWORD length = GetFullPathNameW(path, 32768, full, NULL);
    if (!length || length >= 32768 ||
        !platform_windows_prefix_extended(full, length))
        return INVALID_HANDLE_VALUE;
    return windows_walk_nofollow(full, create);
}

static bool windows_list_handle(
    const char *path, HANDLE root_handle, struct platform_directory_list *directories,
    struct platform_directory_list *files)
{
    if (directories) *directories = (struct platform_directory_list){0};
    if (files) *files = (struct platform_directory_list){0};
    BY_HANDLE_FILE_INFORMATION root_info = {0};
    if (!windows_root_handle_valid(root_handle, &root_info))
        return false;
    directory_query_fn query = directory_query_resolve();
    bool ok = query != NULL;
    const char *failure = ok ? NULL : "resolve NtQueryDirectoryFile";
    ULONG failure_status = 0;
    size_t failure_information = 0, failure_offset = 0;
    ok = windows_query_children(query, root_handle, &root_info,
        directories, files, ok, &failure, &failure_status,
        &failure_information, &failure_offset);
    if (!ok) {
        fprintf(stderr, /* obs-ok:directory-compat-list-refusal */
                "[directory_compat] child listing failed path=%s "
                "reason=%s ntstatus=0x%08lx information=%zu offset=%zu\n",
                path, failure ? failure : "unknown",
                (unsigned long)failure_status, failure_information,
                failure_offset);
        if (directories) platform_directory_list_free(directories);
        if (files) platform_directory_list_free(files);
        return false;
    }
    if (directories)
        sort_entries(directories);
    if (files)
        sort_entries(files);
    return true;
}

static bool platform_directory_list_children_sorted_impl(
    const char *path, struct platform_directory_list *directories,
    struct platform_directory_list *files)
{
    wchar_t *root = utf8_to_wide(path);
    if (!root) return false;
    HANDLE handle = windows_open_directory(root, 0);
    free(root);
    bool ok = windows_list_handle(path, handle, directories, files);
    if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    return ok;
}

static bool windows_inventory_child(const char *path, HANDLE root,
    directory_open_component_fn create, struct platform_directory_child_files *child)
{
    wchar_t name[256];
    int length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                   child->name, -1, name, 256);
    if (!length) return false;
    HANDLE handle = windows_open_child(create, root, name, (size_t)length - 1);
    if (handle == INVALID_HANDLE_VALUE) return false;
    bool ok = windows_list_handle(path, handle, NULL, &child->files);
    CloseHandle(handle);
    return ok;
}

static bool directory_inventory_impl(const char *path,
    struct platform_directory_list *dirs, struct platform_directory_list *files,
    struct platform_directory_child_files *children, size_t count)
{
    wchar_t *root = utf8_to_wide(path);
    if (!root) return false;
    directory_open_component_fn create = windows_directory_open_resolve();
    HANDLE handle = windows_open_nofollow(root, create);
    free(root);
    if (handle == INVALID_HANDLE_VALUE) return false;
    bool ok = windows_list_handle(path, handle, dirs, files);
    for (size_t i = 0; ok && i < count; i++) {
        if (directory_list_has(dirs, children[i].name))
            ok = windows_inventory_child(path, handle, create, &children[i]);
    }
    CloseHandle(handle);
    return ok;
}

bool platform_directory_list_regular_sorted(
    const char *path, struct platform_directory_list *out)
{
    if (out) *out = (struct platform_directory_list){0};
    if (!directory_arguments_valid(path, out, 1)) return false;
    return platform_directory_list_children_sorted_impl(path, NULL, out);
}

/* Vendored Tor's Win32 glob (vendor/tor/src/lib/fs/path.c) dllimports
 * PathMatchSpecA. That is the only shlwapi symbol the pinned archives
 * reference. Defining the IAT slot here keeps SHLWAPI.dll out of the
 * node: the PE audit does not admit it. '*' is any run of bytes, '?' is
 * one byte, ';' separates alternatives, and ASCII letters fold case. */
static unsigned char path_match_fold(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return (unsigned char)(c - 'A' + 'a');
    return c;
}

static bool path_match_one(const char *file, const char *spec,
                           const char *spec_end)
{
    while (*file != '\0' && spec < spec_end) {
        if (*spec == '*') {
            spec++;
            if (spec == spec_end)
                return true;
            for (; *file != '\0'; file++) {
                if (path_match_one(file, spec, spec_end))
                    return true;
            }
            return false;
        }
        if (*spec != '?' &&
            path_match_fold((unsigned char)*file) !=
                path_match_fold((unsigned char)*spec))
            return false;
        file++;
        spec++;
    }
    while (spec < spec_end && *spec == '*')
        spec++;
    return *file == '\0' && spec == spec_end;
}

static BOOL path_match_spec_a(const char *file, const char *spec)
{
    if (!file || !spec || spec[0] == '\0')
        return FALSE;
    while (*spec != '\0') {
        const char *end = spec;
        while (*end != '\0' && *end != ';')
            end++;
        if (path_match_one(file, spec, end))
            return TRUE;
        spec = (*end == ';') ? end + 1 : end;
    }
    return FALSE;
}

BOOL WINAPI PathMatchSpecA(LPCSTR file, LPCSTR spec)
{
    return path_match_spec_a(file, spec);
}

BOOL (WINAPI *__imp_PathMatchSpecA)(LPCSTR, LPCSTR) = PathMatchSpecA;

#else
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

/* A null entry is EOF only when this readdir call left errno clear. Reset
 * before every call: successful child metadata/allocation work may leave
 * errno nonzero, which must not turn a later ordinary EOF into a failure. */
static struct dirent *directory_read_next(DIR *dir, bool *ok)
{
    struct dirent *entry;
    do {
        errno = 0;
        entry = readdir(dir);
    } while (!entry && errno == EINTR);
    if (!entry && errno != 0) *ok = false;
    return entry;
}

static struct platform_directory_entry directory_entry_snapshot(
    const struct stat *st)
{
    struct platform_directory_entry snapshot = {
        .snapshot_valid = true,
        .size = (uint64_t)st->st_size,
        .modified_seconds = (int64_t)st->st_mtime,
        .changed_seconds = (int64_t)st->st_ctime,
        .volume = (uint64_t)st->st_dev,
        .file_low = (uint64_t)st->st_ino,
        .file_high = 0,
    };
#if defined(__APPLE__)
    snapshot.modified_nanoseconds = (uint32_t)st->st_mtimespec.tv_nsec;
    snapshot.changed_nanoseconds = (uint32_t)st->st_ctimespec.tv_nsec;
#else
    snapshot.modified_nanoseconds = (uint32_t)st->st_mtim.tv_nsec;
    snapshot.changed_nanoseconds = (uint32_t)st->st_ctim.tv_nsec;
#endif
    return snapshot;
}

static int directory_stat_at(int fd, const char *path, struct stat *st)
{
    int result;
    do {
        result = fstatat(fd, path, st, AT_SYMLINK_NOFOLLOW);
    } while (result < 0 && errno == EINTR);
    return result;
}

static int directory_stat(const char *path, struct stat *st)
{
    return directory_stat_at(AT_FDCWD, path, st);
}

static DIR *directory_open(const char *path)
{
    DIR *dir;
    do {
        dir = opendir(path);
    } while (!dir && errno == EINTR);
    return dir;
}

static DIR *directory_open_real(const char *path)
{
    struct stat st;
    if (directory_stat(path, &st) != 0) return NULL;
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) {
        errno = ENOTDIR;
        return NULL;
    }
    return directory_open(path);
}

int platform_directory_create(const char *path, int mode)
{
    if (!directory_arguments_valid(path, path, 1)) return -1;
    int result;
    do {
        result = mkdir(path, (mode_t)mode);
    } while (result < 0 && errno == EINTR);
    return result;
}

bool platform_directory_ensure(const char *path, int mode)
{
    if (platform_directory_create(path, mode) != 0 && errno != EEXIST) return false;
    struct stat st;
    return directory_stat(path, &st) == 0 && S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode);
}

enum platform_directory_probe_result platform_directory_probe_real(
    const char *path)
{
    if (!directory_arguments_valid(path, path, 1))
        return PLATFORM_DIRECTORY_PROBE_REFUSED;
    struct stat st;
    if (directory_stat(path, &st) != 0)
        return errno == ENOENT || errno == ENOTDIR
                   ? PLATFORM_DIRECTORY_PROBE_MISSING
                   : PLATFORM_DIRECTORY_PROBE_REFUSED;
    if (S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode))
        return PLATFORM_DIRECTORY_PROBE_OK;
    errno = ENOTDIR;
    return PLATFORM_DIRECTORY_PROBE_REFUSED;
}

bool platform_directory_canonical_real(const char *path, char *out,
                                       size_t out_size)
{
    if (!directory_arguments_valid(path, out, out_size)) return false;
    char *resolved;
    do {
        resolved = realpath(path, NULL);
    } while (!resolved && errno == EINTR);
    if (!resolved) return false;
    size_t length = strlen(resolved) + 1;
    bool ok = length <= out_size;
    if (ok) memcpy(out, resolved, length);
    else errno = ENAMETOOLONG;
    free(resolved);
    return ok;
}

static bool directory_real_entry(int fd, const char *name, struct platform_directory_list *out)
{
    struct stat st;
    if (directory_stat_at(fd, name, &st) != 0) return false;
    if (!S_ISDIR(st.st_mode) || S_ISLNK(st.st_mode)) return true;
    return append_entry(out, name, NULL);
}
static bool directory_list_real_bounded(const char *path, size_t limit,
                                        struct platform_directory_list *out, bool *overflow)
{
    if (overflow) *overflow = false;
    if (out) *out = (struct platform_directory_list){0};
    if (!directory_arguments_valid(path, out, 1)) return false;
    DIR *dir = directory_open_real(path);
    if (!dir) return false;
    bool ok = true;
    int fd = dirfd(dir);
    struct dirent *entry; size_t examined = 0;
    while ((entry = directory_read_next(dir, &ok)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        if (!directory_consume(&examined, limit, overflow)) { ok = false; break; }
        if (!directory_real_entry(fd, entry->d_name, out)) { ok = false; break; }
    }
    if (closedir(dir) != 0) ok = false;
    if (!ok) { platform_directory_list_free(out); return false; }
    sort_entries(out);
    return true;
}
bool platform_directory_list_real_sorted(const char *path, struct platform_directory_list *out)
{ return directory_list_real_bounded(path, SIZE_MAX, out, NULL); }

bool platform_directory_list_regular_sorted(
    const char *path, struct platform_directory_list *out)
{
    if (out) *out = (struct platform_directory_list){0};
    if (!directory_arguments_valid(path, out, 1)) return false;
    DIR *dir = directory_open_real(path);
    if (!dir) return false;
    bool ok = true;
    int fd = dirfd(dir);
    struct dirent *entry;
    while ((entry = directory_read_next(dir, &ok)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        struct stat st;
        if (directory_stat_at(fd, entry->d_name, &st) != 0) {
            ok = false;
            break;
        }
        /* AT_SYMLINK_NOFOLLOW reports links as S_IFLNK, never S_IFREG. */
        if (!S_ISREG(st.st_mode)) continue;
        struct platform_directory_entry snapshot =
            directory_entry_snapshot(&st);
        if (!append_entry(out, entry->d_name, &snapshot)) {
            ok = false;
            break;
        }
    }
    if (closedir(dir) != 0) ok = false;
    if (!ok) { platform_directory_list_free(out); return false; }
    sort_entries(out);
    return true;
}

static DIR *directory_open_nofollow(const char *path)
{
    char component[4096];
    int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(path[0] == '/' ? "/" : ".", flags);
    if (fd < 0) return NULL;
    for (const char *part = path; *part;) {
        size_t length = strcspn(part, "/");
        if (!length) { part++; continue; }
        if (length >= sizeof(component)) {
            close(fd);
            errno = ENAMETOOLONG;
            return NULL;
        }
        memcpy(component, part, length);
        component[length] = '\0';
        int next = openat(fd, component, flags);
        close(fd);
        if (next < 0) return NULL;
        fd = next;
        part += length;
    }
    DIR *dir = fdopendir(fd);
    if (!dir) close(fd);
    return dir;
}

static bool directory_list_handle(
    DIR *dir, struct platform_directory_list *directories,
    struct platform_directory_list *files)
{
    if (directories) *directories = (struct platform_directory_list){0};
    *files = (struct platform_directory_list){0};
    if (!dir) return false;
    bool ok = true;
    int fd = dirfd(dir);
    struct dirent *entry;
    while (ok && (entry = directory_read_next(dir, &ok)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        struct stat st;
        if (directory_stat_at(fd, entry->d_name, &st) != 0) {
            ok = false;
            break;
        }
        if (S_ISLNK(st.st_mode)) continue;
        if (directories && S_ISDIR(st.st_mode)) {
            ok = append_entry(directories, entry->d_name, NULL);
        } else if (S_ISREG(st.st_mode)) {
            struct platform_directory_entry snapshot =
                directory_entry_snapshot(&st);
            ok = append_entry(files, entry->d_name, &snapshot);
        }
    }
    if (!ok) {
        platform_directory_list_free(directories);
        platform_directory_list_free(files);
        return false;
    }
    if (directories) sort_entries(directories);
    sort_entries(files);
    return true;
}

static bool platform_directory_list_children_sorted_impl(
    const char *path, struct platform_directory_list *directories,
    struct platform_directory_list *files)
{
    DIR *dir = directory_open_real(path);
    bool ok = directory_list_handle(dir, directories, files);
    if (dir && closedir(dir) != 0) {
        platform_directory_list_free(directories);
        platform_directory_list_free(files);
        return false;
    }
    return ok;
}

static bool directory_inventory_child(DIR *root,
    struct platform_directory_child_files *child)
{
    int fd = openat(dirfd(root), child->name,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    DIR *dir = fdopendir(fd);
    if (!dir) { close(fd); return false; }
    bool ok = directory_list_handle(dir, NULL, &child->files);
    return closedir(dir) == 0 && ok;
}

static bool directory_inventory_impl(const char *path,
    struct platform_directory_list *dirs, struct platform_directory_list *files,
    struct platform_directory_child_files *children, size_t count)
{
    DIR *dir = directory_open_nofollow(path);
    if (!dir) return false;
    bool ok = directory_list_handle(dir, dirs, files);
    for (size_t i = 0; ok && i < count; i++) {
        if (directory_list_has(dirs, children[i].name))
            ok = directory_inventory_child(dir, &children[i]);
    }
    return closedir(dir) == 0 && ok;
}
#endif

bool platform_directory_list_real_bounded(const char *path, size_t limit,
                                          struct platform_directory_list *out, bool *overflow)
{
    return directory_list_real_bounded(path, limit, out, overflow);
}

bool platform_directory_list_children_sorted(
    const char *path, struct platform_directory_list *directories,
    struct platform_directory_list *files)
{
    if (directories) *directories = (struct platform_directory_list){0};
    if (files) *files = (struct platform_directory_list){0};
    if (!directory_arguments_valid(path, directories, 1)) return false;
    if (!directory_arguments_valid(path, files, 1)) return false;
    return platform_directory_list_children_sorted_impl(path, directories, files);
}

static bool inventory_child_name_valid(const char *name)
{
    return name && *name && !strpbrk(name, "/\\:") &&
           strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

bool platform_directory_inventory(
    const char *path, struct platform_directory_list *files,
    struct platform_directory_child_files *children, size_t count)
{
    if (files) *files = (struct platform_directory_list){0};
    if (count && !children) return false;
    for (size_t i = 0; i < count; i++)
        children[i].files = (struct platform_directory_list){0};
    if (!directory_arguments_valid(path, files, 1)) return false;
    for (size_t i = 0; i < count; i++)
        if (!inventory_child_name_valid(children[i].name)) return false;
    struct platform_directory_list dirs = {0};
    bool ok = directory_inventory_impl(path, &dirs, files, children, count);
    platform_directory_list_free(&dirs);
    if (!ok) {
        platform_directory_list_free(files);
        for (size_t i = 0; i < count; i++)
            platform_directory_list_free(&children[i].files);
    }
    return ok;
}
