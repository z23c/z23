/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: POSIX (pread/openat) and Win32 (overlapped ReadFile/NtCreateFile)
 * implementation of platform/positioned_file.h — offset reads, the
 * symlink/reparse-point-safe open_beneath, and the is_executable/is_private
 * identity checks. */
#include "platform/positioned_file.h"
#include "windows_path_internal.h"

#include "base/safe_alloc.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool positioned_scan_valid(const char *root, const char *const *parts,
                                  const struct platform_positioned_scan *scan)
{
    if (!root || !*root || !parts || !scan || !scan->select_name || !scan->visit)
        return false;
    for (; *parts; parts++)
        if (!**parts || strpbrk(*parts, "/\\:") ||
            !strcmp(*parts, ".") || !strcmp(*parts, ".."))
            return false;
    return true;
}

/* Arm-independent: the snapshot struct's layout (and therefore its padding
 * hazard) is identical on every platform, so the equality predicate has one
 * definition ahead of the per-arm implementations below. */
bool platform_positioned_file_snapshot_equal(
    const struct platform_positioned_file_snapshot *a,
    const struct platform_positioned_file_snapshot *b)
{
    return a && b && a->size == b->size &&
           a->modified_seconds == b->modified_seconds &&
           a->modified_nanoseconds == b->modified_nanoseconds &&
           a->changed_seconds == b->changed_seconds &&
           a->changed_nanoseconds == b->changed_nanoseconds &&
           a->volume == b->volume && a->file_low == b->file_low &&
           a->file_high == b->file_high;
}

static bool positioned_batch_valid(
    const struct platform_positioned_file *file,
    struct platform_positioned_read_request *reqs, size_t count)
{
    if (!reqs && count) return false;
    bool valid = platform_positioned_file_native_fd(file) != -1;
    for (size_t i = 0; i < count; ++i) {
        struct platform_positioned_read_request *req = &reqs[i];
        req->bytes_read = 0;
        req->ok = false;
        if ((!req->buf && req->len) || req->offset > INT64_MAX ||
            req->len > (uint64_t)INT64_MAX - req->offset)
            valid = false;
    }
    return valid;
}

#ifdef ZCL_TESTING
static thread_local size_t positioned_batch_chunk_cap;

void platform_positioned_file_set_batch_chunk_cap_for_testing(size_t bytes)
{
    positioned_batch_chunk_cap = bytes;
}
#endif

static size_t positioned_read_chunk(
    const struct platform_positioned_read_request *req)
{
    size_t remaining = req->len - req->bytes_read;
    size_t limit = INT32_MAX;
#ifdef ZCL_TESTING
    if (positioned_batch_chunk_cap && positioned_batch_chunk_cap < limit)
        limit = positioned_batch_chunk_cap;
#endif
    return remaining < limit ? remaining : limit;
}

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h>
#include <winternl.h>
#include <wchar.h>

static HANDLE positioned_handle(const struct platform_positioned_file *file)
{
    return file ? (HANDLE)file->native : INVALID_HANDLE_VALUE;
}

void platform_positioned_file_init(struct platform_positioned_file *file)
{
    if (file) file->native = (uintptr_t)INVALID_HANDLE_VALUE;
}

/* follow=false opens the link itself and then refuses it, which is the
 * content-path contract; follow=true opens what it points at, which is the
 * trusted-tool contract. See positioned_file.h for which callers may ask
 * for which. */
static bool positioned_open_path(struct platform_positioned_file *file,
                                 const char *path, bool follow, DWORD hint)
{
    wchar_t wide[32768];
    if (!file || !platform_windows_wide_path(path, wide)) return false;
    platform_positioned_file_close(file);
    HANDLE handle = CreateFileW(
        wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED | hint |
            (follow ? 0u : (DWORD)FILE_FLAG_OPEN_REPARSE_POINT),
        NULL);
    if (handle == INVALID_HANDLE_VALUE) return false;
    /* When we followed the reparse point the handle names the TARGET, so
     * only a directory is disqualifying; the target of a followed link is
     * legitimately not itself a reparse point. */
    DWORD refuse = FILE_ATTRIBUTE_DIRECTORY |
                   (follow ? 0u : (DWORD)FILE_ATTRIBUTE_REPARSE_POINT);
    BY_HANDLE_FILE_INFORMATION info = {0};
    if (!GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes & refuse) != 0) {
        CloseHandle(handle);
        return false;
    }
    file->native = (uintptr_t)handle;
    return true;
}

bool platform_positioned_file_open(struct platform_positioned_file *file,
                                   const char *path)
{
    return positioned_open_path(file, path, false, 0);
}

static bool pf_open_readonly_async_arm(
    struct platform_positioned_file *file, const char *path)
{
    return positioned_open_path(file, path, false, FILE_FLAG_SEQUENTIAL_SCAN);
}

bool platform_positioned_file_open_resolved(
    struct platform_positioned_file *file, const char *path)
{
    return positioned_open_path(file, path, true, 0);
}

typedef NTSTATUS (NTAPI *nt_create_file_fn)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

static bool positioned_component_invalid(const wchar_t *part, size_t length)
{
    return !length || length > UINT16_MAX / sizeof(*part) ||
            (length == 1 && part[0] == L'.') ||
            (length == 2 && part[0] == L'.' && part[1] == L'.');
}

static bool positioned_open_component(
    nt_create_file_fn create_file, HANDLE current, wchar_t *part,
    size_t length, bool leaf, DWORD extra_access, HANDLE *handle, NTSTATUS *result)
{
        UNICODE_STRING name = {.Length = (USHORT)(length * sizeof(*part)),
            .MaximumLength = (USHORT)(length * sizeof(*part)), .Buffer = part};
        OBJECT_ATTRIBUTES attributes;
        InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE,
                                   current, NULL);
        IO_STATUS_BLOCK status = {0};
        *result = create_file(handle,
            FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE |
                (leaf ? FILE_READ_DATA : FILE_TRAVERSE) | extra_access,
            &attributes, &status, NULL, FILE_ATTRIBUTE_NORMAL,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
            FILE_OPEN_REPARSE_POINT |
                (leaf ? FILE_NON_DIRECTORY_FILE : FILE_DIRECTORY_FILE),
            NULL, 0);
        if (*result < 0) return false;
        BY_HANDLE_FILE_INFORMATION component = {0};
        bool valid = GetFileInformationByHandle(*handle, &component) &&
            !(component.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
            (leaf ? !(component.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                  : (component.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY));
        if (!valid) { CloseHandle(*handle); *handle = INVALID_HANDLE_VALUE; return false; }
    return true;
}

static nt_create_file_fn positioned_resolve_nt_create_file(void)
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    FARPROC symbol = ntdll ? GetProcAddress(ntdll, "NtCreateFile") : NULL;
    nt_create_file_fn create_file = NULL;
    static_assert(sizeof(create_file) == sizeof(symbol),
                  "Windows function pointer representations must match");
    memcpy(&create_file, &symbol, sizeof(create_file));
    return create_file;
}

static bool positioned_visit_windows(HANDLE dir, nt_create_file_fn create,
    FILE_ID_BOTH_DIR_INFO *entry, const struct platform_positioned_scan *scan)
{
    char name[1024];
    int length = (int)(entry->FileNameLength / sizeof(wchar_t));
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, entry->FileName,
                               length, name, sizeof(name) - 1, NULL, NULL);
    if (n <= 0) return false;
    name[n] = 0;
    if (!strcmp(name, ".") || !strcmp(name, "..") || !scan->select_name(name))
        return true;
    HANDLE file = INVALID_HANDLE_VALUE;
    NTSTATUS result;
    if (!positioned_open_component(create, dir, entry->FileName, (size_t)length,
                                   true, 0, &file, &result))
        return false;
    struct platform_positioned_file borrowed = {.native = (uintptr_t)file};
    bool ok = GetFileType(file) == FILE_TYPE_DISK && scan->visit(&borrowed, scan->context);
    return CloseHandle(file) && ok;
}

static bool positioned_list_windows(HANDLE dir, nt_create_file_fn create,
                                    const struct platform_positioned_scan *scan)
{
    alignas(FILE_ID_BOTH_DIR_INFO) BYTE buffer[16384];
    FILE_INFO_BY_HANDLE_CLASS mode = FileIdBothDirectoryRestartInfo;
    while (GetFileInformationByHandleEx(dir, mode, buffer, sizeof(buffer))) {
        mode = FileIdBothDirectoryInfo;
        FILE_ID_BOTH_DIR_INFO *entry = (FILE_ID_BOTH_DIR_INFO *)buffer;
        for (;;) {
            if (!positioned_visit_windows(dir, create, entry, scan)) return false;
            if (!entry->NextEntryOffset) break;
            entry = (FILE_ID_BOTH_DIR_INFO *)((BYTE *)entry + entry->NextEntryOffset);
        }
    }
    return GetLastError() == ERROR_NO_MORE_FILES;
}

static bool pf_scan_arm(const char *root, const char *const *parts,
                        const struct platform_positioned_scan *scan)
{
    wchar_t wide[32768];
    nt_create_file_fn create = positioned_resolve_nt_create_file();
    if (!create || !platform_windows_wide_path(root, wide))
        return false;
    HANDLE dir = CreateFileW(wide, FILE_READ_ATTRIBUTES | FILE_TRAVERSE | FILE_LIST_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (dir == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = GetFileInformationByHandle(dir, &info) &&
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
            == FILE_ATTRIBUTE_DIRECTORY;
    for (; ok && *parts; parts++) {
        int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, *parts, -1, wide, 32768);
        HANDLE child = INVALID_HANDLE_VALUE;
        NTSTATUS result = (NTSTATUS)-1;
        if (!n || !positioned_open_component(create, dir, wide, (size_t)(n - 1),
                                              false, FILE_LIST_DIRECTORY, &child, &result)) {
            CloseHandle(dir);
            return result == (NTSTATUS)0xC0000034L; /* STATUS_OBJECT_NAME_NOT_FOUND */
        }
        CloseHandle(dir);
        dir = child;
    }
    ok = ok && positioned_list_windows(dir, create, scan);
    return CloseHandle(dir) && ok;
}

static bool positioned_walk_windows_beneath(
    struct platform_positioned_file *file, HANDLE directory, wchar_t *relative_wide)
{
    nt_create_file_fn create_file = positioned_resolve_nt_create_file();
    HANDLE handle = INVALID_HANDLE_VALUE;
    HANDLE current = directory;
    wchar_t *part = relative_wide;
    NTSTATUS result = (NTSTATUS)-1;
    while (create_file) {
        wchar_t *slash = wcschr(part, L'/');
        size_t length = slash ? (size_t)(slash - part) : wcslen(part);
        if (positioned_component_invalid(part, length))
            break;
        bool leaf = slash == NULL;
        if (!positioned_open_component(create_file, current, part, length,
                                       leaf, 0, &handle, &result)) break;
        if (current != directory) CloseHandle(current);
        current = handle;
        if (leaf) break;
        handle = INVALID_HANDLE_VALUE;
        part = slash + 1;
    }
    if (current != directory && current != handle) CloseHandle(current);
    CloseHandle(directory);
    BY_HANDLE_FILE_INFORMATION info = {0};
    if (result < 0 || handle == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(handle, &info) ||
        (info.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
        return false;
    }
    platform_positioned_file_close(file);
    file->native = (uintptr_t)handle;
    return true;
}

bool platform_positioned_file_open_beneath(
    struct platform_positioned_file *file, const char *root,
    const char *relative)
{
    if (!file || !root || !relative || !relative[0] || relative[0] == '/' ||
        strchr(relative, '\\'))
        return false;
    wchar_t root_wide[32768], relative_wide[32768];
    if (!platform_windows_wide_path(root, root_wide) ||
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, relative, -1,
                            relative_wide, 32768) <= 0)
        return false;
    HANDLE directory = CreateFileW(
        root_wide, FILE_READ_ATTRIBUTES | FILE_TRAVERSE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL);
    BY_HANDLE_FILE_INFORMATION directory_info = {0};
    if (directory == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(directory, &directory_info) ||
        !(directory_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        (directory_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
        return false;
    }
    return positioned_walk_windows_beneath(file, directory, relative_wide);
}

void platform_positioned_file_close(struct platform_positioned_file *file)
{
    if (!file) return;
    HANDLE handle = positioned_handle(file);
    if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    platform_positioned_file_init(file);
}

bool platform_positioned_file_size(const struct platform_positioned_file *file,
                                   uint64_t *size)
{
    LARGE_INTEGER value;
    HANDLE handle = positioned_handle(file);
    if (!size || handle == INVALID_HANDLE_VALUE ||
        !GetFileSizeEx(handle, &value) || value.QuadPart < 0)
        return false;
    *size = (uint64_t)value.QuadPart;
    return true;
}

bool platform_positioned_file_snapshot(
    const struct platform_positioned_file *file,
    struct platform_positioned_file_snapshot *snapshot)
{
    HANDLE handle = positioned_handle(file);
    BY_HANDLE_FILE_INFORMATION info = {0};
    FILE_BASIC_INFO basic = {0};
    if (!snapshot || handle == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(handle, &info) ||
        !GetFileInformationByHandleEx(handle, FileBasicInfo, &basic,
                                      sizeof(basic)) ||
        (info.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0)
        return false;
    ULARGE_INTEGER size = {
        .LowPart = info.nFileSizeLow,
        .HighPart = info.nFileSizeHigh,
    };
    ULARGE_INTEGER modified = {
        .LowPart = info.ftLastWriteTime.dwLowDateTime,
        .HighPart = info.ftLastWriteTime.dwHighDateTime,
    };
    const uint64_t windows_to_unix_100ns = UINT64_C(116444736000000000);
    int64_t modified_seconds = modified.QuadPart >= windows_to_unix_100ns
        ? (int64_t)((modified.QuadPart - windows_to_unix_100ns) /
                    UINT64_C(10000000))
        : -(int64_t)((windows_to_unix_100ns - modified.QuadPart) /
                     UINT64_C(10000000));
    uint64_t changed_ticks = (uint64_t)basic.ChangeTime.QuadPart;
    int64_t changed_seconds = changed_ticks >= windows_to_unix_100ns
        ? (int64_t)((changed_ticks - windows_to_unix_100ns) /
                    UINT64_C(10000000))
        : -(int64_t)((windows_to_unix_100ns - changed_ticks) /
                     UINT64_C(10000000));
    *snapshot = (struct platform_positioned_file_snapshot){
        .size = size.QuadPart,
        .modified_seconds = modified_seconds,
        .modified_nanoseconds =
            (uint32_t)(modified.QuadPart % UINT64_C(10000000)) * 100u,
        .changed_seconds = changed_seconds,
        .changed_nanoseconds =
            (uint32_t)(changed_ticks % UINT64_C(10000000)) * 100u,
        .volume = info.dwVolumeSerialNumber,
        .file_low = ((uint64_t)info.nFileIndexHigh << 32) |
                    info.nFileIndexLow,
        .file_high = 0,
    };
    return true;
}

bool platform_positioned_file_path(
    const struct platform_positioned_file *file, char *path, size_t path_size)
{
    HANDLE handle = positioned_handle(file);
    if (!path || path_size == 0 || path_size > INT_MAX ||
        handle == INVALID_HANDLE_VALUE)
        return false;
    wchar_t wide[32768];
    DWORD n = GetFinalPathNameByHandleW(handle, wide, 32768,
                                        FILE_NAME_NORMALIZED |
                                            VOLUME_NAME_DOS);
    if (!n || n >= 32768) return false;
    const wchar_t *plain = wide;
    wchar_t unc[32768];
    if (wcsncmp(wide, L"\\\\?\\UNC\\", 8) == 0) {
        size_t length = wcslen(wide + 8);
        if (length + 3 >= 32768) return false;
        unc[0] = L'\\';
        unc[1] = L'\\';
        wmemcpy(unc + 2, wide + 8, length + 1);
        plain = unc;
    } else if (wcsncmp(wide, L"\\\\?\\", 4) == 0) {
        plain = wide + 4;
    }
    return WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, plain, -1,
                               path, (int)path_size, NULL, NULL) > 0;
}

bool platform_positioned_file_is_executable(
    const struct platform_positioned_file *file)
{
    HANDLE handle = positioned_handle(file);
    IMAGE_DOS_HEADER header;
    int64_t read = platform_positioned_file_read(file, &header,
                                                 sizeof(header), 0);
    DWORD signature = 0;
    uint64_t size = 0;
    return handle != INVALID_HANDLE_VALUE && read == (int64_t)sizeof(header) &&
           header.e_magic == IMAGE_DOS_SIGNATURE && header.e_lfanew > 0 &&
           platform_positioned_file_size(file, &size) &&
           (uint64_t)header.e_lfanew <= size &&
           size - (uint64_t)header.e_lfanew >= sizeof(signature) &&
           platform_positioned_file_read(file, &signature, sizeof(signature),
                                         (uint64_t)header.e_lfanew) ==
               (int64_t)sizeof(signature) &&
           signature == IMAGE_NT_SIGNATURE;
}

static bool positioned_private_acl(
    PACL dacl, TOKEN_USER *user, BYTE *system_buffer, PSID owner_rights, bool ok)
{
    bool user_allowed = false;
    ACL_SIZE_INFORMATION info = {0};
    ok = ok && GetAclInformation(dacl, &info, sizeof(info),
                                 AclSizeInformation);
    for (DWORD i = 0; ok && i < info.AceCount; i++) {
        void *raw = NULL;
        if (!GetAce(dacl, i, &raw)) { ok = false; break; }
        ACE_HEADER *header = raw;
        PSID sid = NULL;
        if (header->AceType == ACCESS_ALLOWED_ACE_TYPE)
            sid = &((ACCESS_ALLOWED_ACE *)raw)->SidStart;
        else if (header->AceType == ACCESS_DENIED_ACE_TYPE)
            sid = &((ACCESS_DENIED_ACE *)raw)->SidStart;
        else { ok = false; break; }
        bool is_user = EqualSid(sid, user->User.Sid) != 0;
        bool is_system = EqualSid(sid, system_buffer) != 0;
        bool is_owner_rights = EqualSid(sid, owner_rights) != 0;
        if (!is_user && !is_system && !is_owner_rights) ok = false;
        if ((is_user || is_owner_rights) &&
            header->AceType == ACCESS_ALLOWED_ACE_TYPE)
            user_allowed = true;
    }
    ok = ok && user_allowed;
    return ok;
}

bool platform_positioned_file_is_private(
    const struct platform_positioned_file *file)
{
    HANDLE handle = positioned_handle(file);
    PACL dacl = NULL;
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    HANDLE token = NULL;
    DWORD bytes = 0;
    BYTE system_buffer[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system_buffer);
    SID_IDENTIFIER_AUTHORITY creator_authority = SECURITY_CREATOR_SID_AUTHORITY;
    PSID owner_rights = NULL;
    bool ok = handle != INVALID_HANDLE_VALUE &&
        GetSecurityInfo(handle, SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, NULL, &dacl, NULL, &descriptor) == ERROR_SUCCESS &&
        dacl && OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
        !GetTokenInformation(token, TokenUser, NULL, 0, &bytes) &&
        GetLastError() == ERROR_INSUFFICIENT_BUFFER;
    TOKEN_USER *user = ok ? zcl_malloc(bytes, "positioned_file_token_user") : NULL;
    ok = user && GetTokenInformation(token, TokenUser, user, bytes, &bytes) &&
         CreateWellKnownSid(WinLocalSystemSid, NULL, system_buffer,
                            &system_size) &&
         EqualSid(owner, user->User.Sid) &&
         AllocateAndInitializeSid(&creator_authority, 1,
                                  SECURITY_CREATOR_OWNER_RIGHTS_RID,
                                  0, 0, 0, 0, 0, 0, 0, &owner_rights);
    ok = positioned_private_acl(dacl, user, system_buffer, owner_rights, ok);
    free(user);
    if (owner_rights) FreeSid(owner_rights);
    if (token) CloseHandle(token);
    if (descriptor) LocalFree(descriptor);
    return ok;
}

bool platform_positioned_file_is_current_user_only(
    const struct platform_positioned_file *file)
{
    return platform_positioned_file_is_private(file);
}

int64_t platform_positioned_file_read(
    const struct platform_positioned_file *file, void *data, size_t size,
    uint64_t offset)
{
    HANDLE handle = positioned_handle(file);
    if (handle == INVALID_HANDLE_VALUE || (!data && size) ||
        size > UINT32_MAX || offset > INT64_MAX)
        return -1;
    if (!size) return 0;
    OVERLAPPED operation = {0};
    operation.Offset = (DWORD)offset;
    operation.OffsetHigh = (DWORD)(offset >> 32);
    operation.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!operation.hEvent) return -1;
    DWORD read = 0;
    BOOL ok = ReadFile(handle, data, (DWORD)size, &read, &operation);
    if (!ok && GetLastError() == ERROR_IO_PENDING)
        ok = GetOverlappedResult(handle, &operation, &read, TRUE);
    if (!ok && GetLastError() == ERROR_HANDLE_EOF) {
        read = 0;
        ok = TRUE;
    }
    CloseHandle(operation.hEvent);
    return ok ? (int64_t)read : -1;
}

enum { POSITIONED_BATCH_SLOTS = 16 };
static_assert(POSITIONED_BATCH_SLOTS <= MAXIMUM_WAIT_OBJECTS);

struct positioned_read_slot {
    OVERLAPPED operation;
    struct platform_positioned_read_request *pending;
};

static bool positioned_collect_read(struct platform_positioned_read_request *req,
                                    DWORD error, DWORD read)
{
    if (error == ERROR_HANDLE_EOF) read = 0;
    else if (error != ERROR_SUCCESS) return false;
    req->bytes_read += read;
    req->ok = read == 0 || req->bytes_read == req->len;
    return true;
}

static bool positioned_complete_read(HANDLE handle, OVERLAPPED *operation,
                                     struct platform_positioned_read_request *req)
{
    DWORD read = 0;
    BOOL ok = GetOverlappedResult(handle, operation, &read, FALSE);
    return positioned_collect_read(req, ok ? ERROR_SUCCESS : GetLastError(), read);
}

static bool positioned_submit_read(HANDLE handle,
                                   struct positioned_read_slot *slot,
                                   struct platform_positioned_read_request *req)
{
    HANDLE event = slot->operation.hEvent;
    if (event) {
        if (!ResetEvent(event)) return false;
    } else {
        event = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!event) return false;
    }
    uint64_t offset = req->offset + req->bytes_read;
    slot->operation = (OVERLAPPED){
        .Offset = (DWORD)offset,
        .OffsetHigh = (DWORD)(offset >> 32),
        .hEvent = event,
    };
    if (ReadFile(handle, (uint8_t *)req->buf + req->bytes_read,
                 (DWORD)positioned_read_chunk(req), NULL, &slot->operation))
        return positioned_complete_read(handle, &slot->operation, req);
    DWORD error = GetLastError();
    if (error != ERROR_IO_PENDING)
        return positioned_collect_read(req, error, 0);
    slot->pending = req;
    return true;
}

static bool positioned_dispatch_read(HANDLE handle,
                                     struct positioned_read_slot *slot,
                                     struct platform_positioned_read_request *req)
{
    if (req->len == 0) req->ok = true;
    while (!req->ok) {
        if (!positioned_submit_read(handle, slot, req)) return false;
        if (slot->pending) break;
    }
    return true;
}

static bool positioned_run_batch(HANDLE handle,
                                 struct positioned_read_slot *slots,
                                 size_t depth,
                                 struct platform_positioned_read_request *reqs,
                                 size_t count)
{
    size_t next = 0;
    for (;;) {
        HANDLE events[POSITIONED_BATCH_SLOTS];
        struct positioned_read_slot *waiting[POSITIONED_BATCH_SLOTS];
        DWORD active = 0;
        for (size_t i = 0; i < depth; ++i) {
            struct positioned_read_slot *slot = &slots[i];
            while (!slot->pending && next < count) {
                if (!positioned_dispatch_read(handle, slot, &reqs[next++]))
                    return false;
            }
            if (!slot->pending) continue;
            events[active] = slot->operation.hEvent;
            waiting[active++] = slot;
        }
        if (!active) return true;
        DWORD selected = WaitForMultipleObjects(active, events, FALSE, INFINITE);
        if (selected >= WAIT_OBJECT_0 + active) return false;
        struct positioned_read_slot *slot = waiting[selected - WAIT_OBJECT_0];
        struct platform_positioned_read_request *req = slot->pending;
        if (!positioned_complete_read(handle, &slot->operation, req))
            return false;
        slot->pending = NULL;
        if (!positioned_dispatch_read(handle, slot, req)) return false;
    }
}

static bool pf_read_batch_arm(
    const struct platform_positioned_file *file,
    struct platform_positioned_read_request *reqs,
    size_t count, size_t max_inflight)
{
    if (!positioned_batch_valid(file, reqs, count)) return false;
    HANDLE handle = positioned_handle(file);
    if (!handle) return false;
    size_t depth = max_inflight ? max_inflight : 1;
    if (depth > POSITIONED_BATCH_SLOTS) depth = POSITIONED_BATCH_SLOTS;
    struct positioned_read_slot slots[POSITIONED_BATCH_SLOTS] = {0};
    bool ok = positioned_run_batch(handle, slots, depth, reqs, count);
    /* Cancellation only requests completion. Every pending operation owns
     * its slot and the caller's buffer until the blocking result returns. */
    if (!ok) {
        (void)CancelIoEx(handle, NULL);
        for (size_t i = 0; i < depth; ++i) {
            if (!slots[i].pending) continue;
            DWORD ignored;
            (void)GetOverlappedResult(handle, &slots[i].operation, &ignored, TRUE);
        }
    }
    for (size_t i = 0; i < depth; ++i) {
        if (slots[i].operation.hEvent) CloseHandle(slots[i].operation.hEvent);
    }
    return ok;
}

#else

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

void platform_positioned_file_init(struct platform_positioned_file *file)
{
    if (file) file->native = (uintptr_t)-1;
}

/* follow=false keeps O_NOFOLLOW, which is the content-path contract;
 * follow=true drops it, which is the trusted-tool contract. See
 * positioned_file.h for which callers may ask for which. The S_ISREG
 * refusal below is unconditional either way. */
static bool positioned_open_path(struct platform_positioned_file *file,
                                 const char *path, bool follow)
{
    if (!file || !path || !path[0]) return false;
    platform_positioned_file_close(file);
    /* O_NONBLOCK so a FIFO (or any other blocking-open node) cannot park
     * this thread FOREVER before the S_ISREG check below gets to refuse
     * it. The refusal was always correct; it just arrived after the open
     * had already hung. O_NONBLOCK has no effect on a regular file, so
     * the success path is unchanged. os_binary_slots.c opens with it at
     * all three of its sites for exactly this reason. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK |
                            (follow ? 0 : O_NOFOLLOW));
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    file->native = (uintptr_t)fd;
    return true;
}

bool platform_positioned_file_open(struct platform_positioned_file *file,
                                   const char *path)
{
    return positioned_open_path(file, path, false);
}

static bool pf_open_readonly_async_arm(
    struct platform_positioned_file *file, const char *path)
{
    return platform_positioned_file_open(file, path);
}

bool platform_positioned_file_open_resolved(
    struct platform_positioned_file *file, const char *path)
{
    return positioned_open_path(file, path, true);
}

static bool positioned_list_posix(DIR *dir, const struct platform_positioned_scan *scan)
{
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) return errno == 0;
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..") || !scan->select_name(name))
            continue;
        int fd = openat(dirfd(dir), name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0) return false;
        struct stat st;
        struct platform_positioned_file borrowed = {.native = (uintptr_t)fd};
        bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
                  scan->visit(&borrowed, scan->context);
        if (close(fd) || !ok) return false;
    }
}

static bool pf_scan_arm(const char *root, const char *const *parts,
                        const struct platform_positioned_scan *scan)
{
    const int flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
    int fd = open(root, flags);
    if (fd < 0) return errno == ENOENT;
    for (; *parts; parts++) {
        int child = openat(fd, *parts, flags);
        int error = errno;
        close(fd);
        if (child < 0) return error == ENOENT;
        fd = child;
    }
    DIR *dir = fdopendir(fd);
    if (!dir) {
        close(fd);
        return false;
    }
    bool ok = positioned_list_posix(dir, scan);
    return closedir(dir) == 0 && ok;
}

static int positioned_walk_posix_beneath(int fd, const char *relative)
{
    char path[4096];
    size_t length = strlen(relative);
    if (length >= sizeof(path)) { close(fd); return -1; }
    memcpy(path, relative, length + 1);
    char *part = path;
    for (;;) {
        char *slash = strchr(part, '/');
        if (slash) *slash = '\0';
        if (!part[0] || strcmp(part, ".") == 0 || strcmp(part, "..") == 0) {
            close(fd); return -1;
        }
        /* O_NONBLOCK for the same reason as platform_positioned_file_open
         * above: the S_ISREG refusal below the loop cannot run until the
         * open returns, so a FIFO leaf would park this thread forever.
         * This is the market SERVING path, so a private file that is
         * regular at registration and replaced by a FIFO before serving
         * would wedge a serving thread. No-op on regular files and on
         * the O_DIRECTORY components, so it is unconditional. */
        int next = openat(fd, part, O_RDONLY | O_CLOEXEC | O_NOFOLLOW |
                          O_NONBLOCK | (slash ? O_DIRECTORY : 0));
        close(fd);
        if (next < 0) return -1;
        fd = next;
        if (!slash) break;
        part = slash + 1;
    }
    return fd;
}

bool platform_positioned_file_open_beneath(
    struct platform_positioned_file *file, const char *root,
    const char *relative)
{
    if (!file || !root || !relative || !relative[0] || relative[0] == '/' ||
        strchr(relative, '\\'))
        return false;
    int fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    fd = positioned_walk_posix_beneath(fd, relative);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return false;
    }
    platform_positioned_file_close(file);
    file->native = (uintptr_t)fd;
    return true;
}

void platform_positioned_file_close(struct platform_positioned_file *file)
{
    if (!file) return;
    int fd = (int)file->native;
    if (fd >= 0) close(fd);
    platform_positioned_file_init(file);
}

bool platform_positioned_file_size(const struct platform_positioned_file *file,
                                   uint64_t *size)
{
    struct stat st;
    int fd = file ? (int)file->native : -1;
    if (!size || fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0)
        return false;
    *size = (uint64_t)st.st_size;
    return true;
}

bool platform_positioned_file_snapshot(
    const struct platform_positioned_file *file,
    struct platform_positioned_file_snapshot *snapshot)
{
    struct stat st;
    int fd = file ? (int)file->native : -1;
    if (!snapshot || fd < 0 || fstat(fd, &st) != 0 ||
        !S_ISREG(st.st_mode) || st.st_size < 0)
        return false;
    *snapshot = (struct platform_positioned_file_snapshot){
        .size = (uint64_t)st.st_size,
        .modified_seconds = (int64_t)st.st_mtime,
#if defined(__APPLE__)
        .modified_nanoseconds = (uint32_t)st.st_mtimespec.tv_nsec,
        .changed_seconds = (int64_t)st.st_ctime,
        .changed_nanoseconds = (uint32_t)st.st_ctimespec.tv_nsec,
#else
        .modified_nanoseconds = (uint32_t)st.st_mtim.tv_nsec,
        .changed_seconds = (int64_t)st.st_ctime,
        .changed_nanoseconds = (uint32_t)st.st_ctim.tv_nsec,
#endif
        .volume = (uint64_t)st.st_dev,
        .file_low = (uint64_t)st.st_ino,
        .file_high = 0,
    };
    return true;
}

#if defined(__APPLE__)
static bool positioned_path_darwin(int fd, char *path, size_t path_size)
{
    /* F_GETPATH always expects MAXPATHLEN bytes, regardless of the caller's
     * capacity. Query into owned storage before publishing the whole path. */
    char resolved[PATH_MAX];
    int result;
    do {
        result = fcntl(fd, F_GETPATH, resolved);
    } while (result < 0 && errno == EINTR);
    if (result < 0) return false;
    size_t length = strlen(resolved);
    if (length >= path_size) { errno = ENAMETOOLONG; return false; }
    memcpy(path, resolved, length + 1);
    return true;
}
#endif

bool platform_positioned_file_path(
    const struct platform_positioned_file *file, char *path, size_t path_size)
{
    int fd = file ? (int)file->native : -1;
    if (fd < 0 || !path || path_size == 0) return false;
#if defined(__APPLE__)
    return positioned_path_darwin(fd, path, path_size);
#else
    char proc[64];
    int n = snprintf(proc, sizeof(proc), "/proc/self/fd/%d", fd);
    if (n <= 0 || (size_t)n >= sizeof(proc)) return false;
    if (path_size < 2) return false;
    ssize_t got = readlink(proc, path, path_size - 1);
    if (got < 0 || (size_t)got >= path_size - 1) return false;
    path[got] = '\0';
    return true;
#endif
}

bool platform_positioned_file_is_executable(
    const struct platform_positioned_file *file)
{
    struct stat st;
    int fd = file ? (int)file->native : -1;
    return fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
           (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
}

bool platform_positioned_file_is_private(
    const struct platform_positioned_file *file)
{
    struct stat st;
    int fd = file ? (int)file->native : -1;
    return fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
           (st.st_mode & 0777) == 0600;
}

bool platform_positioned_file_is_current_user_only(
    const struct platform_positioned_file *file)
{
    struct stat st;
    int fd = file ? (int)file->native : -1;
    return fd >= 0 && fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
           st.st_uid == geteuid() && (st.st_mode & 077) == 0;
}

int64_t platform_positioned_file_read(
    const struct platform_positioned_file *file, void *data, size_t size,
    uint64_t offset)
{
    int fd = file ? (int)file->native : -1;
    if (fd < 0 || (!data && size) || offset > INT64_MAX || size > SSIZE_MAX)
        return -1;
    ssize_t result;
    do {
        result = pread(fd, data, size, (off_t)offset);
    } while (result < 0 && errno == EINTR);
    return (int64_t)result;
}

static bool pf_read_batch_arm(
    const struct platform_positioned_file *file,
    struct platform_positioned_read_request *reqs,
    size_t count, size_t max_inflight)
{
    (void)max_inflight;
    if (!positioned_batch_valid(file, reqs, count)) return false;
    for (size_t i = 0; i < count; ++i) {
        struct platform_positioned_read_request *req = &reqs[i];
        while (req->bytes_read < req->len) {
            int64_t read = platform_positioned_file_read(
                file, (uint8_t *)req->buf + req->bytes_read,
                positioned_read_chunk(req), req->offset + req->bytes_read);
            if (read < 0) return false;
            if (read == 0) break;
            req->bytes_read += (size_t)read;
        }
        req->ok = true;
    }
    return true;
}

#endif

bool platform_positioned_file_scan(const char *root, const char *const *parts,
                                   const struct platform_positioned_scan *scan)
{
    if (!positioned_scan_valid(root, parts, scan)) return false;
    /* A trailing slash can turn the root into an intermediate component,
     * defeating O_NOFOLLOW. Require a named directory as the anchor. */
    if (strchr("/\\", root[strlen(root) - 1])) return false;
    return pf_scan_arm(root, parts, scan);
}

bool platform_positioned_file_open_readonly_async(
    struct platform_positioned_file *file, const char *path)
{
    return pf_open_readonly_async_arm(file, path);
}

bool platform_positioned_file_read_batch(
    const struct platform_positioned_file *file,
    struct platform_positioned_read_request *reqs,
    size_t count, size_t max_inflight)
{
    return pf_read_batch_arm(file, reqs, count, max_inflight);
}

intptr_t platform_positioned_file_native_fd(
    const struct platform_positioned_file *file)
{
    /* A read-only VIEW of the pinned descriptor, so a caller can prove or
     * execute the exact inode this handle already identity-bound (fcntl
     * code-directory queries, fexecve). Ownership stays with the handle:
     * closing the returned descriptor double-closes once _close runs, so
     * callers must treat it as borrowed. -1 means "not open". */
    if (!file || file->native == (uintptr_t)-1 ||
        file->native == UINTPTR_MAX)
        return -1;
    return (intptr_t)file->native;
}
