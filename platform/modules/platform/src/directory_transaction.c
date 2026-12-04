/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: implementation of platform/directory_transaction.h. Windows route
 * opens/creates via NtCreateFile with FILE_OPEN_REPARSE_POINT so a reparse
 * point is detected rather than followed, and validates the private ACL
 * (private_acl_internal.h); POSIX route uses openat/renameat(2)/flock(2)/
 * fsync with O_NOFOLLOW. Both refuse a leaf name that could escape the
 * directory (path separators, `.`/`..`, reserved Windows device stems) and
 * fsync the parent directory after every create/replace/unlink. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "platform/directory_transaction.h"
#include "platform/private_directory.h"
#include "base/safe_alloc.h"
#if defined(_WIN32)
#include "private_acl_internal.h"
#endif

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
/* True for the reserved device stems CON, PRN, AUX, NUL, COM1-9 and LPT1-9,
 * matched case-insensitively before the first dot. */
static bool windows_reserved_stem(const char *leaf)
{
    char stem[16]; size_t stem_len = strcspn(leaf, ".");
    if (stem_len >= sizeof(stem)) stem_len = sizeof(stem) - 1;
    for (size_t i = 0; i < stem_len; ++i) {
        unsigned char c = (unsigned char)leaf[i];
        stem[i] = (char)(c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c);
    }
    stem[stem_len] = 0;
    return !strcmp(stem,"CON") || !strcmp(stem,"PRN") || !strcmp(stem,"AUX") ||
           !strcmp(stem,"NUL") ||
           (stem_len == 4 && (!memcmp(stem,"COM",3) || !memcmp(stem,"LPT",3)) &&
            stem[3] >= '1' && stem[3] <= '9');
}
#endif

/* Rejects names that are empty, too long, or could escape or alias the
 * directory on any platform (separators, colons, `.` and `..`). */
static bool leaf_name_escapes(const char *leaf)
{
    return !leaf || !leaf[0] ||
           strlen(leaf) > PLATFORM_DIRECTORY_CHILD_LEAF_MAX ||
           !strcmp(leaf, ".") || !strcmp(leaf, "..") || strchr(leaf, '/') ||
           strchr(leaf, '\\') || strchr(leaf, ':');
}

static bool valid_leaf(const char *leaf)
{
    if (leaf_name_escapes(leaf))
        return false;
    size_t n = strlen(leaf);
    if (leaf[n - 1] == '.' || leaf[n - 1] == ' ')
        return false;
#if defined(_WIN32)
    if (windows_reserved_stem(leaf))
        return false;
#endif
    return true;
}

static int name_compare(const void *a, const void *b)
{ return strcmp(*(char *const *)a, *(char *const *)b); }
static bool invalid_io_arguments(void) { errno = EINVAL;
#if defined(_WIN32)
    SetLastError(ERROR_INVALID_PARAMETER);
#endif
    return false; }

#ifdef ZCL_TESTING
static thread_local size_t directory_sort_calls;

size_t platform_directory_names_test_take_sort_calls(void)
{
    size_t calls = directory_sort_calls;
    directory_sort_calls = 0;
    return calls;
}
#endif

static void directory_names_sort(struct platform_directory_names *out)
{
#ifdef ZCL_TESTING
    directory_sort_calls++;
#endif
    qsort(out->items, out->count, sizeof(*out->items), name_compare);
}

/* Empty lists have a null base; singleton lists already have their order. */
#define DIRECTORY_NAMES_SORT(out) \
    ((out)->count > 1 ? directory_names_sort(out) : (void)0)

void platform_directory_transaction_init(struct platform_directory_transaction *d)
{ if (d) d->native = UINTPTR_MAX; }
void platform_directory_child_init(struct platform_directory_child *f)
{ if (f) { f->native = UINTPTR_MAX; f->leaf[0] = 0; } }
void platform_directory_lock_init(struct platform_directory_lock *lock)
{ if (lock) lock->native = UINTPTR_MAX; }

#ifdef ZCL_TESTING
static bool g_move_fail_durability_once;

void platform_directory_child_move_test_fail_durability_once(void)
{
    g_move_fail_durability_once = true;
}

static bool move_test_consume_durability_failure(void)
{
    bool fail = g_move_fail_durability_once;
    g_move_fail_durability_once = false;
    return fail;
}
#else
static bool move_test_consume_durability_failure(void) { return false; }
#endif

static bool child_identity_equal(
    const struct platform_directory_child_info *left,
    const struct platform_directory_child_info *right)
{
    return left && right && left->volume == right->volume &&
           left->file_low == right->file_low &&
           left->file_high == right->file_high;
}

static bool directory_volume(struct platform_directory_transaction *directory,
                             uint64_t *volume);

/* Refuses the move unless source and destination share one volume and the
 * source is a private, single-link file; fills *before with its identity. */
static enum platform_directory_result move_source_identity(
    struct platform_directory_transaction *source_dir,
    struct platform_directory_transaction *destination_dir,
    struct platform_directory_child *source,
    struct platform_directory_child_info *before)
{
    uint64_t source_volume = 0, destination_volume = 0;
    if (!directory_volume(source_dir, &source_volume) ||
        !directory_volume(destination_dir, &destination_volume) ||
        !platform_directory_child_info(source, before))
        return PLATFORM_DIRECTORY_REFUSED;
    if (source_volume != destination_volume ||
        before->volume != source_volume || before->link_count != 1 ||
        !before->current_user_only)
        return PLATFORM_DIRECTORY_REFUSED;
    return PLATFORM_DIRECTORY_OK;
}

/* Opens leaf under dir and, when that open succeeds, reads its identity into
 * *info; *info_ok reports whether the identity read succeeded. */
static enum platform_directory_result move_named_info(
    struct platform_directory_transaction *dir, const char *leaf,
    struct platform_directory_child_info *info, bool *info_ok)
{
    struct platform_directory_child named;
    platform_directory_child_init(&named);
    enum platform_directory_result opened =
        platform_directory_child_open_result(dir, leaf, false, false, &named,
                                             NULL);
    if (opened == PLATFORM_DIRECTORY_OK) {
        *info_ok = platform_directory_child_info(&named, info);
        platform_directory_child_close(&named);
    }
    return opened;
}

/* The source leaf must still name the identity captured before the move. */
static enum platform_directory_result move_source_bound(
    struct platform_directory_transaction *source_dir,
    struct platform_directory_child *source,
    const struct platform_directory_child_info *before)
{
    struct platform_directory_child_info named_before;
    bool named_ok = false;
    enum platform_directory_result opened =
        move_named_info(source_dir, source->leaf, &named_before, &named_ok);
    if (opened != PLATFORM_DIRECTORY_OK)
        return opened;
    if (!named_ok || !child_identity_equal(before, &named_before))
        return PLATFORM_DIRECTORY_REFUSED;
    return PLATFORM_DIRECTORY_OK;
}

/* After the rename, destination_leaf must name the same single-link file. */
static bool move_destination_bound(
    struct platform_directory_transaction *destination_dir,
    const char *destination_leaf,
    const struct platform_directory_child_info *before)
{
    struct platform_directory_child_info after;
    bool after_ok = false;
    enum platform_directory_result opened =
        move_named_info(destination_dir, destination_leaf, &after, &after_ok);
    return opened == PLATFORM_DIRECTORY_OK && after_ok &&
           child_identity_equal(before, &after) && after.link_count == 1 &&
           after.current_user_only;
}

/* Publication is durable only when the destination still names the moved
 * file and both parent directories flush. */
static bool move_publication_durable(
    struct platform_directory_transaction *source_dir,
    struct platform_directory_transaction *destination_dir,
    const char *destination_leaf,
    const struct platform_directory_child_info *before)
{
    return move_destination_bound(destination_dir, destination_leaf, before) &&
           !move_test_consume_durability_failure() &&
           platform_directory_transaction_flush(destination_dir) &&
           platform_directory_transaction_flush(source_dir);
}

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winternl.h>

#ifndef FILE_OPEN
#define FILE_OPEN 1u
#define FILE_CREATE 2u
#define FILE_OPEN_IF 3u
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x40u
#define FILE_OPEN_REPARSE_POINT 0x00200000u
#define FILE_SYNCHRONOUS_IO_NONALERT 0x20u
#define FILE_DIRECTORY_FILE 0x1u
#endif
#ifndef FILE_REMOTE_DEVICE
#define FILE_REMOTE_DEVICE 0x00000010u
#endif

typedef NTSTATUS (NTAPI *nt_create_file_fn)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK,
    PLARGE_INTEGER, ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *nt_set_information_file_fn)(HANDLE, PIO_STATUS_BLOCK,
    PVOID, ULONG, FILE_INFORMATION_CLASS);
typedef NTSTATUS (NTAPI *nt_query_directory_file_fn)(
    HANDLE,HANDLE,PVOID,PVOID,PIO_STATUS_BLOCK,PVOID,ULONG,
    FILE_INFORMATION_CLASS,BOOLEAN,PUNICODE_STRING,BOOLEAN);
typedef NTSTATUS (NTAPI *nt_query_volume_information_file_fn)(
    HANDLE, PIO_STATUS_BLOCK, PVOID, ULONG, FS_INFORMATION_CLASS);

static INIT_ONCE create_once = INIT_ONCE_STATIC_INIT;
static INIT_ONCE set_once = INIT_ONCE_STATIC_INIT;
static INIT_ONCE query_once = INIT_ONCE_STATIC_INIT;
static INIT_ONCE volume_query_once = INIT_ONCE_STATIC_INIT;
static nt_create_file_fn create_cached;
static nt_set_information_file_fn set_cached;
static nt_query_directory_file_fn query_cached;
static nt_query_volume_information_file_fn volume_query_cached;

static BOOL CALLBACK resolve_nt_symbols(PINIT_ONCE once, PVOID parameter,
                                        PVOID *context)
{
    (void)once; (void)context;
    HMODULE module = GetModuleHandleW(L"ntdll.dll");
    FARPROC symbol = module ? GetProcAddress(module, (const char *)parameter)
                            : NULL;
    if (!strcmp((const char *)parameter, "NtCreateFile"))
        memcpy(&create_cached, &symbol, sizeof(create_cached));
    else if (!strcmp((const char *)parameter, "NtSetInformationFile"))
        memcpy(&set_cached, &symbol, sizeof(set_cached));
    else if (!strcmp((const char *)parameter, "NtQueryDirectoryFile"))
        memcpy(&query_cached, &symbol, sizeof(query_cached));
    else
        memcpy(&volume_query_cached, &symbol, sizeof(volume_query_cached));
    return TRUE;
}

static nt_create_file_fn resolve_nt_create_file(void)
{
    (void)InitOnceExecuteOnce(&create_once, resolve_nt_symbols,
                              (PVOID)"NtCreateFile", NULL);
    return create_cached;
}
static nt_set_information_file_fn resolve_nt_set_information_file(void)
{
    (void)InitOnceExecuteOnce(&set_once, resolve_nt_symbols,
                              (PVOID)"NtSetInformationFile", NULL);
    return set_cached;
}
static nt_query_directory_file_fn resolve_nt_query_directory_file(void)
{ (void)InitOnceExecuteOnce(&query_once,resolve_nt_symbols,(PVOID)"NtQueryDirectoryFile",NULL);return query_cached; }
static nt_query_volume_information_file_fn
resolve_nt_query_volume_information_file(void)
{
    (void)InitOnceExecuteOnce(&volume_query_once, resolve_nt_symbols,
                              (PVOID)"NtQueryVolumeInformationFile", NULL);
    return volume_query_cached;
}

static HANDLE dh(const struct platform_directory_transaction *d)
{ return d ? (HANDLE)d->native : INVALID_HANDLE_VALUE; }
static HANDLE fh(const struct platform_directory_child *f)
{ return f ? (HANDLE)f->native : INVALID_HANDLE_VALUE; }
static _Thread_local enum platform_directory_result child_last_result;
static _Thread_local bool child_last_created;

static enum platform_directory_result nt_result(NTSTATUS status)
{
    switch ((ULONG)status) {
    case 0xC0000034u: case 0xC000003Au: return PLATFORM_DIRECTORY_MISSING;
    case 0xC0000035u: return PLATFORM_DIRECTORY_EXISTS;
    case 0xC0000022u: case 0xC0000043u: case 0xC00000BAu:
    case 0xC00000D4u: /* STATUS_NOT_SAME_DEVICE */
        return PLATFORM_DIRECTORY_REFUSED;
    default: return PLATFORM_DIRECTORY_IO;
    }
}

static bool wide_leaf(const char *leaf, wchar_t out[260], UNICODE_STRING *name)
{
    if (!valid_leaf(leaf)) return false;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, leaf, -1,
                                out, 260);
    if (n <= 1) return false;
    name->Buffer = out;
    name->Length = (USHORT)((n - 1) * sizeof(wchar_t));
    name->MaximumLength = (USHORT)(n * sizeof(wchar_t));
    return true;
}

static bool child_open(struct platform_directory_transaction *d,
                       const char *leaf, ULONG disposition,
                       struct platform_directory_child *f)
{
    nt_create_file_fn create_file = resolve_nt_create_file();
    wchar_t wide[260];
    UNICODE_STRING name;
    child_last_result = PLATFORM_DIRECTORY_INVALID;
    child_last_created = false;
    if (!create_file || !d || !f || dh(d) == INVALID_HANDLE_VALUE ||
        !wide_leaf(leaf, wide, &name)) return false;
    OBJECT_ATTRIBUTES attributes;
    struct platform_private_acl acl;
    platform_private_acl_init_empty(&acl);
    if (!platform_private_acl_create(&acl)) return false;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE,
                               dh(d), platform_private_acl_descriptor(&acl));
    IO_STATUS_BLOCK status;
    HANDLE child = INVALID_HANDLE_VALUE;
    NTSTATUS result = create_file(
        &child, GENERIC_READ | GENERIC_WRITE | DELETE | SYNCHRONIZE |
                    FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
        &attributes, &status, NULL, FILE_ATTRIBUTE_NORMAL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, disposition,
        FILE_NON_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
            FILE_SYNCHRONOUS_IO_NONALERT,
        NULL, 0);
    platform_private_acl_destroy(&acl);
    if (result < 0 || child == INVALID_HANDLE_VALUE) {
        child_last_result = nt_result(result);
        return false;
    }
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(child, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                  FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
        !platform_private_acl_validate_handle(child, false)) {
        CloseHandle(child);
        child_last_result = PLATFORM_DIRECTORY_REFUSED;
        return false;
    }
    f->native = (uintptr_t)child;
    (void)memcpy(f->leaf, leaf, strlen(leaf) + 1u);
    child_last_result = PLATFORM_DIRECTORY_OK;
    child_last_created = status.Information == 2u;
    return true;
}

bool platform_directory_transaction_open(struct platform_directory_transaction *d,
                                         const char *path)
{
    uintptr_t handle = 0;
    if (!d || !path || !path[0]) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return false;
    }
    if (!platform_private_directory_open_validated_traverse(path, &handle))
        return false;
    d->native = handle;
    return true;
}
void platform_directory_transaction_close(struct platform_directory_transaction *d)
{ if (d && d->native != UINTPTR_MAX) { platform_private_directory_close(d->native); d->native = UINTPTR_MAX; } }
/* A directory is plain when it is a directory and not a reparse point. */
static bool directory_plain_info(const BY_HANDLE_FILE_INFORMATION *info)
{
    return (info->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
           (info->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

static bool directory_identity_equal(const BY_HANDLE_FILE_INFORMATION *left,
                                     const BY_HANDLE_FILE_INFORMATION *right)
{
    return left->dwVolumeSerialNumber == right->dwVolumeSerialNumber &&
           left->nFileIndexHigh == right->nFileIndexHigh &&
           left->nFileIndexLow == right->nFileIndexLow;
}

static HANDLE directory_reopen_id(const struct platform_directory_transaction *d,
                                  const BY_HANDLE_FILE_INFORMATION *before, DWORD access)
{
    FILE_ID_DESCRIPTOR id = {
        .dwSize = sizeof(id), .Type = FileIdType,
        .FileId = { .QuadPart = (LONGLONG)(((uint64_t)before->nFileIndexHigh << 32) |
                                           before->nFileIndexLow) }
    };
    return OpenFileById(dh(d), &id, access | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
}

static bool directory_reopened_same(HANDLE handle, const BY_HANDLE_FILE_INFORMATION *before)
{
    BY_HANDLE_FILE_INFORMATION reopened;
    return GetFileInformationByHandle(handle, &reopened) &&
           directory_identity_equal(before, &reopened) && directory_plain_info(&reopened);
}

bool platform_directory_transaction_flush(struct platform_directory_transaction *d)
{
    if (!d || d->native == UINTPTR_MAX) return false;
    BY_HANDLE_FILE_INFORMATION before = {0}, after = {0};
    if (!GetFileInformationByHandle(dh(d), &before) ||
        !directory_plain_info(&before))
        return false;

    /* The retained RootDirectory stays traverse-only so NT's relative rename
     * can acquire its internal FILE_WRITE_DATA open without a reverse share
     * conflict. After the namespace mutation, OpenFileById uses that retained
     * handle as the volume hint and the already-observed NTFS file identity to
     * derive a temporary write/flush handle—never from a pathname. */
    HANDLE durable = directory_reopen_id(d, &before, FILE_WRITE_DATA);
    if (durable == INVALID_HANDLE_VALUE) {
        fprintf(stderr,  // obs-ok:directory-transaction-flush
                "[directory_transaction] retained directory reopen for "
                "durability failed: win32=%lu\n",
                (unsigned long)GetLastError());
        return false;
    }
    bool ok = directory_reopened_same(durable, &before) && FlushFileBuffers(durable);
    DWORD durability_error = ok ? NO_ERROR : GetLastError();
    if (durable != INVALID_HANDLE_VALUE)
        CloseHandle(durable);
    if (!ok) {
        fprintf(stderr,  // obs-ok:directory-transaction-flush
                "[directory_transaction] retained directory durability "
                "flush/identity failed: win32=%lu\n",
                (unsigned long)durability_error);
        return false;
    }
    ok = GetFileInformationByHandle(dh(d), &after) &&
         directory_identity_equal(&before, &after) &&
         directory_plain_info(&after);
    if (!ok)
        fprintf(stderr,  // obs-ok:directory-transaction-flush
                "[directory_transaction] retained directory changed after "
                "durability flush: win32=%lu\n",
                (unsigned long)GetLastError());
    return ok;
}
static enum platform_directory_result directory_transaction_open_child_access(
    struct platform_directory_transaction *parent, const char *leaf,
    ULONG disposition, struct platform_directory_transaction *child, bool namespace_rights)
{
    nt_create_file_fn create_file = resolve_nt_create_file();
    wchar_t wide[260]; UNICODE_STRING name;
    if (!create_file || !parent || !child || !wide_leaf(leaf, wide, &name))
        return PLATFORM_DIRECTORY_INVALID;
    struct platform_private_acl acl; platform_private_acl_init_empty(&acl);
    if (!platform_private_acl_create(&acl)) return PLATFORM_DIRECTORY_IO;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE,
        dh(parent), platform_private_acl_descriptor(&acl));
    IO_STATUS_BLOCK status = {0}; HANDLE handle = INVALID_HANDLE_VALUE;
    /* A cross-directory rename makes a second internal open for
     * FILE_WRITE_DATA | SYNCHRONIZE.  Keep this retained RootDirectory
     * handle at traverse/read-attribute authority so those opens cannot
     * conflict while the capability remains retained. */
    NTSTATUS result = create_file(&handle,
        FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE | READ_CONTROL |
            (namespace_rights ? DELETE | FILE_LIST_DIRECTORY : 0),
        &attributes, &status, NULL, FILE_ATTRIBUTE_DIRECTORY,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        disposition,
        FILE_DIRECTORY_FILE | FILE_OPEN_REPARSE_POINT |
            FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    platform_private_acl_destroy(&acl);
    if (result < 0 || handle == INVALID_HANDLE_VALUE) return nt_result(result);
    if (!platform_private_acl_validate_handle(handle, true)) {
        CloseHandle(handle); return PLATFORM_DIRECTORY_REFUSED;
    }
    platform_directory_transaction_close(child);
    child->native = (uintptr_t)handle;
    return PLATFORM_DIRECTORY_OK;
}
enum platform_directory_result platform_directory_transaction_open_child(
    struct platform_directory_transaction *parent, const char *leaf,
    bool create, struct platform_directory_transaction *child)
{ return directory_transaction_open_child_access(parent, leaf, create ? FILE_OPEN_IF : FILE_OPEN, child, false); }
enum platform_directory_result platform_directory_transaction_create_child(
    struct platform_directory_transaction *parent, const char *leaf,
    struct platform_directory_transaction *child)
{ return directory_transaction_open_child_access(parent, leaf, FILE_CREATE, child, false); }
enum platform_directory_result platform_directory_transaction_open_child_namespace(
    struct platform_directory_transaction *parent, const char *leaf,
    bool create, struct platform_directory_transaction *child)
{ return directory_transaction_open_child_access(parent, leaf, create ? FILE_OPEN_IF : FILE_OPEN, child, true); }
bool platform_directory_child_open(struct platform_directory_transaction *d,
                                   const char *leaf, struct platform_directory_child *f)
{ return child_open(d, leaf, FILE_OPEN, f); }
bool platform_directory_child_create(struct platform_directory_transaction *d,
                                     const char *leaf, struct platform_directory_child *f)
{ return child_open(d, leaf, FILE_CREATE, f); }
enum platform_directory_result platform_directory_child_open_result(
    struct platform_directory_transaction *d, const char *leaf, bool create,
    bool open_existing, struct platform_directory_child *f, bool *created)
{
    if (created) *created = false;
    ULONG disposition = create && open_existing ? 3u : create ? FILE_CREATE : FILE_OPEN;
    if (!child_open(d, leaf, disposition, f)) return child_last_result;
    if (created) *created = child_last_created;
    return PLATFORM_DIRECTORY_OK;
}
void platform_directory_child_close(struct platform_directory_child *f)
{ if (f && f->native != UINTPTR_MAX) { CloseHandle(fh(f)); platform_directory_child_init(f); } }
bool platform_directory_child_info(struct platform_directory_child *f,
                                   struct platform_directory_child_info *out)
{
    BY_HANDLE_FILE_INFORMATION i;
    FILE_BASIC_INFO basic;
    if (!f || !out || !GetFileInformationByHandle(fh(f), &i) ||
        !GetFileInformationByHandleEx(fh(f), FileBasicInfo, &basic,
                                      sizeof(basic))) return false;
    *out = (struct platform_directory_child_info){
        .size = ((uint64_t)i.nFileSizeHigh << 32) | i.nFileSizeLow,
        .volume = i.dwVolumeSerialNumber, .file_low = i.nFileIndexLow,
        .file_high = i.nFileIndexHigh, .link_count = i.nNumberOfLinks,
        .modified_seconds = basic.LastWriteTime.QuadPart / 10000000,
        .changed_seconds = basic.ChangeTime.QuadPart / 10000000,
        .modified_nanoseconds = (uint32_t)((basic.LastWriteTime.QuadPart % 10000000) * 100),
        .changed_nanoseconds = (uint32_t)((basic.ChangeTime.QuadPart % 10000000) * 100),
        .current_user_only = platform_private_acl_validate_handle(fh(f), false)};
    return true;
}
int64_t platform_directory_child_read(struct platform_directory_child *f,
                                      void *data, size_t size, uint64_t offset)
{
    if (!f || (!data && size) || size > UINT32_MAX) return -1;
    OVERLAPPED ov = {.Offset = (DWORD)offset, .OffsetHigh = (DWORD)(offset >> 32)};
    DWORD got = 0;
    return ReadFile(fh(f), data, (DWORD)size, &got, &ov) ? (int64_t)got : -1;
}
bool platform_directory_child_write(struct platform_directory_child *f,
                                    const void *data, size_t size, uint64_t offset)
{
    if (!f || (!data && size) || size > UINT32_MAX) return false;
    OVERLAPPED ov = {.Offset = (DWORD)offset, .OffsetHigh = (DWORD)(offset >> 32)};
    DWORD wrote = 0;
    return WriteFile(fh(f), data, (DWORD)size, &wrote, &ov) && wrote == size;
}
bool platform_directory_child_truncate(struct platform_directory_child *f,
                                       uint64_t size)
{
    FILE_END_OF_FILE_INFO end = {.EndOfFile = {.QuadPart = (LONGLONG)size}};
    return f && SetFileInformationByHandle(fh(f), FileEndOfFileInfo,
                                           &end, sizeof(end));
}
bool platform_directory_child_flush(struct platform_directory_child *f)
{ return f && FlushFileBuffers(fh(f)) != 0; }

static bool directory_volume(struct platform_directory_transaction *directory,
                             uint64_t *volume)
{
    BY_HANDLE_FILE_INFORMATION info;
    wchar_t filesystem[32];
    nt_query_volume_information_file_fn query_volume =
        resolve_nt_query_volume_information_file();
    IO_STATUS_BLOCK status = {0};
    FILE_FS_DEVICE_INFORMATION device = {0};
    if (!directory || !volume || directory->native == UINTPTR_MAX ||
        !GetVolumeInformationByHandleW(
            dh(directory), NULL, 0, NULL, NULL, NULL, filesystem,
            (DWORD)(sizeof(filesystem) / sizeof(filesystem[0]))) ||
        _wcsicmp(filesystem, L"NTFS") != 0 || !query_volume ||
        query_volume(dh(directory), &status, &device, sizeof(device),
                     FileFsDeviceInformation) < 0 ||
        (device.Characteristics & FILE_REMOTE_DEVICE) != 0 ||
        !GetFileInformationByHandle(dh(directory), &info) ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !platform_private_acl_validate_handle(dh(directory), true))
        return false;
    *volume = info.dwVolumeSerialNumber;
    return true;
}

/* Renames the retained source to destination_leaf through NT set-information.
 * Once this returns OK the old leaf is no longer authoritative. */
static enum platform_directory_result directory_rename_retained(
    nt_set_information_file_fn set_info,
    struct platform_directory_child *source,
    struct platform_directory_transaction *destination_dir,
    const char *destination_leaf, const wchar_t *wide, bool no_clobber)
{
    size_t name_bytes = wcslen(wide) * sizeof(wchar_t);
    struct rename_ex { ULONG flags; HANDLE root; ULONG length; WCHAR name[1]; };
    size_t bytes = offsetof(struct rename_ex, name) + name_bytes;
    struct rename_ex *info = zcl_calloc(1, bytes, "directory_transaction_rename_ex");
    if (!info) return PLATFORM_DIRECTORY_IO;
    /* POSIX_SEMANTICS matters only for replacement of an open target.  A
     * no-clobber rename uses no flags and must report a name collision. */
    info->flags = no_clobber ? 0u : (1u | 2u);
    info->root = dh(destination_dir); info->length = (ULONG)name_bytes;
    memcpy(info->name, wide, name_bytes);
    IO_STATUS_BLOCK status = {0};
    NTSTATUS moved = set_info(fh(source), &status, info, (ULONG)bytes,
                              (FILE_INFORMATION_CLASS)65);
    free(info);
    if (moved < 0) {
        fprintf(stderr,  // obs-ok:directory-transaction-move-failure
                "[directory_transaction] retained move %s -> %s failed: "
                "NTSTATUS=0x%08lx\n", source->leaf, destination_leaf,
                (unsigned long)moved);
        return nt_result(moved);
    }
    return PLATFORM_DIRECTORY_OK;
}

static enum platform_directory_result directory_child_move_between_platform(
    struct platform_directory_transaction *source_dir,
    struct platform_directory_child *source,
    struct platform_directory_transaction *destination_dir,
    const char *destination_leaf, bool no_clobber)
{
    wchar_t wide[260]; UNICODE_STRING ignored;
    nt_set_information_file_fn set_info = resolve_nt_set_information_file();
    if (!set_info || !source_dir || !source || !destination_dir ||
        source->native == UINTPTR_MAX || !valid_leaf(source->leaf) ||
        !wide_leaf(destination_leaf, wide, &ignored))
        return PLATFORM_DIRECTORY_INVALID;

    struct platform_directory_child_info before;
    enum platform_directory_result identity =
        move_source_identity(source_dir, destination_dir, source, &before);
    if (identity != PLATFORM_DIRECTORY_OK)
        return identity;
    enum platform_directory_result bound =
        move_source_bound(source_dir, source, &before);
    if (bound != PLATFORM_DIRECTORY_OK)
        return bound;

    /* Publication is the commit point.  Make the content durable while the
     * retained source identity is still authoritative; callers must never
     * have to remember this ordering themselves. */
    if (!platform_directory_child_flush(source)) {
        fprintf(stderr,  // obs-ok:directory-transaction-move-failure
                "[directory_transaction] retained source flush before move "
                "failed for %s: win32=%lu\n", source->leaf,
                (unsigned long)GetLastError());
        return PLATFORM_DIRECTORY_IO;
    }

    enum platform_directory_result renamed = directory_rename_retained(
        set_info, source, destination_dir, destination_leaf, wide, no_clobber);
    if (renamed != PLATFORM_DIRECTORY_OK)
        return renamed;

    /* From this instruction onward the old name is no longer authoritative,
     * even if a later flush/revalidation fails. Preserve that fact for callers
     * so an ordinary false result can never trigger cleanup of the old leaf. */
    memmove(source->leaf, destination_leaf, strlen(destination_leaf) + 1u);

    if (!move_publication_durable(source_dir, destination_dir, destination_leaf,
                                  &before))
        return PLATFORM_DIRECTORY_OUTCOME_UNKNOWN;
    return PLATFORM_DIRECTORY_OK;
}

bool platform_directory_child_replace(struct platform_directory_transaction *d,
                                      struct platform_directory_child *staged,
                                      const char *destination, bool no_clobber)
{
    return platform_directory_child_move_between(
               d, staged, d, destination, no_clobber) ==
           PLATFORM_DIRECTORY_OK;
}
bool platform_directory_child_unlink(struct platform_directory_transaction *d,
                                     const char *leaf, bool missing_ok)
{
    enum platform_directory_result result =
        platform_directory_child_unlink_result(d, leaf);
    return result == PLATFORM_DIRECTORY_OK ||
           (missing_ok && result == PLATFORM_DIRECTORY_MISSING);
}
static bool directory_child_mark_removed(struct platform_directory_child *f)
{
    nt_set_information_file_fn set_info = resolve_nt_set_information_file();
    struct disposition_ex { ULONG flags; } disposition = {.flags = 1u | 2u};
    IO_STATUS_BLOCK status = {0};
    /* Class 64 + POSIX semantics removes the directory entry while this
     * retained handle is still open.  Legacy FileDispositionInfo only marks
     * the file delete-pending; on Windows another transient handle can then
     * keep the child visible after CloseHandle and make an immediately
     * following parent-directory removal fail with ERROR_DIR_NOT_EMPTY. */
    return set_info && set_info(fh(f), &status, &disposition,
                                   sizeof(disposition),
                                   (FILE_INFORMATION_CLASS)64) >= 0;
}

bool platform_directory_child_remove_retained(struct platform_directory_transaction *d,
                                             struct platform_directory_child *f)
{
    struct platform_directory_child_info info;
    return platform_directory_child_info(f, &info) && info.current_user_only &&
           info.link_count == 1 && move_source_bound(d, f, &info) == PLATFORM_DIRECTORY_OK &&
           directory_child_mark_removed(f) && platform_directory_transaction_flush(d);
}

bool platform_directory_child_try_lock(struct platform_directory_child *child)
{
    OVERLAPPED range = {0};
    return child && child->native != UINTPTR_MAX &&
           LockFileEx(fh(child), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                      0, UINT32_MAX, UINT32_MAX, &range);
}

bool platform_directory_child_exact_name(const struct platform_directory_child *child)
{
    wchar_t path[32768], leaf[260];
    UNICODE_STRING name;
    if (!child || child->native == UINTPTR_MAX || !wide_leaf(child->leaf, leaf, &name)) return false;
    DWORD n = GetFinalPathNameByHandleW(fh(child), path, 32768, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!n || n >= 32768) return false;
    const wchar_t *separator = wcsrchr(path, L'\\');
    return separator && !wcscmp(separator + 1, leaf);
}

enum platform_directory_result platform_directory_child_unlink_result(
    struct platform_directory_transaction *d, const char *leaf)
{
    struct platform_directory_child f; platform_directory_child_init(&f);
    if (!platform_directory_child_open(d, leaf, &f)) return child_last_result;
    bool ok = directory_child_mark_removed(&f);
    platform_directory_child_close(&f);
    if (ok) ok = platform_directory_transaction_flush(d);
    return ok ? PLATFORM_DIRECTORY_OK : PLATFORM_DIRECTORY_IO;
}

enum platform_directory_result platform_directory_lock_acquire(
    struct platform_directory_transaction *d, const char *leaf, bool create,
    enum platform_directory_lock_mode mode, struct platform_directory_lock *lock)
{
    if (!lock || lock->native != UINTPTR_MAX) return PLATFORM_DIRECTORY_INVALID;
    struct platform_directory_child child; platform_directory_child_init(&child);
    enum platform_directory_result opened = platform_directory_child_open_result(
        d, leaf, create, create, &child, NULL);
    if (opened != PLATFORM_DIRECTORY_OK) return opened;
    OVERLAPPED operation = {0};
    DWORD flags = LOCKFILE_FAIL_IMMEDIATELY |
                  (mode == PLATFORM_DIRECTORY_LOCK_EXCLUSIVE
                       ? LOCKFILE_EXCLUSIVE_LOCK : 0);
    if (!LockFileEx(fh(&child), flags, 0, UINT32_MAX, UINT32_MAX, &operation)) {
        platform_directory_child_close(&child);
        return GetLastError() == ERROR_LOCK_VIOLATION
                   ? PLATFORM_DIRECTORY_REFUSED : PLATFORM_DIRECTORY_IO;
    }
    lock->native = child.native; child.native = UINTPTR_MAX;
    return PLATFORM_DIRECTORY_OK;
}

void platform_directory_lock_release(struct platform_directory_lock *lock)
{
    if (!lock || lock->native == UINTPTR_MAX) return;
    OVERLAPPED operation = {0};
    (void)UnlockFileEx((HANDLE)lock->native, 0, UINT32_MAX, UINT32_MAX,
                       &operation);
    CloseHandle((HANDLE)lock->native);
    platform_directory_lock_init(lock);
}

static bool directory_names_append_windows(
    struct platform_directory_names *out, const FILE_ID_BOTH_DIR_INFO *entry)
{
    if (out->count >= SIZE_MAX / sizeof(*out->items) ||
        entry->FileNameLength / sizeof(wchar_t) > INT_MAX) return false;
    int chars = (int)(entry->FileNameLength / sizeof(wchar_t));
    int need = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        entry->FileName, chars, NULL, 0, NULL, NULL);
    char *name = need > 0 ? zcl_malloc((size_t)need + 1u,
        "directory_transaction_list_name") : NULL;
    bool converted = name && WideCharToMultiByte(CP_UTF8,
        WC_ERR_INVALID_CHARS, entry->FileName, chars, name, need,
        NULL, NULL) == need;
    char **items = converted ? zcl_realloc(out->items,
        (out->count + 1u) * sizeof(*items),
        "directory_transaction_list_items") : NULL;
    if (!items) { free(name); return false; }
    name[need] = 0; out->items = items;
    out->items[out->count++] = name;
    return true;
}

bool platform_directory_transaction_list_regular(
    struct platform_directory_transaction *d, struct platform_directory_names *out)
{
    /* Zero the out-parameter before anything that can fail, including the
     * resolve below, which fails with every argument non-NULL. A caller
     * that frees the name list on a false return would otherwise free
     * indeterminate pointers. The NULL-d check rides after the memset for
     * the same reason rather than returning ahead of it. */
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    nt_query_directory_file_fn query = resolve_nt_query_directory_file();
    if (!query || !d) return false;
    BYTE buffer[16384]; bool restart = true;
    for (;;) {
        IO_STATUS_BLOCK status = {0};
        NTSTATUS result = query(dh(d), NULL, NULL, NULL, &status, buffer,
            sizeof(buffer), FileIdBothDirectoryInformation, FALSE, NULL,
            restart ? TRUE : FALSE);
        restart = false;
        if ((ULONG)result == 0x80000006u) break;
        if (result < 0 || status.Information == 0) {
            platform_directory_names_free(out); return false;
        }
        FILE_ID_BOTH_DIR_INFO *entry = (FILE_ID_BOTH_DIR_INFO *)buffer;
        for (;;) {
            if ((entry->FileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                                          FILE_ATTRIBUTE_REPARSE_POINT)) == 0) {
                if (!directory_names_append_windows(out, entry)) {
                    platform_directory_names_free(out); return false;
                }
            }
            if (!entry->NextEntryOffset) break;
            entry = (FILE_ID_BOTH_DIR_INFO *)
                ((BYTE *)entry + entry->NextEntryOffset);
        }
    }
    DIRECTORY_NAMES_SORT(out);
    return true;
}

#else
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/stat.h>
#include "platform/rename_compat.h"
#include <unistd.h>

static int dd(const struct platform_directory_transaction *d) { return (int)d->native; }
static int ff(const struct platform_directory_child *f) { return (int)f->native; }
bool platform_directory_transaction_open(struct platform_directory_transaction *d,
                                         const char *path)
{ uintptr_t h; if (!d || !path || !path[0]) { errno = EINVAL; return false; } if (!platform_private_directory_open_validated_traverse(path, &h)) return false; d->native = h; return true; }
void platform_directory_transaction_close(struct platform_directory_transaction *d)
{ if (d && d->native != UINTPTR_MAX) { close(dd(d)); d->native = UINTPTR_MAX; } }
bool platform_directory_transaction_flush(struct platform_directory_transaction *d)
{ if (!d) { errno = EINVAL; return false; } int rc; do { rc = fsync(dd(d)); } while (rc < 0 && errno == EINTR); return rc == 0; }
static bool errno_open_refused(int error)
{
    return error == EACCES || error == EPERM || error == ELOOP;
}

/* True when fd is a directory owned by the effective user with no group or
 * other permission bits. */
static bool directory_fd_private(int fd)
{
    struct stat s;
    return !fstat(fd, &s) && S_ISDIR(s.st_mode) && s.st_uid == geteuid() &&
           (s.st_mode & 077) == 0;
}

static enum platform_directory_result directory_open_child_at(int parent,const char*l,bool create,struct platform_directory_transaction*c){
    if(create&&mkdirat(parent,l,0700)!=0&&errno!=EEXIST){
        if(errno_open_refused(errno))return PLATFORM_DIRECTORY_REFUSED;
        return PLATFORM_DIRECTORY_IO;
    }
    int fd=openat(parent,l,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0){
        if(errno==ENOENT)return PLATFORM_DIRECTORY_MISSING;
        if(errno_open_refused(errno))return PLATFORM_DIRECTORY_REFUSED;
        return PLATFORM_DIRECTORY_IO;
    }
    if(!directory_fd_private(fd)){close(fd);return PLATFORM_DIRECTORY_REFUSED;}
    platform_directory_transaction_close(c);
    c->native=(uintptr_t)fd;
    return PLATFORM_DIRECTORY_OK;
}
enum platform_directory_result platform_directory_transaction_open_child(struct platform_directory_transaction*p,const char*l,bool create,struct platform_directory_transaction*c){
    if(!p||!c||!valid_leaf(l))return PLATFORM_DIRECTORY_INVALID;
    return directory_open_child_at(dd(p),l,create,c);
}

/* The broader parent permission is confined to this bootstrap, never exposed
 * as a normal owner-private directory transaction. */
static int directory_bootstrap_parent(const char *path)
{
    char canonical[PATH_MAX];
    if (!path || path[0] != '/' || !realpath(path, canonical) || strcmp(path, canonical))
        return -1;
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat info;
    if (fstat(fd, &info) || !S_ISDIR(info.st_mode) || info.st_uid != geteuid() ||
        (info.st_mode & 022) != 0) {
        close(fd); return -1;
    }
    return fd;
}
static bool child_at(struct platform_directory_transaction *d, const char *leaf,
                     int flags, struct platform_directory_child *f)
{ if (!d || !f || !valid_leaf(leaf) || strlen(leaf) > PLATFORM_DIRECTORY_CHILD_LEAF_MAX) return false; int fd = openat(dd(d), leaf, flags|O_CLOEXEC|O_NOFOLLOW, 0600); if (fd < 0) return false; struct stat st; if (fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||st.st_nlink!=1||(st.st_mode&077)!=0){close(fd);errno=EACCES;return false;} f->native=(uintptr_t)fd; memcpy(f->leaf,leaf,strlen(leaf)+1u); return true; }
bool platform_directory_child_open(struct platform_directory_transaction *d,const char *l,struct platform_directory_child *f){return child_at(d,l,O_RDWR,f);}
bool platform_directory_child_create(struct platform_directory_transaction *d,const char *l,struct platform_directory_child *f){return child_at(d,l,O_RDWR|O_CREAT|O_EXCL,f);}
static enum platform_directory_result child_open_errno_result(const char *l)
{
    if(errno==ENOENT||errno==ENOTDIR)return PLATFORM_DIRECTORY_MISSING;
    if(errno==EEXIST)return PLATFORM_DIRECTORY_EXISTS;
    if(errno_open_refused(errno))return PLATFORM_DIRECTORY_REFUSED;
    return valid_leaf(l)?PLATFORM_DIRECTORY_IO:PLATFORM_DIRECTORY_INVALID;
}
enum platform_directory_result platform_directory_child_open_result(
    struct platform_directory_transaction *d,const char*l,bool create,
    bool open_existing,struct platform_directory_child*f,bool*created)
{
    if(created)*created=false;
    int flags=O_RDWR|(create?O_CREAT:0)|((create)?O_EXCL:0);
    if(child_at(d,l,flags,f)){if(created)*created=create;return PLATFORM_DIRECTORY_OK;}
    if(create&&open_existing&&errno==EEXIST&&child_at(d,l,O_RDWR,f))
        return PLATFORM_DIRECTORY_OK;
    return child_open_errno_result(l);
}
void platform_directory_child_close(struct platform_directory_child *f){if(f&&f->native!=UINTPTR_MAX){close(ff(f));platform_directory_child_init(f);}}
bool platform_directory_child_info(struct platform_directory_child *f,
                                   struct platform_directory_child_info *o)
{
    struct stat s;
    if (!f || !o || fstat(ff(f), &s) || !S_ISREG(s.st_mode) || s.st_size < 0)
        return false;
    *o = (struct platform_directory_child_info){
        .size = (uint64_t)s.st_size,
        .volume = (uint64_t)s.st_dev,
        .file_low = (uint64_t)s.st_ino,
        .file_high = 0,
        .link_count = (uint64_t)s.st_nlink,
        .modified_seconds = (int64_t)s.st_mtime,
        .changed_seconds = (int64_t)s.st_ctime,
#if defined(__APPLE__)
        .modified_nanoseconds = (uint32_t)s.st_mtimespec.tv_nsec,
        .changed_nanoseconds = (uint32_t)s.st_ctimespec.tv_nsec,
#else
        .modified_nanoseconds = (uint32_t)s.st_mtim.tv_nsec,
        .changed_nanoseconds = (uint32_t)s.st_ctim.tv_nsec,
#endif
        .current_user_only = s.st_uid == geteuid() && (s.st_mode & 077) == 0,
    };
    return true;
}
static bool child_io_valid(const struct platform_directory_child *f, const void *data, size_t size, uint64_t offset)
{ if (!f || (!data && size) || size > (size_t)SSIZE_MAX || offset > INT64_MAX || size > (uint64_t)INT64_MAX - offset) { errno = EINVAL; return false; } off_t end = (off_t)(offset + size); if (end < 0 || (uint64_t)end != offset + size) { errno = EINVAL; return false; } return true; }
int64_t platform_directory_child_read(struct platform_directory_child *f,void*d,size_t s,uint64_t o){if(!child_io_valid(f,d,s,o))return -1;ssize_t n;do{n=pread(ff(f),d,s,(off_t)o);}while(n<0&&errno==EINTR);return n;}
bool platform_directory_child_write(struct platform_directory_child *f,const void*d,size_t s,uint64_t o){if(!child_io_valid(f,d,s,o))return false;const unsigned char*b=d;size_t done=0;while(done<s){ssize_t n=pwrite(ff(f),b+done,s-done,(off_t)(o+done));if(n<0&&errno==EINTR)continue;if(n<=0)return false;done+=(size_t)n;}return true;}
bool platform_directory_child_truncate(struct platform_directory_child *f,uint64_t s){if(!child_io_valid(f,NULL,0,s))return false;int rc;do{rc=ftruncate(ff(f),(off_t)s);}while(rc<0&&errno==EINTR);return rc==0;}
bool platform_directory_child_flush(struct platform_directory_child *f){if(!f){errno=EINVAL;return false;}int rc;do{rc=fsync(ff(f));}while(rc<0&&errno==EINTR);return rc==0;}
static bool directory_volume(struct platform_directory_transaction *directory,
                             uint64_t *volume)
{
    struct stat status;
    if (!directory || !volume || directory->native == UINTPTR_MAX ||
        fstat(dd(directory), &status) != 0 || !S_ISDIR(status.st_mode) ||
        status.st_uid != geteuid() || (status.st_mode & 077) != 0)
        return false;
    *volume = (uint64_t)status.st_dev;
    return true;
}

static enum platform_directory_result move_errno_result(int error)
{
    if (error == EEXIST)
        return PLATFORM_DIRECTORY_EXISTS;
    if (error == ENOENT || error == ENOTDIR)
        return PLATFORM_DIRECTORY_MISSING;
    if (error == EXDEV || error == EACCES || error == EPERM ||
        error == ELOOP || error == ENOTSUP)
        return PLATFORM_DIRECTORY_REFUSED;
    return PLATFORM_DIRECTORY_IO;
}

static enum platform_directory_result directory_child_move_between_platform(
    struct platform_directory_transaction *source_dir,
    struct platform_directory_child *source,
    struct platform_directory_transaction *destination_dir,
    const char *destination_leaf, bool no_clobber)
{
    if (!source_dir || !source || !destination_dir ||
        source->native == UINTPTR_MAX || !valid_leaf(source->leaf) ||
        !valid_leaf(destination_leaf))
        return PLATFORM_DIRECTORY_INVALID;

    struct platform_directory_child_info before;
    enum platform_directory_result identity =
        move_source_identity(source_dir, destination_dir, source, &before);
    if (identity != PLATFORM_DIRECTORY_OK)
        return identity;
    enum platform_directory_result bound =
        move_source_bound(source_dir, source, &before);
    if (bound != PLATFORM_DIRECTORY_OK)
        return bound;

    /* fsync-before-rename is part of the move seam, not a caller convention. */
    if (!platform_directory_child_flush(source)) {
        fprintf(stderr,  // obs-ok:directory-transaction-move-failure
                "[directory_transaction] retained source flush before move "
                "failed for %s: %s\n", source->leaf, strerror(errno));
        return PLATFORM_DIRECTORY_IO;
    }

    int moved = no_clobber
        ? platform_renameat_noreplace(dd(source_dir), source->leaf,
                                      dd(destination_dir), destination_leaf)
        : renameat(dd(source_dir), source->leaf, dd(destination_dir),
                   destination_leaf);
    if (moved != 0)
        return move_errno_result(errno);

    memcpy(source->leaf, destination_leaf, strlen(destination_leaf) + 1u);
    if (!move_publication_durable(source_dir, destination_dir, destination_leaf,
                                  &before))
        return PLATFORM_DIRECTORY_OUTCOME_UNKNOWN;
    return PLATFORM_DIRECTORY_OK;
}

bool platform_directory_child_replace(struct platform_directory_transaction *d,
                                      struct platform_directory_child *source,
                                      const char *destination, bool no_clobber)
{
    return platform_directory_child_move_between(
               d, source, d, destination, no_clobber) ==
           PLATFORM_DIRECTORY_OK;
}
enum platform_directory_result platform_directory_child_unlink_result(struct platform_directory_transaction*d,const char*l){if(!d||!valid_leaf(l))return PLATFORM_DIRECTORY_INVALID;if(unlinkat(dd(d),l,0)==0)return platform_directory_transaction_flush(d)?PLATFORM_DIRECTORY_OK:PLATFORM_DIRECTORY_IO;if(errno==ENOENT)return PLATFORM_DIRECTORY_MISSING;if(errno==EACCES||errno==EPERM||errno==EISDIR)return PLATFORM_DIRECTORY_REFUSED;return PLATFORM_DIRECTORY_IO;}
bool platform_directory_child_unlink(struct platform_directory_transaction*d,const char*l,bool missing){enum platform_directory_result r=platform_directory_child_unlink_result(d,l);return r==PLATFORM_DIRECTORY_OK||(missing&&r==PLATFORM_DIRECTORY_MISSING);}
enum platform_directory_result platform_directory_lock_acquire(struct platform_directory_transaction*d,const char*l,bool create,enum platform_directory_lock_mode mode,struct platform_directory_lock*lock){if(!lock||lock->native!=UINTPTR_MAX)return PLATFORM_DIRECTORY_INVALID;struct platform_directory_child f;platform_directory_child_init(&f);enum platform_directory_result r=platform_directory_child_open_result(d,l,create,create,&f,NULL);if(r!=PLATFORM_DIRECTORY_OK)return r;if(flock(ff(&f),(mode==PLATFORM_DIRECTORY_LOCK_EXCLUSIVE?LOCK_EX:LOCK_SH)|LOCK_NB)!=0){platform_directory_child_close(&f);return errno==EWOULDBLOCK||errno==EAGAIN?PLATFORM_DIRECTORY_REFUSED:PLATFORM_DIRECTORY_IO;}lock->native=f.native;f.native=UINTPTR_MAX;return PLATFORM_DIRECTORY_OK;}
void platform_directory_lock_release(struct platform_directory_lock*l){if(!l||l->native==UINTPTR_MAX)return;(void)flock((int)l->native,LOCK_UN);close((int)l->native);platform_directory_lock_init(l);}
static DIR *directory_stream_open(struct platform_directory_transaction *d)
{
    int dupfd = dup(dd(d));
    DIR *dir = dupfd >= 0 ? fdopendir(dupfd) : NULL;
    if (!dir && dupfd >= 0) close(dupfd);
    return dir;
}

static bool directory_names_append_posix(struct platform_directory_names *out,
                                         const char *leaf)
{
    if (out->count >= SIZE_MAX / sizeof(*out->items)) return false;
    char *name = zcl_strdup(leaf, "directory-child-name");
    if (!name) return false;
    char **items = zcl_realloc(out->items,
        (out->count + 1u) * sizeof(*items), "directory-child-list");
    if (!items) { free(name); return false; }
    out->items = items;
    out->items[out->count++] = name;
    return true;
}

bool platform_directory_transaction_list_regular(
    struct platform_directory_transaction *d, struct platform_directory_names *out)
{
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!d) return false;
    DIR *dir = directory_stream_open(d);
    if (!dir) return false;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        struct stat info;
        if (!valid_leaf(entry->d_name) ||
            fstatat(dd(d), entry->d_name, &info, AT_SYMLINK_NOFOLLOW) ||
            !S_ISREG(info.st_mode)) continue;
        if (!directory_names_append_posix(out, entry->d_name)) {
            closedir(dir);
            platform_directory_names_free(out);
            return false;
        }
    }
    closedir(dir);
    DIRECTORY_NAMES_SORT(out);
    return true;
}
#endif

enum platform_directory_result platform_directory_child_move_between(
    struct platform_directory_transaction *source_dir,
    struct platform_directory_child *source,
    struct platform_directory_transaction *destination_dir,
    const char *destination_leaf, bool no_clobber)
{
    return directory_child_move_between_platform(
        source_dir, source, destination_dir, destination_leaf, no_clobber);
}

bool platform_directory_child_read_exact(struct platform_directory_child *f,
                                         void *data, size_t size,
                                         uint64_t offset)
{
    if (!f || (!data && size)) return invalid_io_arguments();
    unsigned char *bytes = data;
    size_t done = 0;
    while (done < size) {
        if (UINT64_MAX - offset < done) return false;
        int64_t got = platform_directory_child_read(
            f, bytes + done, size - done, offset + done);
        if (got <= 0) return false;
        done += (size_t)got;
    }
    return true;
}

bool platform_directory_child_write_exact(struct platform_directory_child *f,
                                          const void *data, size_t size,
                                          uint64_t offset)
{
    if (!f || (!data && size)) return invalid_io_arguments();
    const unsigned char *bytes = data;
    size_t done = 0;
    while (done < size) {
        size_t chunk = size - done;
        if (chunk > UINT32_MAX) chunk = UINT32_MAX;
        if (UINT64_MAX - offset < done ||
            !platform_directory_child_write(f, bytes + done, chunk,
                                            offset + done)) return false;
        done += chunk;
    }
    return true;
}

void platform_directory_names_free(struct platform_directory_names *names)
{ if (!names) return; for (size_t i=0;i<names->count;i++) free(names->items[i]); free(names->items); memset(names,0,sizeof(*names)); }

#if defined(_WIN32)
#include "platform/private_file.h"
#include "platform/windows_path.h"
#include <fcntl.h>
#include <io.h>
#include <stddef.h>
#include <winternl.h>

#include "directory_transaction_windows_scan_internal.h"

static bool
directory_namespace_remove_entry(struct platform_directory_transaction *directory,
                                 const FILE_ID_BOTH_DIR_INFO *entry, unsigned depth)
{
    char leaf[PLATFORM_DIRECTORY_CHILD_LEAF_MAX + 1u];
    size_t count = entry->FileNameLength / sizeof(wchar_t);
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, entry->FileName,
                                (int)count, leaf, sizeof(leaf) - 1u, NULL, NULL);
    if (n <= 0 || (entry->FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        return false;
    leaf[n] = 0;
    if (!(entry->FileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return platform_directory_child_unlink(directory, leaf, false);
    struct platform_directory_transaction child;
    platform_directory_transaction_init(&child);
    bool ok = platform_directory_transaction_open_child_namespace(
                  directory, leaf, false, &child) == PLATFORM_DIRECTORY_OK &&
              platform_directory_transaction_remove_retained(&child, depth + 1u);
    platform_directory_transaction_close(&child);
    return ok;
}

/* Remove at most one child per pass, restarting enumeration after mutation. */
static bool
directory_namespace_remove_one(struct platform_directory_transaction *directory,
                               HANDLE handle, unsigned depth, bool *empty)
{
    alignas(FILE_ID_BOTH_DIR_INFO) BYTE buffer[16384] = {0};
    if (!GetFileInformationByHandleEx(handle, FileIdBothDirectoryRestartInfo, buffer,
                                      sizeof(buffer))) {
        *empty = GetLastError() == ERROR_NO_MORE_FILES;
        return *empty;
    }
    size_t offset = 0;
    for (;;) {
        FILE_ID_BOTH_DIR_INFO *entry;
        if (!directory_namespace_entry(buffer, sizeof(buffer), offset, &entry))
            return false;
        if (!directory_namespace_dot(entry))
            return directory_namespace_remove_entry(directory, entry, depth);
        if (!entry->NextEntryOffset) {
            *empty = true;
            return true;
        }
        if (!directory_namespace_next(entry, sizeof(buffer) - offset, &offset))
            return false;
    }
}

bool platform_directory_transaction_remove_retained(
    struct platform_directory_transaction *directory, unsigned depth)
{
    if (depth >= 64u)
        return false;
    HANDLE handle = directory_namespace_capable(directory);
    if (handle == INVALID_HANDLE_VALUE)
        return false;
    bool ok = true, empty = false;
    for (unsigned pass = 0; ok && !empty && pass < 4096u; pass++)
        ok = directory_namespace_remove_one(directory, handle, depth, &empty);
    struct {
        DWORD flags;
    } disposition = {.flags = 1u | 2u};
    ok = ok && empty &&
         SetFileInformationByHandle(handle, (FILE_INFO_BY_HANDLE_CLASS)21, &disposition,
                                    sizeof(disposition));
    CloseHandle(handle);
    return ok;
}

/* Like the file namespace rail, distinguish a completed move whose proof failed. */
#ifdef ZCL_TESTING
static bool g_directory_move_fail_durability;
void platform_directory_transaction_move_directory_test_fail_durability_once(void)
{
    g_directory_move_fail_durability = true;
}
#endif
static bool directory_namespace_source_bound(
    struct platform_directory_transaction *parent, const char *leaf,
    struct platform_directory_transaction *source, BY_HANDLE_FILE_INFORMATION *before)
{
    struct platform_directory_transaction named;
    platform_directory_transaction_init(&named);
    BY_HANDLE_FILE_INFORMATION named_info;
    bool ok = platform_directory_transaction_open_child_namespace(
                  parent, leaf, false, &named) == PLATFORM_DIRECTORY_OK &&
              GetFileInformationByHandle((HANDLE)source->native, before) &&
              GetFileInformationByHandle((HANDLE)named.native, &named_info) &&
              directory_namespace_same(before, &named_info);
    platform_directory_transaction_close(&named);
    if (!ok || !platform_directory_transaction_flush(source)) {
        fprintf(stderr, "directory move: source binding/flush failed win32=%lu\n",
                (unsigned long)GetLastError());
        return false;
    }
    return true;
}

static bool directory_namespace_same_volume(
    struct platform_directory_transaction *source_parent,
    struct platform_directory_transaction *destination_parent,
    const BY_HANDLE_FILE_INFORMATION *before)
{
    uint64_t source_volume = 0, destination_volume = 0;
    return directory_volume(source_parent, &source_volume) &&
           directory_volume(destination_parent, &destination_volume) &&
           source_volume == destination_volume &&
           before->dwVolumeSerialNumber == source_volume;
}

static enum platform_directory_result
directory_namespace_rename(struct platform_directory_transaction *source,
                           struct platform_directory_transaction *destination_parent,
                           const wchar_t *wide, const UNICODE_STRING *destination_name)
{
    nt_set_information_file_fn set_info = resolve_nt_set_information_file();
    HANDLE capable = directory_namespace_capable(source);
    if (!set_info || capable == INVALID_HANDLE_VALUE) {
        DWORD error = GetLastError();
        if (capable != INVALID_HANDLE_VALUE)
            CloseHandle(capable);
        fprintf(stderr, "directory move: native/capable failed win32=%lu\n",
                (unsigned long)error);
        errno = EIO;
        return PLATFORM_DIRECTORY_REFUSED;
    }
    struct rename_ex {
        ULONG flags;
        HANDLE root;
        ULONG length;
        WCHAR name[260];
    } rename = {0};
    rename.root = (HANDLE)destination_parent->native;
    rename.length = destination_name->Length;
    memcpy(rename.name, wide, rename.length);
    IO_STATUS_BLOCK status = {0};
    NTSTATUS result =
        set_info(capable, &status, &rename,
                 (ULONG)(offsetof(struct rename_ex, name) + rename.length),
                 (FILE_INFORMATION_CLASS)65);
    CloseHandle(capable);
    if (result < 0) {
        fprintf(stderr, "directory move: rename status=0x%08lx\n",
                (unsigned long)result);
        return (ULONG)result == 0xC0000035u ? PLATFORM_DIRECTORY_EXISTS
                                            : PLATFORM_DIRECTORY_IO;
    }
    return PLATFORM_DIRECTORY_OK;
}

static bool directory_namespace_destination_bound(
    struct platform_directory_transaction *source_parent,
    struct platform_directory_transaction *destination_parent,
    const char *destination_leaf, const BY_HANDLE_FILE_INFORMATION *before)
{
    struct platform_directory_transaction named;
    platform_directory_transaction_init(&named);
    BY_HANDLE_FILE_INFORMATION after;
    enum platform_directory_result opened =
        platform_directory_transaction_open_child_namespace(
            destination_parent, destination_leaf, false, &named);
    bool ok = opened == PLATFORM_DIRECTORY_OK &&
              GetFileInformationByHandle((HANDLE)named.native, &after) &&
              directory_namespace_same(before, &after) &&
              platform_directory_transaction_flush(destination_parent) &&
              platform_directory_transaction_flush(source_parent);
    platform_directory_transaction_close(&named);
    return ok;
}

enum platform_directory_result platform_directory_transaction_move_directory(
    struct platform_directory_transaction *source_parent, const char *source_leaf,
    struct platform_directory_transaction *source,
    struct platform_directory_transaction *destination_parent,
    const char *destination_leaf)
{
    if (!source_parent || !source_leaf || !source || !destination_parent ||
        !destination_leaf || source->native == UINTPTR_MAX)
        return PLATFORM_DIRECTORY_INVALID;
    BY_HANDLE_FILE_INFORMATION before;
    if (!directory_namespace_source_bound(source_parent, source_leaf, source, &before))
        return PLATFORM_DIRECTORY_REFUSED;
    wchar_t wide[260];
    UNICODE_STRING destination_name;
    if (!wide_leaf(destination_leaf, wide, &destination_name))
        return PLATFORM_DIRECTORY_INVALID;
    if (!directory_namespace_same_volume(source_parent, destination_parent, &before))
        return PLATFORM_DIRECTORY_REFUSED;
    enum platform_directory_result moved =
        directory_namespace_rename(source, destination_parent, wide, &destination_name);
    if (moved != PLATFORM_DIRECTORY_OK)
        return moved;
#ifdef ZCL_TESTING
    if (g_directory_move_fail_durability) {
        g_directory_move_fail_durability = false;
        return PLATFORM_DIRECTORY_OUTCOME_UNKNOWN;
    }
#endif
    return directory_namespace_destination_bound(source_parent, destination_parent,
                                                 destination_leaf, &before)
               ? PLATFORM_DIRECTORY_OK
               : PLATFORM_DIRECTORY_OUTCOME_UNKNOWN;
}

#endif

#if !defined(_WIN32)
static bool directory_empty_except_platform(
    const struct platform_directory_transaction *d, const char *allowed_regular_leaf)
{
    int fd = openat(dd(d), ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    DIR *dir = fdopendir(fd);
    if (!dir) { close(fd); return false; }
    bool ok = false;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { ok = errno == 0; break; }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        struct stat st;
        if (!allowed_regular_leaf || strcmp(entry->d_name, allowed_regular_leaf) ||
            fstatat(fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode)) break;
    }
    return closedir(dir) == 0 && ok;
}

#ifdef ZCL_TESTING
static bool g_directory_move_fail_durability;
void platform_directory_transaction_move_directory_test_fail_durability_once(void)
{
    g_directory_move_fail_durability = true;
}
#endif

static bool directory_move_identity(struct platform_directory_transaction *parent,
                                    const char *leaf, const struct stat *expected)
{
    int fd = openat(dd(parent), leaf, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat actual;
    bool ok = directory_fd_private(fd) && fstat(fd, &actual) == 0 &&
              actual.st_dev == expected->st_dev && actual.st_ino == expected->st_ino;
    close(fd);
    return ok;
}

static bool directory_move_args_valid(
    struct platform_directory_transaction *source_parent, const char *source_leaf,
    struct platform_directory_transaction *source,
    struct platform_directory_transaction *destination_parent, const char *destination_leaf)
{
    return source_parent && source && destination_parent &&
           source_parent->native != UINTPTR_MAX && source->native != UINTPTR_MAX &&
           destination_parent->native != UINTPTR_MAX && valid_leaf(source_leaf) &&
           valid_leaf(destination_leaf);
}

static bool directory_move_source_valid(
    struct platform_directory_transaction *source_parent, const char *source_leaf,
    struct platform_directory_transaction *source,
    struct platform_directory_transaction *destination_parent, struct stat *before)
{
    struct stat sp, dp;
    return directory_fd_private(dd(source_parent)) && directory_fd_private(dd(source)) &&
           directory_fd_private(dd(destination_parent)) && fstat(dd(source), before) == 0 &&
           fstat(dd(source_parent), &sp) == 0 && fstat(dd(destination_parent), &dp) == 0 &&
           before->st_dev == sp.st_dev && before->st_dev == dp.st_dev &&
           directory_move_identity(source_parent, source_leaf, before) &&
           platform_directory_transaction_flush(source);
}

enum platform_directory_result platform_directory_transaction_move_directory(
    struct platform_directory_transaction *source_parent, const char *source_leaf,
    struct platform_directory_transaction *source,
    struct platform_directory_transaction *destination_parent, const char *destination_leaf)
{
    if (!directory_move_args_valid(source_parent, source_leaf, source, destination_parent, destination_leaf))
        return PLATFORM_DIRECTORY_INVALID;
    struct stat before;
    if (!directory_move_source_valid(source_parent, source_leaf, source, destination_parent, &before))
        return PLATFORM_DIRECTORY_REFUSED;
    if (platform_renameat_noreplace(dd(source_parent), source_leaf,
                                    dd(destination_parent), destination_leaf) != 0)
        return move_errno_result(errno);
#ifdef ZCL_TESTING
    if (g_directory_move_fail_durability) {
        g_directory_move_fail_durability = false;
        return PLATFORM_DIRECTORY_OUTCOME_UNKNOWN;
    }
#endif
    if (!directory_move_identity(destination_parent, destination_leaf, &before) ||
        !platform_directory_transaction_flush(destination_parent) ||
        !platform_directory_transaction_flush(source_parent))
        return PLATFORM_DIRECTORY_OUTCOME_UNKNOWN;
    return PLATFORM_DIRECTORY_OK;
}
#endif

/* Single exported facade; Windows deliberately has no looser ACL fallback. */
enum platform_directory_result platform_directory_transaction_bootstrap_child(
    const char *canonical_parent, const char *leaf, bool create,
    struct platform_directory_transaction *child)
{
    if (child) platform_directory_transaction_init(child);
    if (!child || !canonical_parent || !valid_leaf(leaf)) return PLATFORM_DIRECTORY_INVALID;
#if defined(_WIN32)
    (void)create;
    return PLATFORM_DIRECTORY_REFUSED;
#else
    int parent = directory_bootstrap_parent(canonical_parent);
    if (parent < 0) return PLATFORM_DIRECTORY_REFUSED;
    enum platform_directory_result rc = directory_open_child_at(parent, leaf, create, child);
    /* A failed create/open may still have created a directory. Caller reports
     * that uncertainty. Successful mutation is not returned before durability. */
    if (rc == PLATFORM_DIRECTORY_OK && create && fsync(parent) != 0) {
        platform_directory_transaction_close(child);
        rc = PLATFORM_DIRECTORY_IO;
    }
    if (close(parent) != 0 && rc == PLATFORM_DIRECTORY_OK) {
        platform_directory_transaction_close(child);
        rc = PLATFORM_DIRECTORY_IO;
    }
    return rc;
#endif
}

bool platform_directory_transaction_empty_except(
    const struct platform_directory_transaction *d, const char *allowed_regular_leaf)
{
    return d && d->native != UINTPTR_MAX &&
           (!allowed_regular_leaf || valid_leaf(allowed_regular_leaf)) &&
           directory_empty_except_platform(d, allowed_regular_leaf);
}
