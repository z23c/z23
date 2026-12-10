/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Bootstrap private directory transactions under validated parents. */
#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "directory_transaction_internal.h"

#include <string.h>

#if defined(_WIN32)
#include "private_acl_internal.h"
#else
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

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

bool platform_directory_valid_leaf(const char *leaf)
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

#if defined(_WIN32)
bool platform_directory_wide_leaf(const char *leaf, wchar_t out[260], UNICODE_STRING *name)
{
    if (!platform_directory_valid_leaf(leaf)) return false;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, leaf, -1,
                                out, 260);
    if (n <= 1) return false;
    name->Buffer = out;
    name->Length = (USHORT)((n - 1) * sizeof(wchar_t));
    name->MaximumLength = (USHORT)(n * sizeof(wchar_t));
    return true;
}

static bool handle_exact_leaf(HANDLE handle, const char *leaf)
{
    wchar_t path[32768], wide[260];
    UNICODE_STRING name;
    if (!platform_directory_wide_leaf(leaf, wide, &name)) return false;
    DWORD n = GetFinalPathNameByHandleW(handle, path, 32768, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (!n || n >= 32768) return false;
    const wchar_t *separator = wcsrchr(path, L'\\');
    return separator && !wcscmp(separator + 1, wide);
}

bool platform_directory_child_exact_name(const struct platform_directory_child *child)
{
    return child && child->native != UINTPTR_MAX && handle_exact_leaf((HANDLE)child->native, child->leaf);
}

static enum platform_directory_result directory_transaction_open_child_access(
    struct platform_directory_transaction *parent, const char *leaf,
    ULONG disposition, struct platform_directory_transaction *child, bool namespace_rights)
{
    nt_create_file_fn create_file = platform_directory_resolve_nt_create_file();
    wchar_t wide[260]; UNICODE_STRING name;
    if (!create_file || !parent || !child || !platform_directory_wide_leaf(leaf, wide, &name))
        return PLATFORM_DIRECTORY_INVALID;
    struct platform_private_acl acl; platform_private_acl_init_empty(&acl);
    if (!platform_private_acl_create(&acl)) return PLATFORM_DIRECTORY_IO;
    OBJECT_ATTRIBUTES attributes;
    InitializeObjectAttributes(&attributes, &name, OBJ_CASE_INSENSITIVE,
        (HANDLE)parent->native, platform_private_acl_descriptor(&acl));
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
    if (result < 0 || handle == INVALID_HANDLE_VALUE) return platform_directory_nt_result(result);
    if (!platform_private_acl_validate_handle(handle, true)) {
        enum platform_directory_result refusal = PLATFORM_DIRECTORY_REFUSED;
        if (status.Information == FILE_CREATED && namespace_rights) {
            FILE_DISPOSITION_INFO remove = {.DeleteFile = TRUE};
            if (!SetFileInformationByHandle(handle, FileDispositionInfo, &remove, sizeof(remove)))
                refusal = PLATFORM_DIRECTORY_OUTCOME_UNKNOWN;
        }
        CloseHandle(handle);
        return refusal;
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
enum platform_directory_result platform_directory_transaction_create_child_namespace(
    struct platform_directory_transaction *parent, const char *leaf,
    struct platform_directory_transaction *child)
{
    platform_directory_transaction_init(child);
    return directory_transaction_open_child_access(parent, leaf, FILE_CREATE, child, true);
}

static enum platform_directory_result directory_bootstrap_windows(
    const char *canonical_parent, const char *leaf, bool create,
    struct platform_directory_transaction *child)
{
    struct platform_directory_path_pin pin = {0};
    if (!platform_directory_path_pin_parent(canonical_parent, &pin))
        return PLATFORM_DIRECTORY_REFUSED;

    struct platform_directory_transaction parent = platform_directory_path_pin_borrow_parent(&pin);
    enum platform_directory_result rc = platform_directory_transaction_open_child(&parent, leaf, create, child);
    if (rc == PLATFORM_DIRECTORY_OK && !handle_exact_leaf((HANDLE)child->native, leaf))
        rc = PLATFORM_DIRECTORY_REFUSED;
    if (rc == PLATFORM_DIRECTORY_OK && create && !platform_directory_transaction_flush(&parent))
        rc = PLATFORM_DIRECTORY_IO;
    /* A create may have reached the namespace. Release the capability on
     * failure and leave the entry for the caller to reconcile. */
    if (rc != PLATFORM_DIRECTORY_OK) platform_directory_transaction_close(child);
    platform_directory_path_pin_close(&pin);
    return rc;
}
#else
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
#endif

enum platform_directory_result platform_directory_transaction_bootstrap_child(
    const char *canonical_parent, const char *leaf, bool create,
    struct platform_directory_transaction *child)
{
    if (child) platform_directory_transaction_init(child);
    if (!child || !canonical_parent || !platform_directory_valid_leaf(leaf)) return PLATFORM_DIRECTORY_INVALID;
#if defined(_WIN32)
    return directory_bootstrap_windows(canonical_parent, leaf, create, child);
#else
    int parent = directory_bootstrap_parent(canonical_parent);
    if (parent < 0) return PLATFORM_DIRECTORY_REFUSED;
    enum platform_directory_result rc = platform_directory_open_child_at(parent, leaf, create, child);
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
