/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: inspect entries of a retained Windows directory by file identity. */
#ifndef ZCL_DIRECTORY_TRANSACTION_WINDOWS_SCAN_INTERNAL_H
#define ZCL_DIRECTORY_TRANSACTION_WINDOWS_SCAN_INTERNAL_H
static inline bool directory_namespace_same(const BY_HANDLE_FILE_INFORMATION *a,
                                            const BY_HANDLE_FILE_INFORMATION *b) {
    return a->dwVolumeSerialNumber == b->dwVolumeSerialNumber &&
           a->nFileIndexHigh == b->nFileIndexHigh &&
           a->nFileIndexLow == b->nFileIndexLow;
}
static inline HANDLE
directory_namespace_capable(struct platform_directory_transaction *d) {
    if (!d || d->native == UINTPTR_MAX) {
        errno = EINVAL;
        return INVALID_HANDLE_VALUE;
    }
    BY_HANDLE_FILE_INFORMATION before, after;
    if (!GetFileInformationByHandle((HANDLE)d->native, &before))
        return INVALID_HANDLE_VALUE;
    HANDLE h = INVALID_HANDLE_VALUE;
    if (!DuplicateHandle(GetCurrentProcess(), (HANDLE)d->native, GetCurrentProcess(),
                         &h, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return INVALID_HANDLE_VALUE;
    if (h != INVALID_HANDLE_VALUE && GetFileInformationByHandle(h, &after) &&
        directory_namespace_same(&before, &after) &&
        (after.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        !(after.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
        return h;
    if (h != INVALID_HANDLE_VALUE)
        CloseHandle(h);
    return INVALID_HANDLE_VALUE;
}
/* Decode only records fully contained in the aligned native response. */
static bool directory_namespace_entry(BYTE *buffer, size_t size, size_t offset,
                                      FILE_ID_BOTH_DIR_INFO **entry)
{
    size_t header = offsetof(FILE_ID_BOTH_DIR_INFO, FileName);
    if (offset > size || size - offset < header) {
        errno = EIO;
        return false;
    }
    FILE_ID_BOTH_DIR_INFO *found = (FILE_ID_BOTH_DIR_INFO *)(buffer + offset);
    if (found->FileNameLength % sizeof(wchar_t) != 0 ||
        found->FileNameLength > size - offset - header) {
        errno = EIO;
        return false;
    }
    *entry = found;
    return true;
}

static bool directory_namespace_next(const FILE_ID_BOTH_DIR_INFO *entry,
                                     size_t available, size_t *offset)
{
    size_t header = offsetof(FILE_ID_BOTH_DIR_INFO, FileName);
    if (entry->NextEntryOffset < header + entry->FileNameLength ||
        entry->NextEntryOffset % alignof(FILE_ID_BOTH_DIR_INFO) != 0 ||
        entry->NextEntryOffset > available - header) {
        errno = EIO;
        return false;
    }
    *offset += entry->NextEntryOffset;
    return true;
}

static bool directory_namespace_dot(const FILE_ID_BOTH_DIR_INFO *entry)
{
    size_t count = entry->FileNameLength / sizeof(wchar_t);
    return (count == 1u && entry->FileName[0] == L'.') ||
           (count == 2u && entry->FileName[0] == L'.' && entry->FileName[1] == L'.');
}

static bool directory_entries_permitted(HANDLE handle, const UNICODE_STRING *allowed)
{
    nt_query_directory_file_fn query = resolve_nt_query_directory_file();
    if (!query) return false;
    alignas(FILE_ID_BOTH_DIR_INFO) BYTE buffer[4096];
    BOOLEAN restart = TRUE;
    for (;;) {
        IO_STATUS_BLOCK io = {0};
        NTSTATUS status = query(handle, NULL, NULL, NULL, &io, buffer, sizeof(buffer),
            FileIdBothDirectoryInformation, TRUE, NULL, restart);
        restart = FALSE;
        if ((ULONG)status == 0x80000006u) return true; /* STATUS_NO_MORE_FILES */
        FILE_ID_BOTH_DIR_INFO *entry;
        if (status != 0 || io.Information > sizeof(buffer) ||
            !directory_namespace_entry(buffer, io.Information, 0, &entry) ||
            !entry->FileNameLength || entry->NextEntryOffset) return false;
        if (directory_namespace_dot(entry)) continue;
        if (!allowed || (entry->FileAttributes & (FILE_ATTRIBUTE_DIRECTORY |
                FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE)) ||
            entry->FileNameLength != allowed->Length ||
            memcmp(entry->FileName, allowed->Buffer, allowed->Length)) return false;
    }
}

static bool directory_empty_except_platform(
    const struct platform_directory_transaction *d, const char *allowed_regular_leaf)
{
    wchar_t wide[260];
    UNICODE_STRING allowed;
    if (allowed_regular_leaf &&
        !platform_directory_wide_leaf(allowed_regular_leaf, wide, &allowed)) return false;
    BY_HANDLE_FILE_INFORMATION before;
    if (!GetFileInformationByHandle(dh(d), &before) || !directory_plain_info(&before)) return false;
    /* A new cursor on the retained object is independent of other enumerations. */
    HANDLE scan = directory_reopen_id(d, &before, FILE_LIST_DIRECTORY);
    if (scan == INVALID_HANDLE_VALUE) return false;
    bool ok = directory_reopened_same(scan, &before) &&
              directory_entries_permitted(scan, allowed_regular_leaf ? &allowed : NULL);
    CloseHandle(scan);
    return ok;
}
#endif
