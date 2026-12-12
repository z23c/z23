/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Headless native acceptance for UTF-8 directory creation and enumeration. */
#include "platform/directory_compat.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fail(const char *message)
{
    fprintf(stderr, "FAIL: %s (win32=%lu)\n", message,
            (unsigned long)GetLastError());
    return 1;
}

static bool join_path(char *out, size_t capacity, const char *root,
                      const char *suffix)
{
    size_t root_size = strlen(root), suffix_size = strlen(suffix);
    if (root_size >= capacity || suffix_size >= capacity - root_size)
        return false;
    memcpy(out, root, root_size);
    memcpy(out + root_size, suffix, suffix_size + 1u);
    return true;
}

static void split_ticks(uint64_t ticks, int64_t *seconds,
                        uint32_t *nanoseconds)
{
    const uint64_t epoch = UINT64_C(116444736000000000);
    *seconds = ticks >= epoch
        ? (int64_t)((ticks - epoch) / UINT64_C(10000000))
        : -(int64_t)((epoch - ticks) / UINT64_C(10000000));
    *nanoseconds = (uint32_t)(ticks % UINT64_C(10000000)) * 100u;
}

static int check_directories(const char *root, const char *unicode,
                             const char *link, bool made_link)
{
    char canonical[4 * MAX_PATH];
    if (!platform_directory_canonical_real(unicode, canonical,
                                           sizeof(canonical)) ||
        !strstr(canonical, "20260101_000002-\xE9\x9B\xAA") ||
        (made_link && platform_directory_canonical_real(
                          link, canonical, sizeof(canonical))))
        return fail("canonical real-directory resolution");

    struct platform_directory_list list;
    if (!platform_directory_list_real_sorted(root, &list))
        return fail("enumeration");
    if (list.count != 2 || strcmp(list.entries[0].name, "20260101_000000") ||
        strcmp(list.entries[1].name, "20260101_000002-\xE9\x9B\xAA"))
        return fail("sorted real-directory filtering");
    platform_directory_list_free(&list);

    return 0;
}

static int read_reference_metadata(const wchar_t *plain_wide,
                                   BY_HANDLE_FILE_INFORMATION *info,
                                   FILE_BASIC_INFO *basic)
{
    HANDLE observed = CreateFileW(
        plain_wide, FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (observed == INVALID_HANDLE_VALUE ||
        !GetFileInformationByHandle(observed, info) ||
        !GetFileInformationByHandleEx(observed, FileBasicInfo, basic,
                                      sizeof(*basic))) {
        if (observed != INVALID_HANDLE_VALUE) CloseHandle(observed);
        return fail("regular-file reference metadata");
    }
    CloseHandle(observed);
    return 0;
}

static int check_regular_file(const char *root, const wchar_t *plain_wide,
                              BY_HANDLE_FILE_INFORMATION *reference,
                              uint64_t *reference_file_id)
{
    struct platform_directory_list list;
    if (!platform_directory_list_regular_sorted(root, &list))
        return fail("regular-file enumeration");
    BY_HANDLE_FILE_INFORMATION info = {0};
    FILE_BASIC_INFO basic = {0};
    if (read_reference_metadata(plain_wide, &info, &basic)) return 1;
    ULARGE_INTEGER modified = {
        .LowPart = info.ftLastWriteTime.dwLowDateTime,
        .HighPart = info.ftLastWriteTime.dwHighDateTime,
    };
    int64_t modified_seconds = 0, changed_seconds = 0;
    uint32_t modified_nanoseconds = 0, changed_nanoseconds = 0;
    split_ticks(modified.QuadPart, &modified_seconds, &modified_nanoseconds);
    split_ticks((uint64_t)basic.ChangeTime.QuadPart, &changed_seconds,
                &changed_nanoseconds);
    uint64_t file_id = ((uint64_t)info.nFileIndexHigh << 32) |
                       info.nFileIndexLow;
    if (list.count != 1 || strcmp(list.entries[0].name, "plain-file") ||
        !list.entries[0].snapshot_valid || list.entries[0].size != 3 ||
        list.entries[0].volume != info.dwVolumeSerialNumber ||
        list.entries[0].file_low != file_id ||
        list.entries[0].file_high != 0 ||
        list.entries[0].modified_seconds != modified_seconds ||
        list.entries[0].modified_nanoseconds != modified_nanoseconds ||
        list.entries[0].changed_seconds != changed_seconds ||
        list.entries[0].changed_nanoseconds != changed_nanoseconds)
        return fail("sorted regular-file filtering");
    platform_directory_list_free(&list);

    *reference = info;
    *reference_file_id = file_id;
    return 0;
}

/* One FILETIME tick before 1970 is second -1 plus 999999900 ns. */
static int set_directory_stamp(const wchar_t *path)
{
    HANDLE h = CreateFileW(path, FILE_WRITE_ATTRIBUTES | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return fail("open directory for timestamp");
    ULARGE_INTEGER tick = { .QuadPart = UINT64_C(116444736000000000) - 1 };
    FILETIME stamp = { tick.LowPart, tick.HighPart };
    BY_HANDLE_FILE_INFORMATION info;
    bool ok = GetFileInformationByHandle(h, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
        !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        SetFileTime(h, NULL, NULL, &stamp);
    if (!CloseHandle(h) || !ok) return fail("set directory timestamp");
    return 0;
}

static int check_combined_children(const char *root,
                                    BY_HANDLE_FILE_INFORMATION info,
                                    uint64_t file_id)
{
    struct platform_directory_list combined_directories = {0};
    struct platform_directory_list combined_files = {0};
    if (!platform_directory_list_children_sorted(
            root, &combined_directories, &combined_files))
        return fail("single-pass child enumeration");
    int rc = 0;
    if (combined_directories.count != 2 ||
        strcmp(combined_directories.entries[0].name, "20260101_000000") ||
        !combined_directories.entries[0].snapshot_valid ||
        combined_directories.entries[0].modified_seconds != -1 ||
        combined_directories.entries[0].modified_nanoseconds != 999999900u ||
        !combined_directories.entries[1].snapshot_valid ||
        strcmp(combined_directories.entries[1].name,
               "20260101_000002-\xE9\x9B\xAA") ||
        combined_files.count != 1 ||
        strcmp(combined_files.entries[0].name, "plain-file") ||
        !combined_files.entries[0].snapshot_valid ||
        combined_files.entries[0].size != 3 ||
        combined_files.entries[0].volume != info.dwVolumeSerialNumber ||
        combined_files.entries[0].file_low != file_id)
        rc = fail("single-pass sorted child filtering and timestamps");
    platform_directory_list_free(&combined_directories);
    platform_directory_list_free(&combined_files);

    return rc;
}

static int create_root(wchar_t *root_wide, char *root, int capacity)
{
    wchar_t temp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, temp) ||
        !GetTempFileNameW(temp, L"zdc", 0, root_wide) ||
        !DeleteFileW(root_wide))
        return fail("temporary name");
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, root_wide, -1,
                             root, capacity, NULL, NULL) ||
        !platform_directory_ensure(root, 0700))
        return fail("UTF-8 root creation");

    return 0;
}

static bool create_children(const char *root, char *alpha, char *unicode, char *plain)
{
    return join_path(alpha, 4 * MAX_PATH, root, "/20260101_000000") &&
           join_path(unicode, 4 * MAX_PATH, root, "/20260101_000002-\xE9\x9B\xAA") &&
           join_path(plain, 4 * MAX_PATH, root, "/plain-file") &&
           platform_directory_ensure(unicode, 0700) &&
           platform_directory_create(alpha, 0700) == 0 &&
           platform_directory_ensure(alpha, 0700);
}

int main(void)
{
    wchar_t root_wide[MAX_PATH];
    char root[4 * MAX_PATH];
    if (create_root(root_wide, root, sizeof(root))) return 1;

    char alpha[4 * MAX_PATH], unicode[4 * MAX_PATH], plain[4 * MAX_PATH];
    if (!create_children(root, alpha, unicode, plain))
        return fail("child creation");
    HANDLE file;
    wchar_t plain_wide[4 * MAX_PATH];
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, plain, -1, plain_wide,
                        4 * MAX_PATH);
    file = CreateFileW(plain_wide, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL, NULL);
    if (file == INVALID_HANDLE_VALUE) return fail("file fixture");
    DWORD written = 0;
    if (!WriteFile(file, "abc", 3, &written, NULL) || written != 3) {
        CloseHandle(file);
        return fail("file fixture bytes");
    }
    CloseHandle(file);

    wchar_t link_wide[4 * MAX_PATH], alpha_wide[4 * MAX_PATH];
    char link[4 * MAX_PATH];
    if (!join_path(link, sizeof(link), root, "/20260101_000001"))
        return fail("link path");
    MultiByteToWideChar(CP_UTF8, 0, link, -1, link_wide, 4 * MAX_PATH);
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, alpha, -1,
                             alpha_wide, 4 * MAX_PATH))
        return fail("directory path conversion");
    bool made_link = CreateSymbolicLinkW(link_wide, alpha_wide,
                                         SYMBOLIC_LINK_FLAG_DIRECTORY |
                                         SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE) != 0;

    BY_HANDLE_FILE_INFORMATION info = {0};
    uint64_t file_id = 0;
    int rc = check_directories(root, unicode, link, made_link) ||
             check_regular_file(root, plain_wide, &info, &file_id) ||
             set_directory_stamp(alpha_wide) ||
             check_combined_children(root, info, file_id);

    if (made_link) RemoveDirectoryW(link_wide);
    DeleteFileW(plain_wide);
    wchar_t unicode_wide[4 * MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, unicode, -1, unicode_wide, 4 * MAX_PATH);
    RemoveDirectoryW(unicode_wide);
    RemoveDirectoryW(alpha_wide);
    RemoveDirectoryW(root_wide);
    if (rc) return 1;
    puts("directory_compat_acceptance: PASS");
    return 0;
}
