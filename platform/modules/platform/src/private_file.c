/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: exclusive-create, lock, and durable-retire operations on a
 * single private file, portable across POSIX and Windows. */
/* realpath() reaches this TU only through the glibc fortify inline that
 * -D_FORTIFY_SOURCE=2 pulls in at -O1 and above; the build's
 * -D_POSIX_C_SOURCE=200809L declares it nowhere. Without this the file
 * compiles by accident of optimisation and breaks at -O0, under
 * -U_FORTIFY_SOURCE, and on any non-glibc libc. It must precede every
 * include: after them it does nothing. See platform/modules/util/src/hw_profile.c. */
#if !defined(_WIN32) && !defined(_DEFAULT_SOURCE)
#define _DEFAULT_SOURCE
#endif

#include "platform/private_file.h"
#include "platform/file_sync.h"
#include "platform/rename_compat.h"
#include "base/safe_alloc.h"

#include <stdatomic.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

static atomic_ulong g_pf_flush_events;

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include "platform/windows_path.h"
#include "private_acl_internal.h"

static HANDLE pf_handle(const struct platform_private_file *file) {
  return (HANDLE)file->native;
}

static bool pf_validate_owner_private(
    const struct platform_private_file *file) {
  if (!file || pf_handle(file) == INVALID_HANDLE_VALUE ||
      !platform_private_acl_validate_handle(pf_handle(file), false)) {
    fprintf(stderr, "[private_file] retained owner/private ACL validation refused\n");
    SetLastError(ERROR_ACCESS_DENIED);
    return false;
  }
  return true;
}
static bool pf_wide(const char *utf8, wchar_t out[32768]) {
  if (!utf8 || !utf8[0])
    return false;
  wchar_t plain[32768];
  int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8, -1, plain,
                              32768);
  if (n <= 0)
    return false;
  for (int i = 0; i < n - 1; i++)
    if (plain[i] == L'/')
      plain[i] = L'\\';
  if (wcsncmp(plain, L"\\\\?\\", 4) == 0) {
    wmemcpy(out, plain, (size_t)n);
    return true;
  }
  if (plain[0] == L'\\' && plain[1] == L'\\') {
    if ((size_t)n + 6 >= 32768)
      return false;
    wmemcpy(out, L"\\\\?\\UNC\\", 8);
    wmemcpy(out + 8, plain + 2, (size_t)n - 2);
    return true;
  }
  if (plain[0] && plain[1] == L':' && plain[2] == L'\\') {
    if ((size_t)n + 4 >= 32768)
      return false;
    wmemcpy(out, L"\\\\?\\", 4);
    wmemcpy(out + 4, plain, (size_t)n);
    return true;
  }
  wmemcpy(out, plain, (size_t)n);
  return true;
}

void platform_private_file_init(struct platform_private_file *file) {
  if (file) {
    file->native = (uintptr_t)INVALID_HANDLE_VALUE;
    file->locked = false;
  }
}

static bool pf_open(const char *path, DWORD creation, DWORD share,
                    struct platform_private_file *file) {
  wchar_t wide[32768];
  if (!file || !pf_wide(path, wide))
    return false;
  SECURITY_ATTRIBUTES security = {.nLength = sizeof(security)};
  if (creation == CREATE_NEW) {
    security.lpSecurityDescriptor = platform_private_acl_file_descriptor();
    if (!security.lpSecurityDescriptor) return false;
  }
  HANDLE h = CreateFileW(wide, GENERIC_READ | GENERIC_WRITE | DELETE,
                         share, security.lpSecurityDescriptor ? &security : NULL,
                         creation,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT |
                             FILE_FLAG_OVERLAPPED,
                         NULL);
  if (h == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION info = {0};
  if (!GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    CloseHandle(h);
    return false;
  }
  file->native = (uintptr_t)h;
  return true;
}

bool platform_private_file_create(const char *path,
                                  struct platform_private_file *file) {
  return pf_open(path, CREATE_NEW, FILE_SHARE_READ, file);
}
static bool pf_create_locked(const char *path,
                                         struct platform_private_file *file) {
  if (!path || !file || file->native != (uintptr_t)INVALID_HANDLE_VALUE ||
      file->locked || !platform_private_file_create(path, file))
    return false;
  OVERLAPPED ov = {0};
  if (!LockFileEx(pf_handle(file),
                  LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                  UINT32_MAX, UINT32_MAX, &ov)) {
    platform_private_file_close(file);
    return false;
  }
  file->locked = true;
  return true;
}

bool platform_private_file_open_locked(const char *path,
                                       struct platform_private_file *file) {
  if (!pf_open(path, OPEN_EXISTING, FILE_SHARE_READ, file))
    return false;
  OVERLAPPED ov = {0};
  if (!LockFileEx(pf_handle(file),
                  LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                  UINT32_MAX, UINT32_MAX, &ov)) {
    platform_private_file_close(file);
    return false;
  }
  file->locked = true;
  return true;
}

bool platform_private_file_open_locked_create(
    const char *path, struct platform_private_file *file) {
  if (platform_private_file_create(path, file)) {
    OVERLAPPED ov = {0};
    if (LockFileEx(pf_handle(file),
                   LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                   UINT32_MAX, UINT32_MAX, &ov)) {
      file->locked = true;
      return true;
    }
    platform_private_file_close(file);
    return false;
  }
  return platform_private_file_open_locked(path, file);
}

/* Waiting exclusive acquisition. The nonblocking pair above gets its
 * exclusion from the CreateFileW share mode, so a second opener is refused at
 * open time and never reaches the byte-range lock. A waiting lock lets every
 * access requested by pf_open() be shared and takes exclusion solely from the
 * whole-file LockFileEx range.
 *
 * Use bounded-cadence immediate attempts instead of one pending LockFileEx.
 * Native Windows completes the pending form after an unlock, but Wine 11.11
 * leaves that request pending after the owner closes its handle. The immediate
 * form has the same exclusive-lock semantics on both runtimes and keeps each
 * attempt cancel-free. A waited lock file must never be mixed with the
 * nonblocking pair on the same path: their share modes are incompatible. */
static bool pf_lock_wait(struct platform_private_file *file) {
  for (;;) {
    OVERLAPPED ov = {0};
    if (LockFileEx(pf_handle(file),
                   LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0,
                   UINT32_MAX, UINT32_MAX, &ov)) {
      file->locked = true;
      return true;
    }
    DWORD error = GetLastError();
    if (error != ERROR_LOCK_VIOLATION) {
      SetLastError(error);
      return false;
    }
    Sleep(10);
  }
}

bool platform_private_file_open_locked_wait(
    const char *path, struct platform_private_file *file) {
  /* pf_open requests DELETE as well as read/write access. Windows requires
   * every requested access class to be shared by every existing handle;
   * omitting FILE_SHARE_DELETE makes a contender fail in CreateFileW before
   * it can wait in LockFileEx. */
  if (!pf_open(path, OPEN_EXISTING,
               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, file))
    return false;
  if (!pf_lock_wait(file)) {
    DWORD error = GetLastError();
    platform_private_file_close(file);
    SetLastError(error);
    return false;
  }
  return true;
}

bool platform_private_file_open_locked_create_wait(
    const char *path, struct platform_private_file *file) {
  if (pf_open(path, CREATE_NEW,
              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, file)) {
    if (pf_lock_wait(file))
      return true;
    DWORD error = GetLastError();
    platform_private_file_close(file);
    SetLastError(error);
    return false;
  }
  return platform_private_file_open_locked_wait(path, file);
}

static enum platform_observation_result pf_open_observation(const char *path,
                                           struct platform_private_file *file) {
  wchar_t wide[32768];
  if (!file || !pf_wide(path, wide))
    return PLATFORM_OBSERVATION_ERROR;
  HANDLE h = CreateFileW(wide, GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT |
                             FILE_FLAG_OVERLAPPED, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return PLATFORM_OBSERVATION_ERROR;
  BY_HANDLE_FILE_INFORMATION info = {0};
  if (!GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    CloseHandle(h);
    return PLATFORM_OBSERVATION_ERROR;
  }
  file->native = (uintptr_t)h;
  OVERLAPPED ov = {0};
  if (!LockFileEx(h, LOCKFILE_FAIL_IMMEDIATELY, 0,
                  UINT32_MAX, UINT32_MAX, &ov)) {
    DWORD error = GetLastError();
    platform_private_file_close(file);
    SetLastError(error);
    return error == ERROR_LOCK_VIOLATION ? PLATFORM_OBSERVATION_BUSY : PLATFORM_OBSERVATION_ERROR;
  }
  file->locked = true;
  return PLATFORM_OBSERVATION_OK;
}

void platform_private_file_close(struct platform_private_file *file) {
  if (!file || pf_handle(file) == INVALID_HANDLE_VALUE)
    return;
  if (file->locked) {
    OVERLAPPED ov = {0};
    (void)UnlockFileEx(pf_handle(file), 0, UINT32_MAX, UINT32_MAX, &ov);
  }
  CloseHandle(pf_handle(file));
  platform_private_file_init(file);
}

bool platform_private_file_size(struct platform_private_file *file,
                                uint64_t *size) {
  LARGE_INTEGER value;
  if (!file || !size || !GetFileSizeEx(pf_handle(file), &value) ||
      value.QuadPart < 0)
    return false;
  *size = (uint64_t)value.QuadPart;
  return true;
}

bool platform_private_file_truncate(struct platform_private_file *file,
                                    uint64_t size) {
  if (size > INT64_MAX)
    return false;
  LARGE_INTEGER pos = {.QuadPart = (LONGLONG)size};
  return SetFilePointerEx(pf_handle(file), pos, NULL, FILE_BEGIN) &&
         SetEndOfFile(pf_handle(file));
}

static bool pf_io(struct platform_private_file *file, void *data, size_t size,
                  uint64_t offset, bool write) {
  unsigned char *p = data;
  size_t done = 0;
  while (done < size) {
    DWORD part = size - done > UINT32_MAX ? UINT32_MAX : (DWORD)(size - done),
          amount = 0;
    uint64_t at = offset + done;
    if (at < offset || (uint64_t)part > UINT64_MAX - at)
      return false;
    OVERLAPPED ov = {0};
    ov.Offset = (DWORD)at;
    ov.OffsetHigh = (DWORD)(at >> 32);
    BOOL ok = write ? WriteFile(pf_handle(file), p + done, part, &amount, &ov)
                    : ReadFile(pf_handle(file), p + done, part, &amount, &ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING)
      ok = GetOverlappedResult(pf_handle(file), &ov, &amount, TRUE);
    if (!ok || amount == 0)
      return false;
    done += amount;
  }
  return true;
}

bool platform_private_file_read_at(struct platform_private_file *f, void *d,
                                   size_t s, uint64_t o) {
  return pf_io(f, d, s, o, false);
}
bool platform_private_file_write_at(struct platform_private_file *f,
                                    const void *d, size_t s, uint64_t o) {
  return pf_io(f, (void *)d, s, o, true);
}
bool platform_private_file_flush(struct platform_private_file *f) {
  atomic_fetch_add(&g_pf_flush_events, 1);
  return FlushFileBuffers(pf_handle(f)) != 0;
}
bool platform_private_file_mark_executable(struct platform_private_file *f) {
  BY_HANDLE_FILE_INFORMATION info = {0};
  return f && pf_handle(f) != INVALID_HANDLE_VALUE &&
         GetFileInformationByHandle(pf_handle(f), &info) &&
         (info.dwFileAttributes &
          (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

/* Older Windows headers omit the Ex classes or the Flags union member. */
#define PF_FILE_RENAME_INFO_EX ((FILE_INFO_BY_HANDLE_CLASS)22)
#define PF_FILE_DISPOSITION_INFO_EX ((FILE_INFO_BY_HANDLE_CLASS)21)
#define PF_RENAME_FLAG_REPLACE_IF_EXISTS 0x00000001u
#define PF_RENAME_FLAG_POSIX_SEMANTICS 0x00000002u
#define PF_DISPOSITION_FLAG_DELETE 0x00000001u
#define PF_DISPOSITION_FLAG_POSIX_SEMANTICS 0x00000002u

struct pf_rename_info_ex {
  DWORD Flags;
  HANDLE RootDirectory;
  DWORD FileNameLength;
  WCHAR FileName[1];
};

struct pf_disposition_info_ex {
  DWORD Flags;
};

_Static_assert(offsetof(struct pf_rename_info_ex, Flags) ==
               offsetof(FILE_RENAME_INFO, ReplaceIfExists));
_Static_assert(offsetof(struct pf_rename_info_ex, RootDirectory) ==
               offsetof(FILE_RENAME_INFO, RootDirectory));
_Static_assert(offsetof(struct pf_rename_info_ex, FileNameLength) ==
               offsetof(FILE_RENAME_INFO, FileNameLength));
_Static_assert(offsetof(struct pf_rename_info_ex, FileName) ==
               offsetof(FILE_RENAME_INFO, FileName));
_Static_assert(sizeof(struct pf_rename_info_ex) == sizeof(FILE_RENAME_INFO));
_Static_assert(alignof(struct pf_rename_info_ex) == alignof(FILE_RENAME_INFO));
_Static_assert(sizeof(struct pf_disposition_info_ex) == sizeof(DWORD));

static bool pf_file_info_unsupported(DWORD error) {
  return error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_SUPPORTED;
}

static bool pf_replace_handle(HANDLE handle, struct pf_rename_info_ex *info,
                              DWORD size) {
  info->Flags = PF_RENAME_FLAG_REPLACE_IF_EXISTS | PF_RENAME_FLAG_POSIX_SEMANTICS;
  if (SetFileInformationByHandle(handle, PF_FILE_RENAME_INFO_EX, info, size))
    return true;
  if (!pf_file_info_unsupported(GetLastError())) return false;
  /* Legacy reads ReplaceIfExists from the first byte of Flags. */
  info->Flags = TRUE;
  return SetFileInformationByHandle(handle, FileRenameInfo, info, size) != 0;
}

bool platform_private_file_replace(struct platform_private_file *f,
                                   const char *staging_path,
                                   const char *destination_path) {
  (void)staging_path;
  wchar_t destination[32768];
  if (!f || pf_handle(f) == INVALID_HANDLE_VALUE ||
      !pf_wide(destination_path, destination) ||
      !platform_private_file_flush(f))
    return false;
  size_t bytes = wcslen(destination) * sizeof(*destination);
  if (bytes > UINT32_MAX - sizeof(struct pf_rename_info_ex))
    return false;
  size_t allocation = sizeof(struct pf_rename_info_ex) + bytes;
  struct pf_rename_info_ex *rename_info =
      zcl_calloc(1, allocation, "private_file_rename_info");
  if (!rename_info)
    return false;
  rename_info->FileNameLength = (DWORD)bytes;
  memcpy(rename_info->FileName, destination, bytes);
  bool ok = pf_replace_handle(pf_handle(f), rename_info, (DWORD)allocation);
  DWORD error = ok ? ERROR_SUCCESS : GetLastError();
  free(rename_info);
  if (ok)
    platform_private_file_close(f);
  else
    SetLastError(error);
  return ok;
}
static bool pf_publish_no_clobber(
    struct platform_private_file *f, const char *staging_path,
    const char *destination_path, bool *already_exists)
{
  (void)staging_path;
  if (already_exists) *already_exists = false;
  wchar_t destination[32768];
  if (!f || pf_handle(f) == INVALID_HANDLE_VALUE || !already_exists ||
      !pf_wide(destination_path, destination) ||
      !platform_private_file_flush(f)) return false;
  size_t bytes = wcslen(destination) * sizeof(*destination);
  if (bytes > UINT32_MAX - sizeof(FILE_RENAME_INFO)) return false;
  size_t allocation = sizeof(FILE_RENAME_INFO) + bytes;
  FILE_RENAME_INFO *info = zcl_calloc(1, allocation, "private_file_publish");
  if (!info) return false;
  info->ReplaceIfExists = FALSE;
  info->FileNameLength = (DWORD)bytes;
  memcpy(info->FileName, destination, bytes);
  bool ok = SetFileInformationByHandle(pf_handle(f), FileRenameInfo,
                                       info, (DWORD)allocation) != 0;
  DWORD error = ok ? ERROR_SUCCESS : GetLastError();
  free(info);
  if (ok) platform_private_file_close(f);
  else *already_exists = error == ERROR_ALREADY_EXISTS ||
                         error == ERROR_FILE_EXISTS;
  return ok || *already_exists;
}

static bool pf_retire_legacy(struct platform_private_file *f) {
  wchar_t name[32768];
  HANDLE handle = pf_handle(f);
  DWORD n = GetFinalPathNameByHandleW(handle, name, 32768,
                                     FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  if (!n) return false;
  if (n >= 32768) {
    SetLastError(ERROR_INSUFFICIENT_BUFFER);
    return false;
  }
  FILE_DISPOSITION_INFO disposition = {.DeleteFile = TRUE};
  if (!SetFileInformationByHandle(handle, FileDispositionInfo,
                                  &disposition, sizeof(disposition)))
    return false;
  platform_private_file_close(f);
  /* Legacy deletion can leave the name delete-pending until the last reader closes. */
  if (GetFileAttributesW(name) != INVALID_FILE_ATTRIBUTES) {
    SetLastError(ERROR_DELETE_PENDING);
    return false;
  }
  DWORD error = GetLastError();
  return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

bool platform_private_file_retire(struct platform_private_file *f,
                                  const char *path) {
  (void)path;
  struct pf_disposition_info_ex posix = {
      .Flags = PF_DISPOSITION_FLAG_DELETE | PF_DISPOSITION_FLAG_POSIX_SEMANTICS};
  if (!SetFileInformationByHandle(pf_handle(f), PF_FILE_DISPOSITION_INFO_EX,
                                  &posix, sizeof(posix))) {
    if (!pf_file_info_unsupported(GetLastError())) return false;
    return pf_retire_legacy(f);
  }
  /* Close the deleting handle before the parent barrier. */
  platform_private_file_close(f);
  return true;
}

bool platform_private_file_retire_if_identity(
    struct platform_private_file *f, const char *path,
    const struct platform_private_file_identity *expected) {
  struct platform_private_file_identity actual;
  if (!expected || !platform_private_file_identity(f, &actual) ||
      actual.volume != expected->volume || actual.file != expected->file)
    return false;
  return platform_private_file_retire(f, path);
}

bool platform_private_file_identity(struct platform_private_file *f,
                                    struct platform_private_file_identity *id) {
  BY_HANDLE_FILE_INFORMATION i;
  if (!f || !id || !GetFileInformationByHandle(pf_handle(f), &i))
    return false;
  id->volume = i.dwVolumeSerialNumber;
  id->file = ((uint64_t)i.nFileIndexHigh << 32) | i.nFileIndexLow;
  return true;
}

static bool pf_resolve_input_refused(const char *path, wchar_t *input) {
  if (!path || !(path[0] && path[1] == ':' &&
                 (path[2] == '\\' || path[2] == '/')))
    return true;
  if (!pf_wide(path, input))
    return true;
  return false;
}

static wchar_t *pf_wide_leaf(wchar_t *input) {
  wchar_t *leaf = wcsrchr(input, L'\\');
  wchar_t *slash = wcsrchr(input, L'/');
  if (!leaf || (slash && slash > leaf))
    leaf = slash;
  return leaf;
}

static bool pf_leaf_name_refused(const wchar_t *leaf) {
  if (!leaf || !leaf[1] || wcscmp(leaf + 1, L".") == 0 ||
      wcscmp(leaf + 1, L"..") == 0)
    return true;
  return false;
}

static bool pf_leaf_chars_refused(const wchar_t *leaf, size_t leaf_length) {
  if (leaf[leaf_length] == L'.' || leaf[leaf_length] == L' ' ||
      wcspbrk(leaf + 1, L"<>:\"/\\|?*") != NULL)
    return true;
  return false;
}

static bool pf_leaf_reserved_name(const wchar_t *leaf) {
  wchar_t reserved[16];
  size_t stem = wcscspn(leaf + 1, L".");
  if (stem < sizeof(reserved) / sizeof(reserved[0])) {
    for (size_t i = 0; i < stem; ++i)
      reserved[i] = (wchar_t)towupper(leaf[1 + i]);
    reserved[stem] = L'\0';
    if (wcscmp(reserved, L"CON") == 0 || wcscmp(reserved, L"PRN") == 0 ||
        wcscmp(reserved, L"AUX") == 0 || wcscmp(reserved, L"NUL") == 0 ||
        (stem == 4 && (wcsncmp(reserved, L"COM", 3) == 0 ||
                       wcsncmp(reserved, L"LPT", 3) == 0) &&
         reserved[3] >= L'1' && reserved[3] <= L'9'))
      return true;
  }
  return false;
}

static bool pf_leaf_drive_root(const wchar_t *input, const wchar_t *leaf) {
  return (leaf == input + 2 && input[1] == L':') ||
         (leaf == input + 6 && wcsncmp(input, L"\\\\?\\", 4) == 0 &&
          input[5] == L':');
}

static void pf_cut_to_parent(wchar_t *leaf, bool drive_root) {
  *leaf = L'\0';
  if (drive_root) {
    leaf[0] = L'\\';
    leaf[1] = L'\0';
  }
}

static bool pf_reject_non_directory(HANDLE h) {
  BY_HANDLE_FILE_INFORMATION info;
  if (h == INVALID_HANDLE_VALUE || !GetFileInformationByHandle(h, &info) ||
      !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
    if (h != INVALID_HANDLE_VALUE)
      CloseHandle(h);
    return true;
  }
  return false;
}

static bool pf_parent_utf8_refused(const wchar_t *full, char *parent,
                                   size_t ps) {
  if (wcsncmp(full, L"\\\\?\\UNC\\", 8) == 0) {
    wchar_t unc[32768] = L"\\\\";
    size_t length = wcslen(full + 8);
    if (length + 3 >= 32768)
      return true;
    wmemcpy(unc + 2, full + 8, length + 1);
    if (!platform_windows_copy_utf8(unc, parent, ps))
      return true;
  } else {
    const wchar_t *canonical =
        wcsncmp(full, L"\\\\?\\", 4) == 0 ? full + 4 : full;
    if (!platform_windows_copy_utf8(canonical, parent, ps))
      return true;
  }
  return false;
}

bool platform_private_path_resolve(const char *path, char *resolved, size_t rs,
                                   char *parent, size_t ps) {
  wchar_t input[32768], full[32768];
  if (pf_resolve_input_refused(path, input))
    return false;
  wchar_t *leaf = pf_wide_leaf(input);
  if (pf_leaf_name_refused(leaf))
    return false;
  wchar_t leaf_copy[32768];
  size_t leaf_length = wcslen(leaf + 1);
  if (leaf_length >= 32768)
    return false;
  if (pf_leaf_chars_refused(leaf, leaf_length))
    return false;
  if (pf_leaf_reserved_name(leaf))
    return false;
  wmemcpy(leaf_copy, leaf + 1, leaf_length + 1);
  bool drive_root = pf_leaf_drive_root(input, leaf);
  pf_cut_to_parent(leaf, drive_root);
  HANDLE h = CreateFileW(
      input, FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      NULL);
  if (pf_reject_non_directory(h))
    return false;
  DWORD n = GetFinalPathNameByHandleW(h, full, 32768,
                                      FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
  CloseHandle(h);
  if (!n || n >= 32768)
    return false;
  if (pf_parent_utf8_refused(full, parent, ps))
    return false;
  size_t used = strlen(parent);
  char leaf_utf8[32768];
  if (!platform_windows_copy_utf8(leaf_copy, leaf_utf8, sizeof(leaf_utf8)))
    return false;
  int wrote = snprintf(resolved, rs, "%s\\%s", parent, leaf_utf8);
  return wrote > 0 && (size_t)wrote < rs && used > 0;
}

bool platform_private_path_absent(const char *path) {
  wchar_t w[32768];
  if (!pf_wide(path, w))
    return false;
  DWORD a = GetFileAttributesW(w);
  if (a != INVALID_FILE_ATTRIBUTES)
    return false;
  DWORD error = GetLastError();
  return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
}

static bool pf_link_source_refused(
    const wchar_t *ws, const struct platform_private_file_identity *sid) {
  HANDLE source =
      CreateFileW(ws, FILE_READ_ATTRIBUTES,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                  OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  BY_HANDLE_FILE_INFORMATION source_info = {0};
  bool source_ok = source != INVALID_HANDLE_VALUE &&
                   GetFileInformationByHandle(source, &source_info) &&
                   (source_info.dwFileAttributes &
                    (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
                   source_info.dwVolumeSerialNumber == sid->volume &&
                   (((uint64_t)source_info.nFileIndexHigh << 32) |
                    source_info.nFileIndexLow) == sid->file;
  if (source != INVALID_HANDLE_VALUE)
    CloseHandle(source);
  return !source_ok;
}

static bool pf_link_identity_matches(
    HANDLE h, const struct platform_private_file_identity *sid) {
  BY_HANDLE_FILE_INFORMATION info = {0};
  bool ok = GetFileInformationByHandle(h, &info) &&
            (info.dwFileAttributes &
             (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
  struct platform_private_file_identity did = {
      .volume = info.dwVolumeSerialNumber,
      .file = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow};
  bool identity_matches = ok && did.volume == sid->volume &&
                          did.file == sid->file;
  return identity_matches;
}

bool platform_private_file_link_no_clobber(
    const char *s, const char *d,
    const struct platform_private_file_identity *sid, bool *same) {
  if (!sid || !same)
    return false;
  wchar_t ws[32768], wd[32768];
  *same = false;
  if (!pf_wide(s, ws) || !pf_wide(d, wd))
    return false;
  if (pf_link_source_refused(ws, sid))
    return false;
  bool created = CreateHardLinkW(wd, ws, NULL) != 0;
  DWORD link_error = created ? ERROR_SUCCESS : GetLastError();
  if (!created && link_error != ERROR_ALREADY_EXISTS &&
      link_error != ERROR_FILE_EXISTS)
    return false;
  HANDLE h =
      CreateFileW(wd, FILE_READ_ATTRIBUTES,
                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                  OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h == INVALID_HANDLE_VALUE)
    return false;
  bool identity_matches = pf_link_identity_matches(h, sid);
  *same = !created && identity_matches;
  if (created && !identity_matches) {
    FILE_DISPOSITION_INFO disposition = {.DeleteFile = TRUE};
    (void)SetFileInformationByHandle(h, FileDispositionInfo, &disposition,
                                     sizeof(disposition));
  }
  CloseHandle(h);
  return identity_matches;
}

bool platform_private_file_unlink_missing_ok(const char *path) {
  wchar_t w[32768];
  if (!pf_wide(path, w))
    return false;
  return DeleteFileW(w) || GetLastError() == ERROR_FILE_NOT_FOUND;
}

bool platform_private_parent_flush(const char *parent) {
  atomic_fetch_add(&g_pf_flush_events, 1);
  wchar_t w[32768];
  if (!pf_wide(parent, w))
    return false;
  HANDLE h = CreateFileW(
      w, FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      NULL);
  if (h == INVALID_HANDLE_VALUE)
    return false;
  BY_HANDLE_FILE_INFORMATION info = {0};
  BOOL ok = GetFileInformationByHandle(h, &info) &&
            (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
            (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
  CloseHandle(h);
  /* Windows has no supported directory fsync. The hardlink is the recovery
   * record; this barrier revalidates that its canonical parent was not
   * replaced by a reparse point before the database transition. */
  return ok;
}

#else
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1u << 0)
#endif
long syscall(long number, ...);
#endif

/* realpath() is POSIX but glibc hides its declaration when a strict C23
 * translation unit selects only _POSIX_C_SOURCE. Keep the platform seam
 * self-contained instead of changing feature macros for every caller. */
char *realpath(const char *restrict path, char *restrict resolved_path);

void platform_private_file_init(struct platform_private_file *f) {
  if (f) {
    f->native = (uintptr_t)-1;
    f->locked = false;
  }
}
static int pf_fd(const struct platform_private_file *f) {
  return (int)f->native;
}
static bool pf_validate_owner_private(
    const struct platform_private_file *file) {
  struct stat info;
  if (!file || pf_fd(file) < 0 || fstat(pf_fd(file), &info) != 0) {
    fprintf(stderr, "[private_file] retained file privacy inspection failed\n");
    return false;
  }
  if (!S_ISREG(info.st_mode) || info.st_uid != geteuid() ||
      (info.st_mode & 07777) != 0600) {
    fprintf(stderr, "[private_file] retained owner/mode0600 validation refused\n");
    errno = EPERM;
    return false;
  }
  return true;
}
bool platform_private_file_create(const char *p,
                                  struct platform_private_file *f) {
  int fd = open(p, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0)
    return false;
  f->native = (uintptr_t)fd;
  return true;
}
static bool pf_create_locked(const char *path,
                                         struct platform_private_file *file) {
  if (!path || !file || file->native != (uintptr_t)-1 || file->locked ||
      !platform_private_file_create(path, file))
    return false;
  if (flock(pf_fd(file), LOCK_EX | LOCK_NB) != 0) {
    platform_private_file_close(file);
    return false;
  }
  file->locked = true;
  return true;
}
bool platform_private_file_open_locked(const char *p,
                                       struct platform_private_file *f) {
  int fd = open(p, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  if (flock(fd, LOCK_EX | LOCK_NB)) {
    close(fd);
    return false;
  }
  f->native = (uintptr_t)fd;
  f->locked = true;
  return true;
}
bool platform_private_file_open_locked_create(
    const char *p, struct platform_private_file *f) {
  if (platform_private_file_create(p, f)) {
    if (flock(pf_fd(f), LOCK_EX | LOCK_NB) == 0) {
      f->locked = true;
      return true;
    }
    platform_private_file_close(f);
    return false;
  }
  return platform_private_file_open_locked(p, f);
}
/* Waiting exclusive acquisition: the same advisory whole-file flock as the
 * nonblocking pair, without LOCK_NB, retried across signal interruption.  The
 * kernel still releases it if the holder dies. */
static bool pf_lock_wait(struct platform_private_file *f) {
  int rc;
  do {
    rc = flock(pf_fd(f), LOCK_EX);
  } while (rc != 0 && errno == EINTR);
  if (rc != 0)
    return false;
  f->locked = true;
  return true;
}
bool platform_private_file_open_locked_wait(const char *p,
                                            struct platform_private_file *f) {
  int fd = open(p, O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return false;
  f->native = (uintptr_t)fd;
  if (!pf_lock_wait(f)) {
    platform_private_file_close(f);
    return false;
  }
  return true;
}
bool platform_private_file_open_locked_create_wait(
    const char *p, struct platform_private_file *f) {
  if (platform_private_file_create(p, f)) {
    if (pf_lock_wait(f))
      return true;
    platform_private_file_close(f);
    return false;
  }
  return platform_private_file_open_locked_wait(p, f);
}
static enum platform_observation_result pf_open_observation(const char *path,
                                           struct platform_private_file *file) {
  if (!file)
    return PLATFORM_OBSERVATION_ERROR;
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0)
    return PLATFORM_OBSERVATION_ERROR;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    int error = errno;
    close(fd);
    errno = error;
    return PLATFORM_OBSERVATION_ERROR;
  }
  if (flock(fd, LOCK_SH | LOCK_NB) != 0) {
    int error = errno;
    close(fd);
    errno = error;
    return error == EWOULDBLOCK || error == EAGAIN ? PLATFORM_OBSERVATION_BUSY : PLATFORM_OBSERVATION_ERROR;
  }
  file->native = (uintptr_t)fd;
  file->locked = true;
  return PLATFORM_OBSERVATION_OK;
}

void platform_private_file_close(struct platform_private_file *f) {
  if (f && (int)f->native >= 0) {
    close(pf_fd(f));
    platform_private_file_init(f);
  }
}
bool platform_private_file_size(struct platform_private_file *f, uint64_t *s) {
  struct stat st;
  if (!s || fstat(pf_fd(f), &st) || !S_ISREG(st.st_mode) || st.st_size < 0)
    return false;
  *s = (uint64_t)st.st_size;
  return true;
}
bool platform_private_file_truncate(struct platform_private_file *f,
                                    uint64_t s) {
  return s <= INT64_MAX && !ftruncate(pf_fd(f), (off_t)s);
}
static bool pf_io(struct platform_private_file *f, void *d, size_t s,
                  uint64_t o, bool w) {
  size_t n = 0;
  while (n < s) {
    ssize_t x = w ? pwrite(pf_fd(f), (char *)d + n, s - n, (off_t)(o + n))
                  : pread(pf_fd(f), (char *)d + n, s - n, (off_t)(o + n));
    if (x < 0 && errno == EINTR)
      continue;
    if (x <= 0)
      return false;
    n += (size_t)x;
  }
  return true;
}
bool platform_private_file_read_at(struct platform_private_file *f, void *d,
                                   size_t s, uint64_t o) {
  return pf_io(f, d, s, o, false);
}
bool platform_private_file_write_at(struct platform_private_file *f,
                                    const void *d, size_t s, uint64_t o) {
  return pf_io(f, (void *)d, s, o, true);
}
bool platform_private_file_flush(struct platform_private_file *f) {
  atomic_fetch_add(&g_pf_flush_events, 1);
  return fsync(pf_fd(f)) == 0;
}
bool platform_private_file_mark_executable(struct platform_private_file *f) {
  return f && fchmod(pf_fd(f), 0755) == 0;
}
bool platform_private_file_replace(struct platform_private_file *f,
                                   const char *staging_path,
                                   const char *destination_path) {
  struct stat held, named;
  if (!f || !staging_path || !destination_path) {
    errno = EINVAL;
    return false;
  }
  if (fstat(pf_fd(f), &held) != 0 || lstat(staging_path, &named) != 0)
    return false;
  if (!S_ISREG(held.st_mode) || !S_ISREG(named.st_mode)) {
    errno = EINVAL;
    return false;
  }
  if (held.st_dev != named.st_dev || held.st_ino != named.st_ino) {
    errno = ESTALE;
    return false;
  }
  if (!platform_private_file_flush(f) || rename(staging_path, destination_path))
    return false;
  platform_private_file_close(f);
  return true;
}
static bool pf_publish_no_clobber(
    struct platform_private_file *f, const char *staging_path,
    const char *destination_path, bool *already_exists)
{
  if (already_exists) *already_exists = false;
  struct stat held, named;
  if (!f || !staging_path || !destination_path || !already_exists ||
      fstat(pf_fd(f), &held) != 0 || lstat(staging_path, &named) != 0 ||
      !S_ISREG(held.st_mode) || !S_ISREG(named.st_mode) ||
      held.st_dev != named.st_dev || held.st_ino != named.st_ino ||
      !platform_private_file_flush(f)) return false;
  if (platform_renameat_noreplace(AT_FDCWD, staging_path, AT_FDCWD,
                                  destination_path) == 0) {
    platform_private_file_close(f);
    return true;
  }
  *already_exists = errno == EEXIST;
  return *already_exists;
}
bool platform_private_file_retire(struct platform_private_file *f,
                                  const char *path) {
  struct stat held, named;
  if (!f || !path || fstat(pf_fd(f), &held) != 0 ||
      lstat(path, &named) != 0 || !S_ISREG(held.st_mode) ||
      !S_ISREG(named.st_mode) || held.st_dev != named.st_dev ||
      held.st_ino != named.st_ino || unlink(path) != 0)
    return false;
  platform_private_file_close(f);
  return true;
}
bool platform_private_file_retire_if_identity(
    struct platform_private_file *f, const char *path,
    const struct platform_private_file_identity *expected) {
  struct platform_private_file_identity actual;
  if (!path || !expected || !platform_private_file_identity(f, &actual) ||
      actual.volume != expected->volume || actual.file != expected->file)
    return false;
#if defined(__linux__) || defined(__APPLE__)
  static _Atomic unsigned long long sequence;
  char quarantine[4096];
  unsigned long long value = atomic_fetch_add_explicit(
      &sequence, 1, memory_order_relaxed);
  int n = snprintf(quarantine, sizeof(quarantine), "%s.z23-retire.%ld.%llu",
                   path, (long)getpid(), value);
  if (n <= 0 || (size_t)n >= sizeof(quarantine))
    return false;
  if (platform_renameat_noreplace(AT_FDCWD, path, AT_FDCWD,
                                  quarantine) != 0)
    return false;
  struct stat moved, held;
  bool same = lstat(quarantine, &moved) == 0 && fstat(pf_fd(f), &held) == 0 &&
              S_ISREG(moved.st_mode) && moved.st_dev == held.st_dev &&
              moved.st_ino == held.st_ino;
  if (same)
    return unlink(quarantine) == 0;
  /* A substituted pathname was moved, not deleted. Restore it only without
   * clobbering any concurrently recreated original name. */
  (void)platform_renameat_noreplace(AT_FDCWD, quarantine, AT_FDCWD,
                                    path);
  errno = ESTALE;
  return false;
#else
  /* Without an atomic no-clobber rename, a path can be substituted between
   * an identity check and unlink. Refuse instead of deleting that replacement. */
  (void)path;
  errno = ENOTSUP;
  return false;
#endif
}
bool platform_private_file_identity(struct platform_private_file *f,
                                    struct platform_private_file_identity *i) {
  struct stat st;
  if (!i || fstat(pf_fd(f), &st))
    return false;
  i->volume = (uint64_t)st.st_dev;
  i->file = (uint64_t)st.st_ino;
  return true;
}
bool platform_private_path_resolve(const char *p, char *r, size_t rs,
                                   char *parent, size_t ps) {
  if (!p || p[0] != '/')
    return false;
  const char *s = strrchr(p, '/');
  if (!s || !s[1] || !strcmp(s + 1, ".") || !strcmp(s + 1, ".."))
    return false;
  char in[PATH_MAX], resolved_parent[PATH_MAX];
  size_t n = (size_t)(s - p);
  if (!n)
    n = 1;
  if (n >= sizeof(in))
    return false;
  memcpy(in, p, n);
  in[n] = 0;
  if (!realpath(in, resolved_parent))
    return false;
  size_t pn = strlen(resolved_parent);
  if (pn >= ps)
    return false;
  memcpy(parent, resolved_parent, pn + 1);
  int x = snprintf(r, rs, "%s/%s", !strcmp(parent, "/") ? "" : parent, s + 1);
  return x > 0 && (size_t)x < rs;
}
bool platform_private_path_absent(const char *p) {
  struct stat st;
  return lstat(p, &st) != 0 && (errno == ENOENT || errno == ENOTDIR);
}
static bool pf_link_source_refused(
    const char *s, const struct platform_private_file_identity *si) {
  struct stat source;
  if (lstat(s, &source) || !S_ISREG(source.st_mode) ||
      (uint64_t)source.st_dev != si->volume ||
      (uint64_t)source.st_ino != si->file)
    return true;
  return false;
}
static bool pf_link_identity_matches(
    const struct stat *st, const struct platform_private_file_identity *si) {
  return S_ISREG(st->st_mode) && (uint64_t)st->st_dev == si->volume &&
         (uint64_t)st->st_ino == si->file;
}
bool platform_private_file_link_no_clobber(
    const char *s, const char *d,
    const struct platform_private_file_identity *si, bool *same) {
  if (!s || !d || !si || !same)
    return false;
  *same = false;
  if (pf_link_source_refused(s, si))
    return false;
  bool created = link(s, d) == 0;
  if (!created && errno != EEXIST)
    return false;
  struct stat st;
  if (lstat(d, &st))
    return false;
  bool identity_matches = pf_link_identity_matches(&st, si);
  *same = !created && identity_matches;
  if (created && !identity_matches)
    (void)unlink(d);
  return identity_matches;
}
bool platform_private_file_unlink_missing_ok(const char *p) {
  return unlink(p) == 0 || errno == ENOENT;
}
bool platform_private_parent_flush(const char *p) {
  atomic_fetch_add(&g_pf_flush_events, 1);
  int fd = open(p, O_RDONLY | O_CLOEXEC | O_DIRECTORY);
  if (fd < 0)
    return false;
  bool ok = fsync(fd) == 0;
  close(fd);
  return ok;
}
#endif

bool platform_private_file_publish_no_clobber(
    struct platform_private_file *f, const char *staging_path,
    const char *destination_path, bool *already_exists)
{
  return pf_publish_no_clobber(f, staging_path, destination_path,
                               already_exists);
}

/* One external definition across both platform arms keeps the public symbol
 * unambiguous to the C23 inventory.  The arm-local descriptor accessors above
 * remain private implementation details. */
bool platform_private_file_authority_flush(struct platform_private_file *f) {
  if (!f)
    return false;
  atomic_fetch_add(&g_pf_flush_events, 1);
#if defined(_WIN32)
  return FlushFileBuffers(pf_handle(f)) != 0;
#else
  return platform_authority_sync(pf_fd(f)) == 0;
#endif
}

/* One public observation entry point; the retained handle stays locked until close. */
enum platform_observation_result platform_private_file_observe(
    const char *path, struct platform_private_file *file) {
  return pf_open_observation(path, file);
}

bool platform_private_file_open_observation(const char *path,
                                           struct platform_private_file *file) {
  return platform_private_file_observe(path, file) == PLATFORM_OBSERVATION_OK;
}

/* One public entry point for exclusive creation and same-handle locking. */
bool platform_private_file_create_locked(const char *path,
                                         struct platform_private_file *file) {
  return pf_create_locked(path, file);
}

/* The public validator observes the same retained object on every platform. */
bool platform_private_file_validate_owner_private(
    const struct platform_private_file *file) {
  return pf_validate_owner_private(file);
}

/* Flush barriers requested through this module (file and parent flushes,
 * successful or not). Test seam: lets a caller prove how many durability
 * barriers one operation costs without interposing libc. */
unsigned long platform_private_flush_events(void) {
  return atomic_load(&g_pf_flush_events);
}

static bool pf_staging_leaf_valid(const char *leaf) {
  return leaf && leaf[0] && strlen(leaf) < 256 &&
         !strchr(leaf, '/') && !strchr(leaf, '\\') &&
         strcmp(leaf, ".") && strcmp(leaf, "..");
}

void platform_private_staging_init(struct platform_private_staging *staging) {
  if (!staging) return;
  platform_private_file_init(&staging->file);
  staging->parent = UINTPTR_MAX;
  staging->parent_path = NULL;
  staging->leaf[0] = '\0';
}

void platform_private_staging_close(struct platform_private_staging *staging) {
  if (!staging) return;
  platform_private_file_close(&staging->file);
  if (staging->parent != UINTPTR_MAX) {
#if defined(_WIN32)
    CloseHandle((HANDLE)staging->parent);
#else
    close((int)staging->parent);
#endif
  }
  free(staging->parent_path);
  platform_private_staging_init(staging);
}

#if defined(_WIN32)
static char *pf_staging_windows_path(const char *parent, const char *leaf) {
  size_t parent_length = strlen(parent), leaf_length = strlen(leaf);
  if (parent_length > SIZE_MAX - leaf_length - 2) return NULL;
  size_t size = parent_length + leaf_length + 2;
  char *path = zcl_malloc(size, "private-staging-path");
  if (path) (void)snprintf(path, size, "%s/%s", parent, leaf);
  return path;
}

static bool pf_staging_open(struct platform_private_staging *staging,
                            const char *parent, const char *leaf) {
  wchar_t wide[32768];
  if (!pf_wide(parent, wide)) return false;
  HANDLE directory = CreateFileW(wide, FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (directory == INVALID_HANDLE_VALUE) return false;
  staging->parent = (uintptr_t)directory;
  BY_HANDLE_FILE_INFORMATION info = {0};
  if (!GetFileInformationByHandle(directory, &info) ||
      !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) return false;
  staging->parent_path = zcl_strdup(parent, "private-staging-parent");
  if (!staging->parent_path) return false;
  char *path = pf_staging_windows_path(parent, leaf);
  if (!path) return false;
  bool ok = platform_private_file_create(path, &staging->file);
  free(path);
  return ok;
}
#else
static bool pf_staging_open(struct platform_private_staging *staging,
                            const char *parent, const char *leaf) {
  int directory = open(parent, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (directory < 0) return false;
  staging->parent = (uintptr_t)directory;
  int file = openat(directory, leaf,
                    O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (file < 0) return false;
  staging->file.native = (uintptr_t)file;
  return true;
}

static bool pf_staging_identity(const struct platform_private_staging *staging) {
  struct stat held, named;
  if (fstat((int)staging->file.native, &held) != 0 ||
      fstatat((int)staging->parent, staging->leaf, &named,
               AT_SYMLINK_NOFOLLOW) != 0) return false;
  if (!S_ISREG(held.st_mode) || !S_ISREG(named.st_mode) ||
      held.st_dev != named.st_dev || held.st_ino != named.st_ino) {
    errno = ESTALE;
    return false;
  }
  return true;
}
#endif

bool platform_private_staging_create(struct platform_private_staging *staging,
                                     const char *parent, const char *leaf) {
  if (!staging || !parent || !parent[0] || !pf_staging_leaf_valid(leaf) ||
      staging->parent != UINTPTR_MAX || staging->file.native != UINTPTR_MAX) {
    errno = EINVAL;
    return false;
  }
  if (!pf_staging_open(staging, parent, leaf)) {
    int error = errno;
    platform_private_staging_close(staging);
    errno = error;
    return false;
  }
  memcpy(staging->leaf, leaf, strlen(leaf) + 1);
  return true;
}

bool platform_private_staging_replace(struct platform_private_staging *staging,
                                      const char *destination_leaf) {
  if (!staging || staging->parent == UINTPTR_MAX ||
      staging->file.native == UINTPTR_MAX ||
      !pf_staging_leaf_valid(destination_leaf)) {
    errno = EINVAL;
    return false;
  }
#if defined(_WIN32)
  char *destination = pf_staging_windows_path(staging->parent_path,
                                             destination_leaf);
  if (!destination) return false;
  bool renamed = platform_private_file_replace(&staging->file, NULL, destination);
  free(destination);
  return renamed && platform_private_parent_flush(staging->parent_path);
#else
  if (!pf_staging_identity(staging) ||
      !platform_private_file_flush(&staging->file) ||
      renameat((int)staging->parent, staging->leaf,
               (int)staging->parent, destination_leaf) != 0) return false;
  /* The name has committed. Close before the directory barrier so a failed
   * barrier cannot make caller cleanup unlink the newly installed binary. */
  platform_private_file_close(&staging->file);
  atomic_fetch_add(&g_pf_flush_events, 1);
  return fsync((int)staging->parent) == 0;
#endif
}

bool platform_private_staging_retire(struct platform_private_staging *staging) {
  if (!staging || staging->parent == UINTPTR_MAX ||
      staging->file.native == UINTPTR_MAX) return false;
#if defined(_WIN32)
  return platform_private_file_retire(&staging->file, NULL) &&
         platform_private_parent_flush(staging->parent_path);
#else
  if (!pf_staging_identity(staging) ||
      unlinkat((int)staging->parent, staging->leaf, 0) != 0) return false;
  platform_private_file_close(&staging->file);
  atomic_fetch_add(&g_pf_flush_events, 1);
  return fsync((int)staging->parent) == 0;
#endif
}
