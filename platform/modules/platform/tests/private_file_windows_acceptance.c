/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Focused native acceptance test for the private-file publication seam. */
#include "platform/private_file.h"
#include "platform/positioned_file.h"
#include "../src/private_acl_internal.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <aclapi.h>

#ifdef ZCL_PRIVATE_FILE_ACCEPTANCE_FORCE_LEGACY
/* MinGW x64 link option: -Wl,--wrap=__imp_SetFileInformationByHandle */
static DWORD forced_disposition_error;
typedef BOOL (WINAPI *set_file_info_fn)(HANDLE, FILE_INFO_BY_HANDLE_CLASS,
                                       LPVOID, DWORD);
extern set_file_info_fn __real___imp_SetFileInformationByHandle;

static BOOL WINAPI set_file_info(HANDLE file, FILE_INFO_BY_HANDLE_CLASS kind,
                                 LPVOID info, DWORD size) {
  if (kind == (FILE_INFO_BY_HANDLE_CLASS)21 && forced_disposition_error) {
    DWORD error = forced_disposition_error;
    forced_disposition_error = ERROR_SUCCESS;
    SetLastError(error);
    return FALSE;
  }
  return __real___imp_SetFileInformationByHandle(file, kind, info, size);
}

set_file_info_fn const __wrap___imp_SetFileInformationByHandle = set_file_info;
#endif

static int fail(const char *message) {
  fprintf(stderr, "FAIL: %s (win32=%lu)\n", message,
          (unsigned long)GetLastError());
  return 1;
}

static bool join_path(char *out, size_t capacity, const char *root,
                      const char *suffix) {
  size_t root_size = strlen(root), suffix_size = strlen(suffix);
  if (root_size >= capacity || suffix_size >= capacity - root_size)
    return false;
  memcpy(out, root, root_size);
  memcpy(out + root_size, suffix, suffix_size + 1u);
  return true;
}

static bool pf_test_hold_writer(const char *path,
                                struct platform_private_file *held) {
  if (!platform_private_file_open_locked_create_wait(path, held))
    return false;
  struct platform_private_file observer;
  platform_private_file_init(&observer);
  if (platform_private_file_open_observation(path, &observer)) {
    platform_private_file_close(&observer);
    return fail("observation acquired held exclusive writer lock") == 0;
  }
  return true;
}

static bool pf_test_readonly_shared(const char *path) {
  struct platform_private_file observer;
  platform_private_file_init(&observer);
  wchar_t observation_path[4 * MAX_PATH];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                           observation_path, 4 * MAX_PATH) ||
      !SetFileAttributesW(observation_path, FILE_ATTRIBUTE_READONLY))
    return fail("read-only observation fixture") == 0;
  if (!platform_private_file_open_observation(path, &observer))
    return fail("observation of read-only file refused") == 0;
  struct platform_private_file second_observer;
  platform_private_file_init(&second_observer);
  if (!platform_private_file_open_observation(path, &second_observer))
    return fail("shared observers do not coexist") == 0;
  platform_private_file_close(&second_observer);
  platform_private_file_close(&observer);
  if (!SetFileAttributesW(observation_path, FILE_ATTRIBUTE_NORMAL))
    return fail("restore fixture attributes") == 0;
  return true;
}

struct wait_lock_context {
  const char *path;
  bool acquired;
  DWORD error;
};

static DWORD WINAPI wait_lock_thread(LPVOID opaque) {
  struct wait_lock_context *context = opaque;
  struct platform_private_file file;
  platform_private_file_init(&file);
  context->acquired = platform_private_file_open_locked_wait(context->path,
                                                             &file);
  if (!context->acquired)
    context->error = GetLastError();
  platform_private_file_close(&file);
  if (context->acquired && !pf_test_readonly_shared(context->path)) {
    context->acquired = false;
    context->error = GetLastError();
  }
  return 0;
}

static const char pf_test_payload[] = "position-safe";
static const char previous_payload[] = "previous";

struct pf_test_fixture {
  wchar_t directory[MAX_PATH];
  char dir[4 * MAX_PATH];
  char stage[4 * MAX_PATH], destination[4 * MAX_PATH], resolved[4 * MAX_PATH],
      parent[4 * MAX_PATH], conflict[4 * MAX_PATH];
  char invalid[4 * MAX_PATH], wait_lock[4 * MAX_PATH], replacement[4 * MAX_PATH];
  struct platform_private_file file, second;
  struct platform_private_file_identity identity;
  bool same;
};

/* Each scenario helper returns NULL on success or the failure message; main
 * reports it through fail() with no Win32 call in between. */
static const char *pf_test_make_directory(struct pf_test_fixture *fx) {
  wchar_t temp[MAX_PATH];
  if (!GetTempPathW(MAX_PATH, temp) ||
      !GetTempFileNameW(temp, L"zpf", 0, fx->directory) ||
      !DeleteFileW(fx->directory) || !CreateDirectoryW(fx->directory, NULL))
    return "temporary directory";

  if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fx->directory, -1,
                           fx->dir, sizeof(fx->dir), NULL, NULL))
    return "temporary path encoding";
  return NULL;
}

static const char *pf_test_fixture_paths(struct pf_test_fixture *fx) {
  if (!join_path(fx->stage, sizeof(fx->stage), fx->dir, "\\stage.part") ||
      !join_path(fx->destination, sizeof(fx->destination), fx->dir,
                 "\\result.bin") ||
      !join_path(fx->conflict, sizeof(fx->conflict), fx->dir,
                 "\\conflict.bin") ||
      !join_path(fx->wait_lock, sizeof(fx->wait_lock), fx->dir,
                 "\\wait.lock") ||
      !join_path(fx->replacement, sizeof(fx->replacement), fx->dir,
                 "\\replacement.part") ||
      !join_path(fx->invalid, sizeof(fx->invalid), fx->dir, "\\file:stream"))
    return "fixture path";
  return NULL;
}

static bool pf_test_resolve_invalid(struct pf_test_fixture *fx) {
  return platform_private_path_resolve(fx->invalid, fx->resolved,
                                       sizeof(fx->resolved), fx->parent,
                                       sizeof(fx->parent));
}

static const char *pf_test_unsafe_paths(struct pf_test_fixture *fx) {
  if (platform_private_path_resolve("relative\\file", fx->resolved,
                                    sizeof(fx->resolved), fx->parent,
                                    sizeof(fx->parent)) ||
      platform_private_path_resolve("\\\\server\\share\\file", fx->resolved,
                                    sizeof(fx->resolved), fx->parent,
                                    sizeof(fx->parent)) ||
      pf_test_resolve_invalid(fx))
    return "unsafe path accepted";
  if (!join_path(fx->invalid, sizeof(fx->invalid), fx->dir, "\\CON.txt"))
    return "reserved path";
  if (pf_test_resolve_invalid(fx))
    return "reserved device leaf accepted";
  if (!join_path(fx->invalid, sizeof(fx->invalid), fx->dir, "\\trailing."))
    return "trailing-dot path";
  if (pf_test_resolve_invalid(fx))
    return "ambiguous trailing-dot leaf accepted";
  if (!platform_private_path_resolve(fx->destination, fx->resolved,
                                     sizeof(fx->resolved), fx->parent,
                                     sizeof(fx->parent)) ||
      strcmp(fx->resolved, fx->destination) != 0)
    return "canonical parent resolution";
  return NULL;
}

static const char *pf_test_create_and_lock(struct pf_test_fixture *fx) {
  platform_private_file_init(&fx->file);
  platform_private_file_init(&fx->second);
  if (!platform_private_file_create(fx->stage, &fx->file))
    return "exclusive create";
  platform_private_file_close(&fx->file);
  struct platform_positioned_file reader;
  platform_positioned_file_init(&reader);
  if (!platform_positioned_file_open(&reader, fx->stage))
    return "open file for private ACL validation";
  bool private = platform_positioned_file_is_private(&reader) &&
                 platform_private_acl_validate_handle((HANDLE)reader.native, false);
  platform_positioned_file_close(&reader);
  if (!private) return "private ACL validation";
  if (!platform_positioned_file_open_beneath(&reader, fx->dir, "stage.part"))
    return "open beneath parent for private ACL validation";
  private = platform_positioned_file_is_private(&reader) &&
            platform_private_acl_validate_handle((HANDLE)reader.native, false);
  platform_positioned_file_close(&reader);
  if (!private) return "private ACL validation through retained parent";
  if (platform_private_file_create(fx->stage, &fx->file))
    return "create clobbered existing file";
  if (!platform_private_file_open_locked(fx->stage, &fx->file))
    return "locked open";
  if (platform_private_file_open_locked(fx->stage, &fx->second))
    return "lock admitted second writer";
  return NULL;
}

static bool replace_system_ace(const wchar_t *path) {
  HANDLE file = CreateFileW(path, READ_CONTROL | WRITE_DAC, 0, NULL,
                            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (file == INVALID_HANDLE_VALUE) return false;
  PSID owner = NULL;
  alignas(SECURITY_DESCRIPTOR) BYTE descriptor[512];
  DWORD descriptor_size;
  BOOL defaulted;
  alignas(ACL) BYTE dacl_storage[sizeof(ACL) + 2 * sizeof(ACCESS_ALLOWED_ACE) +
                                 2 * SECURITY_MAX_SID_SIZE];
  PACL dacl = (PACL)dacl_storage;
  SECURITY_DESCRIPTOR changed;
  alignas(SID) BYTE everyone[SECURITY_MAX_SID_SIZE];
  DWORD sid_size = sizeof(everyone);
  bool ok = GetKernelObjectSecurity(file, OWNER_SECURITY_INFORMATION,
                                     descriptor, sizeof(descriptor), &descriptor_size) &&
            GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) && owner &&
            CreateWellKnownSid(WinWorldSid, NULL, everyone, &sid_size) &&
            InitializeAcl(dacl, sizeof(dacl_storage), ACL_REVISION) &&
            AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, owner) &&
            AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, everyone) &&
            InitializeSecurityDescriptor(&changed, SECURITY_DESCRIPTOR_REVISION) &&
            SetSecurityDescriptorDacl(&changed, TRUE, dacl, FALSE) &&
            SetSecurityDescriptorControl(&changed, SE_DACL_PROTECTED, SE_DACL_PROTECTED) &&
            SetKernelObjectSecurity(file, DACL_SECURITY_INFORMATION |
                                     PROTECTED_DACL_SECURITY_INFORMATION, &changed);
  CloseHandle(file);
  return ok;
}

static const char *pf_test_refuse_unauthorized_ace(struct pf_test_fixture *fx) {
  if (!platform_private_file_create(fx->replacement, &fx->second))
    return "unauthorized ACE fixture create";
  platform_private_file_close(&fx->second);
  wchar_t wide[4 * MAX_PATH];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, fx->replacement, -1,
                           wide, 4 * MAX_PATH) ||
      !replace_system_ace(wide))
    return "replace SYSTEM with Everyone in protected two-ACE DACL";
  struct platform_positioned_file reader;
  platform_positioned_file_init(&reader);
  if (!platform_positioned_file_open(&reader, fx->replacement))
    return "open unauthorized ACE fixture";
  bool private = platform_private_acl_validate_handle((HANDLE)reader.native, false);
  platform_positioned_file_close(&reader);
  if (private) return "protected two-ACE DACL admitted Everyone";
  return DeleteFileW(wide) ? NULL : "remove unauthorized ACE fixture";
}

static const char *pf_test_waiting_lock(struct pf_test_fixture *fx) {
  /* Waiting locks must reach LockFileEx rather than fail in CreateFileW.
   * The contender stays blocked while the first handle owns the range, then
   * succeeds promptly after release. This specifically proves that every
   * access requested by pf_open(), including DELETE, is shared. */
  struct platform_private_file held;
  platform_private_file_init(&held);
  if (!pf_test_hold_writer(fx->wait_lock, &held))
    return "waiting lock create";
  struct wait_lock_context wait_context = {.path = fx->wait_lock};
  HANDLE waiter = CreateThread(NULL, 0, wait_lock_thread, &wait_context, 0,
                               NULL);
  if (!waiter)
    return "waiting lock thread";
  if (WaitForSingleObject(waiter, 100) != WAIT_TIMEOUT) {
    CloseHandle(waiter);
    return "waiting lock did not block";
  }
  platform_private_file_close(&held);
  if (WaitForSingleObject(waiter, 5000) != WAIT_OBJECT_0 ||
      !wait_context.acquired) {
    CloseHandle(waiter);
    SetLastError(wait_context.error);
    return "waiting lock did not acquire after release";
  }
  CloseHandle(waiter);
  return NULL;
}

static const char *pf_test_positional_io(struct pf_test_fixture *fx) {
  const char *payload = pf_test_payload;
  if (!platform_private_file_write_at(&fx->file, payload,
                                      sizeof(pf_test_payload), 17) ||
      !platform_private_file_flush(&fx->file))
    return "positional durable write";
  char observed[sizeof(pf_test_payload)] = {0};
  if (!platform_private_file_read_at(&fx->file, observed, sizeof(observed),
                                     17) ||
      memcmp(payload, observed, sizeof(pf_test_payload)))
    return "positional read";
  uint64_t size = 0;
  if (!platform_private_file_size(&fx->file, &size) ||
      size != 17 + sizeof(pf_test_payload) ||
      !platform_private_file_truncate(&fx->file, sizeof(pf_test_payload)) ||
      !platform_private_file_flush(&fx->file))
    return "size/truncate";
  return NULL;
}

static const char *pf_test_publication(struct pf_test_fixture *fx) {
  if (!platform_private_file_identity(&fx->file, &fx->identity))
    return "identity";
  fx->same = false;
  if (!platform_private_file_link_no_clobber(fx->stage, fx->destination,
                                             &fx->identity, &fx->same) ||
      fx->same)
    return "first no-clobber publication";
  if (!platform_private_file_link_no_clobber(fx->stage, fx->destination,
                                             &fx->identity, &fx->same) ||
      !fx->same)
    return "idempotent publication identity";
  platform_private_file_close(&fx->file);

  if (!platform_private_file_create(fx->conflict, &fx->second) ||
      !platform_private_file_write_at(&fx->second, previous_payload,
                                      sizeof(previous_payload), 0))
    return "conflict fixture";
  platform_private_file_close(&fx->second);
  fx->same = false;
  if (platform_private_file_link_no_clobber(fx->stage, fx->conflict,
                                            &fx->identity, &fx->same) ||
      fx->same)
    return "conflicting destination accepted";
  return NULL;
}

static const char *pf_test_replacement(struct pf_test_fixture *fx) {
  /* Replacement stays tied to the verified staging handle and replaces an
   * existing destination atomically. */
  if (!platform_private_file_create(fx->replacement, &fx->second) ||
      !platform_private_file_write_at(&fx->second, pf_test_payload,
                                      sizeof(pf_test_payload), 0) ||
      !platform_private_file_replace(&fx->second, fx->replacement, fx->conflict) ||
      !platform_private_path_absent(fx->replacement) ||
      !platform_private_parent_flush(fx->parent))
    return "handle-bound replacement";

  struct platform_positioned_file installed;
  platform_positioned_file_init(&installed);
  if (!platform_positioned_file_open(&installed, fx->conflict))
    return "open installed replacement";
  char observed[sizeof(pf_test_payload)];
  bool ok = platform_private_acl_validate_handle((HANDLE)installed.native, false) &&
            platform_positioned_file_read(&installed, observed, sizeof(observed), 0) ==
                sizeof(observed) &&
            memcmp(observed, pf_test_payload, sizeof(observed)) == 0;
  platform_positioned_file_close(&installed);
  return ok ? NULL : "replacement contents or ACL";
}

static const char *pf_test_replace_with_reader(struct pf_test_fixture *fx) {
  wchar_t wide[4 * MAX_PATH];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, fx->conflict, -1,
                           wide, 4 * MAX_PATH))
    return "replacement reader path";
  HANDLE reader = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (reader == INVALID_HANDLE_VALUE) return "open previous file for reading";
  const char *failure = pf_test_replacement(fx);
  char observed[sizeof(previous_payload)];
  DWORD count = 0;
  if (!failure && (!ReadFile(reader, observed, sizeof(observed), &count, NULL) ||
                   count != sizeof(observed) ||
                   memcmp(observed, previous_payload, sizeof(observed)) != 0))
    failure = "previous reader did not retain previous contents";
  CloseHandle(reader);
  return failure;
}

static HANDLE open_retirement_reader(const char *path) {
  wchar_t wide[4 * MAX_PATH];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1,
                           wide, 4 * MAX_PATH))
    return INVALID_HANDLE_VALUE;
  return CreateFileW(wide, GENERIC_READ,
                     FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                     NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
}

static const char *pf_test_durable_cleanup(struct pf_test_fixture *fx) {
  if (!platform_private_file_open_locked_wait(fx->stage, &fx->file))
    return "open staging file for retirement";
  HANDLE reader = open_retirement_reader(fx->stage);
  if (reader == INVALID_HANDLE_VALUE) return "open staging reader";
  LARGE_INTEGER size;
  bool ok = platform_private_file_retire(&fx->file, fx->stage) &&
            platform_private_path_absent(fx->stage) &&
            GetFileSizeEx(reader, &size) && size.QuadPart == sizeof(pf_test_payload);
  CloseHandle(reader);
  ok = ok && platform_private_file_unlink_missing_ok(fx->stage) &&
       platform_private_parent_flush(fx->parent);
  return ok ? NULL : "durable cleanup with active reader";
}

#ifdef ZCL_PRIVATE_FILE_ACCEPTANCE_FORCE_LEGACY
static const char *check_legacy_retirement(struct pf_test_fixture *fx) {
  if (!platform_private_file_create(fx->stage, &fx->file))
    return "create legacy retirement fixture";
  forced_disposition_error = ERROR_INVALID_PARAMETER;
  if (!platform_private_file_retire(&fx->file, NULL) ||
      forced_disposition_error || !platform_private_path_absent(fx->stage))
    return "legacy retirement without a reader";

  if (!platform_private_file_open_locked_create_wait(fx->stage, &fx->file))
    return "create legacy retirement fixture for a shared reader";
  HANDLE reader = open_retirement_reader(fx->stage);
  if (reader == INVALID_HANDLE_VALUE) return "open legacy retirement reader";
  forced_disposition_error = ERROR_NOT_SUPPORTED;
  bool retired = platform_private_file_retire(&fx->file, NULL);
  DWORD error = GetLastError();
  bool pending = !retired && !forced_disposition_error &&
                 (error == ERROR_DELETE_PENDING || error == ERROR_ACCESS_DENIED) &&
                 fx->file.native == (uintptr_t)INVALID_HANDLE_VALUE &&
                 !platform_private_path_absent(fx->stage);
  CloseHandle(reader);
  if (!pending || !platform_private_path_absent(fx->stage))
    return "legacy retirement with a reader";
  puts("private_file_acceptance: forced legacy retirement passed with and without a reader");
  return NULL;
}
#endif

static const char *benchmark_private_acl(const char *path, double *checks_per_second) {
  enum { checks = 10000 };
  struct platform_positioned_file file;
  platform_positioned_file_init(&file);
  if (!platform_positioned_file_open(&file, path)) return "benchmark file open";
  LARGE_INTEGER frequency, start, end;
  bool ok = QueryPerformanceFrequency(&frequency) && QueryPerformanceCounter(&start);
  for (unsigned i = 0; ok && i < checks; ++i)
    ok = platform_private_acl_validate_handle((HANDLE)file.native, false);
  ok = ok && QueryPerformanceCounter(&end) && end.QuadPart > start.QuadPart;
  platform_positioned_file_close(&file);
  if (!ok) return "10,000 retained-handle ACL checks";
  *checks_per_second = (double)checks * (double)frequency.QuadPart /
                       (double)(end.QuadPart - start.QuadPart);
  return NULL;
}

static bool pf_test_remove_fixture(struct pf_test_fixture *fx) {
  platform_private_file_close(&fx->file);
  platform_private_file_close(&fx->second);
  const char *paths[] = {fx->stage, fx->destination, fx->conflict, fx->wait_lock,
                         fx->replacement};
  for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i)
    if (paths[i][0]) (void)platform_private_file_unlink_missing_ok(paths[i]);
  return RemoveDirectoryW(fx->directory) != 0;
}

static const char *run_scenarios(struct pf_test_fixture *fx, double *checks_per_second) {
  const char *failure = pf_test_fixture_paths(fx);
  if (!failure) failure = pf_test_unsafe_paths(fx);
  if (!failure) failure = pf_test_create_and_lock(fx);
  if (!failure) failure = pf_test_waiting_lock(fx);
  if (!failure) failure = pf_test_positional_io(fx);
  if (!failure) failure = pf_test_publication(fx);
  if (!failure) failure = pf_test_refuse_unauthorized_ace(fx);
  if (!failure) failure = pf_test_replace_with_reader(fx);
  if (!failure) failure = pf_test_durable_cleanup(fx);
#ifdef ZCL_PRIVATE_FILE_ACCEPTANCE_FORCE_LEGACY
  if (!failure) failure = check_legacy_retirement(fx);
#endif
  if (!failure) failure = benchmark_private_acl(fx->conflict, checks_per_second);
  return failure;
}

int main(void) {
  /* Initialize the Win32 security provider before measuring scenario handles. */
  PSECURITY_DESCRIPTOR descriptor = NULL;
  DWORD security = GetSecurityInfo(GetCurrentProcess(), SE_KERNEL_OBJECT,
                                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                    NULL, NULL, NULL, NULL, &descriptor);
  if (security != ERROR_SUCCESS) {
    SetLastError(security);
    return fail("initialize Win32 security provider");
  }
  LocalFree(descriptor);
  DWORD before, after;
  if (!GetProcessHandleCount(GetCurrentProcess(), &before)) return fail("initial handle count");
  struct pf_test_fixture fx = {0};
  platform_private_file_init(&fx.file);
  platform_private_file_init(&fx.second);
  const char *failure = pf_test_make_directory(&fx);
  if (failure) return fail(failure);
  double checks_per_second = 0;
  failure = run_scenarios(&fx, &checks_per_second);
  int result = failure ? fail(failure) : 0;
  if (!pf_test_remove_fixture(&fx)) return fail("fixture leftovers");
  if (result) return result;
  if (!GetProcessHandleCount(GetCurrentProcess(), &after)) return fail("final handle count");
  long delta = (long)after - (long)before;
  printf("private_file_acceptance: 10000 ACL checks, %.0f checks/sec, handle delta = %ld, temp leftovers = 0\n",
         checks_per_second, delta);
  if (delta != 0) return fail("handle count changed");
  puts("PASS private_file_acceptance");
  return 0;
}
