/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Headless acceptance for current-user private directory boundaries. */
#include "platform/private_directory.h"
#include "../src/private_acl_internal.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <stdio.h>
#include <windows.h>

static int fail(const char *message)
{
    fprintf(stderr, "private_directory_acceptance: %s\n", message);
    return 1;
}

static bool acl_has_private_entries(PSECURITY_DESCRIPTOR descriptor,
                                    PACL dacl, PSID user_sid, PSID system_sid)
{
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    bool ok = GetSecurityDescriptorControl(descriptor, &control, &revision) &&
         (control & SE_DACL_PROTECTED) != 0;
    ACL_SIZE_INFORMATION info = {0};
    ok = ok && GetAclInformation(dacl, &info, sizeof(info),
                                 AclSizeInformation) &&
         info.AceCount == 2;
    bool saw_user = false, saw_system = false;
    for (DWORD i = 0; ok && i < info.AceCount; ++i) {
        void *raw = NULL;
        ok = GetAce(dacl, i, &raw) != 0;
        if (!ok) break;
        ACE_HEADER *header = raw;
        ACCESS_ALLOWED_ACE *ace = raw;
        PSID sid = &ace->SidStart;
        bool is_user = EqualSid(sid, user_sid) != 0;
        bool is_system = EqualSid(sid, system_sid) != 0;
        ok = header->AceType == ACCESS_ALLOWED_ACE_TYPE &&
             (header->AceFlags & INHERITED_ACE) == 0 &&
             (is_user || is_system) &&
             (ace->Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
        saw_user |= is_user;
        saw_system |= is_system;
    }
    return ok && saw_user && saw_system;
}

static bool directory_descriptor_is_private(HANDLE directory, PSID user,
                                            PSID system)
{
    PSID owner = NULL;
    PACL dacl = NULL;
    alignas(SECURITY_DESCRIPTOR) BYTE descriptor[512];
    DWORD descriptor_size;
    BOOL present, defaulted;
    return GetKernelObjectSecurity(directory, OWNER_SECURITY_INFORMATION |
                                   DACL_SECURITY_INFORMATION, descriptor,
                                   sizeof(descriptor), &descriptor_size) &&
           GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) &&
           GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) &&
           owner && EqualSid(owner, user) && present && dacl &&
           acl_has_private_entries(descriptor, dacl, user, system);
}

static bool acl_is_explicitly_private(HANDLE directory)
{
    HANDLE token = NULL;
    DWORD user_size = 0;
    TOKEN_USER *user = NULL;
    alignas(SID) BYTE system_buffer[SECURITY_MAX_SID_SIZE];
    DWORD system_size = sizeof(system_buffer);
    bool ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) &&
              !GetTokenInformation(token, TokenUser, NULL, 0, &user_size) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER;
    if (ok) user = HeapAlloc(GetProcessHeap(), 0, user_size);
    ok = ok && user &&
         GetTokenInformation(token, TokenUser, user, user_size, &user_size) &&
         CreateWellKnownSid(WinLocalSystemSid, NULL, system_buffer,
                            &system_size) &&
         directory_descriptor_is_private(directory, user->User.Sid, system_buffer);
    if (user) HeapFree(GetProcessHeap(), 0, user);
    if (token) CloseHandle(token);
    return ok;
}

static bool path_sid_allowed(WELL_KNOWN_SID_TYPE type, PSID user, bool expected)
{
    alignas(SID) BYTE sid[SECURITY_MAX_SID_SIZE];
    DWORD size = sizeof(sid);
    return CreateWellKnownSid(type, NULL, sid, &size) &&
           platform_private_acl_path_sid_trusted(sid, user, true) == expected &&
           platform_private_acl_path_sid_trusted(sid, user, false) == expected;
}

static bool check_path_trust_set(void)
{
    PSID user = platform_private_acl_process_user_sid();
    if (!user || !platform_private_acl_path_sid_trusted(user, user, false) ||
        !path_sid_allowed(WinLocalSystemSid, user, true) ||
        !path_sid_allowed(WinBuiltinAdministratorsSid, user, true) ||
        !path_sid_allowed(WinWorldSid, user, false))
        return false;

    SID_IDENTIFIER_AUTHORITY nt = {SECURITY_NT_AUTHORITY};
    PSID installer = NULL;
    if (!AllocateAndInitializeSid(&nt, 6, 80, 956008885u, 3418522649u,
                                  1831038044u, 1853292631u, 2271478464u,
                                  0, 0, &installer))
        return false;
    bool ok = platform_private_acl_path_sid_trusted(installer, user, true) &&
              !platform_private_acl_path_sid_trusted(installer, user, false);
    FreeSid(installer);
    return ok;
}

static bool copy_acl_entries(PACL source, PACL destination)
{
    for (DWORD i = 0; i < source->AceCount; ++i) {
        void *raw = NULL;
        if (!GetAce(source, i, &raw) ||
            !AddAce(destination, ACL_REVISION, MAXDWORD, raw,
                    ((ACE_HEADER *)raw)->AceSize))
            return false;
    }
    return true;
}

static bool add_everyone_ace(const wchar_t *path)
{
    HANDLE directory = CreateFileW(
        path, READ_CONTROL | WRITE_DAC,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    PACL old_dacl = NULL;
    alignas(ACL) BYTE dacl_storage[512];
    PACL new_dacl = (PACL)dacl_storage;
    SECURITY_DESCRIPTOR changed;
    alignas(SECURITY_DESCRIPTOR) BYTE descriptor[512];
    DWORD descriptor_size;
    BOOL present, defaulted;
    BYTE everyone_buffer[SECURITY_MAX_SID_SIZE];
    DWORD everyone_size = sizeof(everyone_buffer);
    bool ok = directory != INVALID_HANDLE_VALUE &&
              CreateWellKnownSid(WinWorldSid, NULL, everyone_buffer,
                                 &everyone_size) &&
              GetKernelObjectSecurity(directory, DACL_SECURITY_INFORMATION,
                                      descriptor, sizeof(descriptor),
                                      &descriptor_size) &&
              GetSecurityDescriptorDacl(descriptor, &present, &old_dacl,
                                        &defaulted) &&
              present && old_dacl;
    ok = ok && InitializeAcl(new_dacl, sizeof(dacl_storage), ACL_REVISION) &&
         copy_acl_entries(old_dacl, new_dacl) &&
         AddAccessAllowedAce(new_dacl, ACL_REVISION, FILE_GENERIC_READ,
                             everyone_buffer) &&
         InitializeSecurityDescriptor(&changed, SECURITY_DESCRIPTOR_REVISION) &&
         SetSecurityDescriptorDacl(&changed, TRUE, new_dacl, FALSE) &&
         SetSecurityDescriptorControl(&changed, SE_DACL_PROTECTED, SE_DACL_PROTECTED) &&
         SetKernelObjectSecurity(directory, DACL_SECURITY_INFORMATION |
                                  PROTECTED_DACL_SECURITY_INFORMATION, &changed);
    if (directory != INVALID_HANDLE_VALUE) CloseHandle(directory);
    return ok;
}

struct private_directory_fixture {
    wchar_t root[MAX_PATH], private_path[MAX_PATH], permissive[MAX_PATH];
    wchar_t target[MAX_PATH], link_path[MAX_PATH], moved_path[MAX_PATH];
    wchar_t staged_path[MAX_PATH], collision_path[MAX_PATH];
    wchar_t compromised_path[MAX_PATH];
    char utf8[MAX_PATH * 3];
};

static int create_fixture_paths(struct private_directory_fixture *fixture)
{
    wchar_t temp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, temp) ||
        swprintf(fixture->root, MAX_PATH, L"%lsz23-private-dir-%lu-%llu", temp,
                 (unsigned long)GetCurrentProcessId(),
                 (unsigned long long)GetTickCount64()) <= 0 ||
        !CreateDirectoryW(fixture->root, NULL))
        return fail("fixture root create failed");
    (void)swprintf(fixture->private_path, MAX_PATH, L"%ls\\private", fixture->root);
    (void)swprintf(fixture->permissive, MAX_PATH, L"%ls\\permissive", fixture->root);
    (void)swprintf(fixture->target, MAX_PATH, L"%ls\\target", fixture->root);
    (void)swprintf(fixture->link_path, MAX_PATH, L"%ls\\link", fixture->root);
    (void)swprintf(fixture->moved_path, MAX_PATH, L"%ls\\private-moved", fixture->root);
    (void)swprintf(fixture->staged_path, MAX_PATH, L"%ls\\staged", fixture->root);
    (void)swprintf(fixture->collision_path, MAX_PATH, L"%ls\\collision", fixture->root);
    (void)swprintf(fixture->compromised_path, MAX_PATH, L"%ls\\compromised", fixture->root);

    return 0;
}

static int check_explicit_private_acl(struct private_directory_fixture *fixture)
{
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fixture->private_path, -1,
                             fixture->utf8, sizeof(fixture->utf8), NULL, NULL))
        return fail("private path UTF-8 conversion failed");
    if (!platform_private_directory_ensure(fixture->utf8)) {
        fputs("private_directory_acceptance: REFUSE: runtime cannot prove "
              "native SID/DACL semantics\n", stderr);
        return 77;
    }
    if (!platform_private_directory_ensure(fixture->utf8))
        return fail("create/existing validation failed");

    HANDLE private_handle = CreateFileW(
        fixture->private_path, READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (private_handle == INVALID_HANDLE_VALUE)
        return fail("open private directory for ACL inspection");
    bool ok = acl_is_explicitly_private(private_handle);
    CloseHandle(private_handle);
    return ok ? 0 : fail("private ACL is not explicit user+SYSTEM/protected");
}

static int check_retained_handle_rename(struct private_directory_fixture *fixture)
{
    uintptr_t native = (uintptr_t)INVALID_HANDLE_VALUE;
    BY_HANDLE_FILE_INFORMATION before = {0}, after = {0};
    if (!platform_private_directory_open_validated(fixture->utf8, &native))
        return fail("open validated directory for rename");
    bool ok = FlushFileBuffers((HANDLE)native) &&
              GetFileInformationByHandle((HANDLE)native, &before) &&
              MoveFileExW(fixture->private_path, fixture->moved_path, 0) &&
              GetFileInformationByHandle((HANDLE)native, &after) &&
              before.dwVolumeSerialNumber == after.dwVolumeSerialNumber &&
              before.nFileIndexHigh == after.nFileIndexHigh &&
              before.nFileIndexLow == after.nFileIndexLow;
    platform_private_directory_close(native);
    if (!ok) return fail("validated handle did not remain bound across rename");
    if (!MoveFileExW(fixture->moved_path, fixture->private_path, 0))
        return fail("fixture rename restore failed");

    return 0;
}

static int check_no_clobber_publication(struct private_directory_fixture *fixture)
{
    char staged_utf8[MAX_PATH * 3], moved_utf8[MAX_PATH * 3];
    char collision_utf8[MAX_PATH * 3];
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fixture->staged_path, -1,
                             staged_utf8, sizeof(staged_utf8), NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fixture->moved_path, -1,
                             moved_utf8, sizeof(moved_utf8), NULL, NULL) ||
        !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fixture->collision_path, -1,
                             collision_utf8, sizeof(collision_utf8), NULL,
                             NULL) ||
        !platform_private_directory_create(staged_utf8) ||
        platform_private_directory_create(staged_utf8) ||
        !platform_private_directory_publish_no_clobber(staged_utf8,
                                                        moved_utf8) ||
        !platform_private_directory_create(collision_utf8) ||
        platform_private_directory_publish_no_clobber(collision_utf8,
                                                       moved_utf8) ||
        !platform_private_directory_remove_empty(collision_utf8) ||
        !platform_private_directory_remove_empty(moved_utf8))
        return fail("create-only/no-clobber publication failed");

    return 0;
}

static int check_unsafe_directory_refusals(struct private_directory_fixture *fixture)
{
    if (!CreateDirectoryW(fixture->permissive, NULL) ||
        !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fixture->permissive, -1,
                             fixture->utf8, sizeof(fixture->utf8), NULL, NULL) ||
        platform_private_directory_ensure(fixture->utf8))
        return fail("permissive inherited ACL accepted");

    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fixture->compromised_path,
                             -1, fixture->utf8, sizeof(fixture->utf8), NULL, NULL) ||
        !platform_private_directory_create(fixture->utf8) ||
        !add_everyone_ace(fixture->compromised_path) ||
        platform_private_directory_ensure(fixture->utf8))
        return fail("extra Everyone ACE accepted");

    if (!CreateDirectoryW(fixture->target, NULL))
        return fail("reparse target create failed");
    DWORD flags = SYMBOLIC_LINK_FLAG_DIRECTORY;
#ifdef SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE
    flags |= SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
#endif
    if (CreateSymbolicLinkW(fixture->link_path, fixture->target, flags)) {
        if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, fixture->link_path, -1,
                                 fixture->utf8, sizeof(fixture->utf8), NULL, NULL) ||
            platform_private_directory_ensure(fixture->utf8))
            return fail("directory reparse point accepted");
        RemoveDirectoryW(fixture->link_path);
    }

    return 0;
}

static int remove_fixture_paths(struct private_directory_fixture *fixture)
{
    RemoveDirectoryW(fixture->private_path);
    RemoveDirectoryW(fixture->permissive);
    RemoveDirectoryW(fixture->compromised_path);
    RemoveDirectoryW(fixture->target);
    RemoveDirectoryW(fixture->link_path);
    RemoveDirectoryW(fixture->moved_path);
    RemoveDirectoryW(fixture->staged_path);
    RemoveDirectoryW(fixture->collision_path);
    return RemoveDirectoryW(fixture->root) ? 0 : fail("fixture leftovers");
}

int main(void)
{
    DWORD before, after;
    if (!GetProcessHandleCount(GetCurrentProcess(), &before))
        return fail("initial handle count");
    struct private_directory_fixture fixture = {0};
    int result = create_fixture_paths(&fixture);
    if (result) return result;
    result = check_explicit_private_acl(&fixture);
    if (!result && !check_path_trust_set()) result = fail("path ACL trust set changed");
    if (!result) result = check_retained_handle_rename(&fixture);
    if (!result) result = check_no_clobber_publication(&fixture);
    if (!result) result = check_unsafe_directory_refusals(&fixture);
    int cleanup = remove_fixture_paths(&fixture);
    if (result || cleanup) return result ? result : cleanup;
    if (!GetProcessHandleCount(GetCurrentProcess(), &after))
        return fail("final handle count");
    long delta = (long)after - (long)before;
    printf("private_directory_acceptance: handle delta = %ld, temp leftovers = 0\n", delta);
    if (delta != 0) return fail("handle count changed");
    puts("private_directory_acceptance: PASS");
    return 0;
}
