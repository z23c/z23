/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Windows-only implementation of private_acl_internal.h —
 * caches binary descriptors granting full access solely to the current
 * user's SID and SYSTEM, and validates that an open handle's owner and DACL
 * (exactly two non-inherited allow ACEs, one per grantee) still match it.
 * An empty translation unit on POSIX. */
#include "private_acl_internal.h"

#if defined(_WIN32) || defined(__MSYS__)
#include <stddef.h>

struct private_constant_sid {
    BYTE revision;
    BYTE sub_authority_count;
    SID_IDENTIFIER_AUTHORITY authority;
    DWORD sub_authority[6];
};

static_assert(offsetof(struct private_constant_sid, sub_authority) ==
              offsetof(SID, SubAuthority), "Windows SID layout");

static const struct private_constant_sid system_sid = {
    SID_REVISION, 1, {SECURITY_NT_AUTHORITY}, {SECURITY_LOCAL_SYSTEM_RID}};
static const struct private_constant_sid administrators_sid = {
    SID_REVISION, 2, {SECURITY_NT_AUTHORITY},
    {SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS}};
/* NT SERVICE\TrustedInstaller may own system path ancestors. */
static const struct private_constant_sid installer_sid = {
    SID_REVISION, 6, {SECURITY_NT_AUTHORITY},
    {SECURITY_SERVICE_ID_BASE_RID, 956008885u, 3418522649u, 1831038044u,
     1853292631u, 2271478464u}};

#define PRIVATE_DACL_SIZE (sizeof(ACL) + 2 * offsetof(ACCESS_ALLOWED_ACE, SidStart) + \
                           SECURITY_MAX_SID_SIZE + sizeof(SID))

static INIT_ONCE private_acl_once = INIT_ONCE_STATIC_INIT;
static alignas(SID) BYTE process_user_sid[SECURITY_MAX_SID_SIZE];
static alignas(ACL) BYTE directory_dacl[PRIVATE_DACL_SIZE];
static alignas(ACL) BYTE file_dacl[PRIVATE_DACL_SIZE];
static SECURITY_DESCRIPTOR directory_descriptor;
static SECURITY_DESCRIPTOR file_descriptor;

static bool copy_process_user_sid(void)
{
    /* Use TokenUser on the process token even when the thread impersonates.
     * TokenOwner is the default owner and can be a different SID. */
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    struct {
        TOKEN_USER user;
        BYTE sid[SECURITY_MAX_SID_SIZE];
    } info;
    DWORD size;
    bool got_user = GetTokenInformation(token, TokenUser, &info, sizeof(info),
                                        &size) != 0;
    DWORD error = got_user ? ERROR_SUCCESS : GetLastError();
    CloseHandle(token);
    if (!got_user) {
        SetLastError(error);
        return false;
    }
    return CopySid(sizeof(process_user_sid), process_user_sid, info.user.User.Sid);
}

static bool build_descriptor(SECURITY_DESCRIPTOR *descriptor, PACL dacl,
                             bool explicit_owner)
{
    PSID user = process_user_sid;
    PSID system = (PSID)&system_sid;
    DWORD acl_size = PRIVATE_DACL_SIZE - SECURITY_MAX_SID_SIZE + GetLengthSid(user);
    /* Preserve the existing ACE order and the file's default owner semantics. */
    PSID first = explicit_owner ? user : system;
    PSID second = explicit_owner ? system : user;
    return InitializeAcl(dacl, acl_size, ACL_REVISION) &&
           AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, first) &&
           AddAccessAllowedAce(dacl, ACL_REVISION, FILE_ALL_ACCESS, second) &&
           InitializeSecurityDescriptor(descriptor, SECURITY_DESCRIPTOR_REVISION) &&
           (!explicit_owner || SetSecurityDescriptorOwner(descriptor, user, FALSE)) &&
           SetSecurityDescriptorDacl(descriptor, TRUE, dacl, FALSE) &&
           SetSecurityDescriptorControl(descriptor, SE_DACL_PROTECTED,
                                         SE_DACL_PROTECTED);
}

static BOOL CALLBACK init_private_acl(PINIT_ONCE once, PVOID parameter,
                                      PVOID *context)
{
    (void)once;
    (void)parameter;
    (void)context;
    return copy_process_user_sid() &&
           build_descriptor(&directory_descriptor, (PACL)directory_dacl, true) &&
           build_descriptor(&file_descriptor, (PACL)file_dacl, false);
}

PSID platform_private_acl_process_user_sid(void)
{
    return InitOnceExecuteOnce(&private_acl_once, init_private_acl, NULL, NULL)
        ? process_user_sid : NULL;
}

PSECURITY_DESCRIPTOR platform_private_acl_file_descriptor(void)
{
    return platform_private_acl_process_user_sid() ? &file_descriptor : NULL;
}

bool platform_private_acl_path_sid_trusted(PSID sid, PSID user,
                                           bool allow_installer)
{
    return EqualSid(sid, user) || EqualSid(sid, (PSID)&system_sid) ||
           EqualSid(sid, (PSID)&administrators_sid) ||
           (allow_installer && EqualSid(sid, (PSID)&installer_sid));
}

void platform_private_acl_init_empty(struct platform_private_acl *acl)
{
    if (acl) *acl = (struct platform_private_acl){0};
}

bool platform_private_acl_create(struct platform_private_acl *acl)
{
    if (!acl) return false;
    platform_private_acl_init_empty(acl);
    acl->user_sid = platform_private_acl_process_user_sid();
    if (!acl->user_sid) return false;
    acl->descriptor = &directory_descriptor;
    return true;
}

void platform_private_acl_destroy(struct platform_private_acl *acl)
{
    platform_private_acl_init_empty(acl);
}

PSECURITY_DESCRIPTOR platform_private_acl_descriptor(
    const struct platform_private_acl *acl)
{
    return acl ? acl->descriptor : NULL;
}

/* True when the handle is open, user_sid is present, and the file the
 * handle refers to is of the expected kind and not a reparse point. */
static bool handle_and_file_kind_valid(HANDLE handle, PSID user_sid,
                                       bool expect_directory)
{
    BY_HANDLE_FILE_INFORMATION file_info = {0};
    return handle != INVALID_HANDLE_VALUE && user_sid &&
           GetFileInformationByHandle(handle, &file_info) &&
           ((file_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) ==
               expect_directory &&
           (file_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
}

bool platform_private_acl_read(HANDLE handle,
                               struct platform_private_acl_snapshot *snapshot,
                               PSID *owner, PACL *dacl)
{
    const SECURITY_INFORMATION fields = OWNER_SECURITY_INFORMATION |
                                        DACL_SECURITY_INFORMATION;
    DWORD size;
    snapshot->descriptor = snapshot->storage;
    /* Read the retained kernel object directly. The usual two-ACE DACL fits
     * on the stack. Larger existing ACLs still get the same validation. */
    if (!GetKernelObjectSecurity(handle, fields, snapshot->descriptor,
                                 sizeof(snapshot->storage), &size)) {
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER) return false;
        snapshot->descriptor = LocalAlloc(LMEM_FIXED, size);
        if (!snapshot->descriptor ||
            !GetKernelObjectSecurity(handle, fields, snapshot->descriptor,
                                     size, &size)) return false;
    }
    BOOL present, defaulted;
    return GetSecurityDescriptorOwner(snapshot->descriptor, owner, &defaulted) &&
           *owner &&
           GetSecurityDescriptorDacl(snapshot->descriptor, &present, dacl,
                                     &defaulted) &&
           present && *dacl;
}

void platform_private_acl_release(struct platform_private_acl_snapshot *snapshot)
{
    if (snapshot->descriptor && snapshot->descriptor != snapshot->storage)
        LocalFree(snapshot->descriptor);
}

/* True when the descriptor reports a protected DACL holding exactly two
 * ACEs; outputs the ACL size information for the caller's scan. */
static bool dacl_protected_with_two_aces(PSECURITY_DESCRIPTOR descriptor,
                                         PACL dacl,
                                         ACL_SIZE_INFORMATION *acl_info)
{
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD revision = 0;
    return GetSecurityDescriptorControl(descriptor, &control, &revision) &&
           (control & SE_DACL_PROTECTED) != 0 &&
           GetAclInformation(dacl, acl_info, sizeof(*acl_info),
                             AclSizeInformation) &&
           acl_info->AceCount == 2;
}

/* True when one DACL ACE is a non-inherited allow entry granting
 * FILE_ALL_ACCESS to user_sid or the SYSTEM SID; reports the grantee or
 * grantees it matched. */
static bool ace_grants_full_access(void *raw, PSID user_sid,
                                   bool *is_user, bool *is_system)
{
    ACE_HEADER *header = raw;
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE ||
        (header->AceFlags & INHERITED_ACE) != 0) return false;
    ACCESS_ALLOWED_ACE *ace = raw;
    PSID sid = &ace->SidStart;
    *is_user = EqualSid(sid, user_sid) != 0;
    *is_system = EqualSid(sid, (PSID)&system_sid) != 0;
    return (*is_user || *is_system) &&
           (ace->Mask & FILE_ALL_ACCESS) == FILE_ALL_ACCESS;
}

static bool validate_for_user(HANDLE handle, PSID user_sid,
                              bool expect_directory)
{
    if (!handle_and_file_kind_valid(handle, user_sid, expect_directory))
        return false;
    PSID owner = NULL;
    PACL dacl = NULL;
    struct platform_private_acl_snapshot snapshot;
    ACL_SIZE_INFORMATION acl_info = {0};
    bool ok = platform_private_acl_read(handle, &snapshot, &owner, &dacl) &&
              EqualSid(owner, user_sid) &&
              dacl_protected_with_two_aces(snapshot.descriptor, dacl, &acl_info);
    bool user_allowed = false, system_allowed = false;
    for (DWORD i = 0; ok && i < acl_info.AceCount; ++i) {
        void *raw = NULL;
        bool is_user = false, is_system = false;
        if (!GetAce(dacl, i, &raw) ||
            !ace_grants_full_access(raw, user_sid, &is_user, &is_system)) {
            ok = false;
            break;
        }
        user_allowed |= is_user;
        system_allowed |= is_system;
    }
    platform_private_acl_release(&snapshot);
    return ok && user_allowed && system_allowed;
}

bool platform_private_acl_validate_handle(HANDLE handle,
                                          bool expect_directory)
{
    return validate_for_user(handle, platform_private_acl_process_user_sid(),
                             expect_directory);
}
#else
typedef int platform_private_acl_internal_nonempty_translation_unit;
#endif
