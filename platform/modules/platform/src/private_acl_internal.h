/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Windows-only internal helpers for stamping owner+SYSTEM security
 * descriptors and validating the owner and DACL on retained handles.
 * POSIX enforces privacy through mode bits. */
#ifndef ZCL_PLATFORM_PRIVATE_ACL_INTERNAL_H
#define ZCL_PLATFORM_PRIVATE_ACL_INTERNAL_H

#if defined(_WIN32) || defined(__MSYS__)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

struct platform_private_acl {
    PSID user_sid;
    PSECURITY_DESCRIPTOR descriptor;
};

struct platform_private_acl_snapshot {
    alignas(SECURITY_DESCRIPTOR) BYTE storage[512];
    PSECURITY_DESCRIPTOR descriptor;
};

bool platform_private_acl_read(HANDLE handle,
                               struct platform_private_acl_snapshot *snapshot,
                               PSID *owner, PACL *dacl);
void platform_private_acl_release(struct platform_private_acl_snapshot *snapshot);

/* Borrowed process-lifetime data. Win32 takes mutable pointer types for
 * these inputs, but callers must treat the SID and descriptors as read-only. */
PSID platform_private_acl_process_user_sid(void);
PSECURITY_DESCRIPTOR platform_private_acl_file_descriptor(void);
bool platform_private_acl_path_sid_trusted(PSID sid, PSID user,
                                           bool allow_installer);
void platform_private_acl_init_empty(struct platform_private_acl *acl);
bool platform_private_acl_create(struct platform_private_acl *acl);
void platform_private_acl_destroy(struct platform_private_acl *acl);
PSECURITY_DESCRIPTOR platform_private_acl_descriptor(
    const struct platform_private_acl *acl);
bool platform_private_acl_validate_handle(HANDLE handle,
                                          bool expect_directory);
#endif

#endif
