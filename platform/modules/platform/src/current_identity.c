/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: the two native helpers behind platform/current_identity.h --
 * Windows token SID lookup and the POSIX getuid form -- plus the single
 * public fail-closed wrapper. Diagnostic only; never an authorization input. */
#include "platform/current_identity.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

static bool platform_current_identity_format_sid(char *out, size_t out_size,
                                                 PSID sid)
{
    SID_IDENTIFIER_AUTHORITY *authority = GetSidIdentifierAuthority(sid);
    UCHAR count = *GetSidSubAuthorityCount(sid);
    uint64_t authority_value = 0;
    for (size_t i = 0; i < sizeof(authority->Value); i++)
        authority_value = (authority_value << 8) | authority->Value[i];
    int written = snprintf(out, out_size, "sid:S-%u-%llu",
                           (unsigned)SID_REVISION,
                           (unsigned long long)authority_value);
    bool ok = written > 0 && (size_t)written < out_size;
    size_t used = ok ? (size_t)written : 0;
    for (UCHAR i = 0; ok && i < count; i++) {
        written = snprintf(out + used, out_size - used, "-%lu",
                           (unsigned long)*GetSidSubAuthority(sid, i));
        ok = written > 0 && (size_t)written < out_size - used;
        if (ok)
            used += (size_t)written;
    }
    return ok;
}

static bool platform_current_identity_native(char *out, size_t out_size)
{
    if (!out || out_size == 0)
        return false;
    out[0] = '\0';
    HANDLE token = NULL;
    DWORD needed = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    (void)GetTokenInformation(token, TokenUser, NULL, 0, &needed);
    TOKEN_USER *user = needed ? (TOKEN_USER *)LocalAlloc(LPTR, needed) : NULL;
    bool ok = user && GetTokenInformation(token, TokenUser, user, needed,
                                           &needed) && IsValidSid(user->User.Sid);
    if (!ok) {
        if (user) LocalFree(user);
        CloseHandle(token);
        return false;
    }
    ok = platform_current_identity_format_sid(out, out_size,
                                              user->User.Sid);
    LocalFree(user);
    CloseHandle(token);
    if (!ok)
        out[0] = '\0';
    return ok;
}
#else
#include <unistd.h>

static bool platform_current_identity_native(char *out, size_t out_size)
{
    if (!out || out_size == 0)
        return false;
    int written = snprintf(out, out_size, "uid:%llu",
                           (unsigned long long)geteuid());
    return written > 0 && (size_t)written < out_size;
}
#endif

bool platform_current_identity(char *out, size_t out_size)
{
    if (!out || out_size == 0) {
#if defined(_WIN32)
        SetLastError(ERROR_INVALID_PARAMETER);
#else
        errno = EINVAL;
#endif
        return false;
    }
    out[0] = '\0';
    if (!platform_current_identity_native(out, out_size)) {
        out[0] = '\0';
        return false;
    }
    return true;
}
