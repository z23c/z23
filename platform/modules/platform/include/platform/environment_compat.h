/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: process environment access without application-level OS forks. */

#ifndef ZCL_PLATFORM_ENVIRONMENT_COMPAT_H
#define ZCL_PLATFORM_ENVIRONMENT_COMPAT_H

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <errhandlingapi.h>
#include <processenv.h>
#include <winerror.h>
#endif

static inline bool platform_environment_valid_name(const char *name)
{
    if (name && *name && !strchr(name, '='))
        return true;
    errno = EINVAL;
    return false;
}

#if defined(_WIN32)
static inline int platform_environment_read_windows(const char *name, char *buf,
                                                     size_t cap, size_t *size)
{
    DWORD limit = cap > UINT32_MAX ? UINT32_MAX : (DWORD)cap;
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableA(name, buf, limit);
    if (!n) {
        DWORD error = GetLastError();
        if (error != ERROR_SUCCESS && error != ERROR_ENVVAR_NOT_FOUND) {
            errno = EIO;
            return -1;
        }
        *size = error == ERROR_ENVVAR_NOT_FOUND ? 0 : 1;
        return 0;
    }
    *size = n < limit ? (size_t)n + 1 : n;
    if (buf && n >= limit) {
        buf[0] = '\0';
        errno = ERANGE;
        return -1;
    }
    return 0;
}
#endif

/* Size includes the terminator. Zero means absent. Pass NULL, 0 to
 * measure before allocating. Serialize access with environment mutations. */
static inline int platform_environment_read(const char *name, char *buf,
                                             size_t cap, size_t *size)
{
    if (!platform_environment_valid_name(name) || !size || (!!buf != !!cap)) {
        errno = EINVAL;
        return -1;
    }
    if (buf)
        buf[0] = '\0';
#if defined(_WIN32)
    return platform_environment_read_windows(name, buf, cap, size);
#else
    const char *value = getenv(name);
    *size = value ? strlen(value) + 1 : 0;
    if (buf && *size > cap) {
        errno = ERANGE;
        return -1;
    }
    if (buf && value)
        memcpy(buf, value, *size);
    return 0;
#endif
}

/* On success, both missing and empty yield "", distinguished by present_out. */
static inline int platform_environment_get(const char *name, char *buf,
                                            size_t cap, bool *present_out)
{
    if (!buf || !cap || !present_out) {
        errno = EINVAL;
        return -1;
    }
    size_t size;
    if (platform_environment_read(name, buf, cap, &size) != 0)
        return -1;
    *present_out = size != 0;
    return 0;
}

static inline bool platform_environment_is_set(const char *name)
{
    size_t size;
    return platform_environment_read(name, NULL, 0, &size) == 0 && size != 0;
}

/* UCRT deletes empty values. If it already lacks the entry, only Win32
 * can distinguish empty from absent. Never delete that state speculatively. */
static inline int platform_environment_update_views(
    const char *name, const char *value, const char *prior, bool prior_empty,
    int (*put_crt)(const char *, const char *),
    int (*put_process)(const char *, const char *))
{
    if (!prior && (!value || !*value))
        return put_process(name, value);

    /* A CRT write invalidates getenv storage. */
    char saved[32768];
    size_t length = prior ? strlen(prior) : 0;
    if (length >= sizeof(saved))
        return ERANGE;
    memcpy(saved, prior ? prior : "", length + 1);
    int rc = put_crt(name, value ? value : "");
    if (rc)
        return rc;
    rc = put_process(name, value);
    if (rc) {
        if (put_crt(name, saved) != 0)
            return EIO;
        if (prior_empty && put_process(name, "") != 0)
            return EIO;
    }
    return rc;
}

#if defined(_WIN32)
static inline int platform_environment_put_process(const char *name, const char *value)
{
    if (SetEnvironmentVariableA(name, value) ||
        (!value && GetLastError() == ERROR_ENVVAR_NOT_FOUND))
        return 0;
    return EIO;
}

static inline int platform_environment_write_windows(const char *name,
                                                      const char *value)
{
    const char *prior = getenv(name);
    bool prior_empty = !prior && platform_environment_is_set(name);
    int rc = platform_environment_update_views(name, value, prior, prior_empty,
                                               _putenv_s, platform_environment_put_process);
    if (!rc)
        return 0;
    errno = rc;
    return -1;
}
#endif

static inline int platform_environment_set(const char *name,
                                           const char *value,
                                           int overwrite)
{
    if (!platform_environment_valid_name(name) || !value) {
        errno = EINVAL;
        return -1;
    }
#if defined(_WIN32)
    if (!overwrite) {
        size_t size;
        if (platform_environment_read(name, NULL, 0, &size) != 0)
            return -1;
        if (size)
            return 0;
    }
    return platform_environment_write_windows(name, value);
#else
    return setenv(name, value, overwrite);
#endif
}

static inline int platform_environment_unset(const char *name)
{
    if (!platform_environment_valid_name(name))
        return -1;
#if defined(_WIN32)
    return platform_environment_write_windows(name, NULL);
#else
    return unsetenv(name);
#endif
}

#endif
