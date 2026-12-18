/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * purpose: mutate lint gate settings through the platform environment port.
 */
#ifndef LINTC_ENV_H
#define LINTC_ENV_H

#include "platform/environment_compat.h"
#if defined(_WIN32)
#include <errno.h>
#include <stdio.h>
#include <string.h>

/* Some gates ignore the result of cleanup. A failed change would let the
 * next check run under the wrong settings. Never print environment data. */
[[noreturn]] static inline void lct_env_fail(int error)
{
    fprintf(stderr, "z23-lint: Windows environment change failed (error %d)\n",
            error);
    exit(2);
}

static inline int lct_env_write(const char *name, const char *value)
{
    int rc = platform_environment_set(name, value, 1);
    if (rc)
        lct_env_fail(rc);
    return 0;
}
#endif

static inline int lct_env_set(const char *name, const char *value, int overwrite)
{
#if defined(_WIN32)
    if (!name || !*name || strchr(name, '=') || !value)
        lct_env_fail(EINVAL);
    const char *old = getenv(name);
    if (old && (!overwrite || (!*old && !*value)))
        return 0;
    /* An empty assignment deletes the variable in the Windows CRT.
     * A test needing a present empty must inherit NAME= at startup. */
    if (!*value)
        lct_env_fail(ENOTSUP);
    return lct_env_write(name, value);
#else
    return platform_environment_set(name, value, overwrite);
#endif
}

static inline int lct_env_unset(const char *name)
{
#if defined(_WIN32)
    if (!name || !*name || strchr(name, '='))
        lct_env_fail(EINVAL);
    return lct_env_write(name, "");
#else
    return unsetenv(name);
#endif
}
#endif
