/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCL_TEST_FIXTURE_ENVIRONMENT_H
#define ZCL_TEST_FIXTURE_ENVIRONMENT_H

#include "platform/environment_compat.h"

struct fixture_env {
    const char *name;
    char *value;
};

static inline void fixture_env_discard(struct fixture_env *env)
{
    free(env->value);
    *env = (struct fixture_env){0};
}

static inline bool fixture_env_save(struct fixture_env *env, const char *name)
{
    size_t size;
    if (platform_environment_read(name, NULL, 0, &size) != 0)
        return false;
    struct fixture_env saved = {.name = name};
    if (size) {
        bool present;
        saved.value = malloc(size);
        if (!saved.value ||
            platform_environment_get(name, saved.value, size, &present) != 0 || !present) {
            fixture_env_discard(&saved);
            return false;
        }
    }
    *env = saved;
    return true;
}

static inline bool fixture_env_restore(struct fixture_env *env)
{
    if (!env->name)
        return true;
    int rc = env->value ? platform_environment_set(env->name, env->value, 1)
                        : platform_environment_unset(env->name);
    fixture_env_discard(env);
    return rc == 0;
}

static inline bool fixture_path_prepend(const char *dir)
{
#if defined(_WIN32)
    const char separator = ';';
#else
    const char separator = ':';
#endif
    size_t size;
    if (!dir || platform_environment_read("PATH", NULL, 0, &size) != 0)
        return false;
    if (!size)
        return platform_environment_set("PATH", dir, 1) == 0;
    size_t prefix = strlen(dir) + 1;
    if (prefix > SIZE_MAX - size)
        return false;
    char *path = malloc(prefix + size);
    if (!path)
        return false;
    memcpy(path, dir, prefix - 1);
    path[prefix - 1] = separator;
    bool present;
    bool ok = platform_environment_get("PATH", path + prefix, size, &present) == 0 &&
              present && platform_environment_set("PATH", path, 1) == 0;
    free(path);
    return ok;
}
#endif
