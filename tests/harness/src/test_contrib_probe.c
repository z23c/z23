/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: isolated HOME presence checks for contrib probe auth.
 *          Writes only fixture files under the harness temp directory. */
#include "command/native_contrib_driver.h"
#include "command/native_contrib_probe.h"
#include "platform/directory_compat.h"
#include "test/test_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
enum { PROBE_ENV_N = 10 };

static const char *k_env_keys[PROBE_ENV_N] = {
    "HOME", "USERPROFILE", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
    "XAI_API_KEY", "GEMINI_API_KEY", "ZAI_API_KEY", "OPENCODE_API_KEY",
    "ZCL_CUSTOM_AUTH", "OLLAMA_HOST"};

struct probe_env {
    char *old[PROBE_ENV_N];
    int had[PROBE_ENV_N];
    int n;
};

static void probe_env_clear(struct probe_env *e)
{
    int i;
    memset(e, 0, sizeof *e);
    for (i = 0; i < PROBE_ENV_N; i++) e->had[i] = -1;
}

static int probe_env_take(struct probe_env *e)
{
    int i;
    e->n = 0;
    for (i = 0; i < PROBE_ENV_N; i++) {
        const char *v = getenv(k_env_keys[i]);
        e->had[i] = v != NULL;
        e->old[i] = NULL;
        if (v) {
            e->old[i] = strdup(v);
            if (!e->old[i]) return -1;
        }
        e->n = i + 1;
        if (unsetenv(k_env_keys[i]) != 0) return -1;
    }
    return 0;
}

static void probe_env_put(struct probe_env *e)
{
    int i;
    for (i = 0; i < e->n; i++) {
        if (e->had[i] && e->old[i]) setenv(k_env_keys[i], e->old[i], 1);
        else unsetenv(k_env_keys[i]);
        free(e->old[i]);
        e->old[i] = NULL;
        e->had[i] = -1;
    }
    e->n = 0;
}

static const struct zcl_contrib_driver_probe *probe_drv(
    const struct zcl_contrib_probe_result *r, const char *id)
{
    int i;
    for (i = 0; i < r->driver_count; i++)
        if (strcmp(r->drivers[i].id, id) == 0) return &r->drivers[i];
    return NULL;
}

static int probe_at(const char *home, struct zcl_contrib_probe_result *r)
{
    if (setenv("HOME", home, 1) != 0) return -1;
    zcl_contrib_probe_host(r);
    return 0;
}

static int cloud_off(const struct zcl_contrib_probe_result *r)
{
    static const char *ids[] = {
        "codex", "claude", "grok", "opencode", "agy", "custom"};
    size_t i;
    for (i = 0; i < sizeof ids / sizeof ids[0]; i++) {
        const struct zcl_contrib_driver_probe *d = probe_drv(r, ids[i]);
        if (!d || d->auth_ready) return 0;
    }
    return 1;
}

static int ollama_follows_bin(const struct zcl_contrib_probe_result *r)
{
    const struct zcl_contrib_driver_probe *d = probe_drv(r, "ollama");
    if (!d) return 0;
    return d->auth_ready == d->installed;
}

static int only_on(const struct zcl_contrib_probe_result *r, const char *id)
{
    static const char *ids[] = {
        "codex", "claude", "grok", "opencode", "agy", "custom"};
    size_t i;
    for (i = 0; i < sizeof ids / sizeof ids[0]; i++) {
        const struct zcl_contrib_driver_probe *d = probe_drv(r, ids[i]);
        bool want = strcmp(ids[i], id) == 0;
        const char *tag;
        if (!d || d->auth_ready != want) return 0;
        if (!want) continue;
        tag = zcl_contrib_driver_auth_tag(id);
        if (!tag || strcmp(d->auth_source, tag) != 0) return 0;
    }
    return 1;
}

static int ensure_dir(const char *home, const char *rel)
{
    char path[1024];
    size_t i;
    int n = snprintf(path, sizeof path, "%s/%s", home, rel);
    size_t home_n;
    if (n < 0 || (size_t)n >= sizeof path) return -1;
    home_n = strlen(home);
    for (i = home_n + 1; i < (size_t)n; i++) {
        if (path[i] != '/') continue;
        path[i] = '\0';
        if (!platform_directory_ensure(path, 0700)) return -1;
        path[i] = '/';
    }
    if (!platform_directory_ensure(path, 0700)) return -1;
    return 0;
}

static int write_rel(const char *home, const char *rel, const char *body)
{
    char path[1024];
    FILE *f;
    int n = snprintf(path, sizeof path, "%s/%s", home, rel);
    if (n < 0 || (size_t)n >= sizeof path) return -1;
    f = fopen(path, "wb");
    if (!f) return -1;
    if (body && body[0] && fputs(body, f) < 0) {
        fclose(f);
        return -1;
    }
    if (fclose(f) != 0) return -1;
    return 0;
}

static int lay_dir(const char *base, const char *name, char *home, size_t cap)
{
    int n = snprintf(home, cap, "%s/%s", base, name);
    if (n < 0 || (size_t)n >= cap) return -1;
    if (!platform_directory_ensure(home, 0700)) return -1;
    return 0;
}

static int spot_dir(const char *base, const char *name, const char *rel,
                    const char *id)
{
    char home[1024];
    struct zcl_contrib_probe_result r;
    if (lay_dir(base, name, home, sizeof home) != 0) return 0;
    if (ensure_dir(home, rel) != 0) return 0;
    if (probe_at(home, &r) != 0) return 0;
    return only_on(&r, id);
}

static int spot_file(const char *base, const char *name, const char *rel,
                     const char *body, const char *id, int want_on)
{
    char home[1024];
    struct zcl_contrib_probe_result r;
    char json[8192];
    const char *slash;
    if (lay_dir(base, name, home, sizeof home) != 0) return 0;
    slash = strrchr(rel, '/');
    if (slash) {
        char parent[128];
        size_t n = (size_t)(slash - rel);
        if (n >= sizeof parent) return 0;
        memcpy(parent, rel, n);
        parent[n] = '\0';
        if (ensure_dir(home, parent) != 0) return 0;
    }
    if (write_rel(home, rel, body) != 0) return 0;
    if (probe_at(home, &r) != 0) return 0;
    if (!want_on) return cloud_off(&r);
    if (!only_on(&r, id)) return 0;
    if (!body || !body[0]) return 1;
    if (!zcl_contrib_probe_format_json(&r, json, sizeof json)) return 0;
    return strstr(json, body) == NULL;
}

static int contrib_probe_auth_cases(void)
{
    char base[512];
    char empty[1024];
    struct probe_env env;
    struct zcl_contrib_probe_result r;
    int failures = 0;
    probe_env_clear(&env);
    if (!test_mkdtemp(base, sizeof base, "probeauth")) return 1;
    if (probe_env_take(&env) != 0) {
        probe_env_put(&env);
        return 1;
    }
    TEST_CASE("contrib probe auth presence") {
        ASSERT(lay_dir(base, "empty", empty, sizeof empty) == 0);
        ASSERT(probe_at(empty, &r) == 0);
        ASSERT(cloud_off(&r));
        ASSERT(ollama_follows_bin(&r));
        ASSERT(spot_dir(base, "grok", ".grok", "grok"));
        ASSERT(spot_dir(base, "opencode", ".config/opencode", "opencode"));
        ASSERT(spot_dir(base, "agy", ".gemini", "agy"));
        ASSERT(spot_file(base, "codex", ".codex/auth.json", "z23-auth-marker",
                         "codex", 1));
        ASSERT(spot_file(base, "claude", ".claude.json", "z23-auth-marker",
                         "claude", 1));
        ASSERT(spot_file(base, "empty-auth", ".codex/auth.json", "",
                         "codex", 0));
    } TEST_END
    probe_env_put(&env);
    return failures;
}
#else
static int contrib_probe_auth_cases(void)
{
    return 0;
}
#endif

int test_contrib_probe(void)
{
    extern int contrib_probe_driver_cases(void);
    return contrib_probe_driver_cases() + contrib_probe_auth_cases();
}
