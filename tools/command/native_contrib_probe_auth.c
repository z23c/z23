/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: driver login presence. stat and non-empty env checks only.
 *          Never opens a credential file or copies an env value. */
#include "command/native_contrib_probe.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

enum { AUTH_PATH = 1024 };

static int copy_str(char *dst, size_t cap, const char *src)
{
    size_t n;
    if (!dst || cap == 0 || !src) return 0;
    n = strlen(src);
    if (n + 1 > cap) return 0;
    memcpy(dst, src, n + 1);
    return 1;
}

static int home_of(char *dst, size_t cap)
{
    const char *h = getenv("HOME");
#if defined(_WIN32)
    if (!h || !h[0]) h = getenv("USERPROFILE");
#endif
    if (!h || !h[0]) return 0;
    return copy_str(dst, cap, h);
}

static int join_rel(char *dst, size_t cap, const char *home, const char *rel)
{
    size_t nh;
    size_t nr;
    int slash;
    if (!home || !rel) return 0;
    nh = strlen(home);
    nr = strlen(rel);
    slash = 1;
    if (nh > 0 && (home[nh - 1] == '/' || home[nh - 1] == '\\')) slash = 0;
    if (nh + (size_t)slash + nr + 1 > cap) return 0;
    memcpy(dst, home, nh);
    if (slash) dst[nh] = '/';
    memcpy(dst + nh + (size_t)slash, rel, nr + 1);
    return 1;
}

static int env_ready(const char *name)
{
    const char *v = name ? getenv(name) : NULL;
    return v && v[0] ? 1 : 0;
}

static int rel_kind(const char *rel, int want_dir)
{
    char home[AUTH_PATH];
    char path[AUTH_PATH];
    struct stat st;
    if (!rel || !home_of(home, sizeof home)) return 0;
    if (!join_rel(path, sizeof path, home, rel)) return 0;
    if (stat(path, &st) != 0) return 0;
    if (want_dir) return S_ISDIR(st.st_mode) ? 1 : 0;
    if (!S_ISREG(st.st_mode)) return 0;
    return st.st_size > 0 ? 1 : 0;
}

static int rel_dir(const char *rel)
{
    return rel_kind(rel, 1);
}

static int rel_file(const char *rel)
{
    return rel_kind(rel, 0);
}

/* A config spot counts when it is an existing directory or a non-empty file. */
static int rel_config(const char *rel)
{
    if (rel_dir(rel)) return 1;
    return rel_file(rel);
}

static int auth_codex(void)
{
    if (env_ready("OPENAI_API_KEY")) return 1;
    return rel_file(".codex/auth.json");
}

static int auth_claude(void)
{
    if (env_ready("ANTHROPIC_API_KEY")) return 1;
    if (rel_file(".claude/.credentials.json")) return 1;
    if (rel_file(".claude.json")) return 1;
    return rel_config(".claude");
}

static int auth_grok(void)
{
    if (env_ready("XAI_API_KEY")) return 1;
    if (rel_config(".grok")) return 1;
    return rel_config(".config/grok");
}

static int auth_opencode(void)
{
    if (env_ready("ZAI_API_KEY")) return 1;
    if (env_ready("OPENAI_API_KEY")) return 1;
    if (env_ready("ANTHROPIC_API_KEY")) return 1;
    if (env_ready("OPENCODE_API_KEY")) return 1;
    if (rel_file(".local/share/opencode/auth.json")) return 1;
    return rel_config(".config/opencode");
}

static int auth_agy(void)
{
    if (env_ready("GEMINI_API_KEY")) return 1;
    if (rel_config(".gemini")) return 1;
    return rel_config(".config/antigravity");
}

static int auth_custom(void)
{
    return env_ready("ZCL_CUSTOM_AUTH");
}

bool zcl_contrib_probe_auth_present(const char *driver_id, bool installed)
{
    if (!driver_id || !driver_id[0]) return false;
    if (strcmp(driver_id, "codex") == 0) return auth_codex() != 0;
    if (strcmp(driver_id, "claude") == 0) return auth_claude() != 0;
    if (strcmp(driver_id, "grok") == 0) return auth_grok() != 0;
    if (strcmp(driver_id, "opencode") == 0) return auth_opencode() != 0;
    if (strcmp(driver_id, "agy") == 0) return auth_agy() != 0;
    if (strcmp(driver_id, "ollama") == 0) return installed;
    if (strcmp(driver_id, "custom") == 0) return auth_custom() != 0;
    return false;
}
