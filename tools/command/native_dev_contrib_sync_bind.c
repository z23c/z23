/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: validate dev.fleet.contrib.sync inputs and the git root. */
#include "command/native_dev_contrib_sync_cmd.h"
#include "json/json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <windows.h>
#endif

static int sy_real_dir(const char *path)
{
#if defined(_WIN32)
    DWORD a = GetFileAttributesA(path);
    int live = a != INVALID_FILE_ATTRIBUTES;
    int link = live && (a & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    int dir = live && (a & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return live && !link && dir;
#else
    struct stat st;
    int live = lstat(path, &st) == 0;
    return live && !S_ISLNK(st.st_mode) && S_ISDIR(st.st_mode);
#endif
}

static int sy_git_meta(const char *path)
{
#if defined(_WIN32)
    DWORD a = GetFileAttributesA(path);
    if (a == INVALID_FILE_ATTRIBUTES) return 0;
    if ((a & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return 0;
    return 1;
#else
    struct stat st;
    if (lstat(path, &st) != 0) return 0;
    if (S_ISLNK(st.st_mode)) return 0;
    return S_ISDIR(st.st_mode) || S_ISREG(st.st_mode);
#endif
}

static int sy_ctrl(const char *s)
{
    const unsigned char *p;
    if (!s) return 1;
    for (p = (const unsigned char *)s; *p; p++)
        if (*p < 0x20u || *p == 0x7fu) return 1;
    return 0;
}

static int sy_dot(const char *s, size_t n)
{
    return n == 2 && s[0] == '.' && s[1] == '.';
}

static int sy_dotdot(const char *s)
{
    size_t i = 0;
    size_t st;
    if (!s || s[0] == '\0') return 1;
    if (s[0] == '/' || s[0] == '\\') i = 1;
    st = i;
    for (; s[i] != '\0'; i++) {
        if (s[i] != '/' && s[i] != '\\') continue;
        if (i == st || sy_dot(s + st, i - st)) return 1;
        st = i + 1;
    }
    return sy_dot(s + st, i - st);
}

static int sy_strip(char *s)
{
    size_t n = strlen(s);
    while (n > 1 && (s[n - 1] == '/' || s[n - 1] == '\\')) s[--n] = '\0';
    return s[0] != '\0';
}

static int sy_copy_path(const char *s, char *dst, size_t cap)
{
    size_t n;
    if (!s || sy_ctrl(s) || s[0] == '-') return 0;
    n = strlen(s);
    if (n < 1 || n > 4095 || n + 1 > cap) return 0;
    memcpy(dst, s, n + 1);
    if (!sy_strip(dst) || sy_dotdot(dst)) return 0;
    return 1;
}

static int sy_ref_char(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return 1;
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= '0' && c <= '9') return 1;
    if (c == '.' || c == '_' || c == '/') return 1;
    return c == '-';
}

static int sy_ref(const char *s)
{
    size_t n;
    size_t i;
    if (!s || s[0] == '\0' || s[0] == '-') return 0;
    n = strlen(s);
    if (n > 128) return 0;
    if (strstr(s, "..") != NULL) return 0;
    for (i = 0; i < n; i++)
        if (!sy_ref_char((unsigned char)s[i])) return 0;
    return 1;
}

static int sy_env(char *dst, size_t cap)
{
    const char *env = getenv("Z23_CONTRIB_VERDICTS_FILE");
    const char *base;
    int n;
    if (env && env[0] != '\0') return sy_copy_path(env, dst, cap);
    base = getenv("XDG_STATE_HOME");
    if (!base || base[0] == '\0') {
        base = getenv("HOME");
        if (!base || base[0] == '\0') return 0;
        n = snprintf(dst, cap, "%s/.local/state/z23/contrib-verdicts.jsonl", base);
    } else {
        n = snprintf(dst, cap, "%s/z23/contrib-verdicts.jsonl", base);
    }
    if (n < 1 || (size_t)n >= cap) return 0;
    if (!sy_strip(dst) || dst[0] == '-' || sy_ctrl(dst) || sy_dotdot(dst)) return 0;
    return 1;
}

static int sy_known(const char *k)
{
    static const char *const names[] = {
        "repo_root", "ref", "max_commits", "verdicts_file", "dry_run"
    };
    size_t i;
    for (i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strcmp(k, names[i]) == 0) return 1;
    return 0;
}

static int sy_repeat(const struct json_value *in, size_t i)
{
    size_t j;
    const char *k = in->keys[i];
    if (!k || !sy_known(k)) return 1;
    for (j = 0; j < i; j++) {
        const char *earlier = in->keys[j];
        if (earlier && strcmp(earlier, k) == 0) return 1;
    }
    return 0;
}

static int sy_keys(const struct json_value *in)
{
    size_t i;
    if (in->num_children > 0 && in->keys == NULL) return 0;
    for (i = 0; i < in->num_children; i++)
        if (sy_repeat(in, i)) return 0;
    return 1;
}

static int sy_opt_str(const struct json_value *v, char *dst, size_t cap,
                      const char *def, int (*ok)(const char *))
{
    const char *s = def;
    if (v) {
        if (v->type != JSON_STR) return 0;
        s = json_get_str(v);
    }
    if (!s || !ok(s) || strlen(s) + 1 > cap) return 0;
    memcpy(dst, s, strlen(s) + 1);
    return 1;
}

static int sy_max(const struct json_value *v, int *out)
{
    int64_t n;
    if (v == NULL) {
        *out = 200;
        return 1;
    }
    if (v->type != JSON_INT) return 0;
    n = v->val.i;
    if (n < 1) return 0;
    if (n > 500) return 0;
    *out = (int)n;
    return 1;
}

static int sy_dry(const struct json_value *v, int *out)
{
    if (v == NULL) {
        *out = 0;
        return 1;
    }
    if (v->type == JSON_BOOL) {
        *out = v->val.b != 0;
        return 1;
    }
    return 0;
}

static int sy_dest(const struct json_value *v, char *dst, size_t cap)
{
    if (!v) return sy_env(dst, cap);
    if (v->type != JSON_STR) return 0;
    return sy_copy_path(json_get_str(v), dst, cap);
}

int zcl_dev_contrib_sync_bind(const struct json_value *in,
                              struct zcl_dev_contrib_sync_req *q)
{
    const struct json_value *root;
    if (!in || in->type != JSON_OBJ || !sy_keys(in)) return 0;
    root = json_get(in, "repo_root");
    if (!root || root->type != JSON_STR) return 0;
    if (!sy_copy_path(json_get_str(root), q->root, sizeof q->root)) return 0;
    if (!sy_opt_str(json_get(in, "ref"), q->ref, sizeof q->ref,
                    "origin/main", sy_ref))
        return 0;
    if (!sy_max(json_get(in, "max_commits"), &q->max_commits)) return 0;
    if (!sy_dest(json_get(in, "verdicts_file"), q->path, sizeof q->path)) return 0;
    return sy_dry(json_get(in, "dry_run"), &q->dry);
}

int zcl_dev_contrib_sync_repo_ok(const char *root)
{
    char git[4200];
    int n;
    if (!root || !sy_real_dir(root)) return 0;
    n = snprintf(git, sizeof git, "%s/.git", root);
    if (n < 1 || (size_t)n >= sizeof git) return 0;
    return sy_git_meta(git);
}
