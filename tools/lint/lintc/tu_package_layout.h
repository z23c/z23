/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 *
 * purpose: bind conventional Commons package search paths to affected
 * dependency hashes in the Windows and Clang syntax caches. Both sweeps
 * hash the full discovery list before per-source flag selection.
 * Move ONLY the conventional namespaced layout into the dependency digest.
 * Flat headers, extra files and links still participate in the global salt.
 * Each gate owns a table, populated before forking its compiler workers. */
#ifndef TU_PACKAGE_LAYOUT_H
#define TU_PACKAGE_LAYOUT_H
#include "tu_package_flags.h"
struct tu_package {
    char name[80];
    unsigned position, files;
};
static struct tu_package tu_packages[2048];
static size_t tu_count;
static char tu_root[4096];

/* Only a single namespace with one matching regular header qualifies.
 * In particular, extensionless files and directory aliases can shadow
 * otherwise unrelated includes without appearing in the layout walk. */
#if !defined(_WIN32)
static bool tu_only_entry(const char *dir, const char *name)
{
    struct stat st;
    if (lstat(dir, &st) || !S_ISDIR(st.st_mode)) return false;
    DIR *d = opendir(dir);
    if (!d) return false;
    struct dirent *de;
    bool found = false;
    errno = 0;
    while ((de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if (strcmp(de->d_name, name)) break;
        found = true;
    }
    bool ok = found && !de && !errno;
    return closedir(d) == 0 && ok;
}

static bool tu_namespace(const char *dir, const char *name)
{
    char physical[PATH_MAX], expected[PATH_MAX];
    const char *rel = !strncmp(dir, "./", 2) ? dir + 2 : dir;
    if (ovf(snprintf(expected, sizeof expected, "%s/%s", tu_root, rel),
            sizeof expected) || !realpath(dir, physical) || strcmp(physical, expected))
        return false;
    char sub[512], header[96], path[640];
    struct stat st;
    if (ovf(snprintf(sub, sizeof sub, "%s/%s", dir, name), sizeof sub) ||
        ovf(snprintf(header, sizeof header, "%s.h", name), sizeof header) ||
        ovf(snprintf(path, sizeof path, "%s/%s", sub, header), sizeof path))
        return false;
    return tu_only_entry(dir, name) && tu_only_entry(sub, header) &&
           !lstat(path, &st) && S_ISREG(st.st_mode);
}

#else
/* Short-name aliases make the namespace proof insufficient on Windows. */
static bool tu_namespace(const char *dir, const char *name)
{
    (void)dir; (void)name;
    return false;
}
#endif


static bool tu_auto_root(const char *flag, unsigned position)
{
    if (strncmp(flag, "-I", 2) || tu_count == sizeof tu_packages / sizeof tu_packages[0]) return false;
    const char *p = tu_relative(flag + 2);
    if (strncmp(p, TU_PACKAGES, sizeof TU_PACKAGES - 1)) return false;
    p += sizeof TU_PACKAGES - 1;
    size_t n = strspn(p, "abcdefghijklmnopqrstuvwxyz0123456789_");
    struct tu_package *pkg = &tu_packages[tu_count];
    if (!n || n >= sizeof pkg->name || strcmp(p + n, "/include")) return false;
    *pkg = (struct tu_package){ .position = position, .files = flag[2] == '.' ? 16u : 0u };
    memcpy(pkg->name, p, n);
    if (!tu_namespace(flag + 2, pkg->name)) return false;
    tu_count++;
    return true;
}

static int tu_flags_sha(const char *path, char out[65])
{
    tu_count = 0;
    if (!getcwd(tu_root, sizeof tu_root)) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -1;
    zsha256_ctx ctx;
    zsha256_init(&ctx);
    unsigned position = 0;
    char flag[4096];
    int n;
    size_t len = 0;
    while ((n = fgetc(f)) != EOF && len < sizeof flag) {
        flag[len++] = (char)n;
        if (n) continue;
        if (!tu_auto_root(flag, position)) {
            zsha256_update(&ctx, (const unsigned char *)flag, len);
            position++;
        }
        len = 0;
    }
    int bad = ferror(f) || n != EOF;
    if (fclose(f) || bad) return -1;
    if (len) zsha256_update(&ctx, (const unsigned char *)flag, len);
    unsigned char hash[32];
    zsha256_final(&ctx, hash);
    zsha256_hex(hash, sizeof hash, out);
    return 0;
}

static bool tu_package_file(const char *path)
{
    const char *p = tu_relative(path);
    if (strncmp(p, TU_PACKAGES, sizeof TU_PACKAGES - 1)) return false;
    p += sizeof TU_PACKAGES - 1;
    for (size_t i = 0; i < tu_count; i++) {
        struct tu_package *pkg = &tu_packages[i];
        const char *name = pkg->name;
        size_t n = strnlen(name, sizeof pkg->name);
        if (n == sizeof pkg->name) return false;
        if (strncmp(p, name, n) || p[n] != '/') continue;
        char header[192], src[96], test[112];
        snprintf(header, sizeof header, "include/%.*s/%.*s.h", (int)n, name, (int)n, name);
        snprintf(src, sizeof src, "src/%.*s.c", (int)n, name);
        snprintf(test, sizeof test, "tests/test_%.*s.c", (int)n, name);
        const char *tail = p + n + 1;
        unsigned bit = !strcmp(tail, header) ? 1 : !strcmp(tail, src) ? 2 :
                       !strcmp(tail, test) ? 4 : !strcmp(tail, "app/main.c") ? 8 : 0;
        pkg->files |= bit;
        return bit != 0;
    }
    return false;
}

/* A computed operand or parent traversal can reach a package without naming
 * it. Bind the entire package set for that dependency, including system
 * headers. Search the whole file so conditional and inactive probes count. */
static void tu_splice(char *s)
{
    char *dst = s;
    while (*s) {
        if (*s == '\\') {
            char *q = s + 1 + strspn(s + 1, " \t\v\f");
            if (*q == '\r' || *q == '\n') {
                s = q + 1;
                if (*s && *s != *q && (*s == '\r' || *s == '\n')) s++;
                continue;
            }
        }
        *dst++ = *s++;
    }
    *dst = 0;
}

static bool tu_computed(const char *s)
{
    s += strspn(s, " \t\v\f");
    return *s != '<' && *s != '"';
}

static bool tu_directive(const char *s)
{
    s += strspn(s, " \t\v\f");
    if (!strncmp(s, "/*", 2) || !strncmp(s, "embed", 5)) return true;
    if (!strncmp(s, "import", 6)) return tu_computed(s + 6) || strstr(s, "../");
    if (strncmp(s, "include", 7)) return false;
    s += 7;
    bool next = !strncmp(s, "_next", 5);
    if (next) s += 5;
    /* A character constant cannot start a computed header name. */
    if (*s == '\'') return false;
    s += strspn(s, " \t\v\f");
    return tu_computed(s) || (strstr(s, "../") && (next || strncmp(s + 1, "../../", 6)));
}

/* Treat a split built-in token and calls producing another callable as
 * computed probes. */
static bool tu_pasted_probe(const char *s)
{
    const char *p = strstr(s, "__has");
    if (p && !strncmp(p, "__has_", 6) && !isalnum((unsigned char)p[6])) return true;
    if (!strncmp(s, "define", 6)) return false;
    while ((s = strchr(s, ')'))) {
        s++;
        if (s[strspn(s, " \t")] == '(') return true;
    }
    return false;
}

/* Keep the whole search list for a repo conditional that can expand
 * an arbitrary macro (including an operator built with token pasting). */
static bool tu_simple_operand(const char **cursor)
{
    static const char *const fixed[] = {
        "__BYTE_ORDER__", "__ORDER_BIG_ENDIAN__", "__ORDER_LITTLE_ENDIAN__"
    };
    const char *s = *cursor;
    size_t n = strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
    for (size_t i = 0; i < sizeof fixed / sizeof fixed[0]; i++)
        if (n == strlen(fixed[i]) && !memcmp(s, fixed[i], n)) {
            *cursor = s + n;
            return true;
        }
    if (!(n == 7 && !memcmp(s, "defined", 7)) &&
        !(n == 13 && !memcmp(s, "__has_include", 13)) &&
        !(n == 15 && !memcmp(s, "__has_attribute", 15))) return false;
    s += n;
    s += strspn(s, " \t");
    if (*s != '(') return false;
    const char *end = strchr(s, ')');
    if (!end) return false;
    *cursor = end + 1;
    return true;
}

static bool tu_condition(const char *path, const char *s)
{
    if (*path == '/' && strncmp(path, tu_root, strlen(tu_root))) return false;
    if (!strncmp(s, "elif", 4)) s += 4;
    else if (!strncmp(s, "if", 2)) s += 2;
    else return false;
    while (*s) {
        if ((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') || *s == '_') {
            if (!tu_simple_operand(&s)) return true;
        } else s++;
    }
    return false;
}

static bool tu_probe(const char *path, const char *s)
{
    s += 1 + strspn(s + 1, " \t\v\f");
    if (!strncmp(s, "ifdef", 5) || !strncmp(s, "ifndef", 6)) return false;
    if (strstr(s, "__has_embed")) return true;
    if (tu_pasted_probe(s) || tu_condition(path, s)) return true;
    while ((s = strstr(s, "__has_include"))) {
        s += 13;
        if (!strncmp(s, "_next", 5)) s += 5;
        s += strspn(s, " \t");
        if (*s == ')') continue;
        if (*s != '(' || tu_computed(s + 1) || strstr(s, "../")) return true;
    }
    return false;
}

static bool tu_indirect(const char *path, char *text)
{
    for (char *p = text; *(p += strcspn(p, "#%")); p++) {
        if (*p == '%' && p[1] != ':') continue;
        const char *b = p;
        while (b > text && strchr(" \t\v\f", b[-1])) b--;
        if (b > text && !strchr("\r\n/", b[-1]) &&
            (unsigned char)b[-1] < 128) continue;
        char *end = p + strcspn(p, "\r\n");
        char save = *end;
        *end = 0;
        bool indirect = *p == '%' || tu_directive(p + 1) || tu_probe(path, p);
        *end = save;
        if (indirect) return true;
    }
    return false;
}

static void tu_bind_packages(const char *path, char *text, char sha[65])
{
    tu_splice(text);
    bool all = tu_indirect(path, text);
    bool parent = strstr(text, "../../") != NULL;
    const char *rel = strstr(path, TU_PACKAGES);
    for (char *s = text; *s; s++)
        if (*s >= 'A' && *s <= 'Z') *s += 'a' - 'A';
    zsha256_ctx ctx;
    zsha256_init(&ctx);
    bool bound = false;
    zsha256_update(&ctx, (const unsigned char *)sha, 64);
    for (size_t i = 0; i < tu_count; i++) {
        const struct tu_package *pkg = &tu_packages[i];
        /* Every -I.../packages/NAME/include/../../ resolves to the same
         * parent. Bind its search position even if NAME is never mentioned. */
        if (parent && (!i || pkg->position != tu_packages[i - 1].position)) {
            zsha256_update(&ctx, (const unsigned char *)&pkg->position, sizeof pkg->position);
            bound = true;
        }
        if (!all && !strstr(text, pkg->name) && !(rel && strstr(rel, pkg->name)))
            continue;
        bound = true;
        char row[128];
        int n = snprintf(row, sizeof row, "/%s:%u:%u", pkg->name,
                         pkg->position, pkg->files);
        zsha256_update(&ctx, (const unsigned char *)row, (size_t)n);
    }
    unsigned char hash[32];
    zsha256_final(&ctx, hash);
    if (bound) zsha256_hex(hash, sizeof hash, sha);
}

static int tu_dep_sha(FILE *f, const char *path, char sha[65])
{
    struct stat st;
    if (fstat(fileno(f), &st) || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || st.st_size > 64 * 1024 * 1024) {
        fclose(f);
        return 1;
    }
    size_t n = (size_t)st.st_size;
    char *s = zcl_malloc(n + 1, "tu_dep_text");
    int bad = !s || fread(s, 1, n, f) != n || fgetc(f) != EOF || ferror(f);
    if (fclose(f)) bad = 1;
    if (!bad) {
        s[n] = 0;
        zsha256_hex(s, n, sha);
        if (memchr(s, 0, n)) bad = 1;
        else tu_bind_packages(path, s, sha);
    }
    free(s);
    return bad;
}
#endif
