/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse a unified diff and build one hermetic verifier profile. */
#include "command/native_contrib_verify_sandbox.h"
#include "command/native_contrib_schema.h"
#include <stdio.h>
#include <string.h>
enum { PG_PATH_MAX = 240, PG_FILES_MAX = 4, PG_DIFF_MAX = 65536, SB_PATH_MAX = 480 };
struct pg_file { char path[PG_PATH_MAX + 1]; size_t len; };
struct pg_line { const char *s; size_t n; size_t no; };
struct pg_scan {
    const char *p;
    size_t n, i, line, added, nfiles;
    struct pg_file files[PG_FILES_MAX];
};
static bool pg_ident(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return true;
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '_';
}
static bool pg_word(const char *s, size_t n, const char *lit) {
    size_t m = strlen(lit), i;
    if (m == 0 || m > n) return false;
    for (i = 0; i + m <= n; i++) {
        if (memcmp(s + i, lit, m) != 0) continue;
        if (i > 0 && pg_ident((unsigned char)s[i - 1])) continue;
        return true;
    }
    return false;
}
static bool pg_dir(const char *path, const char *dir) {
    size_t n = strlen(dir), pn = strlen(path);
    if (n == 0) return false;
    if (pn >= n && memcmp(path, dir, n) == 0) return true;
    if (dir[n - 1] == '/' && pn + 1 == n && memcmp(path, dir, pn) == 0) return true;
    return false;
}
static bool pg_suf(const char *path, const char *suf) {
    size_t n = strlen(path), m = strlen(suf);
    if (m > n) return false;
    return memcmp(path + n - m, suf, m) == 0;
}
static bool pg_base(const char *path, const char *base) {
    const char *slash;
    size_t n = strlen(path), m = strlen(base);
    if (n == m && memcmp(path, base, m) == 0) return true;
    slash = strrchr(path, '/');
    if (!slash) return false;
    return strcmp(slash + 1, base) == 0;
}
static bool pg_build_dir(const char *path) {
    static const char *const k[] = {
        "tools/lint/", "tools/scripts/", ".git/",
        ".github/", ".claude/", "vendor/"
    };
    size_t i;
    for (i = 0; i < sizeof k / sizeof k[0]; i++)
        if (pg_dir(path, k[i])) return true;
    if (pg_base(path, "Makefile")) return true;
    if (pg_suf(path, ".mk") || pg_suf(path, ".sh")) return true;
    return false;
}
static bool pg_escape(const char *path) {
    size_t i, n, start = 0;
    if (!path[0] || path[0] == '/' || path[0] == '\\') return true;
    n = strlen(path);
    for (i = 0; i <= n; i++) {
        if (i < n && path[i] != '/' && path[i] != '\\') continue;
        if (i - start == 2 && path[start] == '.' && path[start + 1] == '.')
            return true;
        if (i < n && path[i] == '\\') return true;
        start = i + 1;
    }
    return false;
}
static bool pg_owned(const char *path, const char *const *owned, size_t oc) {
    size_t i;
    for (i = 0; i < oc; i++)
        if (owned[i] && strcmp(owned[i], path) == 0) return true;
    return false;
}
static enum zcl_patch_gate_code pg_class(const char *path, size_t n, const char *const *owned, size_t oc) {
    char buf[PG_PATH_MAX + 1];
    if (n == 0 || n > PG_PATH_MAX) return ZCL_PATCH_GATE_DENY_UNOWNED_PATH;
    memcpy(buf, path, n);
    buf[n] = '\0';
    if (pg_dir(buf, "core/")) return ZCL_PATCH_GATE_DENY_SEALED_CORE;
    if (pg_dir(buf, "contexts/wallet/")) return ZCL_PATCH_GATE_DENY_CUSTODY_ROOM;
    if (pg_build_dir(buf) || (!pg_suf(buf, ".c") && !pg_suf(buf, ".h"))) return ZCL_PATCH_GATE_DENY_BUILD_OR_SCRIPT;
    if (pg_escape(buf) || !zcl_contrib_path_ok(buf) || !pg_owned(buf, owned, oc)) return ZCL_PATCH_GATE_DENY_UNOWNED_PATH;
    return ZCL_PATCH_GATE_OK;
}
static enum zcl_patch_gate_code pg_note(struct pg_scan *sc, const char *path, size_t n, const char *const *owned, size_t oc) {
    enum zcl_patch_gate_code c = pg_class(path, n, owned, oc);
    size_t i;
    if (c != ZCL_PATCH_GATE_OK) return c;
    for (i = 0; i < sc->nfiles; i++) {
        if (sc->files[i].len == n && memcmp(sc->files[i].path, path, n) == 0)
            return ZCL_PATCH_GATE_OK;
    }
    if (sc->nfiles >= PG_FILES_MAX) return ZCL_PATCH_GATE_DENY_TOO_MANY_FILES;
    memcpy(sc->files[sc->nfiles].path, path, n);
    sc->files[sc->nfiles].path[n] = '\0';
    sc->files[sc->nfiles].len = n;
    sc->nfiles++;
    return ZCL_PATCH_GATE_OK;
}
static bool pg_git_paths(const char *s, size_t n, const char **a, size_t *an, const char **b, size_t *bn) {
    size_t i;
    *a = NULL; *an = 0; *b = NULL; *bn = 0;
    if (n < 13 || memcmp(s, "diff --git ", 11) != 0) return false;
    if (memcmp(s + 11, "a/", 2) != 0) return false;
    for (i = 13; i + 3 <= n; i++) {
        if (s[i] != ' ' || s[i + 1] != 'b' || s[i + 2] != '/') continue;
        if (i == 13) return false;
        *a = s + 13; *an = i - 13; *b = s + i + 3; *bn = n - (i + 3);
        return *bn > 0;
    }
    return false;
}
static bool pg_hdr_path(const char *s, size_t n, const char *tag, const char *ab, const char **out, size_t *on, bool *devnull) {
    size_t tn = strlen(tag), start, i;
    *devnull = false; *out = NULL; *on = 0;
    if (n < tn || memcmp(s, tag, tn) != 0) return false;
    start = tn;
    if (n - start >= 9 && memcmp(s + start, "/dev/null", 9) == 0 &&
        (n - start == 9 || s[start + 9] == '\t')) {
        *devnull = true;
        return true;
    }
    if (n - start >= 2 && memcmp(s + start, ab, 2) == 0) start += 2;
    i = start;
    while (i < n && s[i] != '\t') i++;
    if (i == start) return false;
    *out = s + start;
    *on = i - start;
    return true;
}
static enum zcl_patch_gate_code pg_headers(struct pg_scan *sc, const char *s, size_t n, const char *const *owned, size_t oc) {
    const char *a = NULL, *b = NULL;
    size_t an = 0, bn = 0;
    bool devnull = false;
    enum zcl_patch_gate_code c;
    if (pg_git_paths(s, n, &a, &an, &b, &bn)) {
        c = pg_note(sc, a, an, owned, oc);
        if (c != ZCL_PATCH_GATE_OK) return c;
        if (an == bn && memcmp(a, b, an) == 0) return ZCL_PATCH_GATE_OK;
        return pg_note(sc, b, bn, owned, oc);
    }
    if (!pg_hdr_path(s, n, "--- ", "a/", &a, &an, &devnull) &&
        !pg_hdr_path(s, n, "+++ ", "b/", &a, &an, &devnull))
        return ZCL_PATCH_GATE_OK;
    if (devnull) return ZCL_PATCH_GATE_OK;
    return pg_note(sc, a, an, owned, oc);
}
static bool pg_meta_bad(const char *s, size_t n, enum zcl_patch_gate_code *c) {
    if ((n >= 16 && memcmp(s, "GIT binary patch", 16) == 0) ||
        (n >= 13 && memcmp(s, "Binary files ", 13) == 0)) {
        *c = ZCL_PATCH_GATE_DENY_BINARY;
        return true;
    }
    if (pg_word(s, n, "120000")) {
        *c = ZCL_PATCH_GATE_DENY_SYMLINK;
        return true;
    }
    return false;
}
static bool pg_embed(const char *s, size_t n) {
    size_t i, k;
    for (i = 0; i < n; i++) {
        if (s[i] != '#') continue;
        k = i + 1;
        while (k < n && (s[k] == ' ' || s[k] == '\t')) k++;
        if (k + 5 > n || memcmp(s + k, "embed", 5) != 0) continue;
        if (k + 5 == n || !pg_ident((unsigned char)s[k + 5])) return true;
    }
    return false;
}
static bool pg_inc_at(const char *s, size_t n, size_t i, size_t *body) {
    size_t k;
    if (i >= n || s[i] != '#') return false;
    k = i + 1;
    while (k < n && (s[k] == ' ' || s[k] == '\t')) k++;
    if (k + 7 > n || memcmp(s + k, "include", 7) != 0) return false;
    k += 7;
    if (k < n && pg_ident((unsigned char)s[k])) return false;
    while (k < n && (s[k] == ' ' || s[k] == '\t')) k++;
    *body = k;
    return true;
}
static bool pg_include_bad(const char *s, size_t n) {
    size_t i, body = 0, j;
    for (i = 0; i < n; i++) {
        if (!pg_inc_at(s, n, i, &body)) continue;
        if (body >= n || (s[body] != '"' && s[body] != '<')) return true;
        for (j = body; j + 1 < n; j++)
            if (s[j] == '.' && s[j + 1] == '.') return true;
    }
    return false;
}
static bool pg_calls(const char *s, size_t n) {
    static const char *const k[] = {
        "system(", "popen(", "execl", "execv", "CreateProcess",
        "WinExec(", "ShellExecute", "dlopen(", "LoadLibrary" };
    size_t t;
    for (t = 0; t < sizeof k / sizeof k[0]; t++)
        if (pg_word(s, n, k[t])) return true;
    return false;
}
static bool pg_added(const char *s, size_t n) {
    if (n == 0 || s[0] != '+') return false;
    if (n >= 3 && s[1] == '+' && s[2] == '+') return false;
    return true;
}
static bool pg_next(struct pg_scan *sc, struct pg_line *ln) {
    size_t start, i;
    if (sc->i >= sc->n) return false;
    start = sc->i;
    i = start;
    while (i < sc->n && sc->p[i] != '\n') i++;
    ln->s = sc->p + start;
    ln->n = i - start;
    if (ln->n > 0 && ln->s[ln->n - 1] == '\r') ln->n--;
    ln->no = sc->line++;
    if (i < sc->n) i++;
    sc->i = i;
    return true;
}
static const char *pg_why(enum zcl_patch_gate_code c) {
    static const char *const k[] = {
        "ok", "bad arg", "diff size", "binary patch", "symlink mode",
        "too many files", "sealed core", "custody room",
        "build or script", "unowned path", "exec escape" };
    if ((unsigned)c >= sizeof k / sizeof k[0]) return "denied";
    return k[c];
}
static bool pg_set(struct zcl_patch_gate_report *out, enum zcl_patch_gate_code c, size_t line, const char *why, size_t files, size_t added) {
    memset(out, 0, sizeof *out);
    out->code = c; out->files_touched = files;
    out->added_lines = added; out->offending_line = line;
    snprintf(out->reason, sizeof out->reason, "%s", why);
    return c == ZCL_PATCH_GATE_OK;
}
static size_t pg_nul_line(const char *p, size_t n) {
    const char *z = memchr(p, '\0', n);
    size_t i, line = 1;
    if (!z) return 0;
    for (i = 0; i < (size_t)(z - p); i++)
        if (p[i] == '\n') line++;
    return line;
}
static enum zcl_patch_gate_code pg_on_line(struct pg_scan *sc, const char *s, size_t n, const char *const *owned, size_t oc) {
    enum zcl_patch_gate_code c = ZCL_PATCH_GATE_OK;
    if (pg_meta_bad(s, n, &c)) return c;
    c = pg_headers(sc, s, n, owned, oc);
    if (c != ZCL_PATCH_GATE_OK || !pg_added(s, n)) return c;
    sc->added++;
    if (pg_embed(s + 1, n - 1) || pg_include_bad(s + 1, n - 1) || pg_calls(s + 1, n - 1))
        return ZCL_PATCH_GATE_DENY_EXEC_ESCAPE;
    return ZCL_PATCH_GATE_OK;
}
bool zcl_contrib_patch_gate_check(const char *diff_bytes, size_t diff_len, const char *const *owned_paths, size_t owned_count, struct zcl_patch_gate_report *out) {
    struct pg_scan sc;
    struct pg_line ln;
    enum zcl_patch_gate_code c;
    size_t nul;
    if (!out) return false;
    if (!diff_bytes || (owned_count > 0 && !owned_paths)) return pg_set(out, ZCL_PATCH_GATE_ERR_BAD_ARG, 0, "bad arg", 0, 0);
    if (diff_len == 0 || diff_len > PG_DIFF_MAX) return pg_set(out, ZCL_PATCH_GATE_DENY_SIZE, 0, "diff size", 0, 0);
    nul = pg_nul_line(diff_bytes, diff_len);
    if (nul) return pg_set(out, ZCL_PATCH_GATE_DENY_SIZE, nul, "embedded nul", 0, 0);
    memset(&sc, 0, sizeof sc);
    sc.p = diff_bytes;
    sc.n = diff_len;
    sc.line = 1;
    while (pg_next(&sc, &ln)) {
        c = pg_on_line(&sc, ln.s, ln.n, owned_paths, owned_count);
        if (c != ZCL_PATCH_GATE_OK) return pg_set(out, c, ln.no, pg_why(c), sc.nfiles, sc.added);
    }
    if (sc.nfiles == 0) return pg_set(out, ZCL_PATCH_GATE_DENY_UNOWNED_PATH, 0, "no file", 0, sc.added);
    return pg_set(out, ZCL_PATCH_GATE_OK, 0, "ok", sc.nfiles, sc.added);
}
static bool sb_ok_char(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return true;
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    if (c == '_' || c == '.' || c == '/' || c == ':' || c == '-') return true;
    return false;
}
static bool sb_segs(const char *s) {
    size_t i = 0, n = strlen(s), a;
    if (n > 0 && s[0] == '/') i = 1;
    if (i >= n) return false;
    while (i < n) {
        a = i;
        while (i < n && s[i] != '/') i++;
        if (i == a) return false;
        if (i - a == 1 && s[a] == '.') return false;
        if (i == n) return true;
        i++;
        if (i == n) return false;
    }
    return false;
}
static bool sb_chars(const char *s) {
    size_t i, n;
    if (!s || !s[0]) return false;
    n = strlen(s);
    if (n > SB_PATH_MAX) return false;
    for (i = 0; i < n; i++)
        if (!sb_ok_char((unsigned char)s[i])) return false;
    for (i = 0; i + 1 < n; i++)
        if (s[i] == '.' && s[i + 1] == '.') return false;
    return sb_segs(s);
}
static bool sb_group(const char *g) {
    size_t i, n;
    unsigned char c;
    if (!g) return false;
    n = strlen(g);
    if (n < 1 || n > 64) return false;
    for (i = 0; i < n; i++) {
        c = (unsigned char)g[i];
        if (c >= 'A' && c <= 'Z') continue;
        if (c >= 'a' && c <= 'z') continue;
        if (c >= '0' && c <= '9') continue;
        if (c == '_') continue;
        return false;
    }
    return true;
}
static bool sb_nested(const char *a, const char *b) {
    size_t na = strlen(a), nb = strlen(b);
    if (na == nb && memcmp(a, b, na) == 0) return true;
    if (na < nb && memcmp(a, b, na) == 0 && b[na] == '/') return true;
    if (nb < na && memcmp(b, a, nb) == 0 && a[nb] == '/') return true;
    return false;
}
static bool sb_err(struct zcl_sandbox_plan *out, char *err, size_t cap, const char *msg) {
    int n;
    if (out) {
        memset(out, 0, sizeof *out);
        out->network_denied = true; out->home_isolated = true;
    }
    if (!err || cap == 0) return false;
    n = snprintf(err, cap, "%s", msg);
    if (n < 0) err[0] = '\0';
    return false;
}
static uint32_t sb_wall(uint32_t v) {
    if (v == 0) return 45;
    if (v < 5) return 5;
    if (v > 120) return 120;
    return v;
}
static uint32_t sb_mem(uint32_t v, enum zcl_sandbox_os os) {
    if (v == 0) return os == ZCL_SANDBOX_OS_WIN32 ? 1024u : 512u;
    if (v < 128) return 128;
    if (v > 2048) return 2048;
    return v;
}
static bool sb_fit(struct zcl_sandbox_plan *out, int n, uint32_t wall, uint32_t mem) {
    if (n < 0 || (size_t)n >= sizeof out->profile_text) return false;
    out->wall_timeout_s = wall;
    out->mem_limit_mb = mem;
    out->network_denied = true;
    out->home_isolated = true;
    return true;
}
static bool sb_linux(const struct zcl_sandbox_spec *sp, struct zcl_sandbox_plan *out) {
    uint32_t wall = sb_wall(sp->wall_timeout_s);
    uint32_t mem = sb_mem(sp->mem_limit_mb, sp->os);
    int n = snprintf(out->profile_text, sizeof out->profile_text,
        "bwrap --unshare-all --die-with-parent --ro-bind %s /src --bind %s /work --tmpfs /tmp --tmpfs /home --clearenv --setenv HOME /work --setenv PATH /usr/bin:/bin --setenv TMPDIR /tmp --chdir /work --timeout %u --mem-mb %u -- make -C /src t-fast-exact ONLY=%s",
        sp->repo_ro_dir, sp->scratch_rw_dir, wall, mem, sp->test_group);
    return sb_fit(out, n, wall, mem);
}
static bool sb_mac(const struct zcl_sandbox_spec *sp, struct zcl_sandbox_plan *out) {
    uint32_t wall = sb_wall(sp->wall_timeout_s);
    uint32_t mem = sb_mem(sp->mem_limit_mb, sp->os);
    int n = snprintf(out->profile_text, sizeof out->profile_text,
        "(version 1)(deny default)(deny network*)(allow file-read* (subpath \"%s\"))(allow file-read* (subpath \"/usr\"))(allow file-read* (subpath \"/bin\"))(allow file-write* (subpath \"%s\"))(allow process-exec (subpath \"/usr/bin\"))(allow process-fork)",
        sp->repo_ro_dir, sp->scratch_rw_dir);
    return sb_fit(out, n, wall, mem);
}
static bool sb_win(const struct zcl_sandbox_spec *sp, struct zcl_sandbox_plan *out) {
    uint32_t wall = sb_wall(sp->wall_timeout_s);
    uint32_t mem = sb_mem(sp->mem_limit_mb, sp->os);
    unsigned long long bytes = (unsigned long long)mem * 1024ull * 1024ull;
    int n = snprintf(out->profile_text, sizeof out->profile_text,
        "JOB_OBJECT_LIMIT_ACTIVE_PROCESS=32;JOB_OBJECT_LIMIT_JOB_MEMORY=%llu;JOB_OBJECT_UILIMIT_ALL=1;SCRATCH=%s;REPO=%s;ONLY=%s;WALL_S=%u;MEM_MB=%u;HOME_ISOLATED=1;NETWORK_DENIED=1",
        bytes, sp->scratch_rw_dir, sp->repo_ro_dir, sp->test_group, wall, mem);
    return sb_fit(out, n, wall, mem);
}
static bool sb_spec_ok(const struct zcl_sandbox_spec *spec, const char **why) {
    if (!spec) { *why = "bad arg"; return false; }
    if (spec->os != ZCL_SANDBOX_OS_LINUX && spec->os != ZCL_SANDBOX_OS_MACOS &&
        spec->os != ZCL_SANDBOX_OS_WIN32) { *why = "bad os"; return false; }
    if (!sb_chars(spec->repo_ro_dir)) { *why = "bad repo"; return false; }
    if (!sb_chars(spec->scratch_rw_dir)) { *why = "bad scratch"; return false; }
    if (sb_nested(spec->repo_ro_dir, spec->scratch_rw_dir)) {
        *why = "paths overlap"; return false;
    }
    if (!sb_group(spec->test_group)) { *why = "bad group"; return false; }
    return true;
}
bool zcl_contrib_sandbox_build_plan(const struct zcl_sandbox_spec *spec, struct zcl_sandbox_plan *out, char *err, size_t err_cap) {
    const char *why = "bad arg";
    bool ok = false;
    if (!out) return sb_err(NULL, err, err_cap, "bad arg");
    if (!sb_spec_ok(spec, &why)) return sb_err(out, err, err_cap, why);
    memset(out, 0, sizeof *out);
    if (spec->os == ZCL_SANDBOX_OS_LINUX) ok = sb_linux(spec, out);
    else if (spec->os == ZCL_SANDBOX_OS_MACOS) ok = sb_mac(spec, out);
    else ok = sb_win(spec, out);
    if (!ok) return sb_err(out, err, err_cap, "profile overflow");
    if (err && err_cap) err[0] = '\0';
    return true;
}
