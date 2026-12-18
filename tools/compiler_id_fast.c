/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 *
 * Native C23 compiler-id accelerator producing the byte-identical
 * zcl.build_compiler_identity.v7 preimage and SHA-256 digest of
 * tools/dev/build-epoch-key.sh with parallel compiler probes, single-pass
 * search-root traversal, and an ABA-resistant stat-verified digest cache.
 */

#include "compiler_id_fast.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

static const char *const k_fixed_envs[] = {
    "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "COMPILER_PATH",
    "GCC_EXEC_PREFIX", "LIBRARY_PATH", "SDKROOT", "LD_LIBRARY_PATH",
    "SOURCE_DATE_EPOCH",
};

static const char *const k_driver_progs[] = {
    "cc1", "cc1plus", "collect2", "lto1", "as", "ld",
};

static const char *const k_driver_assets[] = {
    "libgcc.a", "libgcc_s.so", "libgcc_s.so.1", "libstdc++.a", "libstdc++.so",
    "libc.so", "libm.so", "libpthread.so", "libdl.so", "Scrt1.o", "crt1.o",
    "crti.o", "crtn.o", "crtbegin.o", "crtbeginS.o", "crtend.o", "crtendS.o",
};

static const char *const k_search_env_names[] = {
    "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "COMPILER_PATH",
    "LIBRARY_PATH", "SDKROOT",
};

[[noreturn]] static void die(const char *fmt, ...)
{
    va_list ap;
    fputs("build-epoch-key: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(2);
}

/* ── Command validation, PATH lookup, and repo-root normalization ────────── */

static bool is_safe_token_char(unsigned char c)
{
    return isalnum(c) || c == '_' || c == '.' || c == '/' || c == ':' ||
           c == '+' || c == ',' || c == '=' || c == '%' || c == '-';
}

static bool safe_command_ok(const char *cmd)
{
    const unsigned char *p = (const unsigned char *)cmd;
    while (isspace(*p))
        p++;
    if (*p == '\0')
        return false;
    while (*p != '\0') {
        if (!is_safe_token_char(*p))
            return false;
        while (is_safe_token_char(*p))
            p++;
        while (isspace(*p))
            p++;
    }
    return true;
}

static char *strip_repo_root(const char *value, const char *root_canon,
                             const char *root_trimmed)
{
    size_t canon_len = strlen(root_canon);
    size_t trim_len = strlen(root_trimmed);
    const char *sp = strchr(value, ' ');
    size_t exe_len = sp != nullptr ? (size_t)(sp - value) : strlen(value);
    if (exe_len > 0 && value[0] == '/') {
        char *exe = cid_strndup(value, exe_len, "cid_exe");
        if (exe == nullptr)
            die("out of memory");
        char resolved[CID_PATH_CAP];
        bool ok = cid_readlink_f(exe, resolved, sizeof resolved);
        free(exe);
        if (ok && strncmp(resolved, root_canon, canon_len) == 0 &&
            resolved[canon_len] == '/') {
            const char *rel = resolved + canon_len + 1u;
            const char *rest = value + exe_len;
            size_t rlen = strlen(rel);
            size_t slen = strlen(rest);
            char *out = zcl_malloc(rlen + slen + 1u, "cid_stripped");
            if (out == nullptr)
                die("out of memory");
            memcpy(out, rel, rlen);
            memcpy(out + rlen, rest, slen + 1u);
            return out;
        }
    }
    const char *roots[2] = {root_canon, root_trimmed};
    size_t rlens[2] = {canon_len, trim_len};
    for (int i = 0; i < 2; i++) {
        if (rlens[i] > 0 && strncmp(value, roots[i], rlens[i]) == 0 &&
            value[rlens[i]] == '/') {
            char *out = cid_strdup(value + rlens[i] + 1u, "cid_stripped");
            if (out == nullptr)
                die("out of memory");
            return out;
        }
    }
    char *out = cid_strdup(value, "cid_stripped");
    if (out == nullptr)
        die("out of memory");
    return out;
}

static size_t split_argv(const char *cmd, char ***out_argv)
{
    size_t cap = 16u;
    size_t n = 0;
    char **argv = zcl_malloc(cap * sizeof(char *), "cid_argv");
    if (argv == nullptr)
        die("out of memory");
    const unsigned char *p = (const unsigned char *)cmd;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\n')
            p++;
        if (*p == '\0')
            break;
        const unsigned char *start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\n')
            p++;
        if (n + 1u >= cap) {
            cap *= 2u;
            char **grown = zcl_realloc(argv, cap * sizeof(char *), "cid_argv");
            if (grown == nullptr)
                die("out of memory");
            argv = grown;
        }
        argv[n] = cid_strndup((const char *)start, (size_t)(p - start), "cid_arg");
        if (argv[n] == nullptr)
            die("out of memory");
        n++;
    }
    argv[n] = nullptr;
    *out_argv = argv;
    return n;
}

static void ground_argv_tool(char **argv, const char *root_canon)
{
    if (argv[0] == nullptr || argv[0][0] == '/' || strchr(argv[0], '/') == nullptr)
        return;
    char cand[CID_PATH_CAP];
    int n = snprintf(cand, sizeof cand, "%s/%s", root_canon, argv[0]);
    if (n > 0 && (size_t)n < sizeof cand && cid_is_regular_file(cand)) {
        char *copy = cid_strdup(cand, "cid_grounded");
        if (copy == nullptr)
            die("out of memory");
        free(argv[0]);
        argv[0] = copy;
    }
}

static bool is_exec_non_dir(const char *path)
{
    struct stat st;
    return access(path, X_OK) == 0 && stat(path, &st) == 0 && !S_ISDIR(st.st_mode);
}

static bool try_path_dir(const char *dir, size_t dlen, const char *name,
                         char *out, size_t out_cap)
{
    char cand[CID_PATH_CAP];
    int n;
    if (dlen == 0)
        n = snprintf(cand, sizeof cand, "./%s", name);
    else if (dir[dlen - 1u] == '/')
        n = snprintf(cand, sizeof cand, "%.*s%s", (int)dlen, dir, name);
    else
        n = snprintf(cand, sizeof cand, "%.*s/%s", (int)dlen, dir, name);
    if (n <= 0 || (size_t)n >= sizeof cand || !is_exec_non_dir(cand))
        return false;
    if ((size_t)n >= out_cap)
        return false;
    memcpy(out, cand, (size_t)n + 1u);
    return true;
}

static bool command_v(const char *name, char *out, size_t out_cap)
{
    if (name == nullptr || name[0] == '\0')
        return false;
    if (strchr(name, '/') != nullptr) {
        size_t len = strlen(name);
        if (!is_exec_non_dir(name) || len >= out_cap)
            return false;
        memcpy(out, name, len + 1u);
        return true;
    }
    const char *p = getenv("PATH");
    if (p == nullptr)
        return false;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t dlen = colon != nullptr ? (size_t)(colon - p) : strlen(p);
        if (try_path_dir(p, dlen, name, out, out_cap))
            return true;
        if (colon == nullptr)
            return false;
        p = colon + 1;
    }
}

/* ── Cache environment family classification ─────────────────────────────── */

enum cache_fam { FAM_UNKNOWN = 0, FAM_ZCC, FAM_CCACHE, FAM_SCCACHE, FAM_COMPILER };

static const char *cid_leaf_name(const char *path)
{
    if (path == nullptr)
        return "";
    const char *slash = strrchr(path, '/');
    return slash != nullptr ? slash + 1 : path;
}

static bool match_compiler_basename(const char *s)
{
    /* ^([A-Za-z0-9_]+-){0,4}(cc|c++|gcc|g++|clang|clang++|c89|c99)(-[0-9][0-9.]*)?$ */
    static const char *const k_cores[] = {
        "clang++", "clang", "gcc", "g++", "c++", "cc", "c89", "c99",
    };
    const char *p = s;
    for (int pref = 0; pref <= 4; pref++) {
        for (size_t i = 0; i < sizeof k_cores / sizeof k_cores[0]; i++) {
            size_t clen = strlen(k_cores[i]);
            if (strncmp(p, k_cores[i], clen) == 0) {
                const char *tail = p + clen;
                if (*tail == '\0')
                    return true;
                if (*tail == '-' && isdigit((unsigned char)tail[1])) {
                    const char *q = tail + 2;
                    while (isdigit((unsigned char)*q) || *q == '.')
                        q++;
                    if (*q == '\0')
                        return true;
                }
            }
        }
        if (pref == 4)
            break;
        const char *q = p;
        while (isalnum((unsigned char)*q) || *q == '_')
            q++;
        if (q == p || *q != '-')
            break;
        p = q + 1;
    }
    return false;
}

static enum cache_fam cache_env_name_family(const char *name)
{
    if (strcmp(name, "ccache") == 0 ||
        (strncmp(name, "ccache", 6) == 0 && isdigit((unsigned char)name[6])))
        return FAM_CCACHE;
    if (strcmp(name, "sccache") == 0 ||
        (strncmp(name, "sccache", 7) == 0 && isdigit((unsigned char)name[7])))
        return FAM_SCCACHE;
    if (match_compiler_basename(name))
        return FAM_COMPILER;
    return FAM_UNKNOWN;
}

static enum cache_fam cache_env_token_family(const char *token,
                                             const char *root_canon)
{
    char resolved[CID_PATH_CAP];
    bool ok = false;
    if (strchr(token, '/') != nullptr) {
        ok = cid_readlink_f(token, resolved, sizeof resolved);
    } else {
        char found[CID_PATH_CAP];
        if (command_v(token, found, sizeof found))
            ok = cid_readlink_f(found, resolved, sizeof resolved);
    }
    if (!ok || !cid_is_regular_file(resolved))
        return FAM_UNKNOWN;
    size_t rlen = strlen(root_canon);
    if (strcmp(cid_leaf_name(resolved), "zcc") == 0 &&
        strncmp(resolved, root_canon, rlen) == 0 && resolved[rlen] == '/')
        return FAM_ZCC;
    enum cache_fam spelled = cache_env_name_family(cid_leaf_name(token));
    enum cache_fam real = cache_env_name_family(cid_leaf_name(resolved));
    if (spelled == FAM_CCACHE || real == FAM_CCACHE)
        return FAM_CCACHE;
    if (spelled == FAM_SCCACHE || real == FAM_SCCACHE)
        return FAM_SCCACHE;
    if (spelled == FAM_COMPILER && real == FAM_COMPILER)
        return FAM_COMPILER;
    return FAM_UNKNOWN;
}

static enum cache_fam cache_env_argv_family(char **argv, size_t argc,
                                            const char *root_canon)
{
    enum cache_fam fam = FAM_UNKNOWN;
    for (size_t i = 0; i < argc; i++) {
        fam = cache_env_token_family(argv[i], root_canon);
        if (fam != FAM_ZCC)
            break;
        fam = FAM_UNKNOWN;
    }
    return fam;
}

/* ── Preimage helpers & tool fingerprinting ──────────────────────────────── */

struct cid_ctx {
    struct cid_buf preimage;
    struct cid_strset seen_tool;
    struct cid_cache cache;
    char root_canon[CID_PATH_CAP];
    size_t root_canon_len;
};

static void emit_kv(struct cid_buf *b, const char *a, const char *c)
{
    if (!cid_buf_append_str0(b, a) || !cid_buf_append_str0(b, c))
        die("out of memory");
}

static void emit_probe(struct cid_buf *b, const char *kind, const char *label,
                       int rc, const struct cid_buf *out)
{
    char rc_buf[32];
    (void)snprintf(rc_buf, sizeof rc_buf, "%d", rc);
    if (!cid_buf_append_str0(b, kind) ||
        !cid_buf_append_str0(b, label) ||
        !cid_buf_append_str0(b, rc_buf) ||
        !cid_buf_append(b, out->data, out->len) ||
        !cid_buf_append_c(b, 0))
        die("out of memory");
}

static bool resolve_tool_path(const struct cid_ctx *ctx, const char *requested,
                              char resolved[CID_PATH_CAP])
{
    if (strchr(requested, '/') != nullptr) {
        if (requested[0] != '/') {
            char cand[CID_PATH_CAP];
            int n = snprintf(cand, sizeof cand, "%s/%s", ctx->root_canon, requested);
            if (n > 0 && (size_t)n < sizeof cand && cid_is_regular_file(cand))
                return cid_readlink_f(cand, resolved, CID_PATH_CAP);
        }
        return cid_readlink_f(requested, resolved, CID_PATH_CAP);
    }
    char found[CID_PATH_CAP];
    if (!command_v(requested, found, sizeof found))
        return false;
    return cid_readlink_f(found, resolved, CID_PATH_CAP);
}

static void emit_str0_quad(struct cid_buf *b, const char *s1, const char *s2,
                           const char *s3, const char *s4)
{
    if (!cid_buf_append_str0(b, s1) || !cid_buf_append_str0(b, s2) ||
        !cid_buf_append_str0(b, s3) || !cid_buf_append_str0(b, s4))
        die("out of memory");
}

static void fingerprint_tool(struct cid_ctx *ctx, const char *label,
                             const char *requested)
{
    if (requested == nullptr || requested[0] == '\0')
        return;
    char resolved[CID_PATH_CAP];
    if (!resolve_tool_path(ctx, requested, resolved) ||
        !cid_is_regular_file(resolved)) {
        emit_str0_quad(&ctx->preimage, "tool", label, requested, "absent");
        return;
    }
    int ins = cid_strset_insert(&ctx->seen_tool, resolved);
    if (ins < 0)
        die("out of memory");
    if (ins == 0)
        return;
    char digest[ZSHA256_HEX_LEN];
    if (!cid_cache_hash_file(&ctx->cache, resolved, digest))
        die("could not hash compiler tool: %s", resolved);
    const char *addr = resolved;
    if (strncmp(resolved, ctx->root_canon, ctx->root_canon_len) == 0 &&
        resolved[ctx->root_canon_len] == '/')
        addr = resolved + ctx->root_canon_len + 1u;
    emit_str0_quad(&ctx->preimage, "tool", label, addr, digest);
}

static void add_str_list(char ***list, size_t *count, size_t *cap, const char *s)
{
    if (*count == *cap) {
        size_t next = *cap == 0 ? 32u : *cap * 2u;
        char **grown = zcl_realloc(*list, next * sizeof(char *), "cid_str_list");
        if (grown == nullptr)
            die("out of memory");
        *list = grown;
        *cap = next;
    }
    char *copy = cid_strdup(s, "cid_str_item");
    if (copy == nullptr)
        die("out of memory");
    (*list)[(*count)++] = copy;
}

static void split_colon_bash_read(const char *s, char ***out, size_t *count,
                                  size_t *cap)
{
    if (s == nullptr || s[0] == '\0')
        return;
    const char *p = s;
    for (;;) {
        const char *colon = strchr(p, ':');
        size_t len = colon != nullptr ? (size_t)(colon - p) : strlen(p);
        if (colon == nullptr && len == 0)
            break;
        if (len == 0) {
            add_str_list(out, count, cap, ".");
        } else {
            char *item = cid_strndup(p, len, "cid_colon_item");
            if (item == nullptr)
                die("out of memory");
            if (*count == *cap) {
                size_t next = *cap == 0 ? 32u : *cap * 2u;
                char **grown = zcl_realloc(*out, next * sizeof(char *), "cid_colon");
                if (grown == nullptr)
                    die("out of memory");
                *out = grown;
                *cap = next;
            }
            (*out)[(*count)++] = item;
        }
        if (colon == nullptr)
            break;
        p = colon + 1;
    }
}

static bool is_linker_shaped_entry(const char *dir_path, size_t dlen,
                                   const char *name, char full[CID_PATH_CAP])
{
    if (strcmp(name, "ld") != 0 && strncmp(name, "ld.", 3) != 0)
        return false;
    int n = (dlen == 1u && dir_path[0] == '/')
        ? snprintf(full, CID_PATH_CAP, "/%s", name)
        : snprintf(full, CID_PATH_CAP, "%.*s/%s", (int)dlen, dir_path, name);
    if (n <= 0 || (size_t)n >= CID_PATH_CAP)
        return false;
    struct stat lst;
    return lstat(full, &lst) == 0 &&
           (S_ISREG(lst.st_mode) || S_ISLNK(lst.st_mode));
}

static void sweep_linker_dir(struct cid_ctx *ctx, const char *dir_path)
{
    DIR *d = opendir(dir_path);
    if (d == nullptr)
        return;
    size_t dlen = strlen(dir_path);
    while (dlen > 1u && dir_path[dlen - 1u] == '/')
        dlen--;
    char **names = nullptr;
    size_t ncount = 0, ncap = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != nullptr) {
        char full[CID_PATH_CAP];
        if (is_linker_shaped_entry(dir_path, dlen, ent->d_name, full))
            add_str_list(&names, &ncount, &ncap, full);
    }
    closedir(d);
    cid_sort_cstrs((const char **)names, ncount);
    for (size_t i = 0; i < ncount; i++) {
        if (access(names[i], X_OK) == 0)
            fingerprint_tool(ctx, "arbitrary-linker", names[i]);
        free(names[i]);
    }
    free(names);
}

static void handle_include_root_line(const char *p, size_t len, bool *in_list,
                                     char ***roots, size_t *count, size_t *cap)
{
    if (len > 0 && p[len - 1u] == '\r')
        len--;
    if (len == 34u && memcmp(p, "#include <...> search starts here:", 34u) == 0) {
        *in_list = true;
        return;
    }
    if (len == 19u && memcmp(p, "End of search list.", 19u) == 0) {
        *in_list = false;
        return;
    }
    if (!*in_list)
        return;
    if (len > 0 && p[0] == ' ') {
        p++;
        len--;
    }
    static const char k_fw[] = " (framework directory)";
    size_t fwlen = sizeof(k_fw) - 1u;
    if (len >= fwlen && memcmp(p + len - fwlen, k_fw, fwlen) == 0)
        len -= fwlen;
    char *cand = cid_strndup(p, len, "cid_search_root");
    if (cand == nullptr)
        die("out of memory");
    if (cid_is_directory(cand))
        add_str_list(roots, count, cap, cand);
    free(cand);
}

static void parse_include_roots(const struct cid_buf *out, char ***roots,
                                size_t *count, size_t *cap)
{
    if (out->len == 0)
        return;
    bool in_list = false;
    const char *p = (const char *)out->data;
    const char *end = p + out->len;
    while (p <= end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t len = nl != nullptr ? (size_t)(nl - p) : (size_t)(end - p);
        handle_include_root_line(p, len, &in_list, roots, count, cap);
        if (nl == nullptr)
            break;
        p = nl + 1;
    }
}

static void bind_wrapper_config_file(struct cid_ctx *ctx, const char *path)
{
    if (path != nullptr && path[0] != '\0' && cid_is_regular_file(path))
        fingerprint_tool(ctx, "wrapper-config-file", path);
}

static void write_diag_preimage(const char *diag_dir, const char *digest_hex,
                                const struct cid_buf *preimage)
{
    if (diag_dir == nullptr || diag_dir[0] == '\0')
        return;
    (void)mkdir(diag_dir, 0755);
    char path[CID_PATH_CAP];
    int n = snprintf(path, sizeof path, "%s/%s.preimage", diag_dir, digest_hex);
    if (n <= 0 || (size_t)n >= sizeof path)
        return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return;
    size_t off = 0;
    while (off < preimage->len) {
        ssize_t w = write(fd, preimage->data + off, preimage->len - off);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        off += (size_t)w;
    }
    close(fd);
}

/* ── Phase helpers (each bounded under cyclomatic complexity cap) ────────── */

struct cid_cli {
    const char *verify_root;
    const char *cache_file;
    bool no_cache;
    bool stats_stderr;
    bool print_identity;
    const char *raw_cc;
    const char *raw_cxx;
    const char *repo_root;
};

struct cid_probes {
    struct cid_probe_job w1[34];
    size_t w1_n;
    size_t idx_cxx_machine;
    size_t idx_cxx_inc;
    size_t idx_cxx_bi;
    size_t idx_ccache_cfg;
    size_t idx_progs;
    size_t idx_assets;
    struct cid_probe_job w2[4];
    char *ccache_argv[2];
    char prog_flags[6][48];
    char asset_flags[17][48];
};

static void parse_cli(int argc, char **argv, struct cid_cli *cli)
{
    memset(cli, 0, sizeof(*cli));
    int pos = 1;
    while (pos < argc) {
        if (strcmp(argv[pos], "identity") == 0) {
            cli->print_identity = true;
            return;
        }
        if (strcmp(argv[pos], "compiler-id") == 0) {
            pos++;
            break;
        } else if (strcmp(argv[pos], "--verify-sources") == 0 && pos + 1 < argc) {
            cli->verify_root = argv[pos + 1];
            pos += 2;
        } else if (strcmp(argv[pos], "--cache-file") == 0 && pos + 1 < argc) {
            cli->cache_file = argv[pos + 1];
            pos += 2;
        } else if (strcmp(argv[pos], "--no-cache") == 0) {
            cli->no_cache = true;
            pos++;
        } else if (strcmp(argv[pos], "--stats-stderr") == 0) {
            cli->stats_stderr = true;
            pos++;
        } else {
            break;
        }
    }
    cli->raw_cc = pos < argc ? argv[pos] : "";
    cli->raw_cxx = (pos + 1 < argc && argv[pos + 1][0] != '\0')
        ? argv[pos + 1] : cli->raw_cc;
    cli->repo_root = pos + 2 < argc ? argv[pos + 2] : "";
}

static void init_scope_and_cache(struct cid_ctx *ctx, const struct cid_cli *cli,
                                 char **out_cc_cmd, char **out_cxx_cmd)
{
    size_t rr_len = strlen(cli->repo_root);
    if (rr_len > 0 && cli->repo_root[rr_len - 1u] == '/')
        rr_len--;
    char *root_trimmed = cid_strndup(cli->repo_root, rr_len, "cid_root_trimmed");
    if (root_trimmed == nullptr)
        die("out of memory");
    if (!cid_readlink_f(cli->repo_root, ctx->root_canon, sizeof ctx->root_canon) ||
        root_trimmed[0] == '\0' || !cid_is_directory(ctx->root_canon))
        die("compiler-id repository root is not a directory: %s", cli->repo_root);
    ctx->root_canon_len = strlen(ctx->root_canon);
    *out_cc_cmd = strip_repo_root(cli->raw_cc, ctx->root_canon, root_trimmed);
    *out_cxx_cmd = strip_repo_root(cli->raw_cxx, ctx->root_canon, root_trimmed);
    free(root_trimmed);

    char cache_path[CID_PATH_CAP];
    cache_path[0] = '\0';
    if (cli->cache_file != nullptr) {
        (void)snprintf(cache_path, sizeof cache_path, "%s", cli->cache_file);
    } else {
        const char *env_dir = getenv("ZCL_BUILD_EPOCH_CACHE_DIR");
        if (env_dir != nullptr && env_dir[0] != '\0')
            (void)snprintf(cache_path, sizeof cache_path,
                           "%s/toolchain-digest-cache.v1", env_dir);
        else
            (void)snprintf(cache_path, sizeof cache_path,
                           "%s/build/identity/toolchain-digest-cache.v1",
                           ctx->root_canon);
    }
    cid_cache_init(&ctx->cache, cache_path, !cli->no_cache);
}

static size_t prepare_driver_argv(const char *cmd, const char *label,
                                  const char *missing_fmt, const char *root_canon,
                                  char ***out_argv)
{
    if (!safe_command_ok(cmd))
        die("%s contains unsupported shell syntax", label);
    size_t n = split_argv(cmd, out_argv);
    if (n == 0)
        die("%s parsed to an empty argv", label);
    if ((*out_argv)[0][0] == '-' || strchr((*out_argv)[0], '=') != nullptr)
        die("%s argv[0] is not an executable token", label);
    ground_argv_tool(*out_argv, root_canon);
    char tmp[CID_PATH_CAP];
    if (!command_v((*out_argv)[0], tmp, sizeof tmp))
        die(missing_fmt, (*out_argv)[0]);
    return n;
}

static void init_wave1_jobs(struct cid_probes *p, char **cc_argv, size_t cc_argc,
                            char **cxx_argv, size_t cxx_argc, bool is_ccache)
{
    memset(p, 0, sizeof(*p));
    p->idx_ccache_cfg = SIZE_MAX;
    size_t n = 0;
    p->w1[n++] = (struct cid_probe_job){
        .label = "version", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"--version"}, .extra_argc = 1, .combine_stderr = true};
    p->w1[n++] = (struct cid_probe_job){
        .label = "machine", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"-dumpmachine"}, .extra_argc = 1, .combine_stderr = true};
    p->w1[n++] = (struct cid_probe_job){
        .label = "compiler-version", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"-dumpfullversion", "-dumpversion"}, .extra_argc = 2,
        .combine_stderr = true};
    p->w1[n++] = (struct cid_probe_job){
        .label = "search-dirs", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"-print-search-dirs"}, .extra_argc = 1, .combine_stderr = true};
    p->w1[n++] = (struct cid_probe_job){
        .label = "c-include-search", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"-E", "-x", "c", "-v", "-"}, .extra_argc = 5,
        .combine_stderr = true};
    p->w1[n++] = (struct cid_probe_job){
        .label = "c-builtins", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"-dM", "-E", "-x", "c", "-"}, .extra_argc = 5,
        .combine_stderr = true};
    p->idx_cxx_machine = n;
    p->w1[n++] = (struct cid_probe_job){
        .label = "machine", .base_argv = cxx_argv, .base_argc = cxx_argc,
        .extra = {"-dumpmachine"}, .extra_argc = 1, .combine_stderr = true};
    p->idx_cxx_inc = n;
    p->w1[n++] = (struct cid_probe_job){
        .label = "include-search", .base_argv = cxx_argv, .base_argc = cxx_argc,
        .extra = {"-E", "-x", "c++", "-v", "-"}, .extra_argc = 5,
        .combine_stderr = true};
    p->idx_cxx_bi = n;
    p->w1[n++] = (struct cid_probe_job){
        .label = "builtins", .base_argv = cxx_argv, .base_argc = cxx_argc,
        .extra = {"-dM", "-E", "-x", "c++", "-"}, .extra_argc = 5,
        .combine_stderr = true};
    p->ccache_argv[0] = cc_argv[0];
    if (is_ccache) {
        p->idx_ccache_cfg = n;
        p->w1[n++] = (struct cid_probe_job){
            .label = "ccache-config", .base_argv = p->ccache_argv, .base_argc = 1,
            .extra = {"--show-config"}, .extra_argc = 1, .combine_stderr = true};
    }
    p->idx_progs = n;
    for (size_t i = 0; i < 6; i++) {
        (void)snprintf(p->prog_flags[i], sizeof p->prog_flags[i],
                       "-print-prog-name=%s", k_driver_progs[i]);
        p->w1[n++] = (struct cid_probe_job){
            .label = k_driver_progs[i], .base_argv = cc_argv, .base_argc = cc_argc,
            .extra = {p->prog_flags[i]}, .extra_argc = 1, .combine_stderr = false};
    }
    p->idx_assets = n;
    for (size_t i = 0; i < 17; i++) {
        (void)snprintf(p->asset_flags[i], sizeof p->asset_flags[i],
                       "-print-file-name=%s", k_driver_assets[i]);
        p->w1[n++] = (struct cid_probe_job){
            .label = k_driver_assets[i], .base_argv = cxx_argv,
            .base_argc = cxx_argc, .extra = {p->asset_flags[i]}, .extra_argc = 1,
            .combine_stderr = false};
    }
    p->w1_n = n;
}

static void check_transient_probe(const struct cid_probe_job *j,
                                  const char *prefix)
{
    if (j->spawn_failed ||
        (j->rc != 0 && cid_probe_output_is_transient(&j->out)))
        die("%s %s failed transiently rc=%d: %s", prefix, j->label, j->rc,
            j->out.data != nullptr ? (const char *)j->out.data : "");
}

static void run_all_probes(struct cid_probes *p, char **cc_argv, size_t cc_argc,
                           char **cxx_argv, size_t cxx_argc, bool is_ccache)
{
    init_wave1_jobs(p, cc_argv, cc_argc, cxx_argv, cxx_argc, is_ccache);
    cid_run_probes_wave(p->w1, p->w1_n, 12u);
    for (size_t i = 0; i < 6; i++)
        check_transient_probe(&p->w1[i], "compiler probe");
    check_transient_probe(&p->w1[p->idx_cxx_machine], "C++ compiler probe");
    check_transient_probe(&p->w1[p->idx_cxx_inc], "C++ compiler probe");
    check_transient_probe(&p->w1[p->idx_cxx_bi], "C++ compiler probe");
    if (p->idx_ccache_cfg != SIZE_MAX)
        check_transient_probe(&p->w1[p->idx_ccache_cfg], "wrapper probe");

    p->w2[0] = (struct cid_probe_job){
        .label = "version", .base_argv = cxx_argv, .base_argc = cxx_argc,
        .extra = {"--version"}, .extra_argc = 1, .combine_stderr = true};
    p->w2[1] = (struct cid_probe_job){
        .label = "search-dirs-2", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"-print-search-dirs"}, .extra_argc = 1, .combine_stderr = false};
    p->w2[2] = (struct cid_probe_job){
        .label = "c-roots", .base_argv = cc_argv, .base_argc = cc_argc,
        .extra = {"-E", "-x", "c", "-v", "-"}, .extra_argc = 5,
        .combine_stderr = true};
    p->w2[3] = (struct cid_probe_job){
        .label = "cxx-roots", .base_argv = cxx_argv, .base_argc = cxx_argc,
        .extra = {"-E", "-x", "c++", "-v", "-"}, .extra_argc = 5,
        .combine_stderr = true};
    cid_run_probes_wave(p->w2, 4u, 4u);
    check_transient_probe(&p->w2[0], "C++ compiler probe");
}

static bool is_bound_cache_env_key(const char *entry, size_t klen,
                                   int bind_ccache, int bind_sccache)
{
    if (bind_ccache && klen >= 7 && memcmp(entry, "CCACHE_", 7) == 0)
        return true;
    return bind_sccache && klen >= 8 && memcmp(entry, "SCCACHE_", 8) == 0;
}

static void emit_cache_env_vars(struct cid_buf *pre, int bind_ccache,
                                int bind_sccache)
{
    if ((!bind_ccache && !bind_sccache) || environ == nullptr)
        return;
    char **names = nullptr;
    size_t ncount = 0, ncap = 0;
    for (char **ep = environ; *ep != nullptr; ep++) {
        const char *eq = strchr(*ep, '=');
        if (eq == nullptr)
            continue;
        size_t klen = (size_t)(eq - *ep);
        if (!is_bound_cache_env_key(*ep, klen, bind_ccache, bind_sccache))
            continue;
        char *k = cid_strndup(*ep, klen, "cid_env_key");
        if (k == nullptr)
            die("out of memory");
        add_str_list(&names, &ncount, &ncap, k);
        free(k);
    }
    cid_sort_cstrs((const char **)names, ncount);
    for (size_t i = 0; i < ncount; i++) {
        if (i == 0 || strcmp(names[i - 1], names[i]) != 0) {
            const char *val = getenv(names[i]);
            if (val != nullptr)
                emit_str0_quad(pre, "environment", names[i], "set", val);
        }
        free(names[i]);
    }
    free(names);
}

static void emit_header_and_env(struct cid_ctx *ctx, const char *cc_cmd,
                                const char *cxx_cmd, char **cc_argv,
                                size_t cc_argc, char **cxx_argv, size_t cxx_argc)
{
    if (!cid_buf_append_str0(&ctx->preimage, "zcl.build_compiler_identity.v7"))
        die("out of memory");
    emit_kv(&ctx->preimage, "cc_command", cc_cmd);
    emit_kv(&ctx->preimage, "cxx_command", cxx_cmd);
    for (size_t i = 0; i < sizeof k_fixed_envs / sizeof k_fixed_envs[0]; i++) {
        const char *val = getenv(k_fixed_envs[i]);
        if (val != nullptr) {
            emit_str0_quad(&ctx->preimage, "environment", k_fixed_envs[i],
                           "set", val);
        } else if (!cid_buf_append_str0(&ctx->preimage, "environment") ||
                   !cid_buf_append_str0(&ctx->preimage, k_fixed_envs[i]) ||
                   !cid_buf_append_str0(&ctx->preimage, "unset")) {
            die("out of memory");
        }
    }
    int bind_ccache = 0, bind_sccache = 0;
    enum cache_fam fams[2] = {
        cache_env_argv_family(cc_argv, cc_argc, ctx->root_canon),
        cache_env_argv_family(cxx_argv, cxx_argc, ctx->root_canon),
    };
    for (int i = 0; i < 2; i++) {
        if (fams[i] == FAM_CCACHE)
            bind_ccache = 1;
        else if (fams[i] == FAM_SCCACHE)
            bind_sccache = 1;
        else if (fams[i] != FAM_COMPILER) {
            bind_ccache = 1;
            bind_sccache = 1;
        }
    }
    if (!cid_buf_append_str0(&ctx->preimage, "cache-environment"))
        die("out of memory");
    emit_str0_quad(&ctx->preimage, "ccache", bind_ccache ? "1" : "0",
                   "sccache", bind_sccache ? "1" : "0");
    emit_cache_env_vars(&ctx->preimage, bind_ccache, bind_sccache);
}

static void emit_wrapper_section(struct cid_ctx *ctx, struct cid_probes *p,
                                 bool is_ccache, bool is_sccache)
{
    const char *home = getenv("HOME");
    if (is_ccache && p->idx_ccache_cfg != SIZE_MAX) {
        emit_probe(&ctx->preimage, "wrapper-config", "ccache",
                   p->w1[p->idx_ccache_cfg].rc, &p->w1[p->idx_ccache_cfg].out);
        bind_wrapper_config_file(ctx, getenv("CCACHE_CONFIGPATH"));
        char p1[CID_PATH_CAP], p2[CID_PATH_CAP];
        (void)snprintf(p1, sizeof p1, "%s/.config/ccache/ccache.conf", home ? home : "");
        (void)snprintf(p2, sizeof p2, "%s/.ccache/ccache.conf", home ? home : "");
        bind_wrapper_config_file(ctx, p1);
        bind_wrapper_config_file(ctx, p2);
    } else if (is_sccache) {
        if (!cid_buf_append_str0(&ctx->preimage, "wrapper-config") ||
            !cid_buf_append_str0(&ctx->preimage, "sccache") ||
            !cid_buf_append_str0(&ctx->preimage, "environment-plus-file"))
            die("out of memory");
        bind_wrapper_config_file(ctx, getenv("SCCACHE_CONF"));
        char p1[CID_PATH_CAP];
        (void)snprintf(p1, sizeof p1, "%s/.config/sccache/config", home ? home : "");
        bind_wrapper_config_file(ctx, p1);
    }
}

static void emit_argv_and_probes(struct cid_ctx *ctx, struct cid_probes *p,
                                 char **cc_argv, size_t cc_argc,
                                 char **cxx_argv, size_t cxx_argc,
                                 bool is_ccache, bool is_sccache)
{
    for (size_t i = 0; i < cc_argc; i++) {
        if (cc_argv[i][0] != '-')
            fingerprint_tool(ctx, "argv", cc_argv[i]);
    }
    for (size_t i = 0; i < cxx_argc; i++) {
        if (cxx_argv[i][0] != '-')
            fingerprint_tool(ctx, "cxx-argv", cxx_argv[i]);
    }
    char cwd_logical[CID_PATH_CAP], cwd_physical[CID_PATH_CAP];
    if (!cid_get_probe_cwds(cwd_logical, cwd_physical))
        die("could not determine working directory");
    if (!cid_canonical_probe_directory(&p->w1[4].out, cc_argv, cc_argc,
                                       cwd_logical, cwd_physical))
        die("out of memory");
    for (size_t i = 0; i < 6; i++)
        emit_probe(&ctx->preimage, "probe", p->w1[i].label, p->w1[i].rc, &p->w1[i].out);
    emit_wrapper_section(ctx, p, is_ccache, is_sccache);
    if (!cid_canonical_probe_directory(&p->w1[p->idx_cxx_inc].out, cxx_argv, cxx_argc,
                                       cwd_logical, cwd_physical))
        die("out of memory");
    emit_probe(&ctx->preimage, "cxx-probe", "version", p->w2[0].rc, &p->w2[0].out);
    emit_probe(&ctx->preimage, "cxx-probe", "machine",
               p->w1[p->idx_cxx_machine].rc, &p->w1[p->idx_cxx_machine].out);
    emit_probe(&ctx->preimage, "cxx-probe", "include-search",
               p->w1[p->idx_cxx_inc].rc, &p->w1[p->idx_cxx_inc].out);
    emit_probe(&ctx->preimage, "cxx-probe", "builtins",
               p->w1[p->idx_cxx_bi].rc, &p->w1[p->idx_cxx_bi].out);
}

static void extract_program_dirs(const struct cid_buf *out, struct cid_buf *dest)
{
    if (out->len == 0)
        return;
    const char *p = (const char *)out->data;
    const char *end = p + out->len;
    while (p <= end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t len = nl != nullptr ? (size_t)(nl - p) : (size_t)(end - p);
        if (len >= 10u && memcmp(p, "programs:", 9u) == 0) {
            size_t k = 9u;
            while (k < len && p[k] == ' ')
                k++;
            if (k < len && p[k] == '=') {
                k++;
                if (dest->len > 0 && !cid_buf_append_c(dest, '\n'))
                    die("out of memory");
                if (!cid_buf_append(dest, p + k, len - k))
                    die("out of memory");
            }
        }
        if (nl == nullptr)
            break;
        p = nl + 1;
    }
}

static void emit_arbitrary_linkers(struct cid_ctx *ctx, const struct cid_probe_job *sd)
{
    if (sd->spawn_failed || sd->rc != 0)
        die("driver could not report search dirs rc=%d: %s",
            sd->rc, sd->err.data ? (char *)sd->err.data : "");
    struct cid_buf prog_dirs;
    cid_buf_init(&prog_dirs);
    extract_program_dirs(&sd->out, &prog_dirs);
    if (prog_dirs.len == 0)
        die("driver reported no program search dirs");
    if (!cid_buf_append_c(&prog_dirs, ':'))
        die("out of memory");
    const char *path_env = getenv("PATH");
    if (path_env != nullptr &&
        !cid_buf_append(&prog_dirs, path_env, strlen(path_env)))
        die("out of memory");
    if (!cid_buf_append_c(&prog_dirs, 0))
        die("out of memory");

    char **linker_dirs = nullptr;
    size_t ldir_count = 0, ldir_cap = 0;
    split_colon_bash_read((const char *)prog_dirs.data, &linker_dirs,
                          &ldir_count, &ldir_cap);
    cid_buf_free(&prog_dirs);
    struct cid_strset seen_ldirs;
    cid_strset_init(&seen_ldirs);
    for (size_t i = 0; i < ldir_count; i++) {
        if (cid_is_directory(linker_dirs[i]) &&
            cid_strset_insert(&seen_ldirs, linker_dirs[i]) == 1)
            sweep_linker_dir(ctx, linker_dirs[i]);
        free(linker_dirs[i]);
    }
    free(linker_dirs);
    cid_strset_free(&seen_ldirs);
}

static void emit_drivers_linkers_assets(struct cid_ctx *ctx, struct cid_probes *p)
{
    for (size_t i = 0; i < 6; i++) {
        struct cid_probe_job *j = &p->w1[p->idx_progs + i];
        if (j->spawn_failed || j->rc != 0)
            die("driver could not report program %s rc=%d: %s",
                k_driver_progs[i], j->rc, j->err.data ? (char *)j->err.data : "");
        char label[64];
        (void)snprintf(label, sizeof label, "driver-%s", k_driver_progs[i]);
        fingerprint_tool(ctx, label, j->out.data ? (char *)j->out.data : "");
    }
    static const char *const k_linkers[3] = {"ld", "ld.lld", "mold"};
    for (int i = 0; i < 3; i++) {
        char found[CID_PATH_CAP];
        if (command_v(k_linkers[i], found, sizeof found)) {
            char label[64];
            (void)snprintf(label, sizeof label, "linker-%s", k_linkers[i]);
            fingerprint_tool(ctx, label, found);
        }
    }
    emit_arbitrary_linkers(ctx, &p->w2[1]);
    for (size_t i = 0; i < 17; i++) {
        struct cid_probe_job *j = &p->w1[p->idx_assets + i];
        if (j->spawn_failed || j->rc != 0)
            die("driver could not report asset %s rc=%d: %s",
                k_driver_assets[i], j->rc, j->err.data ? (char *)j->err.data : "");
        char label[64];
        (void)snprintf(label, sizeof label, "driver-asset-%s", k_driver_assets[i]);
        fingerprint_tool(ctx, label, j->out.data ? (char *)j->out.data : "");
    }
}

static void append_env_search_roots(char ***raw, size_t *raw_count,
                                    size_t *raw_cap)
{
    for (size_t i = 0; i < sizeof k_search_env_names / sizeof k_search_env_names[0]; i++) {
        const char *val = getenv(k_search_env_names[i]);
        if (val == nullptr)
            continue;
        char **items = nullptr;
        size_t icount = 0, icap = 0;
        split_colon_bash_read(val, &items, &icount, &icap);
        for (size_t k = 0; k < icount; k++) {
            if (cid_is_directory(items[k]))
                add_str_list(raw, raw_count, raw_cap, items[k]);
            free(items[k]);
        }
        free(items);
    }
}

static char **collect_unique_search_roots(const struct cid_probes *p,
                                          size_t *out_count)
{
    if (p->w2[2].spawn_failed || p->w2[2].rc != 0)
        die("compiler include-search probe failed rc=%d: %s",
            p->w2[2].rc, p->w2[2].out.data ? (char *)p->w2[2].out.data : "");
    if (p->w2[3].spawn_failed || p->w2[3].rc != 0)
        die("compiler include-search probe failed rc=%d: %s",
            p->w2[3].rc, p->w2[3].out.data ? (char *)p->w2[3].out.data : "");
    char **raw = nullptr;
    size_t raw_count = 0, raw_cap = 0;
    parse_include_roots(&p->w2[2].out, &raw, &raw_count, &raw_cap);
    parse_include_roots(&p->w2[3].out, &raw, &raw_count, &raw_cap);
    append_env_search_roots(&raw, &raw_count, &raw_cap);
    if (raw_count == 0)
        die("compiler reported no include search roots");
    cid_sort_cstrs((const char **)raw, raw_count);
    char **uniq = zcl_malloc(raw_count * sizeof(char *), "cid_uniq_roots");
    if (uniq == nullptr)
        die("out of memory");
    size_t u = 0;
    for (size_t i = 0; i < raw_count; i++) {
        if (i == 0 || strcmp(raw[i - 1], raw[i]) != 0)
            uniq[u++] = raw[i];
        else
            free(raw[i]);
    }
    free(raw);
    *out_count = u;
    return uniq;
}

static void emit_search_roots_section(struct cid_ctx *ctx,
                                      const struct cid_probes *p,
                                      size_t *out_files, size_t *out_links)
{
    size_t uniq_count = 0;
    char **uniq_roots = collect_unique_search_roots(p, &uniq_count);
    struct cid_root_result *results = zcl_calloc(uniq_count, sizeof(*results),
                                                 "cid_root_results");
    if (results == nullptr)
        die("out of memory");
    char walk_err[512];
    walk_err[0] = '\0';
    if (!cid_walk_search_roots_parallel(uniq_roots, uniq_count, results,
                                        walk_err, sizeof walk_err))
        die("%s", walk_err[0] != '\0' ? walk_err : "could not inventory compiler search root");

    size_t total_files = 0, total_links = 0;
    for (size_t i = 0; i < uniq_count; i++) {
        struct cid_root_result *r = &results[i];
        total_files += r->files_visited;
        total_links += r->links_visited;
        if (!r->skipped) {
            if (!cid_buf_append_str0(&ctx->preimage, "search-root") ||
                !cid_buf_append_str0(&ctx->preimage, r->root_spelling) ||
                !cid_buf_append_str0(&ctx->preimage, r->resolved_path) ||
                !cid_buf_append(&ctx->preimage, r->sorted_inventory.data,
                                r->sorted_inventory.len))
                die("out of memory");
            for (size_t t = 0; t < r->symlink_target_count; t++) {
                const char *target = r->symlink_targets[t];
                int ins = cid_strset_insert(&ctx->seen_tool, target);
                if (ins < 0)
                    die("out of memory");
                if (ins == 0)
                    continue;
                char digest[ZSHA256_HEX_LEN];
                if (!cid_cache_hash_file(&ctx->cache, target, digest))
                    die("could not hash compiler search target: %s", target);
                emit_str0_quad(&ctx->preimage, "tool", "search-symlink-target",
                               target, digest);
            }
            static const unsigned char k_root_end[] = "\0search-root-end\0";
            if (!cid_buf_append(&ctx->preimage, k_root_end, sizeof(k_root_end) - 1u))
                die("out of memory");
        }
        cid_root_result_free(r);
        free(uniq_roots[i]);
    }
    free(results);
    free(uniq_roots);
    *out_files = total_files;
    *out_links = total_links;
}

static void free_probes(struct cid_probes *p)
{
    for (size_t i = 0; i < p->w1_n; i++) {
        cid_buf_free(&p->w1[i].out);
        cid_buf_free(&p->w1[i].err);
    }
    for (size_t i = 0; i < 4u; i++) {
        cid_buf_free(&p->w2[i].out);
        cid_buf_free(&p->w2[i].err);
    }
}

static void free_driver_argvs(char **cc_argv, size_t cc_argc, char *cc_cmd,
                              char **cxx_argv, size_t cxx_argc, char *cxx_cmd)
{
    for (size_t i = 0; i < cc_argc; i++)
        free(cc_argv[i]);
    free(cc_argv);
    free(cc_cmd);
    for (size_t i = 0; i < cxx_argc; i++)
        free(cxx_argv[i]);
    free(cxx_argv);
    free(cxx_cmd);
}

/* ── Main entry point ────────────────────────────────────────────────────── */

int main(int argc, char **argv)
{
    struct cid_cli cli;
    parse_cli(argc, argv, &cli);
    if (cli.print_identity) {
        printf("zcl.compiler_id_fast.v1 %s\n", ZCL_COMPILER_ID_FAST_INPUT_ID);
        return 0;
    }
    if (cli.verify_root != nullptr && !cid_verify_sources_fresh(cli.verify_root))
        return CID_EXIT_STALE_SOURCES;
    if (cli.raw_cc[0] == '\0')
        die("compiler-id requires the effective CC command");
    if (cli.repo_root[0] == '\0')
        die("compiler-id requires the repository root scope");

    struct cid_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    cid_buf_init(&ctx.preimage);
    cid_strset_init(&ctx.seen_tool);

    char *cc_cmd = nullptr, *cxx_cmd = nullptr;
    init_scope_and_cache(&ctx, &cli, &cc_cmd, &cxx_cmd);
    char **cc_argv = nullptr, **cxx_argv = nullptr;
    size_t cc_argc = prepare_driver_argv(cc_cmd, "CC",
                                         "compiler command not found: %s",
                                         ctx.root_canon, &cc_argv);
    size_t cxx_argc = prepare_driver_argv(cxx_cmd, "CXX",
                                          "C++ compiler command not found: %s",
                                          ctx.root_canon, &cxx_argv);

    (void)unsetenv("MAKEFLAGS");
    (void)unsetenv("MFLAGS");
    (void)unsetenv("MAKELEVEL");

    const char *wrapper_base = cid_leaf_name(cc_argv[0]);
    bool is_ccache = strcmp(wrapper_base, "ccache") == 0;
    bool is_sccache = strcmp(wrapper_base, "sccache") == 0;

    struct cid_probes probes;
    run_all_probes(&probes, cc_argv, cc_argc, cxx_argv, cxx_argc, is_ccache);
    emit_header_and_env(&ctx, cc_cmd, cxx_cmd, cc_argv, cc_argc, cxx_argv, cxx_argc);
    emit_argv_and_probes(&ctx, &probes, cc_argv, cc_argc, cxx_argv, cxx_argc,
                         is_ccache, is_sccache);
    emit_drivers_linkers_assets(&ctx, &probes);

    size_t total_files = 0, total_links = 0;
    emit_search_roots_section(&ctx, &probes, &total_files, &total_links);
    cid_cache_save(&ctx.cache);

    char final_hex[ZSHA256_HEX_LEN];
    zsha256_hex(ctx.preimage.data, ctx.preimage.len, final_hex);
    write_diag_preimage(getenv("ZCL_BUILD_EPOCH_DIAG_DIR"), final_hex, &ctx.preimage);
    if (cli.stats_stderr) {
        fprintf(stderr,
                "compiler-id-fast: hits=%zu misses=%zu probes=%zu search_files=%zu search_links=%zu\n",
                ctx.cache.hits, ctx.cache.misses, probes.w1_n + 4u,
                total_files, total_links);
    }
    printf("%s\n", final_hex);

    free_probes(&probes);
    free_driver_argvs(cc_argv, cc_argc, cc_cmd, cxx_argv, cxx_argc, cxx_cmd);
    cid_cache_free(&ctx.cache);
    cid_strset_free(&ctx.seen_tool);
    cid_buf_free(&ctx.preimage);
    return 0;
}
