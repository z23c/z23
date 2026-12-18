/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zhcc_internal.h"
#include <stdio.h>

static bool is_shell_meta(unsigned char c)
{
    static const char k_meta[] = ";|&$`()<>'\"\\*?[]{}!~#";
    for (size_t i = 0; k_meta[i] != '\0'; ++i) {
        if ((unsigned char)k_meta[i] == c)
            return true;
    }
    return false;
}

static bool has_path_traversal(const char *s, size_t len)
{
    for (size_t i = 0; i + 1u < len; ++i) {
        if (s[i] == '.' && s[i + 1u] == '.')
            return true;
    }
    return false;
}

static enum zhcc_status validate_safe_token(const char *s, size_t max_len,
                                            bool allow_spaces)
{
    if (!s || s[0] == '\0')
        return ZHCC_ERR_INVALID;
    size_t len = 0;
    while (s[len] != '\0') {
        unsigned char c = (unsigned char)s[len];
        if (len + 1u >= max_len)
            return ZHCC_ERR_BOUNDS;
        if (c < 0x20u || c >= 0x7fu || (!allow_spaces && c == ' ') ||
            is_shell_meta(c))
            return ZHCC_ERR_POLICY;
        len++;
    }
    return has_path_traversal(s, len) ? ZHCC_ERR_POLICY : ZHCC_OK;
}

static enum zhcc_status validate_path_token(const char *s, size_t max_len)
{
    enum zhcc_status st = validate_safe_token(s, max_len, false);
    if (st != ZHCC_OK)
        return st;
    if (s[0] == '-' || s[0] == '@')
        return ZHCC_ERR_POLICY;
    return ZHCC_OK;
}

static unsigned char ascii_lower(unsigned char c)
{
    if (c >= 'A' && c <= 'Z')
        return (unsigned char)(c + ('a' - 'A'));
    return c;
}

static bool match_at_ci(const char *s, const char *needle, size_t nlen)
{
    for (size_t j = 0; j < nlen; ++j) {
        if (ascii_lower((unsigned char)s[j]) !=
            ascii_lower((unsigned char)needle[j]))
            return false;
    }
    return true;
}

static bool contains_substr_ci(const char *haystack, const char *needle)
{
    size_t hlen = strlen(haystack);
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > hlen)
        return false;
    for (size_t i = 0; i <= hlen - nlen; ++i) {
        if (match_at_ci(haystack + i, needle, nlen))
            return true;
    }
    return false;
}

static bool flag_has_banned_token(const char *flag)
{
    static const char *const k_banned_sub[] = {
        "-flto", "-fuse-ld", "-Xlinker", "-Xclang",
        "-specs", "-wrapper", "-include", "-imacros", "@"
    };
    if (strncmp(flag, "-B", 2u) == 0 || strstr(flag, ",-B") != NULL ||
        strstr(flag, "=-B") != NULL)
        return true;
    if (contains_substr_ci(flag, "plugin"))
        return true;
    for (size_t i = 0; i < sizeof(k_banned_sub) / sizeof(k_banned_sub[0]); ++i) {
        if (strstr(flag, k_banned_sub[i]) != NULL)
            return true;
    }
    return false;
}

static enum zhcc_status validate_extra_flag(const char *flag)
{
    enum zhcc_status st = validate_safe_token(flag, ZHCC_ARG_STR_MAX, false);
    if (st != ZHCC_OK)
        return st;
    if (flag[0] != '-')
        return ZHCC_ERR_POLICY;
    return flag_has_banned_token(flag) ? ZHCC_ERR_POLICY : ZHCC_OK;
}

enum zhcc_status zhcc_compute_pch_key(const struct zhcc_pch_key_input *in,
                                      uint8_t out_key[ZHCC_DIGEST_LEN])
{
    if (!in || !out_key || !zhcc_target_valid(in->target) ||
        !zhcc_opt_valid(in->opt_level))
        return ZHCC_ERR_INVALID;
    enum zhcc_status st = validate_safe_token(in->compiler_id,
                                              ZHCC_COMPILER_ID_MAX, true);
    if (st != ZHCC_OK)
        return st;

    static const char k_domain[] = "zhotcc.pch.key.v1";
    uint8_t meta[12];
    size_t id_len = strlen(in->compiler_id);
    zhcc_put_u32_le(meta, (uint32_t)in->target);
    zhcc_put_u32_le(meta + 4u, (uint32_t)in->opt_level);
    zhcc_put_u32_le(meta + 8u, (uint32_t)id_len);

    zsha256_ctx ctx;
    zsha256_init(&ctx);
    zsha256_update(&ctx, k_domain, sizeof(k_domain));
    zsha256_update(&ctx, meta, sizeof(meta));
    zsha256_update(&ctx, in->compiler_id, id_len);
    zsha256_update(&ctx, in->abi_header_digest, ZHCC_DIGEST_LEN);
    zsha256_final(&ctx, out_key);
    return ZHCC_OK;
}

static void argv_commit(struct zhcc_argv_plan *out,
                        const struct zhcc_argv_plan *plan)
{
    *out = *plan;
    for (uint32_t i = 0; i < out->argc; ++i)
        out->argv[i] = out->storage[i];
    out->argv[out->argc] = NULL;
}

static enum zhcc_status argv_push(struct zhcc_argv_plan *plan, const char *arg)
{
    if (plan->argc >= ZHCC_ARGV_MAX)
        return ZHCC_ERR_CAPACITY;
    size_t len = strlen(arg);
    if (len >= ZHCC_ARG_STR_MAX)
        return ZHCC_ERR_BOUNDS;
    memcpy(plan->storage[plan->argc], arg, len + 1u);
    plan->argv[plan->argc] = plan->storage[plan->argc];
    plan->argc++;
    plan->argv[plan->argc] = NULL;
    return ZHCC_OK;
}

static enum zhcc_status argv_push_many(struct zhcc_argv_plan *plan,
                                       const char *const *items, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        if (!items[i])
            continue;
        enum zhcc_status st = argv_push(plan, items[i]);
        if (st != ZHCC_OK)
            return st;
    }
    return ZHCC_OK;
}

static const char *opt_flag_str(enum zhcc_opt_level opt)
{
    if (opt == ZHCC_OPT_O0)
        return "-O0";
    if (opt == ZHCC_OPT_O1)
        return "-O1";
    return "-O2";
}

static enum zhcc_status argv_push_includes(struct zhcc_argv_plan *plan,
                                           const char *const *dirs,
                                           size_t count)
{
    if (count > 0 && !dirs)
        return ZHCC_ERR_INVALID;
    for (size_t i = 0; i < count; ++i) {
        enum zhcc_status st = validate_path_token(dirs[i],
                                                  ZHCC_ARG_STR_MAX - 2u);
        if (st != ZHCC_OK)
            return st;
        char buf[ZHCC_ARG_STR_MAX];
        int n = snprintf(buf, sizeof(buf), "-I%s", dirs[i]);
        if (n <= 0 || (size_t)n >= sizeof(buf))
            return ZHCC_ERR_BOUNDS;
        st = argv_push(plan, buf);
        if (st != ZHCC_OK)
            return st;
    }
    return ZHCC_OK;
}

static enum zhcc_status argv_push_extras(struct zhcc_argv_plan *plan,
                                         const char *const *flags,
                                         size_t count)
{
    if (count > 0 && !flags)
        return ZHCC_ERR_INVALID;
    for (size_t i = 0; i < count; ++i) {
        enum zhcc_status st = validate_extra_flag(flags[i]);
        if (st != ZHCC_OK)
            return st;
        st = argv_push(plan, flags[i]);
        if (st != ZHCC_OK)
            return st;
    }
    return ZHCC_OK;
}

static bool compiler_is_mingw_gcc(const char *compiler)
{
    return strstr(compiler, "mingw") != NULL || strstr(compiler, "gcc") != NULL;
}

enum zhcc_status zhcc_build_pch_argv(const struct zhcc_pch_spec *spec,
                                     struct zhcc_argv_plan *out)
{
    if (!spec || !out || !zhcc_target_valid(spec->target) ||
        !zhcc_opt_valid(spec->opt_level))
        return ZHCC_ERR_INVALID;

    enum zhcc_status st = validate_path_token(spec->compiler, ZHCC_ARG_STR_MAX);
    if (st != ZHCC_OK)
        return st;
    st = validate_path_token(spec->abi_header_path, ZHCC_ARG_STR_MAX);
    if (st != ZHCC_OK)
        return st;
    st = validate_path_token(spec->pch_out_path, ZHCC_ARG_STR_MAX);
    if (st != ZHCC_OK)
        return st;

    struct zhcc_argv_plan plan;
    memset(&plan, 0, sizeof(plan));

    const char *head[] = {
        spec->compiler,
        "-std=c23",
        spec->target == ZHCC_TARGET_WIN64_DLL
            ? "--target=x86_64-pc-windows-gnu" : "-fPIC",
        opt_flag_str(spec->opt_level),
        "-fno-lto"
    };
    const char *tail[] = {
        "-x", "c-header", spec->abi_header_path, "-o", spec->pch_out_path
    };

    st = argv_push_many(&plan, head, sizeof(head) / sizeof(head[0]));
    if (st == ZHCC_OK)
        st = argv_push_includes(&plan, spec->include_dirs, spec->include_dir_count);
    if (st == ZHCC_OK)
        st = argv_push_extras(&plan, spec->extra_flags, spec->extra_flag_count);
    if (st == ZHCC_OK)
        st = argv_push_many(&plan, tail, sizeof(tail) / sizeof(tail[0]));
    if (st != ZHCC_OK)
        return st;

    argv_commit(out, &plan);
    return ZHCC_OK;
}

static enum zhcc_status push_stream_linux(struct zhcc_argv_plan *plan,
                                          const struct zhcc_stream_spec *spec)
{
    const char *args[] = {
        "-std=c23", "-x", "c", "-",
        spec->pch_path ? "-include-pch" : NULL,
        spec->pch_path,
        "-fPIC", "-shared", opt_flag_str(spec->opt_level),
        "-fno-lto", "-fuse-ld=lld"
    };
    return argv_push_many(plan, args, sizeof(args) / sizeof(args[0]));
}

static enum zhcc_status push_stream_win64(struct zhcc_argv_plan *plan,
                                          const struct zhcc_stream_spec *spec)
{
    bool is_mingw = compiler_is_mingw_gcc(spec->compiler);
    const char *args[] = {
        is_mingw ? NULL : "--target=x86_64-pc-windows-gnu",
        is_mingw ? "-std=c2x" : "-std=c23",
        "-x", "c", "-",
        (!is_mingw && spec->pch_path) ? "-include-pch" : NULL,
        (!is_mingw && spec->pch_path) ? spec->pch_path : NULL,
        "-shared", opt_flag_str(spec->opt_level), "-fno-lto",
        is_mingw ? NULL : "-fuse-ld=lld"
    };
    return argv_push_many(plan, args, sizeof(args) / sizeof(args[0]));
}

static enum zhcc_status push_stream_macos(struct zhcc_argv_plan *plan,
                                          const struct zhcc_stream_spec *spec)
{
    const char *args[] = {
        "-std=c23", "-x", "c", "-",
        spec->pch_path ? "-include-pch" : NULL,
        spec->pch_path,
        "-fPIC", "-dynamiclib", opt_flag_str(spec->opt_level), "-fno-lto"
    };
    return argv_push_many(plan, args, sizeof(args) / sizeof(args[0]));
}

static enum zhcc_status push_stream_target(struct zhcc_argv_plan *plan,
                                           const struct zhcc_stream_spec *spec)
{
    if (spec->target == ZHCC_TARGET_LINUX_X64_SO)
        return push_stream_linux(plan, spec);
    if (spec->target == ZHCC_TARGET_WIN64_DLL)
        return push_stream_win64(plan, spec);
    return push_stream_macos(plan, spec);
}

enum zhcc_status zhcc_build_stream_argv(const struct zhcc_stream_spec *spec,
                                        struct zhcc_argv_plan *out)
{
    if (!spec || !out || !zhcc_target_valid(spec->target) ||
        !zhcc_opt_valid(spec->opt_level))
        return ZHCC_ERR_INVALID;

    enum zhcc_status st = validate_path_token(spec->compiler, ZHCC_ARG_STR_MAX);
    if (st != ZHCC_OK)
        return st;
    if (spec->pch_path) {
        st = validate_path_token(spec->pch_path, ZHCC_ARG_STR_MAX);
        if (st != ZHCC_OK)
            return st;
    }
    st = validate_path_token(spec->out_path, ZHCC_ARG_STR_MAX);
    if (st != ZHCC_OK)
        return st;

    struct zhcc_argv_plan plan;
    memset(&plan, 0, sizeof(plan));
    const char *tail[] = { "-o", spec->out_path };

    st = argv_push(&plan, spec->compiler);
    if (st == ZHCC_OK)
        st = push_stream_target(&plan, spec);
    if (st == ZHCC_OK)
        st = argv_push_includes(&plan, spec->include_dirs, spec->include_dir_count);
    if (st == ZHCC_OK)
        st = argv_push_extras(&plan, spec->extra_flags, spec->extra_flag_count);
    if (st == ZHCC_OK)
        st = argv_push_many(&plan, tail, 2u);
    if (st != ZHCC_OK)
        return st;

    argv_commit(out, &plan);
    return ZHCC_OK;
}

static bool parse_u32_span(const char *s, size_t len, uint32_t *out)
{
    if (len == 0)
        return false;
    uint32_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9')
            return false;
        uint32_t d = (uint32_t)(s[i] - '0');
        if (v > (UINT32_MAX - d) / 10u)
            return false;
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

static bool parse_severity(const char *s, size_t len,
                           enum zhcc_diag_severity *out, size_t *consumed)
{
    if (len >= 13u && memcmp(s, "fatal error: ", 13u) == 0) {
        *out = ZHCC_DIAG_ERROR;
        *consumed = 13u;
        return true;
    }
    if (len >= 7u && memcmp(s, "error: ", 7u) == 0) {
        *out = ZHCC_DIAG_ERROR;
        *consumed = 7u;
        return true;
    }
    if (len >= 9u && memcmp(s, "warning: ", 9u) == 0) {
        *out = ZHCC_DIAG_WARNING;
        *consumed = 9u;
        return true;
    }
    if (len >= 6u && memcmp(s, "note: ", 6u) == 0) {
        *out = ZHCC_DIAG_NOTE;
        *consumed = 6u;
        return true;
    }
    return false;
}

static void copy_bounded(char *dst, size_t dst_cap, const char *src, size_t n)
{
    size_t copy = n < dst_cap - 1u ? n : dst_cap - 1u;
    memcpy(dst, src, copy);
    dst[copy] = '\0';
}

static bool split_diag_coords(const char *line, size_t len,
                              size_t *out_flen, uint32_t *out_line,
                              uint32_t *out_col, size_t *out_after)
{
    const char *c1 = memchr(line, ':', len);
    if (!c1 || c1 == line)
        return false;
    size_t flen = (size_t)(c1 - line);
    const char *c2 = memchr(c1 + 1, ':', len - flen - 1u);
    if (!c2)
        return false;
    size_t llen = (size_t)(c2 - (c1 + 1));
    const char *c3 = memchr(c2 + 1, ':', len - (size_t)(c2 - line) - 1u);
    if (!c3)
        return false;
    size_t clen = (size_t)(c3 - (c2 + 1));
    if (!parse_u32_span(c1 + 1, llen, out_line) ||
        !parse_u32_span(c2 + 1, clen, out_col))
        return false;
    *out_flen = flen;
    *out_after = (size_t)(c3 - line) + 1u;
    return true;
}

static bool parse_diag_line(const char *line, size_t len, struct zhcc_diag *out)
{
    size_t flen = 0;
    size_t after = 0;
    uint32_t line_no = 0;
    uint32_t col_no = 0;
    if (!split_diag_coords(line, len, &flen, &line_no, &col_no, &after))
        return false;
    while (after < len && line[after] == ' ')
        after++;
    enum zhcc_diag_severity sev = ZHCC_DIAG_NOTE;
    size_t sev_len = 0;
    if (!parse_severity(line + after, len - after, &sev, &sev_len))
        return false;

    size_t msg_off = after + sev_len;
    memset(out, 0, sizeof(*out));
    copy_bounded(out->file, sizeof(out->file), line, flen);
    out->line = line_no;
    out->column = col_no;
    out->severity = sev;
    copy_bounded(out->message, sizeof(out->message), line + msg_off, len - msg_off);
    return true;
}

static void record_diag(struct zhcc_diag_list *out, const struct zhcc_diag *item)
{
    if (item->severity == ZHCC_DIAG_ERROR)
        out->error_count++;
    else if (item->severity == ZHCC_DIAG_WARNING)
        out->warning_count++;
    else
        out->note_count++;

    if (out->count < ZHCC_DIAG_MAX)
        out->items[out->count++] = *item;
    else
        out->truncated_count++;
}

enum zhcc_status zhcc_parse_diagnostics(const char *stderr_text,
                                        size_t stderr_len,
                                        struct zhcc_diag_list *out)
{
    if (!out || (stderr_len > 0 && !stderr_text))
        return ZHCC_ERR_INVALID;
    memset(out, 0, sizeof(*out));

    size_t pos = 0;
    while (pos < stderr_len) {
        const char *nl = memchr(stderr_text + pos, '\n', stderr_len - pos);
        size_t line_len = nl ? (size_t)(nl - (stderr_text + pos)) : (stderr_len - pos);
        size_t trimmed = line_len;
        if (trimmed > 0 && stderr_text[pos + trimmed - 1u] == '\r')
            trimmed--;
        struct zhcc_diag item;
        if (parse_diag_line(stderr_text + pos, trimmed, &item))
            record_diag(out, &item);
        pos += line_len + (nl ? 1u : 0u);
    }
    return ZHCC_OK;
}
