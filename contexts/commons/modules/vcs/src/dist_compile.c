/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: pure-C23 foundation for distributed C23 compilation -- path-free
 * toolchain fingerprint, fail-closed post-preprocessing flag allowlist,
 * cache key and receipt digest. No filesystem, process or clock reach. */

#include "vcs/dist_compile.h"

#include "base/serialize_le.h"
#include "sha3/sha3.h"

#include <string.h>

/* Domain separators. strlen()+1 writes the exact bytes "z23.distcc.*.v1"
 * including the terminating NUL, so two hosts cannot drift onto one
 * digest by disagreeing about the domain spelling. */
static const char k_domain_toolchain[] = "z23.distcc.toolchain.v1";
static const char k_domain_flags[] = "z23.distcc.flags.v1";
static const char k_domain_cachekey[] = "z23.distcc.cachekey.v1";
static const char k_domain_receipt[] = "z23.distcc.receipt.v1";

/* Every accepted flag token is built from the same base alphabet; the
 * three families add one character each ('=' for -W bodies, '.' for -m
 * values, '_' for -frandom-seed values), so no accepted flag can carry a
 * space, a shell metacharacter or a path separator. */
static bool dc_alnum_or_dash(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '-';
}

static bool dc_token_ok(const char *s, const char *extra)
{
    if (s == NULL || *s == '\0')
        return false;
    for (const char *p = s; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (!dc_alnum_or_dash(c) &&
            (extra == NULL || strchr(extra, *p) == NULL))
            return false;
    }
    return true;
}

/* Screen every flag before any family sees it: non-empty, dash-led,
 * printable ASCII, and short enough to store in one canonical row. */
static bool dc_flag_shape(const char *flag)
{
    size_t len = strlen(flag);
    if (len == 0 || len >= VCS_DIST_FLAG_MAX_LEN || flag[0] != '-')
        return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)flag[i];
        if (c <= 0x20 || c > 0x7e)
            return false;
    }
    return true;
}

/* Exact allowlist: standard selection, optimization tiers, debug tiers,
 * pedantic diagnostics, fixed hardening/codegen flags, fixed -m tokens,
 * and the two standalone utility switches. Anything else in these
 * families is refused. */
static const char *const g_exact[] = {
    "-std=c23", "-std=c2x", "-std=gnu23",
    "-O0", "-O1", "-O2", "-O3", "-Os", "-Og", "-Oz",
    "-g", "-g0", "-g1", "-g2", "-g3",
    "-gdwarf-4", "-gdwarf-5", "-gno-record-gcc-switches",
    "-pedantic", "-pedantic-errors", "-w",
    "-fPIC", "-fpic", "-fPIE", "-fpie",
    "-fno-common", "-fno-ident", "-fno-strict-aliasing",
    "-fno-omit-frame-pointer",
    "-fstack-protector-strong", "-fstack-protector",
    "-fcf-protection=full", "-fcf-protection=none",
    "-ffunction-sections", "-fdata-sections",
    "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
    "-fvisibility=hidden", "-fvisibility=default",
    "-fdiagnostics-color=never",
    "-m64", "-msse4.2", "-maes", "-msha", "-mavx2",
    "-pthread", "-pipe",
};

static bool dc_exact_match(const char *flag)
{
    for (size_t i = 0; i < sizeof g_exact / sizeof g_exact[0]; i++)
        if (strcmp(flag, g_exact[i]) == 0)
            return true;
    return false;
}

/* One side of an -ffile-prefix-map=OLD=NEW pair: non-empty, printable, no
 * shell metacharacters, no ".." traversal. Path separators are expected
 * and allowed; everything that a shell would reinterpret is not. */
static bool dc_map_side_ok(const char *s, size_t len)
{
    static const char k_banned[] = ";&|<>'\"$`(){}[]*?~#!\\";
    if (len == 0)
        return false;
    for (size_t i = 0; i + 1 < len; i++)
        if (s[i] == '.' && s[i + 1] == '.')
            return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c > 0x7e || strchr(k_banned, s[i]) != NULL)
            return false;
    }
    return true;
}

static bool dc_map_pair_ok(const char *value)
{
    const char *eq = strchr(value, '=');
    return eq != NULL && dc_map_side_ok(value, (size_t)(eq - value)) &&
           dc_map_side_ok(eq + 1, strlen(eq + 1));
}

struct dc_prefix_rule {
    const char *prefix;
    char kind; /* 'm' arch token, 's' seed token, 'p' path-map pair */
};

static const struct dc_prefix_rule g_prefixes[] = {
    { "-march=", 'm' },
    { "-mtune=", 'm' },
    { "-mcpu=", 'm' },
    { "-frandom-seed=", 's' },
    { "-ffile-prefix-map=", 'p' },
};

/* Host-probing arch tokens depend on the remote worker's physical CPU rather
 * than toolchain_fp, breaking both heterogeneous ISA safety and cache keys. */
static bool dc_arch_token_ok(const char *value)
{
    if (strcmp(value, "native") == 0 || strncmp(value, "native-", 7) == 0 ||
        strncmp(value, "native.", 7) == 0)
        return false;
    return dc_token_ok(value, ".");
}

static bool dc_prefix_match(const char *flag)
{
    for (size_t i = 0; i < sizeof g_prefixes / sizeof g_prefixes[0]; i++) {
        size_t plen = strlen(g_prefixes[i].prefix);
        if (strncmp(flag, g_prefixes[i].prefix, plen) == 0) {
            const char *value = flag + plen;
            if (g_prefixes[i].kind == 'm')
                return dc_arch_token_ok(value);
            if (g_prefixes[i].kind == 's')
                return dc_token_ok(value, "_");
            return dc_map_pair_ok(value);
        }
    }
    return false;
}

bool vcs_dist_flag_allowed(const char *flag)
{
    if (flag == NULL || !dc_flag_shape(flag))
        return false;
    if (dc_exact_match(flag))
        return true;
    if (flag[1] == 'W')
        return dc_token_ok(flag + 2, "=");
    return dc_prefix_match(flag);
}

static void dc_sha3_len_prefixed(struct sha3_256_ctx *sha,
                                 const uint8_t *bytes, size_t len)
{
    uint8_t le[8];
    zcl_write_u64_le(le, (uint64_t)len);
    sha3_256_write(sha, le, sizeof le);
    if (len > 0)
        sha3_256_write(sha, bytes, len);
}

/* 0 when the 64-byte triple field is not NUL-terminated (treated as
 * empty, which the fingerprint refuses). */
static size_t dc_triple_len(const char triple[64])
{
    for (size_t i = 0; i < 64; i++)
        if (triple[i] == '\0')
            return i;
    return 0;
}

static bool dc_all_zero(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (p[i] != 0)
            return false;
    return true;
}

bool vcs_dist_toolchain_fingerprint(const struct vcs_dist_toolchain_id *id,
                                    uint8_t out_fp[32])
{
    if (id == NULL || out_fp == NULL)
        return false;
    size_t triple_len = dc_triple_len(id->target_triple);
    if (triple_len == 0 || dc_all_zero(id->driver_sha3, 32))
        return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)k_domain_toolchain,
                   sizeof k_domain_toolchain);
    dc_sha3_len_prefixed(&sha, (const uint8_t *)id->target_triple,
                         triple_len);
    sha3_256_write(&sha, id->driver_sha3, 32);
    sha3_256_write(&sha, id->backend_sha3, 32);
    sha3_256_write(&sha, id->assembler_sha3, 32);
    sha3_256_write(&sha, id->abi_digest, 32);
    sha3_256_finalize(&sha, out_fp);
    return true;
}

bool vcs_dist_flags_canonicalize(const char *const *flags, size_t count,
                                 char *out_buf, size_t out_cap,
                                 size_t *out_len, uint8_t out_flags_sha3[32])
{
    if (out_buf == NULL || out_len == NULL || out_flags_sha3 == NULL ||
        out_cap == 0 || (flags == NULL && count != 0) ||
        count > VCS_DIST_MAX_FLAGS)
        return false;
    size_t total = 0;
    for (size_t i = 0; i < count; i++) {
        if (!vcs_dist_flag_allowed(flags[i]))
            return false;
        total += strlen(flags[i]) + 1;
    }
    if (total >= VCS_DIST_FLAGS_TEXT_MAX || total + 1 > out_cap)
        return false;
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)k_domain_flags,
                   sizeof k_domain_flags);
    size_t off = 0;
    for (size_t i = 0; i < count; i++) {
        size_t len = strlen(flags[i]);
        memcpy(out_buf + off, flags[i], len);
        out_buf[off + len] = '\n';
        sha3_256_write(&sha, (const uint8_t *)(out_buf + off), len + 1);
        off += len + 1;
    }
    out_buf[off] = '\0';
    *out_len = off;
    sha3_256_finalize(&sha, out_flags_sha3);
    return true;
}

/* Copy one newline-delimited row into its slot, validate it, and bump the
 * count. Empty lines (including the one a trailing newline produces) are
 * skipped; anything else must pass the allowlist. */
static bool dc_parse_one_line(const char *buf, size_t start, size_t end,
                              char out_flags[][VCS_DIST_FLAG_MAX_LEN],
                              size_t *out_count)
{
    size_t line_len = end - start;
    if (line_len == 0)
        return true;
    if (line_len >= VCS_DIST_FLAG_MAX_LEN ||
        *out_count >= VCS_DIST_MAX_FLAGS ||
        memchr(buf + start, '\0', line_len) != NULL)
        return false;
    memcpy(out_flags[*out_count], buf + start, line_len);
    out_flags[*out_count][line_len] = '\0';
    if (!vcs_dist_flag_allowed(out_flags[*out_count]))
        return false;
    (*out_count)++;
    return true;
}

bool vcs_dist_flags_parse_file_buf(
    const char *buf, size_t len,
    char out_flags[VCS_DIST_MAX_FLAGS][VCS_DIST_FLAG_MAX_LEN],
    size_t *out_count, uint8_t out_flags_sha3[32])
{
    if (out_flags == NULL || out_count == NULL || out_flags_sha3 == NULL ||
        (buf == NULL && len != 0) || len > VCS_DIST_FLAGS_TEXT_MAX)
        return false;
    *out_count = 0;
    size_t i = 0;
    while (i < len) {
        size_t end = i;
        while (end < len && buf[end] != '\n')
            end++;
        if (!dc_parse_one_line(buf, i, end, out_flags, out_count))
            return false;
        i = end + 1;
    }
    const char *flag_ptrs[VCS_DIST_MAX_FLAGS];
    for (size_t k = 0; k < *out_count; k++)
        flag_ptrs[k] = out_flags[k];
    char canon[VCS_DIST_FLAGS_TEXT_MAX];
    size_t canon_len = 0;
    return vcs_dist_flags_canonicalize(flag_ptrs, *out_count, canon,
                                       sizeof canon, &canon_len,
                                       out_flags_sha3);
}

bool vcs_dist_compile_cache_key(const struct vcs_dist_compile_key *k,
                                uint8_t out_cache_key[32])
{
    if (k == NULL || out_cache_key == NULL)
        return false;
    uint8_t pre[sizeof *k];
    memcpy(pre, k, sizeof pre);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)k_domain_cachekey,
                   sizeof k_domain_cachekey);
    sha3_256_write(&sha, pre, sizeof pre);
    sha3_256_finalize(&sha, out_cache_key);
    return true;
}

bool vcs_dist_compile_receipt_digest(
    const struct vcs_dist_compile_receipt_v1 *r, uint8_t out_digest[32])
{
    if (r == NULL || out_digest == NULL)
        return false;
    uint8_t pre[28 + 6 * 32];
    zcl_write_u32_le(pre + 0, r->version);
    zcl_write_u32_le(pre + 4, (uint32_t)r->exit_code);
    zcl_write_u64_le(pre + 8, r->elapsed_ms);
    zcl_write_u64_le(pre + 16, r->object_bytes);
    zcl_write_u32_le(pre + 24, r->confinement_mask);
    memcpy(pre + 28, r->toolchain_fp, 32);
    memcpy(pre + 60, r->flags_sha3, 32);
    memcpy(pre + 92, r->preproc_sha3, 32);
    memcpy(pre + 124, r->object_sha3, 32);
    memcpy(pre + 156, r->stderr_sha3, 32);
    memcpy(pre + 188, r->worker_pubkey, 32);
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    sha3_256_write(&sha, (const uint8_t *)k_domain_receipt,
                   sizeof k_domain_receipt);
    sha3_256_write(&sha, pre, sizeof pre);
    sha3_256_finalize(&sha, out_digest);
    return true;
}
