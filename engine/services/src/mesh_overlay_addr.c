// one-result-type-ok:pure-codec-verdicts: the bool exports answer one
// named yes/no question about their inputs; each has a single
// non-exceptional "no" state, while every multi-cause surface (table_add,
// aliases_parse, aliases_format) returns struct zcl_result.
/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: mesh_overlay_addr.c: deterministic overlay IPv4/IPv6 derivation
 * (SHA3-256 of the noise pubkey), the collision-checked in-memory alias
 * table, the unified resolver and the pure mesh_names text codec. CAP_NONE:
 * no heap, files, network or clock; the header states the full contract. */
#include "services/mesh_overlay_addr.h"

#include "base/bytes.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

enum { MESH_OVERLAY_QUERY_MAX = 128, MESH_OVERLAY_ALIAS_LINE_MAX = 96 };

/* Refuse with the enum value's own name as the stable message token. */
#define OVR_REFUSE(e) return ZCL_ERR(MESH_OVERLAY_ERR_##e, #e)

/* Copy src, ASCII-lowercased, into dst; false when it does not fit. */
static bool overlay_copy_lower(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u || !src) return false;
    size_t n = strlen(src);
    if (n + 1u > cap) return false;
    for (size_t i = 0; i < n; i++)
        dst[i] = (char)(src[i] >= 'A' && src[i] <= 'Z' ? src[i] - 'A' + 'a' : src[i]);
    dst[n] = '\0';
    return true;
}

static bool overlay_all_hex(const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (zcl_hex_nibble(s[i], false) < 0) return false;
    return true;
}

bool mesh_overlay_derive_ip(const uint8_t noise_pubkey[32],
                            struct mesh_overlay_ip *out)
{
    static const char domain[] = "z23.mesh.overlay.ip.v1";
    uint8_t input[sizeof domain - 1u + 32u];
    uint8_t digest[SHA3_256_OUTPUT_SIZE];
    if (out) memset(out, 0, sizeof *out);
    if (!noise_pubkey || !out) return false;
    if (!zcl_bytes_any_set(noise_pubkey, 32)) return false;
    memcpy(input, domain, sizeof domain - 1u);
    memcpy(input + sizeof domain - 1u, noise_pubkey, 32);
    zcl_sha3_256(input, sizeof input, digest);
    /* the mapping is documented in the header */
    out->ipv4[0] = 100u;
    out->ipv4[1] = (uint8_t)(64u + (digest[0] & 63u));
    out->ipv4[2] = digest[1];
    out->ipv4[3] = (uint8_t)(((uint32_t)digest[2] % 254u) + 1u);
    if (out->ipv4[1] == 64u && out->ipv4[2] == 0u && out->ipv4[3] == 1u)
        out->ipv4[3] = 2u; /* 100.64.0.1 is the local overlay gateway */
    out->ipv6[0] = 0xfdu; out->ipv6[1] = 0x7au;
    out->ipv6[2] = 0x00u; out->ipv6[3] = 0x23u;
    memcpy(out->ipv6 + 4, digest + 4, 12);
    return true;
}

bool mesh_overlay_is_cgnat(const uint8_t ipv4[4])
{
    return ipv4 && ipv4[0] == 100u && (ipv4[1] & 0xc0u) == 64u;
}

bool mesh_overlay_is_ula_z23(const uint8_t ipv6[16])
{
    return ipv6 && ipv6[0] == 0xfdu && ipv6[1] == 0x7au &&
           ipv6[2] == 0x00u && ipv6[3] == 0x23u;
}

bool mesh_overlay_format_ipv4(const uint8_t ipv4[4], char *out, size_t cap)
{
    if (out && cap > 0u) out[0] = '\0';
    if (!ipv4 || !out || cap < 16u) return false;
    int n = snprintf(out, cap, "%u.%u.%u.%u", (unsigned)ipv4[0],
                     (unsigned)ipv4[1], (unsigned)ipv4[2], (unsigned)ipv4[3]);
    return n >= 0 && (size_t)n < cap;
}

/* One decimal group 0..255: 1..3 digits, no leading zero. */
static bool overlay_parse_u8(const char **pp, uint32_t *out)
{
    const char *p = *pp;
    uint32_t value = 0;
    size_t digits = 0;
    while (p[digits] >= '0' && p[digits] <= '9') {
        value = value * 10u + (uint32_t)(p[digits] - '0');
        digits++;
    }
    if (digits == 0u || digits > 3u || value > 255u) return false;
    if (digits > 1u && p[0] == '0') return false;
    *pp = p + digits;
    *out = value;
    return true;
}

bool mesh_overlay_parse_ipv4(const char *text, uint8_t out[4])
{
    if (out) memset(out, 0, 4);
    if (!text || !out) return false;
    const char *p = text;
    uint32_t parts[4];
    for (size_t i = 0; i < 4u; i++) {
        if (!overlay_parse_u8(&p, &parts[i])) return false;
        if (i < 3u && *p++ != '.')
            return false;
    }
    if (*p != '\0') return false;
    for (size_t i = 0; i < 4u; i++)
        out[i] = (uint8_t)parts[i];
    return true;
}

/* Parse colon-separated 1..4-hex-digit groups; the empty string yields
 * zero groups. A group is required after a consumed ':', so a leading,
 * trailing or doubled single ':' is garbage. */
static bool v6_parse_groups(const char *s, uint16_t out[8], size_t *count)
{
    const char *p = s;
    size_t gi = 0;
    bool sep = false;
    for (;;) {
        uint32_t value = 0;
        size_t digits = 0;
        while (digits < 4u && zcl_hex_nibble(*p, true) >= 0) {
            value = (value << 4) | (uint32_t)zcl_hex_nibble(*p++, true);
            digits++;
        }
        if (digits == 0u) {
            if (*p != '\0' || sep) return false;
            break;
        }
        if (gi >= 8u) return false;
        out[gi++] = (uint16_t)value;
        if (*p == '\0') break;
        if (*p != ':') return false;
        p++;
        sep = true;
    }
    *count = gi;
    return true;
}

/* The "::" arm: split around the one "::", parse both sides, and require
 * the compression to stand for at least one zero group. */
static bool v6_parse_compressed(const char *text, uint16_t head[8],
                                uint16_t tail[8], size_t *head_n,
                                size_t *tail_n)
{
    const char *dd = strstr(text, "::");
    if (!dd || strstr(dd + 2, "::") != NULL) return false;
    char left[48];
    size_t left_len = (size_t)(dd - text);
    if (left_len >= sizeof left) return false;
    memcpy(left, text, left_len);
    left[left_len] = '\0';
    bool ok = v6_parse_groups(left, head, head_n);
    if (!ok)
        return false;
    if (!v6_parse_groups(dd + 2, tail, tail_n)) return false;
    return *head_n + *tail_n <= 7u;
}

bool mesh_overlay_parse_ipv6(const char *text, uint8_t out[16])
{
    if (out) memset(out, 0, 16);
    if (!text || !out) return false;
    size_t len = strlen(text);
    if (len == 0u || len > 45u) return false;
    uint16_t head[8] = { 0 }, tail[8] = { 0 }, g8[8] = { 0 };
    size_t head_n = 0, tail_n = 0;
    bool ok = v6_parse_compressed(text, head, tail, &head_n, &tail_n) ||
              (v6_parse_groups(text, head, &head_n) && head_n == 8u);
    if (!ok) return false;
    memcpy(g8, head, 2u * head_n);
    memcpy(g8 + 8u - tail_n, tail, 2u * tail_n);
    for (size_t i = 0; i < 8u; i++) {
        out[2u * i] = (uint8_t)(g8[i] >> 8);
        out[2u * i + 1u] = (uint8_t)g8[i];
    }
    return true;
}

/* Longest run of zero groups, leftmost on ties; 8 when all groups are 0. */
static size_t v6_zero_run(const uint16_t g[8], size_t *run_start)
{
    size_t best_start = 8, best_len = 0, i = 0;
    while (i < 8u) {
        if (g[i] != 0u) { i++; continue; }
        size_t start = i;
        while (i < 8u && g[i] == 0u) i++;
        if (i - start > best_len) { best_len = i - start; best_start = start; }
    }
    *run_start = best_start;
    return best_len;
}

static void v6_emit_range(char **w, const uint16_t g[8], size_t from,
                          size_t to)
{
    for (size_t i = from; i < to; i++) {
        if (i > from) *(*w)++ = ':';
        *w += snprintf(*w, 5, "%x", (unsigned)g[i]);
    }
}

bool mesh_overlay_format_ipv6(const uint8_t ipv6[16], char *out, size_t cap)
{
    if (out && cap > 0u) out[0] = '\0';
    if (!ipv6 || !out || cap == 0u) return false;
    uint16_t g[8];
    for (size_t i = 0; i < 8u; i++)
        g[i] = (uint16_t)(((uint16_t)ipv6[2u * i] << 8) | ipv6[2u * i + 1u]);
    char buf[46];
    char *w = buf;
    size_t run_start = 0;
    size_t run_len = v6_zero_run(g, &run_start);
    v6_emit_range(&w, g, 0, run_len < 2u ? 8u : run_start);
    if (run_len >= 2u) {
        *w++ = ':';
        *w++ = ':';
        v6_emit_range(&w, g, run_start + run_len, 8u);
    }
    *w = '\0';
    size_t need = (size_t)(w - buf) + 1u;
    if (cap < need) return false;
    memcpy(out, buf, need);
    return true;
}

/* Returns bit 1 for [a-z0-9] (valid anywhere), bit 2 for '-' (interior only). */
static uint8_t overlay_alias_cls(unsigned char c)
{
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        return 3u;
    return c == '-' ? 1u : 0u;
}

bool mesh_overlay_alias_valid(const char *alias)
{
    size_t n = alias ? strlen(alias) : 0u;
    if (n == 0u || n >= MESH_OVERLAY_ALIAS_MAX)
        return false;
    if ((overlay_alias_cls((unsigned char)alias[0]) & 2u) == 0u ||
        (overlay_alias_cls((unsigned char)alias[n - 1u]) & 2u) == 0u)
        return false;
    for (size_t i = 1u; i + 1u < n; i++) {
        if (overlay_alias_cls((unsigned char)alias[i]) == 0u)
            return false;
    }
    return true;
}

/* One memcmp scan over the live entries; off is an offsetof into entry. */
static const struct mesh_overlay_entry *overlay_find_field(
    const struct mesh_overlay_table *t, const uint8_t *key, size_t off,
    size_t len)
{
    if (!t || !key)
        return NULL;
    for (size_t i = 0; i < t->count && i < MESH_OVERLAY_TABLE_MAX; i++)
        if (memcmp((const uint8_t *)&t->entries[i] + off, key, len) == 0)
            return &t->entries[i];
    return NULL;
}

static const struct mesh_overlay_entry *overlay_find_pairing(
    const struct mesh_overlay_table *t, const uint8_t pid[32])
{
    return overlay_find_field(t, pid, offsetof(struct mesh_overlay_entry, pairing_id), 32);
}

const struct mesh_overlay_entry *mesh_overlay_find_by_ipv4(
    const struct mesh_overlay_table *t, const uint8_t ipv4[4])
{
    return overlay_find_field(t, ipv4, offsetof(struct mesh_overlay_entry, ip.ipv4), 4);
}

const struct mesh_overlay_entry *mesh_overlay_find_by_ipv6(
    const struct mesh_overlay_table *t, const uint8_t ipv6[16])
{
    return overlay_find_field(t, ipv6, offsetof(struct mesh_overlay_entry, ip.ipv6), 16);
}

/* Aliases are stored NUL-terminated, so a len+1 memcmp matches the exact
 * string and never a longer or shorter one. */
static const struct mesh_overlay_entry *overlay_find_alias(
    const struct mesh_overlay_table *t, const char *alias)
{
    if (!t || !alias) return NULL;
    size_t len = strlen(alias) + 1u;
    return overlay_find_field(t, (const uint8_t *)alias,
                              offsetof(struct mesh_overlay_entry, alias), len);
}

void mesh_overlay_table_init(struct mesh_overlay_table *t)
{
    if (t) memset(t, 0, sizeof *t);
}

static bool overlay_add_args_ok(const struct mesh_overlay_table *t,
                                const uint8_t pid[32], const uint8_t pk[32])
{
    if (!t || !pid || !pk) return false;
    if (!zcl_bytes_any_set(pid, 32)) return false;
    return zcl_bytes_any_set(pk, 32);
}

/* Normalize, validate and install one alias on a committed slot. */
static struct zcl_result overlay_entry_set_alias(
    const struct mesh_overlay_table *t, struct mesh_overlay_entry *slot,
    const char *alias_opt)
{
    char norm[MESH_OVERLAY_ALIAS_MAX];
    if (!overlay_copy_lower(norm, sizeof norm, alias_opt)) OVR_REFUSE(ALIAS_INVALID);
    if (!mesh_overlay_alias_valid(norm)) OVR_REFUSE(ALIAS_INVALID);
    if (overlay_find_alias(t, norm)) OVR_REFUSE(ALIAS_TAKEN);
    memcpy(slot->alias, norm, strlen(norm) + 1u);
    return ZCL_OK;
}

struct zcl_result mesh_overlay_table_add(struct mesh_overlay_table *t,
                                         const uint8_t pairing_id[32],
                                         const uint8_t noise_pubkey[32],
                                         const char *alias_opt)
{
    bool args_ok = overlay_add_args_ok(t, pairing_id, noise_pubkey);
    if (!args_ok) OVR_REFUSE(BAD_ARGUMENT);
    if (t->count >= MESH_OVERLAY_TABLE_MAX) OVR_REFUSE(TABLE_FULL);
    if (overlay_find_pairing(t, pairing_id)) OVR_REFUSE(PAIRING_ID_TAKEN);
    size_t key_off = offsetof(struct mesh_overlay_entry, noise_pubkey);
    if (overlay_find_field(t, noise_pubkey, key_off, 32)) OVR_REFUSE(PUBKEY_TAKEN);
    struct mesh_overlay_ip ip;
    if (!mesh_overlay_derive_ip(noise_pubkey, &ip)) OVR_REFUSE(BAD_ARGUMENT);
    if (mesh_overlay_find_by_ipv4(t, ip.ipv4)) OVR_REFUSE(IPV4_COLLISION);
    if (mesh_overlay_find_by_ipv6(t, ip.ipv6)) OVR_REFUSE(IPV6_COLLISION);
    struct mesh_overlay_entry *slot = &t->entries[t->count];
    memcpy(slot->pairing_id, pairing_id, 32);
    memcpy(slot->noise_pubkey, noise_pubkey, 32);
    slot->ip = ip;
    slot->alias[0] = '\0';
    if (alias_opt && alias_opt[0] != '\0') {
        struct zcl_result r = overlay_entry_set_alias(t, slot, alias_opt);
        if (!r.ok) return r;
    }
    t->count++;
    return ZCL_OK;
}

/* Strip one ".mesh" / ".z23" suffix and copy the candidate alias. */
static bool overlay_query_alias(const char *norm, size_t len,
                                char alias[MESH_OVERLAY_ALIAS_MAX])
{
    size_t base_len = len;
    if (len > 5u && strcmp(norm + len - 5u, ".mesh") == 0) base_len = len - 5u;
    else if (len > 4u && strcmp(norm + len - 4u, ".z23") == 0) base_len = len - 4u;
    if (base_len == 0u || base_len >= MESH_OVERLAY_ALIAS_MAX) return false;
    memcpy(alias, norm, base_len);
    alias[base_len] = '\0';
    return mesh_overlay_alias_valid(alias);
}

static const struct mesh_overlay_entry *overlay_resolve_prefix(
    const struct mesh_overlay_table *t, const char *hex, size_t len,
    bool *ambiguous_out)
{
    const struct mesh_overlay_entry *hit = NULL;
    size_t matches = 0;
    for (size_t i = 0; i < t->count && i < MESH_OVERLAY_TABLE_MAX; i++) {
        char pid_hex[65];
        zcl_hex_encode(t->entries[i].pairing_id, 32, pid_hex);
        if (strncmp(pid_hex, hex, len) == 0) { hit = &t->entries[i]; matches++; }
    }
    if (matches > 1u) {
        if (ambiguous_out) *ambiguous_out = true;
        return NULL;
    }
    return hit;
}

static const struct mesh_overlay_entry *overlay_resolve_norm(
    const struct mesh_overlay_table *t, const char *norm, size_t len,
    bool *ambiguous_out)
{
    char alias[MESH_OVERLAY_ALIAS_MAX];
    if (overlay_query_alias(norm, len, alias)) {
        const struct mesh_overlay_entry *hit = overlay_find_alias(t, alias);
        if (hit) return hit;
    }
    uint8_t pid[32];
    if (len == 64u && zcl_hex_decode_lower(norm, pid, 32))
        return overlay_find_pairing(t, pid);
    if (len >= 8u && len < 64u && overlay_all_hex(norm, len))
        return overlay_resolve_prefix(t, norm, len, ambiguous_out);
    uint8_t addr[16];
    if (memchr(norm, ':', len) != NULL) {
        if (!mesh_overlay_parse_ipv6(norm, addr)) return NULL;
        return mesh_overlay_find_by_ipv6(t, addr);
    }
    if (!mesh_overlay_parse_ipv4(norm, addr)) return NULL;
    return mesh_overlay_find_by_ipv4(t, addr);
}

const struct mesh_overlay_entry *mesh_overlay_resolve(
    const struct mesh_overlay_table *t, const char *query, bool *ambiguous_out)
{
    if (ambiguous_out) *ambiguous_out = false;
    if (!t || !query) return NULL;
    char norm[MESH_OVERLAY_QUERY_MAX];
    if (!overlay_copy_lower(norm, sizeof norm, query)) return NULL;
    size_t len = strlen(norm);
    if (len == 0u) return NULL;
    return overlay_resolve_norm(t, norm, len, ambiguous_out);
}

/* Apply one non-blank, non-comment line. The whole line is validated
 * before the unknown-pairing-id skip, so a stale row can hide nothing. */
static struct zcl_result overlay_alias_line_apply(struct mesh_overlay_table *t,
                                                  const char *line)
{
    size_t len = strlen(line);
    if (len < 66u || len > MESH_OVERLAY_ALIAS_LINE_MAX) OVR_REFUSE(ALIAS_LINE_MALFORMED);
    char pid_hex[65];
    uint8_t pid[32];
    memcpy(pid_hex, line, 64);
    pid_hex[64] = '\0';
    if (!zcl_hex_decode_lower(pid_hex, pid, 32)) OVR_REFUSE(ALIAS_LINE_MALFORMED);
    if (line[64] != ' ') OVR_REFUSE(ALIAS_LINE_MALFORMED);
    char norm[MESH_OVERLAY_ALIAS_MAX];
    if (!overlay_copy_lower(norm, sizeof norm, line + 65)) OVR_REFUSE(ALIAS_INVALID);
    if (!mesh_overlay_alias_valid(norm)) OVR_REFUSE(ALIAS_INVALID);
    const struct mesh_overlay_entry *found = overlay_find_pairing(t, pid);
    if (!found) return ZCL_OK; /* stale row: pairing id no longer in the table */
    if (found->alias[0] != '\0') OVR_REFUSE(ALIAS_TAKEN);
    if (overlay_find_alias(t, norm)) OVR_REFUSE(ALIAS_TAKEN);
    memcpy(t->entries[(size_t)(found - t->entries)].alias, norm, strlen(norm) + 1u);
    return ZCL_OK;
}

struct zcl_result mesh_overlay_aliases_parse(const char *text, size_t len,
                                             struct mesh_overlay_table *t)
{
    if (!t) OVR_REFUSE(BAD_ARGUMENT);
    if (!text) {
        if (len != 0u) OVR_REFUSE(BAD_ARGUMENT);
        return ZCL_OK;
    }
    struct mesh_overlay_table staged = *t;
    size_t pos = 0;
    while (pos < len) {
        const char *line = text + pos;
        const void *nl = memchr(line, '\n', len - pos);
        size_t line_len = nl ? (size_t)((const char *)nl - line) : len - pos;
        pos += line_len + 1u;
        if (line_len > 0u && line[line_len - 1u] == '\r') line_len--;
        if (line_len > MESH_OVERLAY_ALIAS_LINE_MAX ||
            memchr(line, '\0', line_len)) OVR_REFUSE(ALIAS_LINE_MALFORMED);
        if (line_len == 0u || line[0] == '#') continue;
        char buf[MESH_OVERLAY_ALIAS_LINE_MAX + 1];
        memcpy(buf, line, line_len);
        buf[line_len] = '\0';
        struct zcl_result r = overlay_alias_line_apply(&staged, buf);
        if (!r.ok) return r;
    }
    *t = staged;
    return ZCL_OK;
}

struct zcl_result mesh_overlay_aliases_format(const struct mesh_overlay_table *t,
                                              char *out, size_t cap, size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (out && cap > 0u) out[0] = '\0';
    if (!t || !out || cap == 0u) OVR_REFUSE(BAD_ARGUMENT);
    size_t pos = 0;
    for (size_t i = 0; i < t->count && i < MESH_OVERLAY_TABLE_MAX; i++) {
        const char *alias = t->entries[i].alias;
        if (alias[0] == '\0') continue;
        size_t alen = strlen(alias);
        if (pos + alen + 67u > cap) {
            out[0] = '\0';
            OVR_REFUSE(BUFFER);
        }
        zcl_hex_encode(t->entries[i].pairing_id, 32, out + pos);
        out[pos + 64u] = ' ';
        memcpy(out + pos + 65u, alias, alen);
        out[pos + 65u + alen] = '\n';
        pos += 65u + alen + 1u;
    }
    out[pos] = '\0';
    if (out_len) *out_len = pos;
    return ZCL_OK;
}

#undef OVR_REFUSE
