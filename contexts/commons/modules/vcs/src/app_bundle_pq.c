/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: authenticate bounded canonical GUI manifest claims. */
#include "vcs/app_bundle_pq.h"
#include "vcs/package_manifest.h"
#include "base/cleanse.h"
#include "codec/cursor.h"
#include "sha3/sha3.h"
#include "slhdsa/slhdsa_envelope.h"
#include "base/hex.h"

#include <string.h>

static const uint8_t appb_ctx[] = "Z23AB.v1";
static const uint8_t appb_alg[] = "SLH-DSA-SHAKE-192s";
static const uint8_t appb_domain[] = "Z23AB.v1/publisher";

static bool appb_overlap(const void *a, size_t na, const void *b, size_t nb)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!na || !nb) return false;
    return x <= y ? y - x < na : x - y < nb;
}

static bool appb_identifier(const char *s, size_t capacity)
{
    static const char first[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (!memchr(s, 0, capacity) || !*s || !strchr(first, *s)) return false;
    for (++s; *s; ++s)
        if (!strchr(first, *s) && !strchr("._+-", *s)) return false;
    return true;
}

static bool appb_reserved(const char *p, size_t n)
{
    const char *dot = memchr(p, '.', n);
    size_t stem = dot ? (size_t)(dot - p) : n;
    static const char devices[][4] = {"aux", "con", "nul", "prn"};
    if (stem == 3)
        for (size_t i = 0; i < sizeof devices / sizeof devices[0]; ++i)
            if (!memcmp(p, devices[i], 3)) return true;
    return stem == 4 && p[3] >= '0' && p[3] <= '9' &&
           (!memcmp(p, "com", 3) || !memcmp(p, "lpt", 3));
}

static bool appb_portable(const char *s, const char *suffix)
{
    if (!memchr(s, 0, appb_path_capacity) || !vcs_package_path_valid(s))
        return false;
    if (strpbrk(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")) return false;
    for (;;) {
        size_t n = strcspn(s, "/");
        if (!n || s[n - 1] == '.' || appb_reserved(s, n)) return false;
        if (!s[n]) {
            size_t k = strlen(suffix);
            return n > k && !memcmp(s + n - k, suffix, k);
        }
        s += n + 1;
    }
}

static unsigned appb_os(const char *s)
{
    static const struct { const char *name; unsigned bit; } table[] = {
        {"aarch64-apple-darwin", 1},       {"x86_64-apple-darwin", 1},
        {"aarch64-unknown-linux-gnu", 2},  {"x86_64-unknown-linux-gnu", 2},
        {"aarch64-unknown-linux-musl", 2}, {"x86_64-unknown-linux-musl", 2},
        {"aarch64-pc-windows-msvc", 4},    {"x86_64-pc-windows-msvc", 4},
        {"x86_64-w64-mingw32", 4},         {"x86_64-pc-windows-gnu", 4}
    };
    for (size_t i = 0; i < sizeof table / sizeof table[0]; ++i)
        if (!strcmp(s, table[i].name)) return table[i].bit;
    return 0;
}

static enum appb_status appb_check_targets(const struct appb_manifest *m)
{
    if (m->target_count > appb_target_max) return appb_targets;
    unsigned families = 0;
    const char *previous = "";
    for (size_t i = 0; i < m->target_count; ++i) {
        const struct appb_target *t = &m->targets[i];
        if (!memchr(t->triple, 0, sizeof t->triple)) return appb_targets;
        unsigned bit = appb_os(t->triple);
        if (!bit || strcmp(previous, t->triple) >= 0) return appb_targets;
        families |= bit;
        previous = t->triple;
    }
    return families == 7 ? appb_ok : appb_targets;
}

static enum appb_status appb_check_profile(const struct appb_profile *p)
{
    if (!p->width || !p->height || !p->scale_milli || p->scale_milli > 4000)
        return appb_profile;
    uint64_t w = ((uint64_t)p->width * p->scale_milli + 999) / 1000;
    uint64_t h = ((uint64_t)p->height * p->scale_milli + 999) / 1000;
    if (w > appb_axis_max || h > appb_axis_max || w*h > appb_pixel_max ||
        4*w*h > appb_rgba_max) return appb_profile;
    if (!appb_identifier(p->locale, sizeof p->locale) ||
        !appb_identifier(p->theme, sizeof p->theme)) return appb_text;
    return appb_ok;
}

static bool appb_path_conflict(const char *a, const char *b)
{
    while (*a && *a == *b) {
        ++a;
        ++b;
    }
    return (!*a && *b == '/') || (!*b && *a == '/');
}

static enum appb_status appb_validate(const struct appb_manifest *m)
{
    if (!appb_identifier(m->name, sizeof m->name) ||
        !appb_identifier(m->version, sizeof m->version)) return appb_text;
    if (m->blobmerkle_version != 1 || m->recipelock_version != 1)
        return appb_version;

    const char *a = m->entry_path, *b = m->preview_path;
    if (!appb_portable(a, ".zui") || !appb_portable(b, ".png")) return appb_path;
    if (appb_path_conflict(a, b)) return appb_path;

    enum appb_status st = appb_check_targets(m);
    return st == appb_ok ? appb_check_profile(&m->profile) : st;
}

/* The cursor records the first failure. All writer strings have already
 * passed bounded termination checks. Fixed arrays retain their extent. */
static void appb_write_body(struct zcl_codec_writer *w,
                            const struct appb_manifest *m)
{
#define APPB_WSTR(f) zcl_codec_write_u16_string(w, (f), strlen(f))
#define APPB_WBYTES(f) zcl_codec_write_bytes(w, (f), sizeof(f))
    APPB_WSTR(m->name);
    APPB_WSTR(m->version);
    zcl_codec_write_u16le(w, m->target_count);
    for (size_t i = 0; i < m->target_count; ++i) {
        APPB_WSTR(m->targets[i].triple);
        APPB_WBYTES(m->targets[i].artifact);
    }
    APPB_WSTR(m->entry_path);
    APPB_WBYTES(m->entry);
    APPB_WBYTES(m->package_root);
    zcl_codec_write_u16le(w, m->blobmerkle_version);
    APPB_WBYTES(m->blobmerkle_root);
    zcl_codec_write_u16le(w, m->recipelock_version);
    APPB_WBYTES(m->recipelock);
    APPB_WSTR(m->preview_path);
    APPB_WBYTES(m->preview);

    const struct appb_profile *p = &m->profile;
    APPB_WBYTES(p->renderer);
    APPB_WBYTES(p->font);
    zcl_codec_write_u16le(w, p->width);
    zcl_codec_write_u16le(w, p->height);
    zcl_codec_write_u16le(w, p->scale_milli);
    APPB_WSTR(p->locale);
    APPB_WSTR(p->theme);
    zcl_codec_write_u64le(w, p->unix_seconds);
    APPB_WBYTES(m->publisher);
    zcl_codec_write_bytes(w, appb_alg, sizeof appb_alg - 1);
#undef APPB_WSTR
#undef APPB_WBYTES
}

static enum appb_status appb_read_body(struct zcl_codec_reader *r,
                                       struct appb_manifest *m)
{
    uint16_t length;
#define APPB_RSTR(f) zcl_codec_read_u16_string(r, (f), sizeof(f), &length)
#define APPB_RBYTES(f) zcl_codec_read_bytes(r, (f), sizeof(f))
    APPB_RSTR(m->name);
    APPB_RSTR(m->version);
    if (!zcl_codec_read_u16le(r, &m->target_count)) return appb_frame;
    if (m->target_count > appb_target_max) return appb_targets;
    for (size_t i = 0; i < m->target_count; ++i) {
        APPB_RSTR(m->targets[i].triple);
        APPB_RBYTES(m->targets[i].artifact);
    }
    APPB_RSTR(m->entry_path);
    APPB_RBYTES(m->entry);
    APPB_RBYTES(m->package_root);
    zcl_codec_read_u16le(r, &m->blobmerkle_version);
    APPB_RBYTES(m->blobmerkle_root);
    zcl_codec_read_u16le(r, &m->recipelock_version);
    APPB_RBYTES(m->recipelock);
    APPB_RSTR(m->preview_path);
    APPB_RBYTES(m->preview);

    struct appb_profile *p = &m->profile;
    APPB_RBYTES(p->renderer);
    APPB_RBYTES(p->font);
    zcl_codec_read_u16le(r, &p->width);
    zcl_codec_read_u16le(r, &p->height);
    zcl_codec_read_u16le(r, &p->scale_milli);
    APPB_RSTR(p->locale);
    APPB_RSTR(p->theme);
    zcl_codec_read_u64le(r, &p->unix_seconds);
    APPB_RBYTES(m->publisher);
#undef APPB_RSTR
#undef APPB_RBYTES

    const uint8_t *alg = zcl_codec_take(r, sizeof appb_alg - 1);
    if (!alg || !zcl_codec_reader_finish(r)) return appb_frame;
    if (memcmp(alg, appb_alg, sizeof appb_alg - 1)) return appb_algorithm;
    return appb_validate(m);
}

struct appb_result appb_encode(const struct appb_manifest *m, uint8_t *out,
                               size_t cap)
{
    if (!m || !out) return (struct appb_result){appb_argument, 0};
    if (appb_overlap(m, sizeof *m, out, cap))
        return (struct appb_result){appb_alias, 0};
    if (cap < appb_header_size) return (struct appb_result){appb_capacity, 0};
    enum appb_status st = appb_validate(m);
    if (st != appb_ok) return (struct appb_result){st, 0};

    size_t room = cap - appb_header_size, n;
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out + appb_header_size,
                          room < appb_body_max ? room : appb_body_max);
    appb_write_body(&w, m);
    if (!zcl_codec_writer_finish(&w, &n))
        return (struct appb_result){appb_capacity, 0};

    zcl_codec_writer_init(&w, out, appb_header_size);
    zcl_codec_write_bytes(&w, "Z23AB", 5);
    zcl_codec_write_u16le(&w, 1);
    zcl_codec_write_u32le(&w, (uint32_t)n);
    return (struct appb_result){appb_ok, appb_header_size + n};
}

struct appb_result appb_sign(const struct appb_manifest *m, const uint8_t *sk,
                             size_t k, uint8_t *out, size_t cap)
{
    if (!m || !sk || !out || k != appb_secret_size)
        return (struct appb_result){appb_argument, 0};
    if (appb_overlap(sk, k, out, cap) || appb_overlap(m, sizeof *m, out, cap))
        return (struct appb_result){appb_alias, 0};
    if (cap < appb_sig_size) return (struct appb_result){appb_capacity, 0};
    if (memcmp(sk + k - appb_key_size, m->publisher, appb_key_size))
        return (struct appb_result){appb_key, 0};

    struct appb_result r = appb_encode(m, out, cap - appb_sig_size);
    if (r.status != appb_ok) return r;
    uint8_t *sig = out + r.bytes;
    if (zcl_slhdsa_sign_deterministic(
            ZCL_SLHDSA_SHAKE_192S, sk, k, out, r.bytes, appb_ctx,
            sizeof appb_ctx - 1, sig, appb_sig_size) != ZCL_SLHDSA_OK ||
        zcl_slhdsa_verify(
            ZCL_SLHDSA_SHAKE_192S, m->publisher, appb_key_size, out, r.bytes,
            appb_ctx, sizeof appb_ctx - 1, sig, appb_sig_size) != ZCL_SLHDSA_OK) {
        memory_cleanse(sig, appb_sig_size);
        return (struct appb_result){appb_signature, 0};
    }
    r.bytes += appb_sig_size;
    return r;
}

static enum appb_status appb_read_header(struct zcl_codec_reader *r)
{
    const uint8_t *magic = zcl_codec_take(r, 5);
    uint16_t version;
    uint32_t body;
    if (!magic || memcmp(magic, "Z23AB", 5)) return appb_frame;
    if (!zcl_codec_read_u16le(r, &version) || version != 1) return appb_version;
    if (!zcl_codec_read_u32le(r, &body) || body != zcl_codec_reader_remaining(r))
        return appb_frame;
    return appb_ok;
}

enum appb_status appb_decode(const uint8_t *wire, size_t n,
                             struct appb_manifest *out)
{
    if (!out || !wire) return appb_argument;
    if (appb_overlap(out, sizeof *out, wire, n)) return appb_alias;
    if (n < appb_header_size + appb_sig_size || n > appb_wire_max)
        return appb_frame;

    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, wire, n - appb_sig_size);
    enum appb_status st = appb_read_header(&r);
    if (st != appb_ok) return st;

    struct appb_manifest m = {0};
    st = appb_read_body(&r, &m);
    if (st == appb_ok) *out = m;
    return st;
}

void appb_publisher_fingerprint(const uint8_t key[appb_key_size],
                                uint8_t fingerprint[32])
{
    uint8_t identity[sizeof appb_domain - 1 + appb_key_size];
    memcpy(identity, appb_domain, sizeof appb_domain - 1);
    memcpy(identity + sizeof appb_domain - 1, key, appb_key_size);
    zcl_sha3_256(identity, sizeof identity, fingerprint);
}

enum appb_status appb_authenticate_manifest(const uint8_t *wire, size_t n,
    const uint8_t *pin, size_t k, struct appb_manifest *out)
{
    if (!wire || !out || !pin || k != 32) return appb_argument;
    if (appb_overlap(pin, k, out, sizeof *out) ||
        appb_overlap(wire, n, out, sizeof *out)) return appb_alias;

    struct appb_manifest m;
    enum appb_status st = appb_decode(wire, n, &m);
    if (st != appb_ok) return st;

    uint8_t digest[32];
    appb_publisher_fingerprint(m.publisher, digest);
    if (memcmp(pin, digest, sizeof digest)) return appb_pin;

    size_t prefix = n - appb_sig_size;
    if (zcl_slhdsa_verify(
            ZCL_SLHDSA_SHAKE_192S, m.publisher, sizeof m.publisher, wire, prefix,
            appb_ctx, sizeof appb_ctx - 1, wire + prefix, appb_sig_size)
        != ZCL_SLHDSA_OK) return appb_signature;
    *out = m;
    return appb_ok;
}

static const char appb_share_domain[] = "z23.app-bundle-share.v2";

bool appb_share_verify(const uint8_t *wire, size_t len, uint8_t fingerprint[32])
{
    if (!wire || !fingerprint || len <= appb_share_seal_size ||
        appb_overlap(wire, len, fingerprint, 32))
        return false;
    size_t prefix = len - appb_share_seal_size;
    const uint8_t *key = wire + prefix;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            appb_share_domain, wire, prefix, key, appb_key_size,
            key + appb_key_size, appb_sig_size))
        return false;
    appb_publisher_fingerprint(key, fingerprint);
    return true;
}

bool appb_share_seal(uint8_t *wire, size_t len,
                    const uint8_t secret[appb_secret_size])
{
    if (!wire || !secret || len <= appb_share_seal_size ||
        appb_overlap(wire, len, secret, appb_secret_size))
        return false;
    size_t prefix = len - appb_share_seal_size, sig_len = 0;
    uint8_t *key = wire + prefix;
    uint8_t fingerprint[32];
    memcpy(key, secret + appb_secret_size - appb_key_size, appb_key_size);
    return zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
               appb_share_domain, wire, prefix, secret, appb_secret_size,
               key + appb_key_size, appb_sig_size, &sig_len) &&
           sig_len == appb_sig_size && appb_share_verify(wire, len, fingerprint);
}

/* S344: bounded reproduction assertions, separate from manifest signatures. */

static const char *const repro_targets[] = {
    "linux-x86_64", "darwin-arm64", "windows-x86_64"
};
static const char repro_domain[] = "z23.app-repro.v1";
static const char repro_json[] = "{\"schema\":\"zcl.app_repro.v1\",\"wire\":\"";

static unsigned repro_target(const char target[16])
{
    if (!memchr(target, 0, 16)) return 0;
    for (unsigned i = 0; i < 3; ++i)
        if (!strcmp(target, repro_targets[i])) return i + 1;
    return 0;
}

static bool repro_tuple_equal(const struct app_repro_tuple *a,
                               const struct app_repro_tuple *b)
{
    return !memcmp(a->source_root, b->source_root, 32) &&
        !memcmp(a->build_recipe_hash, b->build_recipe_hash, 32) &&
        !memcmp(a->artifact_sha3, b->artifact_sha3, 32) &&
        repro_target(a->target) == repro_target(b->target);
}

struct appb_result app_repro_encode(const struct app_repro_attestation *a,
                                    uint8_t *out, size_t cap)
{
    if (!a || !out) return (struct appb_result){appb_argument, 0};
    if (appb_overlap(a, sizeof *a, out, cap))
        return (struct appb_result){appb_alias, 0};
    unsigned target = repro_target(a->tuple.target);
    if (!target || a->issued > a->expires)
        return (struct appb_result){appb_frame, 0};
    if (cap < app_repro_body_size)
        return (struct appb_result){appb_capacity, 0};
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, app_repro_body_size);
    zcl_codec_write_bytes(&w, "Z23RA\1", 6);
    zcl_codec_write_bytes(&w, a->tuple.source_root, 32);
    zcl_codec_write_bytes(&w, a->tuple.build_recipe_hash, 32);
    zcl_codec_write_bytes(&w, a->tuple.artifact_sha3, 32);
    zcl_codec_write_u8(&w, (uint8_t)target);
    zcl_codec_write_bytes(&w, a->signer, appb_key_size);
    zcl_codec_write_u64le(&w, a->issued);
    zcl_codec_write_u64le(&w, a->expires);
    return (struct appb_result){appb_ok, app_repro_body_size};
}

struct appb_result app_repro_sign(const struct app_repro_attestation *a,
    const uint8_t *sk, size_t k, uint8_t *out, size_t cap)
{
    if (!a || !sk || !out || k != appb_secret_size)
        return (struct appb_result){appb_argument, 0};
    if (appb_overlap(sk, k, out, cap) || appb_overlap(a, sizeof *a, out, cap))
        return (struct appb_result){appb_alias, 0};
    if (cap < app_repro_wire_size) return (struct appb_result){appb_capacity, 0};
    if (memcmp(sk + k - appb_key_size, a->signer, appb_key_size))
        return (struct appb_result){appb_key, 0};
    struct appb_result r = app_repro_encode(a, out, cap);
    if (r.status != appb_ok) return r;
    size_t n = 0;
    uint8_t *sig = out + app_repro_body_size;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        repro_domain, out, r.bytes, sk, k, sig, appb_sig_size, &n);
    if (!ok || !zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            repro_domain, out, r.bytes, a->signer, appb_key_size, sig, n)) {
        memory_cleanse(out, app_repro_wire_size);
        return (struct appb_result){appb_signature, 0};
    }
    return (struct appb_result){appb_ok, app_repro_wire_size};
}

enum appb_status app_repro_decode(const uint8_t *wire, size_t n,
                                  struct app_repro_attestation *out)
{
    if (!wire || !out) return appb_argument;
    if (appb_overlap(wire, n, out, sizeof *out)) return appb_alias;
    if (n != app_repro_wire_size || memcmp(wire, "Z23RA\1", 6)) return appb_frame;
    struct app_repro_attestation a = {0};
    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, wire + 6, app_repro_body_size - 6);
    zcl_codec_read_bytes(&r, a.tuple.source_root, 32);
    zcl_codec_read_bytes(&r, a.tuple.build_recipe_hash, 32);
    zcl_codec_read_bytes(&r, a.tuple.artifact_sha3, 32);
    uint8_t target = 0;
    zcl_codec_read_u8(&r, &target);
    if (target < 1 || target > 3) return appb_targets;
    memcpy(a.tuple.target, repro_targets[target - 1],
           strlen(repro_targets[target - 1]) + 1);
    zcl_codec_read_bytes(&r, a.signer, appb_key_size);
    zcl_codec_read_u64le(&r, &a.issued);
    zcl_codec_read_u64le(&r, &a.expires);
    if (!zcl_codec_reader_finish(&r) || a.issued > a.expires) return appb_frame;
    *out = a;
    return appb_ok;
}

enum appb_status app_repro_verify(const uint8_t *wire, size_t n,
    uint64_t now, struct app_repro_attestation *out)
{
    if (!out) return appb_argument;
    if (appb_overlap(wire, n, out, sizeof *out)) return appb_alias;
    struct app_repro_attestation a;
    enum appb_status st = app_repro_decode(wire, n, &a);
    if (st != appb_ok) return st;
    if (now < a.issued || now > a.expires) return appb_repro_time;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S, repro_domain,
            wire, app_repro_body_size, a.signer, appb_key_size,
            wire + app_repro_body_size, appb_sig_size)) return appb_signature;
    *out = a;
    return appb_ok;
}

static bool repro_allowed(const struct app_repro_policy *p, const uint8_t *key)
{
    if (!p->allowlist_count) return true;
    for (size_t i = 0; i < p->allowlist_count; ++i)
        if (!memcmp(key, p->allowlist[i], appb_key_size)) return true;
    return false;
}

static bool repro_policy_valid(const struct app_repro_policy *p, size_t count)
{
    if (!p || !count || count > app_repro_max_items) return false;
    if (!p->minimum || p->minimum > count || !repro_target(p->expected.target))
        return false;
    return p->allowlist_count <= app_repro_max_items &&
        (!p->allowlist_count || p->allowlist);
}

enum appb_status app_repro_quorum(const struct app_repro_policy *p,
    const struct app_repro_wire *items, size_t count, uint64_t now)
{
    if (!items || !repro_policy_valid(p, count)) return appb_argument;
    uint8_t seen[app_repro_max_items][appb_key_size];
    for (size_t i = 0; i < count; ++i) {
        struct app_repro_attestation a;
        enum appb_status st = app_repro_verify(items[i].data, items[i].size, now, &a);
        if (st != appb_ok) return st;
        if (memcmp(a.tuple.artifact_sha3, p->expected.artifact_sha3, 32))
            return appb_repro_divergence;
        if (!repro_tuple_equal(&a.tuple, &p->expected)) return appb_repro_binding;
        if (!repro_allowed(p, a.signer)) return appb_pin;
        for (size_t j = 0; j < i; ++j)
            if (!memcmp(seen[j], a.signer, appb_key_size)) return appb_repro_duplicate;
        memcpy(seen[i], a.signer, appb_key_size);
    }
    return appb_ok;
}

enum appb_status appb_repro_tuple(const struct appb_manifest *m,
    const char *target, struct app_repro_tuple *out)
{
    static const char *const triples[] = {"x86_64-unknown-linux-gnu",
        "aarch64-apple-darwin", "x86_64-pc-windows-msvc"};
    if (!m || !target || !out) return appb_argument;
    if (appb_overlap(m, sizeof *m, out, sizeof *out) ||
        appb_overlap(target, strlen(target) + 1, out, sizeof *out)) return appb_alias;
    unsigned id = 0;
    for (unsigned i = 0; i < 3; ++i)
        if (!strcmp(target, repro_targets[i])) id = i + 1;
    if (!id) return appb_targets;
    enum appb_status st = appb_validate(m);
    if (st != appb_ok) return st;
    for (size_t i = 0; i < m->target_count; ++i) {
        if (strcmp(m->targets[i].triple, triples[id - 1])) continue;
        struct app_repro_tuple t = {0};
        memcpy(t.source_root, m->package_root, 32);
        memcpy(t.build_recipe_hash, m->recipelock, 32);
        memcpy(t.artifact_sha3, m->targets[i].artifact, 32);
        memcpy(t.target, repro_targets[id - 1], strlen(repro_targets[id - 1]) + 1);
        *out = t;
        return appb_ok;
    }
    return appb_targets;
}

struct appb_result app_repro_json_format(const uint8_t *wire, size_t n,
    char *out, size_t cap)
{
    if (!wire || !out) return (struct appb_result){appb_argument, 0};
    if (appb_overlap(wire, n, out, cap)) return (struct appb_result){appb_alias, 0};
    size_t size = sizeof repro_json - 1 + 2 * app_repro_wire_size + 2;
    if (cap <= size) return (struct appb_result){appb_capacity, 0};
    struct app_repro_attestation a;
    enum appb_status st = app_repro_decode(wire, n, &a);
    if (st != appb_ok) return (struct appb_result){st, 0};
    memcpy(out, repro_json, sizeof repro_json - 1);
    zcl_hex_encode(wire, n, out + sizeof repro_json - 1);
    memcpy(out + size - 2, "\"}", 3);
    return (struct appb_result){appb_ok, size};
}

struct appb_result app_repro_json_parse(const char *json, size_t n,
    uint8_t *out, size_t cap)
{
    if (!json || !out) return (struct appb_result){appb_argument, 0};
    if (appb_overlap(json, n, out, cap)) return (struct appb_result){appb_alias, 0};
    if (cap < app_repro_wire_size) return (struct appb_result){appb_capacity, 0};
    size_t prefix = sizeof repro_json - 1;
    if (n != prefix + 2 * app_repro_wire_size + 2 ||
        memcmp(json, repro_json, prefix) || memcmp(json + n - 2, "\"}", 2))
        return (struct appb_result){appb_frame, 0};
    char hex[2 * app_repro_wire_size + 1];
    memcpy(hex, json + prefix, sizeof hex - 1);
    hex[sizeof hex - 1] = 0;
    uint8_t wire[app_repro_wire_size];
    if (!zcl_hex_decode_lower(hex, wire, sizeof wire))
        return (struct appb_result){appb_frame, 0};
    struct app_repro_attestation a;
    enum appb_status st = app_repro_decode(wire, sizeof wire, &a);
    if (st != appb_ok) return (struct appb_result){st, 0};
    memcpy(out, wire, sizeof wire);
    return (struct appb_result){appb_ok, sizeof wire};
}
