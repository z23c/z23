/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: authenticate bounded canonical GUI manifest claims. */
#include "vcs/app_bundle_pq.h"
#include "vcs/package_manifest.h"
#include "base/cleanse.h"
#include "codec/cursor.h"
#include "sha3/sha3.h"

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

enum appb_status appb_authenticate_manifest(const uint8_t *wire, size_t n,
    const uint8_t *pin, size_t k, struct appb_manifest *out)
{
    if (!wire || !out || !pin || k != 32) return appb_argument;
    if (appb_overlap(pin, k, out, sizeof *out) ||
        appb_overlap(wire, n, out, sizeof *out)) return appb_alias;

    struct appb_manifest m;
    enum appb_status st = appb_decode(wire, n, &m);
    if (st != appb_ok) return st;

    uint8_t identity[sizeof appb_domain - 1 + appb_key_size], digest[32];
    memcpy(identity, appb_domain, sizeof appb_domain - 1);
    memcpy(identity + sizeof appb_domain - 1, m.publisher, sizeof m.publisher);
    zcl_sha3_256(identity, sizeof identity, digest);
    if (memcmp(pin, digest, sizeof digest)) return appb_pin;

    size_t prefix = n - appb_sig_size;
    if (zcl_slhdsa_verify(
            ZCL_SLHDSA_SHAKE_192S, m.publisher, sizeof m.publisher, wire, prefix,
            appb_ctx, sizeof appb_ctx - 1, wire + prefix, appb_sig_size)
        != ZCL_SLHDSA_OK) return appb_signature;
    *out = m;
    return appb_ok;
}
