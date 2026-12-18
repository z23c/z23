/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: bounded canonical package release claims using platform envelopes. */
#include "vcs/package_release_pq.h"
#include "slhdsa/slhdsa_envelope.h"
#include "codec/cursor.h"
#include "base/bytes.h"
#include <string.h>

static bool rpq_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (!an || !bn) return false;
    return x <= y ? y - x < an : x - y < bn;
}
static bool rpq_token(const char *s, size_t cap, const char *extra)
{
    static const char alphabet[] =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    if (!memchr(s, 0, cap) || !*s || !strchr(alphabet, *s)) return false;
    for (++s; *s; ++s)
        if (!strchr(alphabet, *s) && !strchr(extra, *s)) return false;
    return true;
}
static bool rpq_valid(const struct vcs_package_release_pq *m)
{
    return rpq_token(m->package_name, sizeof m->package_name, "._+-/") &&
           rpq_token(m->version, sizeof m->version, "._+-") &&
           zcl_bytes_any_set(m->source_manifest_root, 32) &&
           zcl_bytes_any_set(m->dependency_lock_root, 32) && m->released_at &&
           zcl_bytes_any_set(m->publisher_pk, sizeof m->publisher_pk);
}
bool vcs_package_release_pq_encode(const struct vcs_package_release_pq *m,
    uint8_t *out, size_t cap, size_t *length)
{
    if (!length) return false;
    *length = 0;
    if (!m || !out || rpq_overlap(m, sizeof *m, out, cap)) return false;
    if (!rpq_valid(m)) return false;
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, cap);
    zcl_codec_write_bytes(&w, "Z23RPQ\1\1", 8);
    zcl_codec_write_u16_string(&w, m->package_name, strlen(m->package_name));
    zcl_codec_write_u16_string(&w, m->version, strlen(m->version));
    zcl_codec_write_bytes(&w, m->source_manifest_root, 32);
    zcl_codec_write_bytes(&w, m->dependency_lock_root, 32);
    zcl_codec_write_u64le(&w, m->released_at);
    zcl_codec_write_bytes(&w, m->publisher_pk, sizeof m->publisher_pk);
    return zcl_codec_writer_finish(&w, length);
}
bool vcs_package_release_pq_sign(const struct vcs_package_release_pq *m,
    const uint8_t *sk, size_t sk_len, uint8_t *out, size_t cap, size_t *length)
{
    if (!length) return false;
    *length = 0;
    if (!m || !sk || !out || sk_len != VCS_RELEASE_PQ_SK_BYTES) return false;
    if (rpq_overlap(sk, sk_len, out, cap)) return false;
    if (cap < VCS_RELEASE_PQ_SIG_BYTES) return false;
    if (memcmp(sk + sk_len - VCS_RELEASE_PQ_PK_BYTES, m->publisher_pk,
               VCS_RELEASE_PQ_PK_BYTES)) return false;
    size_t n, sig_len;
    if (!vcs_package_release_pq_encode(m, out, cap - VCS_RELEASE_PQ_SIG_BYTES,
                                       &n)) return false;
    if (!zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_RELEASE_PQ_DOMAIN, out, n, sk, sk_len, out + n,
        VCS_RELEASE_PQ_SIG_BYTES, &sig_len)) return false;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_RELEASE_PQ_DOMAIN, out, n, m->publisher_pk,
        sizeof m->publisher_pk, out + n, sig_len)) return false;
    *length = n + sig_len;
    return true;
}
bool vcs_package_release_pq_decode(const uint8_t *wire, size_t n,
    struct vcs_package_release_pq *out)
{
    if (!wire || !out || rpq_overlap(wire, n, out, sizeof *out)) return false;
    if (n < VCS_RELEASE_PQ_SIG_BYTES || n > VCS_RELEASE_PQ_WIRE_MAX) return false;
    struct zcl_codec_reader r;
    struct vcs_package_release_pq m = {0};
    uint16_t length;
    zcl_codec_reader_init(&r, wire, n - VCS_RELEASE_PQ_SIG_BYTES);
    const uint8_t *magic = zcl_codec_take(&r, 8);
    if (!magic || memcmp(magic, "Z23RPQ\1\1", 8)) return false;
    zcl_codec_read_u16_string(&r, m.package_name, sizeof m.package_name, &length);
    zcl_codec_read_u16_string(&r, m.version, sizeof m.version, &length);
    zcl_codec_read_bytes(&r, m.source_manifest_root, 32);
    zcl_codec_read_bytes(&r, m.dependency_lock_root, 32);
    zcl_codec_read_u64le(&r, &m.released_at);
    zcl_codec_read_bytes(&r, m.publisher_pk, sizeof m.publisher_pk);
    if (!zcl_codec_reader_finish(&r) || !rpq_valid(&m)) return false;
    *out = m;
    return true;
}
static bool rpq_allowed(const struct vcs_release_pq_policy *p,
    const uint8_t *key)
{
    bool found = false;
    for (size_t i = 0; i < p->pin_count; ++i) {
        if (memcmp(p->pins[i].publisher_pk, key, VCS_RELEASE_PQ_PK_BYTES)) continue;
        if (p->pins[i].revoked) return false;
        found = true;
    }
    return found;
}
static bool rpq_policy_valid(const struct vcs_release_pq_policy *p)
{
    return p && p->pins && p->pin_count && p->source_manifest_root &&
           p->dependency_lock_root;
}
bool vcs_package_release_pq_verify(const uint8_t *wire, size_t n,
    const struct vcs_release_pq_policy *p, struct vcs_package_release_pq *out)
{
    if (wire && out && rpq_overlap(wire, n, out, sizeof *out)) return false;
    if (!out || !rpq_policy_valid(p)) return false;
    struct vcs_package_release_pq m;
    if (!vcs_package_release_pq_decode(wire, n, &m)) return false;
    if (!rpq_allowed(p, m.publisher_pk)) return false;
    if (memcmp(p->source_manifest_root, m.source_manifest_root, 32) ||
        memcmp(p->dependency_lock_root, m.dependency_lock_root, 32)) return false;
    size_t payload = n - VCS_RELEASE_PQ_SIG_BYTES;
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_PACKAGE_RELEASE_PQ_DOMAIN, wire, payload, m.publisher_pk,
        sizeof m.publisher_pk, wire + payload, VCS_RELEASE_PQ_SIG_BYTES)) return false;
    *out = m;
    return true;
}
