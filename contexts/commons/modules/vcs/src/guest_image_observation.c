/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * guest_image_observation — bounded unsigned copied-byte codec and load budget. */
#include "vcs/guest_image_observation.h"
#include "vcs_priv.h"
#include "base/log_macros.h"
#include <string.h>

static const uint8_t gio_header[16] = {'Z','2','3','G','I','O','0','1',1,1,1,0,0,0,0,0};
static bool gio_nonzero(const uint8_t p[32])
{
    uint8_t bits = 0;
    for (size_t i = 0; i < 32; ++i) bits |= p[i];
    return bits != 0;
}
static bool gio_shape(const struct vcs_guest_image_observation *o)
{
    if (!o || !gio_nonzero(o->image.root) || !gio_nonzero(o->image_sha256) ||
        !o->image.bytes || o->image.bytes > VCS_GUEST_IMAGE_MAX_BYTES)
        LOG_FAIL("guest-image", "invalid copied image identity/size");
    for (size_t i = 0; i < VCS_GUEST_IMAGE_EVIDENCE_COUNT; ++i) {
        if (!gio_nonzero(o->evidence[i].root) || !o->evidence[i].bytes ||
            o->evidence[i].bytes > VCS_GUEST_EVIDENCE_MAX_BYTES)
            LOG_FAIL("guest-image", "invalid opaque evidence identity/size index=%zu", i);
    }
    return true;
}
static void gio_write_blob(uint8_t *p, const struct vcs_guest_image_blob *b)
{
    memcpy(p, b->root, 32);
    vcs_wr_u64le(p + 32, b->bytes);
}
static void gio_read_blob(const uint8_t *p, struct vcs_guest_image_blob *b)
{
    memcpy(b->root, p, 32);
    b->bytes = vcs_rd_u64le(p + 32);
}
bool vcs_guest_image_observation_encode(const struct vcs_guest_image_observation *o,
                                       uint8_t out[VCS_GUEST_IMAGE_WIRE_BYTES])
{
    if (!out || !gio_shape(o))
        LOG_FAIL("guest-image", "Cannot encode the copied image record. Check the image and evidence hashes, sizes and output buffer.");
    memcpy(out, gio_header, sizeof(gio_header));
    memcpy(out + 16, o->image.root, 32);
    memcpy(out + 48, o->image_sha256, 32);
    vcs_wr_u64le(out + 80, o->image.bytes);
    for (size_t i = 0; i < VCS_GUEST_IMAGE_EVIDENCE_COUNT; ++i)
        gio_write_blob(out + 88 + 40 * i, &o->evidence[i]);
    return true;
}
bool vcs_guest_image_observation_decode(const uint8_t *wire, size_t bytes,
                                       struct vcs_guest_image_observation *out)
{
    if (out) memset(out, 0, sizeof(*out));
    if (!wire || !out || bytes != VCS_GUEST_IMAGE_WIRE_BYTES ||
        memcmp(wire, gio_header, sizeof(gio_header)) != 0)
        LOG_FAIL("guest-image", "Cannot read the copied image record. Supply a complete record in the supported format and an output buffer.");
    struct vcs_guest_image_observation parsed = {0};
    memcpy(parsed.image.root, wire + 16, 32);
    memcpy(parsed.image_sha256, wire + 48, 32);
    parsed.image.bytes = vcs_rd_u64le(wire + 80);
    for (size_t i = 0; i < VCS_GUEST_IMAGE_EVIDENCE_COUNT; ++i)
        gio_read_blob(wire + 88 + 40 * i, &parsed.evidence[i]);
    if (!gio_shape(&parsed))
        LOG_FAIL("guest-image", "The copied image record has invalid image or evidence details. Check the hashes and sizes before retrying.");
    *out = parsed;
    return true;
}
bool vcs_guest_image_observation_budget(const struct vcs_guest_image_observation *o,
                                       uint64_t max_image, uint64_t max_total)
{
    if (!gio_shape(o) || o->image.bytes > max_image)
        LOG_FAIL("guest-image", "Cannot load this image record. Check its image and evidence details and the configured image size limit.");
    uint64_t sum = VCS_GUEST_IMAGE_WIRE_BYTES;
    if (o->image.bytes > UINT64_MAX - sum)
        LOG_FAIL("guest-image", "The image size is too large to total safely. Use a smaller image.");
    sum += o->image.bytes;
    for (size_t i = 0; i < VCS_GUEST_IMAGE_EVIDENCE_COUNT; ++i) {
        if (o->evidence[i].bytes > UINT64_MAX - sum)
            LOG_FAIL("guest-image", "The evidence sizes are too large to total safely. Use smaller evidence files.");
        sum += o->evidence[i].bytes;
    }
    if (sum > max_total)
        LOG_FAIL("guest-image", "The record, image and evidence exceed the total load limit. Use smaller files or review the configured limit.");
    return true;
}

#include "slhdsa/slhdsa_envelope.h"
#include "base/cleanse.h"

static const uint8_t gio_pq_header[16] =
    {'Z','2','3','G','I','P','Q',0,1,1,0,0,0,0,0,0};
struct gio_pq_span { const void *p; size_t n; };
/* Reject wraps before comparing intervals or touching caller storage. */
static bool gio_pq_disjoint(const struct gio_pq_span *s, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uintptr_t a = (uintptr_t)s[i].p;
        if (!s[i].p || s[i].n > UINTPTR_MAX - a)
            LOG_FAIL("guest-image-pq", "invalid address extent");
        for (size_t j = 0; j < i; ++j) {
            uintptr_t b = (uintptr_t)s[j].p;
            if (a <= b ? b - a < s[i].n : a - b < s[j].n)
                LOG_FAIL("guest-image-pq", "overlapping arguments");
        }
    }
    return true;
}
static bool gio_pq_char(unsigned char c, bool target)
{
    if (c >= 'a' && c <= 'z') return true;
    if (c >= '0' && c <= '9') return true;
    return c == '_' || c == '-' || (!target && (c == '.' || c == '/'));
}
static bool gio_pq_target(const char *s, size_t n)
{
    if (s[0] == '-' || s[n - 1] == '-' || !memchr(s, '-', n))
        LOG_FAIL("guest-image-pq", "missing target components");
    for (size_t i = 1; i < n; ++i)
        if (s[i] == '-' && s[i - 1] == '-')
            LOG_FAIL("guest-image-pq", "empty target component");
    return true;
}
static bool gio_pq_text(const char s[64], bool target)
{
    size_t n = 0;
    while (n < 64 && s[n]) {
        if (!gio_pq_char((unsigned char)s[n], target))
            LOG_FAIL("guest-image-pq", "invalid text byte");
        ++n;
    }
    if (!n || n == 64)
        LOG_FAIL("guest-image-pq", "empty or unterminated text");
    for (size_t i = n; i < 64; ++i)
        if (s[i]) LOG_FAIL("guest-image-pq", "noncanonical text padding");
    if (target && !gio_pq_target(s, n))
        LOG_FAIL("guest-image-pq", "invalid target components");
    return true;
}
static bool gio_pq_shape(const struct vcs_guest_image_obs_pq *o)
{
    if (!o->image_bytes || !gio_pq_text(o->target_triple, true) ||
        !gio_pq_text(o->image_slug, false))
        LOG_FAIL("guest-image-pq", "invalid signed observation shape");
    return true;
}
static void gio_pq_pack(const struct vcs_guest_image_obs_pq *o, uint8_t *p)
{
    memcpy(p, gio_pq_header, 16);
    memcpy(p + 16, o->image_sha3, 32);
    memcpy(p + 48, o->policy_root, 32);
    memcpy(p + 80, o->proof_root, 32);
    memcpy(p + 112, o->observer_pk, 48);
    vcs_wr_u64le(p + 160, o->observed_at_unix);
    vcs_wr_u64le(p + 168, o->image_bytes);
    vcs_wr_u32le(p + 176, o->obs_flags);
    memcpy(p + 180, o->target_triple, 64);
    memcpy(p + 244, o->image_slug, 64);
}
static void gio_pq_unpack(const uint8_t *p, struct vcs_guest_image_obs_pq *o)
{
    memcpy(o->image_sha3, p + 16, 32);
    memcpy(o->policy_root, p + 48, 32);
    memcpy(o->proof_root, p + 80, 32);
    memcpy(o->observer_pk, p + 112, 48);
    o->observed_at_unix = vcs_rd_u64le(p + 160);
    o->image_bytes = vcs_rd_u64le(p + 168);
    o->obs_flags = vcs_rd_u32le(p + 176);
    memcpy(o->target_triple, p + 180, 64);
    memcpy(o->image_slug, p + 244, 64);
}
bool vcs_guest_image_obs_pq_sign(const struct vcs_guest_image_obs_pq *o,
    const uint8_t *sk, size_t sk_len, uint8_t *out, size_t out_cap,
    size_t *out_len)
{
    const struct gio_pq_span spans[] = {
        {o, sizeof *o}, {sk, sk_len}, {out, out_cap}, {out_len, sizeof *out_len}
    };
    if (!gio_pq_disjoint(spans, 4))
        LOG_FAIL("guest-image-pq", "sign address refusal");
    *out_len = 0;
    if (sk_len != 96 || out_cap < VCS_GUEST_IMAGE_OBS_PQ_WIRE_BYTES ||
        !gio_pq_shape(o)) LOG_FAIL("guest-image-pq", "sign arguments refused");
    uint8_t wire[VCS_GUEST_IMAGE_OBS_PQ_WIRE_BYTES] = {0};
    gio_pq_pack(o, wire);
    size_t sig_len = 0;
    const size_t payload = VCS_GUEST_IMAGE_OBS_PQ_PAYLOAD_BYTES;
    bool ok = zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
        VCS_GUEST_IMAGE_OBS_PQ_DOMAIN, wire, payload, sk, sk_len,
        wire + payload, VCS_GUEST_IMAGE_OBS_PQ_SIGNATURE_BYTES, &sig_len);
    ok = ok && sig_len == VCS_GUEST_IMAGE_OBS_PQ_SIGNATURE_BYTES &&
        zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_GUEST_IMAGE_OBS_PQ_DOMAIN, wire, payload, o->observer_pk, 48,
            wire + payload, sig_len);
    if (ok) { memcpy(out, wire, sizeof wire); *out_len = sizeof wire; }
    memory_cleanse(wire, sizeof wire);
    if (!ok) LOG_FAIL("guest-image-pq", "signature self-verification failed");
    return true;
}
bool vcs_guest_image_obs_pq_verify(const uint8_t *wire, size_t bytes,
    const uint8_t *observer_pin, struct vcs_guest_image_obs_pq *out)
{
    const struct gio_pq_span spans[] = {
        {wire, bytes}, {out, sizeof *out}, {observer_pin, 48}
    };
    if (!gio_pq_disjoint(spans, observer_pin ? 3 : 2))
        LOG_FAIL("guest-image-pq", "verify address refusal");
    if (bytes != VCS_GUEST_IMAGE_OBS_PQ_WIRE_BYTES ||
        memcmp(wire, gio_pq_header, 16))
        LOG_FAIL("guest-image-pq", "invalid wire framing");
    struct vcs_guest_image_obs_pq parsed = {0};
    gio_pq_unpack(wire, &parsed);
    if (!gio_pq_shape(&parsed)) LOG_FAIL("guest-image-pq", "invalid wire shape");
    if (observer_pin && memcmp(observer_pin, parsed.observer_pk, 48))
        LOG_FAIL("guest-image-pq", "observer pin mismatch");
    if (!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
            VCS_GUEST_IMAGE_OBS_PQ_DOMAIN, wire, VCS_GUEST_IMAGE_OBS_PQ_PAYLOAD_BYTES,
            parsed.observer_pk, 48, wire + VCS_GUEST_IMAGE_OBS_PQ_PAYLOAD_BYTES,
            VCS_GUEST_IMAGE_OBS_PQ_SIGNATURE_BYTES))
        LOG_FAIL("guest-image-pq", "invalid observation signature");
    *out = parsed;
    return true;
}
bool vcs_guest_image_obs_pq_matches_image(const struct vcs_guest_image_obs_pq *o,
    const uint8_t *image, size_t bytes)
{
    const struct gio_pq_span spans[] = {{o, sizeof *o}, {image, bytes}};
    if (!gio_pq_disjoint(spans, 2)) LOG_FAIL("guest-image-pq", "image address refusal");
    if (!gio_pq_shape(o) || o->image_bytes != bytes)
        LOG_FAIL("guest-image-pq", "image size mismatch");
    uint8_t hash[32];
    zcl_sha3_256(image, bytes, hash);
    if (memcmp(hash, o->image_sha3, 32)) LOG_FAIL("guest-image-pq", "image hash mismatch");
    return true;
}
