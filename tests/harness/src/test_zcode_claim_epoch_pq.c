/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: SLH-DSA-SHAKE-192s claim-epoch envelope tests. */
#include "test/test_core.h"
#include "base/cleanse.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include "vcs/zcode_claim_epoch.h"
#include <stdint.h>
#include <string.h>

enum { CEPQ_TOUCH = (VCS_CLAIM_EPOCH_PQ_WIRE_BYTES + 7u) & ~7u };

union cepq_alias {
    struct vcs_claim_epoch_pq epoch;
    uint8_t wire[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    size_t len_slot;
    uint8_t raw[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES +
                sizeof(struct vcs_claim_epoch_pq) + 64u];
};

static bool cepq_rand(void *ctx, uint8_t *out, size_t len)
{
    uint32_t *seed = ctx;
    size_t i;
    for (i = 0; i < len; i++) {
        *seed = *seed * 1664525u + 1013904223u;
        out[i] = (uint8_t)(*seed >> 24);
    }
    return true;
}

static int cepq_keys(uint8_t pk[VCS_CLAIM_EPOCH_PQ_PK_BYTES],
                     uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES])
{
    uint32_t seed = 0x477u;
    enum zcl_slhdsa_status st = zcl_slhdsa_keygen(
        ZCL_SLHDSA_SHAKE_192S, cepq_rand, &seed,
        pk, VCS_CLAIM_EPOCH_PQ_PK_BYTES,
        sk, VCS_CLAIM_EPOCH_PQ_SK_BYTES);
    if (st != ZCL_SLHDSA_OK)
        memory_cleanse(sk, VCS_CLAIM_EPOCH_PQ_SK_BYTES);
    return st == ZCL_SLHDSA_OK ? 0 : 1;
}

static void cepq_fill(struct vcs_claim_epoch_pq *epoch,
                      const uint8_t pk[VCS_CLAIM_EPOCH_PQ_PK_BYTES])
{
    memset(epoch, 0, sizeof(*epoch));
    memset(epoch->epoch_root, 0x11, sizeof epoch->epoch_root);
    memset(epoch->prev_epoch_root, 0x22, sizeof epoch->prev_epoch_root);
    memset(epoch->claims_merkle_root, 0x33, sizeof epoch->claims_merkle_root);
    memcpy(epoch->steward_pk, pk, VCS_CLAIM_EPOCH_PQ_PK_BYTES);
    epoch->epoch_number = 1;
    epoch->opened_at_unix = 1000;
    epoch->closes_at_unix = 2000;
    epoch->claim_count = 7;
    epoch->epoch_flags = 0xA1B2C3D4u;
    memcpy(epoch->epoch_slug, "commons/epoch-1", 15);
}

static int cepq_active_cases(void)
{
    struct vcs_claim_epoch_pq epoch;
    int bad = 0;
    memset(&epoch, 0, sizeof epoch);
    memcpy(epoch.epoch_slug, "era-1", 5);
    epoch.opened_at_unix = 10;
    epoch.closes_at_unix = 20;
    bad |= vcs_claim_epoch_pq_active(&epoch, 10) ? 0 : 1;
    bad |= vcs_claim_epoch_pq_active(&epoch, 20) ? 0 : 2;
    bad |= vcs_claim_epoch_pq_active(&epoch, 9) ? 4 : 0;
    bad |= vcs_claim_epoch_pq_active(&epoch, 21) ? 8 : 0;
    epoch.closes_at_unix = 9;
    bad |= vcs_claim_epoch_pq_active(&epoch, 10) ? 16 : 0;
    epoch.closes_at_unix = 20;
    epoch.epoch_slug[0] = 'A';
    bad |= vcs_claim_epoch_pq_active(&epoch, 15) ? 32 : 0;
    epoch.epoch_slug[0] = 'e';
    epoch.epoch_slug[6] = 1;
    bad |= vcs_claim_epoch_pq_active(&epoch, 15) ? 64 : 0;
    memset(epoch.epoch_slug, 0, sizeof epoch.epoch_slug);
    bad |= vcs_claim_epoch_pq_active(&epoch, 15) ? 128 : 0;
    bad |= vcs_claim_epoch_pq_active(NULL, 15) ? 256 : 0;
    memcpy(epoch.epoch_slug, "z", 1);
    epoch.opened_at_unix = INT64_MIN;
    epoch.closes_at_unix = INT64_MAX;
    bad |= vcs_claim_epoch_pq_active(&epoch, INT64_MIN) ? 0 : 512;
    bad |= vcs_claim_epoch_pq_active(&epoch, INT64_MAX) ? 0 : 1024;
    return bad;
}

static int cepq_slug_charset(void)
{
    struct vcs_claim_epoch_pq epoch;
    memset(&epoch, 0, sizeof epoch);
    memcpy(epoch.epoch_slug, "a/b.c_d-9", 9);
    epoch.opened_at_unix = 1;
    epoch.closes_at_unix = 1;
    return vcs_claim_epoch_pq_active(&epoch, 1) ? 0 : 1;
}

static int cepq_null_sign(void)
{
    struct vcs_claim_epoch_pq epoch;
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t out[8];
    size_t len = 9;
    int bad = 0;
    memset(&epoch, 0, sizeof epoch);
    memset(sk, 1, sizeof sk);
    bad |= vcs_claim_epoch_pq_sign(NULL, sk, out, sizeof out, &len) ? 1 : 0;
    bad |= len != 9 ? 2 : 0;
    bad |= vcs_claim_epoch_pq_sign(&epoch, NULL, out, sizeof out, &len) ? 4 : 0;
    bad |= len != 9 ? 8 : 0;
    bad |= vcs_claim_epoch_pq_sign(&epoch, sk, NULL, 8, &len) ? 16 : 0;
    bad |= len != 9 ? 32 : 0;
    bad |= vcs_claim_epoch_pq_sign(&epoch, sk, out, sizeof out, NULL) ? 64 : 0;
    memory_cleanse(sk, sizeof sk);
    return bad;
}

static int cepq_one_slug(const char *text, size_t n, int junk_at)
{
    struct vcs_claim_epoch_pq epoch;
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t out[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    size_t len = 3;
    bool rejected;
    memset(&epoch, 0, sizeof epoch);
    memset(sk, 9, sizeof sk);
    epoch.opened_at_unix = 1;
    epoch.closes_at_unix = 2;
    if (n > 0 && n < sizeof epoch.epoch_slug)
        memcpy(epoch.epoch_slug, text, n);
    if (junk_at >= 0)
        epoch.epoch_slug[junk_at] = 0x01;
    rejected = vcs_claim_epoch_pq_sign(
                   &epoch, sk, out, sizeof out, &len) == false;
    memory_cleanse(sk, sizeof sk);
    if (!rejected)
        return 1;
    if (len != 0)
        return 2;
    return 0;
}

static int cepq_slug_nonul(void)
{
    struct vcs_claim_epoch_pq epoch;
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t out[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    size_t len = 3;
    bool rejected;
    memset(&epoch, 0, sizeof epoch);
    memset(sk, 4, sizeof sk);
    memset(epoch.epoch_slug, 'a', sizeof epoch.epoch_slug);
    epoch.opened_at_unix = 1;
    epoch.closes_at_unix = 2;
    rejected = vcs_claim_epoch_pq_sign(
                   &epoch, sk, out, sizeof out, &len) == false;
    memory_cleanse(sk, sizeof sk);
    if (!rejected)
        return 1;
    if (len != 0)
        return 2;
    return 0;
}

static int cepq_short_cap(void)
{
    struct vcs_claim_epoch_pq epoch;
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t out[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    size_t len = 77;
    bool rejected;
    memset(&epoch, 0, sizeof epoch);
    memset(sk, 4, sizeof sk);
    memset(out, 0xA5, sizeof out);
    memcpy(epoch.epoch_slug, "ok", 2);
    epoch.opened_at_unix = 1;
    epoch.closes_at_unix = 2;
    rejected = vcs_claim_epoch_pq_sign(
                   &epoch, sk, out, sizeof out - 1u, &len) == false;
    memory_cleanse(sk, sizeof sk);
    if (!rejected)
        return 1;
    if (len != 0)
        return 2;
    if (out[0] != 0xA5)
        return 3;
    return 0;
}

static int cepq_pk_mismatch(void)
{
    struct vcs_claim_epoch_pq epoch;
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t out[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    size_t len = 77;
    bool rejected;
    memset(&epoch, 0, sizeof epoch);
    memset(sk, 0x3c, sizeof sk);
    memset(out, 0xA5, sizeof out);
    memset(epoch.steward_pk, 0x11, sizeof epoch.steward_pk);
    memcpy(epoch.epoch_slug, "ok", 2);
    epoch.opened_at_unix = 5;
    epoch.closes_at_unix = 5;
    rejected = vcs_claim_epoch_pq_sign(
                   &epoch, sk, out, sizeof out, &len) == false;
    memory_cleanse(sk, sizeof sk);
    if (!rejected)
        return 1;
    if (len != 0)
        return 2;
    if (out[0] != 0xA5)
        return 3;
    return 0;
}

static int cepq_time_order(void)
{
    struct vcs_claim_epoch_pq epoch;
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t out[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    size_t len = 77;
    int bad = 0;
    memset(&epoch, 0, sizeof epoch);
    memset(sk, 0x3c, sizeof sk);
    memset(out, 0xA5, sizeof out);
    memcpy(epoch.epoch_slug, "ok", 2);
    epoch.opened_at_unix = 5;
    epoch.closes_at_unix = 4;
    bad |= vcs_claim_epoch_pq_sign(&epoch, sk, out, sizeof out, &len) ? 1 : 0;
    bad |= len != 0 ? 2 : 0;
    bad |= out[0] != 0xA5 ? 4 : 0;
    memory_cleanse(sk, sizeof sk);
    return bad;
}

static int cepq_verify_bounds(void)
{
    struct vcs_claim_epoch_pq out;
    uint8_t wire[4];
    int bad = 0;
    memset(&out, 0xA5, sizeof out);
    memset(wire, 0, sizeof wire);
    bad |= vcs_claim_epoch_pq_verify(NULL, 0, NULL, &out) ? 1 : 0;
    bad |= out.epoch_root[0] != 0 ? 2 : 0;
    memset(&out, 0xA5, sizeof out);
    bad |= vcs_claim_epoch_pq_verify(wire, sizeof wire, NULL, &out) ? 4 : 0;
    bad |= out.epoch_root[0] != 0 ? 8 : 0;
    memset(&out, 0xA5, sizeof out);
    bad |= vcs_claim_epoch_pq_verify(wire, SIZE_MAX, NULL, &out) ? 16 : 0;
    bad |= out.epoch_root[0] != 0xA5 ? 32 : 0;
    return bad;
}

static int cepq_alias_sign(struct vcs_claim_epoch_pq *epoch, uint8_t *sk,
                           uint8_t *out, size_t cap, size_t *out_len)
{
    size_t sentinel = (size_t)0xC3C3C3C3u;
    size_t saved;
    bool rejected;
    *out_len = sentinel;
    rejected = vcs_claim_epoch_pq_sign(epoch, sk, out, cap, out_len) == false;
    saved = *out_len;
    memory_cleanse(sk, VCS_CLAIM_EPOCH_PQ_SK_BYTES);
    if (!rejected)
        return 1;
    if (saved != sentinel)
        return 2;
    return 0;
}

static int cepq_alias_cases(void)
{
    union cepq_alias u;
    struct vcs_claim_epoch_pq epoch;
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t out[32];
    size_t len = 0;
    size_t *lp;
    int bad = 0;
    memset(&u, 0, sizeof u);
    memset(&epoch, 0, sizeof epoch);
    memset(sk, 0x2a, sizeof sk);
    bad |= cepq_alias_sign((struct vcs_claim_epoch_pq *)u.raw, u.raw + 16,
                           out, sizeof out, &len);
    bad |= cepq_alias_sign(&epoch, u.raw, u.raw + 32,
                           VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, &len);
    bad |= cepq_alias_sign((struct vcs_claim_epoch_pq *)u.raw, sk, u.raw + 8,
                           VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, &len);
    lp = (size_t *)(u.raw + 64);
    bad |= cepq_alias_sign((struct vcs_claim_epoch_pq *)u.raw, sk,
                           out, sizeof out, lp);
    lp = (size_t *)u.raw;
    bad |= cepq_alias_sign(&epoch, u.raw, out, sizeof out, lp);
    lp = (size_t *)(u.raw + 64);
    bad |= cepq_alias_sign(&epoch, sk, u.raw, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, lp);
    bad |= cepq_alias_sign(&epoch, sk, u.raw, SIZE_MAX, &len);
    memory_cleanse(sk, sizeof sk);
    return bad;
}

static int cepq_zero(const void *p, size_t n)
{
    const uint8_t *b = p;
    size_t i;
    for (i = 0; i < n; i++)
        if (b[i] != 0)
            return 0;
    return 1;
}

static int cepq_layout(const uint8_t *wire, size_t len,
                       const uint8_t *tail, size_t tail_n)
{
    size_t num = VCS_CLAIM_EPOCH_PQ_BODY_OFFSET +
                 VCS_CLAIM_EPOCH_PQ_OFF_EPOCH_NUMBER;
    size_t cc = VCS_CLAIM_EPOCH_PQ_BODY_OFFSET +
                VCS_CLAIM_EPOCH_PQ_OFF_CLAIM_COUNT;
    size_t fl = VCS_CLAIM_EPOCH_PQ_BODY_OFFSET + VCS_CLAIM_EPOCH_PQ_OFF_FLAGS;
    size_t i;
    int bad = 0;
    bad |= len != VCS_CLAIM_EPOCH_PQ_WIRE_BYTES ? 1 : 0;
    bad |= memcmp(wire, VCS_CLAIM_EPOCH_PQ_DOMAIN,
                  sizeof VCS_CLAIM_EPOCH_PQ_DOMAIN) != 0 ? 2 : 0;
    bad |= wire[num] != 1 ? 4 : 0;
    bad |= wire[cc] != 7 ? 8 : 0;
    bad |= wire[fl] != 0xD4 ? 16 : 0;
    for (i = 1; i < 8; i++)
        bad |= wire[num + i] != 0 ? 32 : 0;
    for (i = 0; i < tail_n; i++)
        bad |= tail[i] != 0xEE ? 64 : 0;
    bad |= zcl_slhdsa_envelope_domain_valid(VCS_CLAIM_EPOCH_PQ_DOMAIN) ? 0 : 128;
    return bad;
}

static int cepq_fields(const struct vcs_claim_epoch_pq *epoch,
                       const uint8_t *wire)
{
    struct vcs_claim_epoch_pq decoded;
    int bad = 0;
    bool ok = vcs_claim_epoch_pq_verify(
        wire, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, NULL, &decoded);
    bad |= ok ? 0 : 1;
    bad |= memcmp(decoded.epoch_root, epoch->epoch_root, 32) == 0 ? 0 : 2;
    bad |= memcmp(decoded.prev_epoch_root, epoch->prev_epoch_root, 32) == 0 ? 0 : 4;
    bad |= memcmp(decoded.signature, wire + VCS_CLAIM_EPOCH_PQ_SIG_OFFSET,
                  VCS_CLAIM_EPOCH_PQ_SIG_BYTES) == 0 ? 0 : 8;
    bad |= strcmp(decoded.epoch_slug, "commons/epoch-1") == 0 ? 0 : 16;
    bad |= decoded.claim_count == 7 ? 0 : 32;
    bad |= decoded.epoch_flags == 0xA1B2C3D4u ? 0 : 64;
    bad |= decoded.opened_at_unix == 1000 ? 0 : 128;
    bad |= vcs_claim_epoch_pq_active(&decoded, 1000) ? 0 : 256;
    bad |= vcs_claim_epoch_pq_active(&decoded, 2000) ? 0 : 512;
    bad |= vcs_claim_epoch_pq_active(&decoded, 999) ? 1024 : 0;
    return bad;
}

static int cepq_pin(const uint8_t *wire, const uint8_t pk[VCS_CLAIM_EPOCH_PQ_PK_BYTES])
{
    struct vcs_claim_epoch_pq decoded;
    uint8_t wrong[VCS_CLAIM_EPOCH_PQ_PK_BYTES];
    int bad = 0;
    bool ok = vcs_claim_epoch_pq_verify(
        wire, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, pk, NULL);
    bad |= ok ? 0 : 1;
    memcpy(wrong, pk, sizeof wrong);
    wrong[47] ^= 1u;
    memset(&decoded, 0xA5, sizeof decoded);
    ok = vcs_claim_epoch_pq_verify(
        wire, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, wrong, &decoded);
    bad |= ok ? 2 : 0;
    bad |= cepq_zero(&decoded, sizeof decoded) ? 0 : 4;
    bad |= zcl_slhdsa_envelope_verify(
               ZCL_SLHDSA_ENV_SHAKE_192S, VCS_CLAIM_EPOCH_PQ_DOMAIN,
               wire + VCS_CLAIM_EPOCH_PQ_BODY_OFFSET,
               VCS_CLAIM_EPOCH_PQ_BODY_BYTES, pk, VCS_CLAIM_EPOCH_PQ_PK_BYTES,
               wire + VCS_CLAIM_EPOCH_PQ_SIG_OFFSET,
               VCS_CLAIM_EPOCH_PQ_SIG_BYTES) ? 0 : 8;
    return bad;
}

static int cepq_tamper(uint8_t *wire, size_t off, const uint8_t *pin)
{
    struct vcs_claim_epoch_pq decoded;
    bool ok;
    memset(&decoded, 0xA5, sizeof decoded);
    wire[off] ^= 1u;
    ok = vcs_claim_epoch_pq_verify(
        wire, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, pin, &decoded);
    wire[off] ^= 1u;
    if (ok)
        return 1;
    if (cepq_zero(&decoded, sizeof decoded) == 0)
        return 2;
    return 0;
}

static int cepq_verify_overlap(const uint8_t *wire,
                               const uint8_t pk[VCS_CLAIM_EPOCH_PQ_PK_BYTES])
{
    union cepq_alias u;
    struct vcs_claim_epoch_pq out;
    int bad = 0;
    memcpy(u.wire, wire, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES);
    bad |= vcs_claim_epoch_pq_verify(
               u.raw, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, NULL,
               (struct vcs_claim_epoch_pq *)(u.raw + 8)) ? 1 : 0;
    bad |= vcs_claim_epoch_pq_verify(
               wire, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES,
               wire + VCS_CLAIM_EPOCH_PQ_BODY_OFFSET +
                   VCS_CLAIM_EPOCH_PQ_OFF_STEWARD_PK,
               NULL) ? 2 : 0;
    memcpy(out.steward_pk, pk, sizeof out.steward_pk);
    bad |= vcs_claim_epoch_pq_verify(
               wire, VCS_CLAIM_EPOCH_PQ_WIRE_BYTES, out.steward_pk, &out) ? 4 : 0;
    bad |= memcmp(out.steward_pk, pk, sizeof out.steward_pk) != 0 ? 8 : 0;
    return bad;
}

static int cepq_roundtrip(void)
{
    struct vcs_claim_epoch_pq epoch;
    uint8_t pk[VCS_CLAIM_EPOCH_PQ_PK_BYTES];
    uint8_t sk[VCS_CLAIM_EPOCH_PQ_SK_BYTES];
    uint8_t second[VCS_CLAIM_EPOCH_PQ_WIRE_BYTES];
    union {
        size_t align;
        uint8_t raw[CEPQ_TOUCH + sizeof(size_t)];
    } buf;
    size_t *len = (size_t *)(buf.raw + CEPQ_TOUCH);
    size_t len2 = 1;
    int bad;
    bool first;
    bool again;
    if (cepq_keys(pk, sk) != 0)
        return 1;
    cepq_fill(&epoch, pk);
    memset(epoch.signature, 0x11, sizeof epoch.signature);
    memset(buf.raw, 0xEE, sizeof buf.raw);
    first = vcs_claim_epoch_pq_sign(&epoch, sk, buf.raw, CEPQ_TOUCH, len);
    memset(epoch.signature, 0x22, sizeof epoch.signature);
    again = vcs_claim_epoch_pq_sign(&epoch, sk, second, sizeof second, &len2);
    memory_cleanse(sk, sizeof sk);
    if (!first || !again)
        return 2;
    if (*len != len2 || memcmp(buf.raw, second, len2) != 0)
        return 3;
    bad = cepq_layout(buf.raw, *len, buf.raw + VCS_CLAIM_EPOCH_PQ_WIRE_BYTES,
                      CEPQ_TOUCH - VCS_CLAIM_EPOCH_PQ_WIRE_BYTES);
    bad |= cepq_fields(&epoch, buf.raw);
    bad |= cepq_pin(buf.raw, pk);
    bad |= cepq_tamper(buf.raw, 0, NULL);
    bad |= cepq_tamper(buf.raw,
                       VCS_CLAIM_EPOCH_PQ_BODY_OFFSET +
                           VCS_CLAIM_EPOCH_PQ_OFF_SLUG,
                       pk);
    bad |= cepq_tamper(buf.raw, VCS_CLAIM_EPOCH_PQ_SIG_OFFSET, NULL);
    bad |= cepq_verify_overlap(buf.raw, pk);
    memory_cleanse(sk, sizeof sk);
    return bad;
}

int test_zcode_claim_epoch_pq(void)
{
    int failures = 0;
    TEST("SLH-DSA-SHAKE-192s claim epoch envelope") {
        ASSERT_EQ(cepq_active_cases(), 0);
        ASSERT_EQ(cepq_slug_charset(), 0);
        ASSERT_EQ(cepq_null_sign(), 0);
        ASSERT_EQ(cepq_one_slug("", 0, -1), 0);
        ASSERT_EQ(cepq_one_slug("Bad", 3, -1), 0);
        ASSERT_EQ(cepq_one_slug("a b", 3, -1), 0);
        ASSERT_EQ(cepq_one_slug("a:b", 3, -1), 0);
        ASSERT_EQ(cepq_one_slug("ab", 2, 3), 0);
        ASSERT_EQ(cepq_slug_nonul(), 0);
        ASSERT_EQ(cepq_short_cap(), 0);
        ASSERT_EQ(cepq_pk_mismatch(), 0);
        ASSERT_EQ(cepq_time_order(), 0);
        ASSERT_EQ(cepq_verify_bounds(), 0);
        ASSERT_EQ(cepq_alias_cases(), 0);
        ASSERT_EQ(cepq_roundtrip(), 0);
        PASS();
    } _test_next:;
    return failures;
}
