/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: encode, sign and verify independent PQ reproduction claims. */
#include "vcs/package_reproduce_pq.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "slhdsa/slhdsa.h"
#include "slhdsa/slhdsa_envelope.h"
#include <string.h>

/* ── SLH-DSA-SHAKE-192s attestation ─────────────────────────────────── */

static_assert((int)ZCL_SLHDSA_SHAKE_192S_PUBLIC_KEY_SIZE ==
                  (int)VCS_PACKAGE_REPRODUCE_PQ_PK_LEN,
              "reproducer public key tracks SLH-DSA-SHAKE-192s");
static_assert((int)ZCL_SLHDSA_SHAKE_192S_SECRET_KEY_SIZE ==
                  (int)VCS_PACKAGE_REPRODUCE_PQ_SK_LEN,
              "reproducer secret tracks SLH-DSA-SHAKE-192s");
static_assert((int)ZCL_SLHDSA_SHAKE_192S_SIGNATURE_SIZE ==
                  (int)VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN,
              "attestation signature tracks SLH-DSA-SHAKE-192s");
static_assert((int)ZCL_SLHDSA_ENV_SHAKE_192S == (int)ZCL_SLHDSA_SHAKE_192S,
              "envelope algorithm id tracks the SLH-DSA parameter");
static_assert(offsetof(struct vcs_package_reproduce_pq, source_root) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_SOURCE,
              "source");
static_assert(offsetof(struct vcs_package_reproduce_pq, recipe_root) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_RECIPE,
              "recipe");
static_assert(offsetof(struct vcs_package_reproduce_pq, artifact_sha3) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_ARTIFACT,
              "artifact");
static_assert(offsetof(struct vcs_package_reproduce_pq, reproducer_pk) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_REPRODUCER,
              "reproducer");
static_assert(offsetof(struct vcs_package_reproduce_pq, builder_pk) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_BUILDER,
              "builder");
static_assert(offsetof(struct vcs_package_reproduce_pq, reproduced_at_unix) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_TIME,
              "time");
static_assert(offsetof(struct vcs_package_reproduce_pq, artifact_bytes) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_BYTES,
              "bytes");
static_assert(offsetof(struct vcs_package_reproduce_pq, repro_flags) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_FLAGS,
              "flags");
static_assert(offsetof(struct vcs_package_reproduce_pq, target_triple) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_TRIPLE,
              "triple");
static_assert(offsetof(struct vcs_package_reproduce_pq, package_name) ==
                  VCS_PACKAGE_REPRODUCE_PQ_OFF_NAME,
              "name");
static_assert(offsetof(struct vcs_package_reproduce_pq, signature) ==
                  VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN,
              "payload prefix");
static_assert(VCS_PACKAGE_REPRODUCE_PQ_OFF_NAME +
                      VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN ==
                  VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN,
              "payload length");
static_assert(sizeof VCS_PACKAGE_REPRODUCE_PQ_DOMAIN - 1u <= 64u, "domain");

struct pq_span {
    const void *p;
    size_t n;
};

static bool pq_span_wraps(const void *p, size_t n)
{
    uintptr_t a;
    uintptr_t last;
    if (n == 0)
        return false;
    a = (uintptr_t)p;
    last = (uintptr_t)(n - 1u);
    return a > UINTPTR_MAX - last;
}

static bool pq_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x;
    uintptr_t y;
    x = (uintptr_t)a;
    y = (uintptr_t)b;
    if (x <= y)
        return y - x < an;
    return x - y < bn;
}

static bool pq_any_wrap(const struct pq_span *s, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++)
        if (s[i].n != 0 && pq_span_wraps(s[i].p, s[i].n))
            return true;
    return false;
}

static bool pq_pair_overlap(const struct pq_span *a, const struct pq_span *b)
{
    if (a->n == 0 || b->n == 0)
        return false;
    return pq_overlap(a->p, a->n, b->p, b->n);
}

static bool pq_any_overlap(const struct pq_span *s, size_t count)
{
    size_t i;
    size_t j;
    for (i = 0; i < count; i++) {
        for (j = i + 1u; j < count; j++)
            if (pq_pair_overlap(&s[i], &s[j]))
                return true;
    }
    return false;
}

static bool pq_terminated(const char *s, size_t cap, size_t *out_n)
{
    size_t i;
    for (i = 0; i < cap; i++) {
        if (s[i] == '\0') {
            *out_n = i;
            return i != 0;
        }
    }
    return false;
}

static bool pq_tail_zero(const char *s, size_t n, size_t cap)
{
    size_t i;
    for (i = n + 1u; i < cap; i++)
        if (s[i] != '\0')
            return false;
    return true;
}

static bool pq_pad_ok(const char *s, size_t cap, size_t *out_n)
{
    if (!pq_terminated(s, cap, out_n)) return false;
    return pq_tail_zero(s, *out_n, cap);
}

static bool pq_triple_char(unsigned char c)
{
    if (c >= 'a' && c <= 'z')
        return true;
    if (c >= '0' && c <= '9')
        return true;
    return c == '_' || c == '-';
}

static bool pq_name_char(unsigned char c)
{
    if (c >= 'a' && c <= 'z')
        return true;
    if (c >= '0' && c <= '9')
        return true;
    return c == '.' || c == '_' || c == '/' || c == '-';
}

static bool pq_triple_chars(const char *s)
{
    size_t i;
    for (i = 0; s[i] != '\0'; i++)
        if (!pq_triple_char((unsigned char)s[i])) return false;
    return true;
}

static bool pq_name_chars(const char *s)
{
    size_t i;
    for (i = 0; s[i] != '\0'; i++)
        if (!pq_name_char((unsigned char)s[i])) return false;
    return true;
}

static bool pq_hyphen_separated(const char *s)
{
    size_t i;
    bool saw = false;
    char prev = '-';
    for (i = 0; s[i] != '\0'; i++) {
        if (s[i] == '-') {
            if (prev == '-')
                return false;
            saw = true;
        }
        prev = s[i];
    }
    if (prev == '-')
        return false;
    return saw;
}

static bool pq_triple_form(const char *s)
{
    size_t n = 0;
    bool pad = pq_pad_ok(s, VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN, &n);
    if (!pad || !pq_triple_chars(s))
        return false;
    return pq_hyphen_separated(s);
}

static bool pq_name_form(const char *s)
{
    size_t n = 0;
    if (!pq_pad_ok(s, VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN, &n)) return false;
    return pq_name_chars(s);
}

static enum vcs_package_reproduce_pq_status
pq_claim_ok(const struct vcs_package_reproduce_pq *c)
{
    if (memcmp(c->reproducer_pk, c->builder_pk,
               VCS_PACKAGE_REPRODUCE_PQ_PK_LEN) == 0)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_INDEPENDENT;
    if (c->artifact_bytes == 0)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_BYTES;
    if (!pq_triple_form(c->target_triple) || !pq_name_form(c->package_name))
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_TEXT;
    return VCS_PACKAGE_REPRODUCE_PQ_OK;
}

static void pq_store(uint8_t *dst, const struct vcs_package_reproduce_pq *c)
{
    memset(dst, 0, VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN);
    memcpy(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_SOURCE, c->source_root, 32);
    memcpy(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_RECIPE, c->recipe_root, 32);
    memcpy(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_ARTIFACT, c->artifact_sha3, 32);
    memcpy(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_REPRODUCER, c->reproducer_pk,
           VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    memcpy(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_BUILDER, c->builder_pk,
           VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    zcl_write_u64_le(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_TIME,
                     c->reproduced_at_unix);
    zcl_write_u64_le(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_BYTES, c->artifact_bytes);
    zcl_write_u32_le(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_FLAGS, c->repro_flags);
    memcpy(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_TRIPLE, c->target_triple,
           VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN);
    memcpy(dst + VCS_PACKAGE_REPRODUCE_PQ_OFF_NAME, c->package_name,
           VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN);
}

static void pq_load(struct vcs_package_reproduce_pq *c, const uint8_t *wire)
{
    memset(c, 0, sizeof *c);
    memcpy(c->source_root, wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_SOURCE, 32);
    memcpy(c->recipe_root, wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_RECIPE, 32);
    memcpy(c->artifact_sha3, wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_ARTIFACT, 32);
    memcpy(c->reproducer_pk, wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_REPRODUCER,
           VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    memcpy(c->builder_pk, wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_BUILDER,
           VCS_PACKAGE_REPRODUCE_PQ_PK_LEN);
    c->reproduced_at_unix =
        zcl_read_u64_le(wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_TIME);
    c->artifact_bytes = zcl_read_u64_le(wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_BYTES);
    c->repro_flags = zcl_read_u32_le(wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_FLAGS);
    memcpy(c->target_triple, wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_TRIPLE,
           VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN);
    memcpy(c->package_name, wire + VCS_PACKAGE_REPRODUCE_PQ_OFF_NAME,
           VCS_PACKAGE_REPRODUCE_PQ_TEXT_LEN);
    memcpy(c->signature, wire + VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN,
           VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN);
}

static bool pq_ptrs_ok(const void *claim, const void *sk, const void *out,
                       const void *out_len)
{
    return claim != NULL && sk != NULL && out != NULL && out_len != NULL;
}

static enum vcs_package_reproduce_pq_status
pq_sign_ranges(const struct vcs_package_reproduce_pq *claim, const uint8_t *sk,
               size_t sk_len, uint8_t *out, size_t out_cap, size_t *out_len)
{
    struct pq_span s[4];
    s[0].p = claim;
    s[0].n = sizeof *claim;
    s[1].p = sk;
    s[1].n = sk_len;
    s[2].p = out;
    s[2].n = out_cap;
    s[3].p = out_len;
    s[3].n = sizeof *out_len;
    if (pq_any_wrap(s, 4))
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE;
    if (pq_any_overlap(s, 4))
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS;
    return VCS_PACKAGE_REPRODUCE_PQ_OK;
}

static enum vcs_package_reproduce_pq_status pq_sign_limits(size_t sk_len,
                                                           size_t out_cap)
{
    if (sk_len != VCS_PACKAGE_REPRODUCE_PQ_SK_LEN)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT;
    if (out_cap < VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE;
    return VCS_PACKAGE_REPRODUCE_PQ_OK;
}

static void pq_wipe_out(uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t n = VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN;
    *out_len = 0;
    if (out_cap < n)
        n = out_cap;
    if (n != 0)
        memory_cleanse(out, n);
}

static enum vcs_package_reproduce_pq_status
pq_sign_crypto(const struct vcs_package_reproduce_pq *claim, const uint8_t *sk,
               size_t sk_len, uint8_t *out, size_t *out_len)
{
    uint8_t scratch[VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN];
    size_t sig_len = 0;
    enum vcs_package_reproduce_pq_status st = pq_claim_ok(claim);
    bool signed_ok = false;

    memset(scratch, 0, sizeof scratch);
    if (st == VCS_PACKAGE_REPRODUCE_PQ_OK) {
        pq_store(scratch, claim);
        signed_ok = zcl_slhdsa_envelope_sign(
            ZCL_SLHDSA_ENV_SHAKE_192S, VCS_PACKAGE_REPRODUCE_PQ_DOMAIN, scratch,
            VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN, sk, sk_len,
            scratch + VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN,
            VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN, &sig_len);
        if (!signed_ok || sig_len != VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN)
            st = VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE;
    }
    if (st == VCS_PACKAGE_REPRODUCE_PQ_OK &&
        !zcl_slhdsa_envelope_verify(
            ZCL_SLHDSA_ENV_SHAKE_192S, VCS_PACKAGE_REPRODUCE_PQ_DOMAIN, scratch,
            VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN, claim->reproducer_pk,
            VCS_PACKAGE_REPRODUCE_PQ_PK_LEN,
            scratch + VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN,
            VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN))
        st = VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE;
    if (st == VCS_PACKAGE_REPRODUCE_PQ_OK) {
        memcpy(out, scratch, VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN);
        *out_len = VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN;
    }
    memory_cleanse(scratch, sizeof scratch);
    return st;
}

enum vcs_package_reproduce_pq_status
vcs_package_reproduce_pq_sign(const struct vcs_package_reproduce_pq *claim,
                              const uint8_t *sk, size_t sk_len, uint8_t *out,
                              size_t out_cap, size_t *out_len)
{
    enum vcs_package_reproduce_pq_status st;
    if (!pq_ptrs_ok(claim, sk, out, out_len))
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT;
    st = pq_sign_ranges(claim, sk, sk_len, out, out_cap, out_len);
    if (st != VCS_PACKAGE_REPRODUCE_PQ_OK)
        return st;
    st = pq_sign_limits(sk_len, out_cap);
    if (st != VCS_PACKAGE_REPRODUCE_PQ_OK) {
        pq_wipe_out(out, out_cap, out_len);
        return st;
    }
    st = pq_sign_crypto(claim, sk, sk_len, out, out_len);
    if (st != VCS_PACKAGE_REPRODUCE_PQ_OK)
        pq_wipe_out(out, out_cap, out_len);
    return st;
}

static bool pq_pin_absent_ok(const uint8_t *pin, size_t pin_len)
{
    return pin != NULL || pin_len == 0;
}

static enum vcs_package_reproduce_pq_status
pq_verify_ranges(const uint8_t *wire, size_t wire_len, const uint8_t *pin,
                 size_t pin_len, const struct vcs_package_reproduce_pq *out)
{
    struct pq_span s[3];
    s[0].p = wire;
    s[0].n = wire_len;
    s[1].p = pin;
    s[1].n = pin == NULL ? 0u : pin_len;
    s[2].p = out;
    s[2].n = sizeof *out;
    if (pq_any_wrap(s, 3))
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_RANGE;
    if (pq_any_overlap(s, 3))
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_ALIAS;
    return VCS_PACKAGE_REPRODUCE_PQ_OK;
}

static enum vcs_package_reproduce_pq_status
pq_verify_lengths(size_t wire_len, const uint8_t *pin, size_t pin_len)
{
    if (wire_len != VCS_PACKAGE_REPRODUCE_PQ_WIRE_LEN)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT;
    if (pin != NULL && pin_len != VCS_PACKAGE_REPRODUCE_PQ_PK_LEN)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT;
    return VCS_PACKAGE_REPRODUCE_PQ_OK;
}

static enum vcs_package_reproduce_pq_status
pq_verify_pin(const uint8_t *pin, const uint8_t pk[VCS_PACKAGE_REPRODUCE_PQ_PK_LEN])
{
    if (pin == NULL)
        return VCS_PACKAGE_REPRODUCE_PQ_OK;
    if (memcmp(pin, pk, VCS_PACKAGE_REPRODUCE_PQ_PK_LEN) != 0)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_PIN;
    return VCS_PACKAGE_REPRODUCE_PQ_OK;
}

static enum vcs_package_reproduce_pq_status
pq_verify_sig(const uint8_t *wire, const struct vcs_package_reproduce_pq *parsed)
{
    bool ok = zcl_slhdsa_envelope_verify(
        ZCL_SLHDSA_ENV_SHAKE_192S, VCS_PACKAGE_REPRODUCE_PQ_DOMAIN, wire,
        VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN, parsed->reproducer_pk,
        VCS_PACKAGE_REPRODUCE_PQ_PK_LEN,
        wire + VCS_PACKAGE_REPRODUCE_PQ_PAYLOAD_LEN,
        VCS_PACKAGE_REPRODUCE_PQ_SIG_LEN);
    if (!ok)
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_SIGNATURE;
    return VCS_PACKAGE_REPRODUCE_PQ_OK;
}

static enum vcs_package_reproduce_pq_status
pq_verify_body(const uint8_t *wire, size_t wire_len, const uint8_t *pin,
               size_t pin_len, struct vcs_package_reproduce_pq *out)
{
    struct vcs_package_reproduce_pq parsed;
    enum vcs_package_reproduce_pq_status st =
        pq_verify_lengths(wire_len, pin, pin_len);
    if (st != VCS_PACKAGE_REPRODUCE_PQ_OK)
        return st;
    pq_load(&parsed, wire);
    st = pq_claim_ok(&parsed);
    if (st == VCS_PACKAGE_REPRODUCE_PQ_OK)
        st = pq_verify_pin(pin, parsed.reproducer_pk);
    if (st == VCS_PACKAGE_REPRODUCE_PQ_OK)
        st = pq_verify_sig(wire, &parsed);
    if (st == VCS_PACKAGE_REPRODUCE_PQ_OK)
        *out = parsed;
    else
        memory_cleanse(out, sizeof *out);
    memory_cleanse(&parsed, sizeof parsed);
    return st;
}

enum vcs_package_reproduce_pq_status
vcs_package_reproduce_pq_verify(const uint8_t *wire, size_t wire_len,
                                const uint8_t *reproducer_pin, size_t pin_len,
                                struct vcs_package_reproduce_pq *out)
{
    enum vcs_package_reproduce_pq_status st;
    if (wire == NULL || out == NULL || !pq_pin_absent_ok(reproducer_pin, pin_len))
        return VCS_PACKAGE_REPRODUCE_PQ_ERR_ARGUMENT;
    st = pq_verify_ranges(wire, wire_len, reproducer_pin, pin_len, out);
    if (st != VCS_PACKAGE_REPRODUCE_PQ_OK)
        return st;
    return pq_verify_body(wire, wire_len, reproducer_pin, pin_len, out);
}

bool vcs_package_reproduce_pq_matches_repro(
    const struct vcs_package_reproduce_pq *att, const uint8_t source_root[32],
    const uint8_t recipe_root[32], const uint8_t artifact_sha3[32])
{
    if (att == NULL || source_root == NULL || recipe_root == NULL ||
        artifact_sha3 == NULL)
        return false;
    if (pq_claim_ok(att) != VCS_PACKAGE_REPRODUCE_PQ_OK)
        return false;
    if (memcmp(att->source_root, source_root, 32) != 0)
        return false;
    if (memcmp(att->recipe_root, recipe_root, 32) != 0)
        return false;
    return memcmp(att->artifact_sha3, artifact_sha3, 32) == 0;
}
