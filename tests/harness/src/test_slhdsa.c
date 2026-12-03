/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: runs the platform/modules/slhdsa self-test (NIST ACVP vectors,
 * round trips, bit-flip rejection, input validation) as a harness group, and
 * states the verify contract directly from the registered root. */

#include "test/test_core.h"
#include "slhdsa/slhdsa.h"

#include <stdio.h>
#include <string.h>

#define main slhdsa_module_main
#include "../../../platform/modules/slhdsa/tests/test_slhdsa.c"
#undef main

static bool test_slhdsa_counter_random(void *context, uint8_t *out, size_t len)
{
    (void)context;
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(i * 7u + 3u);
    return true;
}

/* NIST ACVP-Server c719d09ba78c58c8a2083f0967c23fafb2e088bc,
 * gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json,
 * parameterSet SLH-DSA-SHAKE-256s, tgId 10, tcId 91.
 * Seed order is skSeed || skPrf || pkSeed (FIPS 205 Algorithm 18).
 * https://github.com/usnistgov/ACVP-Server/blob/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json
 */
static int slhdsa_256s_acvp_keygen(void)
{
    static const char seed_hex[] =
        "FF5F8FB96649E664D83377719C089390AF3372B8CE8FB1CDB5BC309FFA4C5B9C"
        "3EFB56E7B995742825B3E54F49C262BEEA0E448D0ACD9C583895A7D43F73D755"
        "0251DB115F174D2470AF15CC57A75ED71F4A28A9D544CFFEE9DBF3FFE1788F52";
    static const char pk_hex[] =
        "0251DB115F174D2470AF15CC57A75ED71F4A28A9D544CFFEE9DBF3FFE1788F52"
        "343F3C942F389822CB5DB8C5FC21E4E7FB7B5BECD5B1F1655C8DB8755AF5B4D6";
    static const char sk_hex[] =
        "FF5F8FB96649E664D83377719C089390AF3372B8CE8FB1CDB5BC309FFA4C5B9C"
        "3EFB56E7B995742825B3E54F49C262BEEA0E448D0ACD9C583895A7D43F73D755"
        "0251DB115F174D2470AF15CC57A75ED71F4A28A9D544CFFEE9DBF3FFE1788F52"
        "343F3C942F389822CB5DB8C5FC21E4E7FB7B5BECD5B1F1655C8DB8755AF5B4D6";
    int failures = 0;
    TEST("slhdsa SHAKE-256s: NIST ACVP keyGen tgId 10 tcId 91") {
        uint8_t seed[96], pk[64], sk[128], expected_pk[64], expected_sk[128];
        size_t seed_len, pk_len, sk_len;
        ASSERT(decode_field(seed_hex, seed, sizeof seed, &seed_len));
        ASSERT(decode_field(pk_hex, expected_pk, sizeof expected_pk, &pk_len));
        ASSERT(decode_field(sk_hex, expected_sk, sizeof expected_sk, &sk_len));
        ASSERT(seed_len == sizeof seed && pk_len == sizeof pk && sk_len == sizeof sk);
        ASSERT(zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_256S,
            seed, seed_len, pk, sizeof pk, sk, sizeof sk) == ZCL_SLHDSA_OK);
        ASSERT(memcmp(pk, expected_pk, sizeof pk) == 0);
        ASSERT(memcmp(sk, expected_sk, sizeof sk) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int slhdsa_verify_contract(void)
{
    int failures = 0;
    TEST("slhdsa verify: accepts a valid signature, rejects every altered input") {
        static uint8_t pk[ZCL_SLHDSA_MAX_PUBLIC_KEY_SIZE];
        static uint8_t sk[ZCL_SLHDSA_MAX_SECRET_KEY_SIZE];
        static uint8_t sig[ZCL_SLHDSA_MAX_SIGNATURE_SIZE];
        const enum zcl_slhdsa_param param = ZCL_SLHDSA_SHAKE_128S;
        const size_t pl = zcl_slhdsa_public_key_size(param);
        const size_t sl = zcl_slhdsa_signature_size(param);
        const uint8_t msg[] = { 'z', 'r', 's', '1' };
        const uint8_t ctx[] = { 'c', 't', 'x' };
        const size_t kl = zcl_slhdsa_secret_key_size(param);
        enum zcl_slhdsa_status st = zcl_slhdsa_keygen(
            param, test_slhdsa_counter_random, nullptr, pk, pl, sk, kl);
        ASSERT(st == ZCL_SLHDSA_OK);
        st = zcl_slhdsa_sign_deterministic(param, sk, kl, msg, sizeof msg, ctx,
                                           sizeof ctx, sig, sl);
        ASSERT(st == ZCL_SLHDSA_OK);
        st = zcl_slhdsa_verify(param, pk, pl, msg, sizeof msg, ctx, sizeof ctx,
                               sig, sl);
        ASSERT(st == ZCL_SLHDSA_OK);
        st = zcl_slhdsa_verify(param, pk, pl, msg, sizeof msg - 1, ctx,
                               sizeof ctx, sig, sl);
        ASSERT(st == ZCL_SLHDSA_ERR_VERIFY);
        st = zcl_slhdsa_verify(param, pk, pl, msg, sizeof msg, ctx,
                               sizeof ctx - 1, sig, sl);
        ASSERT(st == ZCL_SLHDSA_ERR_VERIFY);
        st = zcl_slhdsa_verify(param, pk, pl, msg, sizeof msg, ctx, sizeof ctx,
                               sig, sl - 1);
        ASSERT(st == ZCL_SLHDSA_ERR_LENGTH);
        sig[sl / 2] ^= 1u;
        st = zcl_slhdsa_verify(param, pk, pl, msg, sizeof msg, ctx, sizeof ctx,
                               sig, sl);
        ASSERT(st == ZCL_SLHDSA_ERR_VERIFY);
        PASS();
    } _test_next:;
    return failures;
}

int test_slhdsa(void);
int test_slhdsa(void)
{
    int failures = 0;
    TEST("slhdsa module: NIST vectors, round trips, bit flips, validation") {
        ASSERT(slhdsa_module_main() == 0);
        PASS();
    } _test_next:;
    failures += slhdsa_256s_acvp_keygen();
    failures += slhdsa_verify_contract();
    return failures;
}
