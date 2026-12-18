/* purpose: Verify native Ironwood key derivation, Bech32m ziron1 addresses and RedPallas signing. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "chain/chainparams.h"
#include "primitives/transaction_v6_wire.h"
#include "services/ironwood_address.h"
#include "services/ironwood_keys.h"
#include "services/ironwood_public_recipient.h"
#include "services/ironwood_sign.h"
#include "services/ironwood_spend_auth.h"
#include "base/hex.h"
#include "../../../engine/services/src/ironwood_fq.h"
#include <stdio.h>
#include <string.h>

static size_t read_v6_fixture(const char *path, uint8_t *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(buf, 1, cap, f);
    bool ok = !ferror(f) && feof(f);
    if (fclose(f) != 0) return 0;
    return ok ? n : 0;
}

static bool test_chainparams_hrp_and_seeds(void)
{
    const struct chain_research_descriptor *r1 = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD);
    const struct chain_research_descriptor *r2 = chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD_RELEASE2);
    if (!r1 || !r2 || !r1->chain || !r2->chain) return false;
    if (strcmp(r1->chain->ironwoodAddressHRP, "ziron") != 0 ||
        strcmp(r2->chain->ironwoodAddressHRP, "ziron") != 0) return false;
    if (r1->chain->nFixedSeeds != 0 || r2->chain->nFixedSeeds != 2) return false;
    static const uint8_t s0[4] = {74, 50, 74, 102};
    static const uint8_t s1[4] = {205, 209, 104, 118};
    if (memcmp(r2->chain->vFixedSeeds[0].addr + 12, s0, 4) != 0 ||
        r2->chain->vFixedSeeds[0].port != 28133) return false;
    return memcmp(r2->chain->vFixedSeeds[1].addr + 12, s1, 4) == 0 &&
           r2->chain->vFixedSeeds[1].port == 28133;
}

static bool test_direct_reward_recovery(const uint8_t ivk[32], const uint8_t want_d0[11])
{
    uint8_t wire[7000];
    size_t n = read_v6_fixture("tests/fixtures/ironwood/direct-reward-note.v6", wire, sizeof wire);
    struct v6_wire_view view;
    if (n != 6054 || v6_core_parse(wire, n, &view) != V6_WIRE_OK || view.ironwood.count != 1)
        return false;
    const uint8_t *act = view.ironwood.actions.data;
    struct ironwood_public_recipient_output out = {0};
    struct ironwood_public_recipient_note note = {0};
    memcpy(out.cmx, act + 96, 32);
    memcpy(out.epk, act + 128, 32);
    memcpy(out.enc_ciphertext, act + 160, 580);
    return ironwood_public_recipient_recover(&out, ivk, act + 32, &note).ok &&
           note.value == UINT64_C(1250000000) &&
           memcmp(note.diversifier, want_d0, 11) == 0;
}

static bool test_orchard_kat_derivation(void)
{
    uint8_t sk0[32] = {0}, sk1[32];
    memset(sk1, 1, sizeof sk1);
    struct ironwood_keyset ks0 = {0}, ks1 = {0};
    struct ironwood_payment_address addr0 = {0};
    uint8_t want_ivk0[32], want_ivk1[32], want_d0[11], want_pkd0[32];
    if (!zcl_hex_decode("a1f875872973ea492de3be5ccecfe5567910244cb602994c5800f68c6438b91b", want_ivk0, 32) ||
        !zcl_hex_decode("691ab09ae9dc56d92d42d0c9fcc349f03288c3c13acf2de137ef1ba21cc4ee37", want_ivk1, 32) ||
        !zcl_hex_decode("cc36601959213b6b0cdb96", want_d0, 11) ||
        !zcl_hex_decode("a75c17c3a668a97f0d6a8c5ce164a518ea9ba9a50ea75191fd861b0ff10e62b0", want_pkd0, 32))
        return false;
    bool ok = ironwood_keyset_derive(sk0, &ks0).ok && ironwood_keyset_derive(sk1, &ks1).ok &&
              memcmp(ks0.ivk, want_ivk0, 32) == 0 && memcmp(ks1.ivk, want_ivk1, 32) == 0 &&
              ironwood_address_derive(ks0.dk, ks0.ivk, 0, &addr0).ok &&
              memcmp(addr0.d, want_d0, 11) == 0 && memcmp(addr0.pk_d, want_pkd0, 32) == 0;
    uint8_t ivk_int[32], dk_int[32], ovk_int[32];
    if (ok) {
        ok = ironwood_fvk_derive_internal(&ks0.fvk, ivk_int, dk_int, ovk_int).ok &&
             memcmp(ivk_int, ks0.ivk, 32) != 0 &&
             test_direct_reward_recovery(ks0.ivk, want_d0);
    }
    ironwood_keyset_wipe(&ks0);
    ironwood_keyset_wipe(&ks1);
    return ok;
}

static bool test_fvk_and_key_rejections(void)
{
    uint8_t sk[32] = {0x09}, ivk[32], dk[32], ovk[32];
    struct ironwood_keyset ks = {0};
    if (!ironwood_keyset_derive(sk, &ks).ok) return false;
    struct ironwood_fvk bad_ak = ks.fvk;
    memset(bad_ak.ak, 0, sizeof bad_ak.ak);
    if (ironwood_fvk_derive_external(&bad_ak, ivk, dk, ovk).ok ||
        ironwood_fvk_derive_internal(&bad_ak, ivk, dk, ovk).ok) return false;
    struct ironwood_fvk bad_rivk = ks.fvk;
    memset(bad_rivk.rivk, 0xff, sizeof bad_rivk.rivk);
    if (ironwood_fvk_derive_internal(&bad_rivk, ivk, dk, ovk).ok) return false;
    uint8_t zero[32] = {0}, alpha[32] = {1}, rsk[32], rk[32];
    bool ok = !ironwood_spend_auth_randomize(zero, alpha, rsk, rk).ok;
    ironwood_keyset_wipe(&ks);
    return ok;
}

static bool test_bech32m_ziron_codec(void)
{
    uint8_t sk[32] = {0x42};
    struct ironwood_keyset ks = {0};
    struct ironwood_payment_address addr = {0}, decoded = {0};
    char encoded[IRONWOOD_ADDRESS_MAX_STR] = {0};
    if (!ironwood_keyset_derive(sk, &ks).ok ||
        !ironwood_address_derive(ks.dk, ks.ivk, 7, &addr).ok ||
        !ironwood_address_encode("ziron", &addr, encoded, sizeof encoded).ok)
        return false;
    if (strncmp(encoded, "ziron1", 6) != 0 || strlen(encoded) != 81) return false;
    if (!ironwood_address_decode(encoded, "ziron", &decoded).ok ||
        memcmp(&addr, &decoded, sizeof addr) != 0)
        return false;
    if (ironwood_address_decode(encoded, "zironsapling", &decoded).ok) return false;
    char bad[IRONWOOD_ADDRESS_MAX_STR];
    memcpy(bad, encoded, sizeof bad);
    bad[strlen(bad) - 1] = (bad[strlen(bad) - 1] == 'q') ? 'p' : 'q';
    if (ironwood_address_decode(bad, "ziron", &decoded).ok) return false;
    struct ironwood_payment_address zero_pk = addr;
    memset(zero_pk.pk_d, 0, sizeof zero_pk.pk_d);
    bool ok = !ironwood_address_encode("ziron", &zero_pk, bad, sizeof bad).ok;
    ironwood_keyset_wipe(&ks);
    return ok;
}

static bool test_redpallas_sign_and_binding(void)
{
    uint8_t sk[32] = {0x11, 0x22, 0x33}, alpha[32] = {0x05, 0x06, 0x07};
    uint8_t rsk[32], rk[32], sighash[32], rng[80], sig[64];
    struct ironwood_keyset ks = {0};
    memset(sighash, 0xa5, sizeof sighash);
    memset(rng, 0x3c, sizeof rng);
    if (!ironwood_keyset_derive(sk, &ks).ok ||
        !ironwood_spend_auth_randomize(ks.ask, alpha, rsk, rk).ok ||
        !ironwood_spend_auth_sign(rsk, sighash, rng, sig).ok ||
        !ironwood_spend_auth_verify(rk, sig, sighash).ok)
        return false;
    sighash[0] ^= 1u;
    if (ironwood_spend_auth_verify(rk, sig, sighash).ok) return false;
    sighash[0] ^= 1u;
    uint8_t rcv0[32] = {0x12, 0x34}, rcv1[32] = {0x56, 0x78}, bsk_bytes[32];
    uint8_t cvs[2][32], bsig[64], zero_bsk[32] = {0}, zero_cv[1][32];
    struct pallas_fq s0, s1, bsk;
    if (!pallas_fq_read(&s0, rcv0).ok || !pallas_fq_read(&s1, rcv1).ok) return false;
    pallas_fq_add(&bsk, &s0, &s1);
    pallas_fq_write(bsk_bytes, &bsk);
    bool ok = ironwood_value_commit(100000, rcv0, cvs[0]).ok &&
              ironwood_value_commit(-50000, rcv1, cvs[1]).ok &&
              ironwood_binding_auth_sign(bsk_bytes, sighash, rng, bsig).ok &&
              ironwood_binding_auth_verify(cvs, 2, 50000, bsig, sighash).ok &&
              !ironwood_binding_auth_verify(cvs, 2, 50001, bsig, sighash).ok &&
              ironwood_value_commit(0, zero_bsk, zero_cv[0]).ok &&
              ironwood_binding_auth_sign(zero_bsk, sighash, rng, bsig).ok &&
              ironwood_binding_auth_verify(zero_cv, 1, 0, bsig, sighash).ok;
    ironwood_keyset_wipe(&ks);
    return ok;
}

#include "services/ironwood_nullifier.h"
#include "services/ironwood_diversify_hash.h"
#include "services/ironwood_note_commitment.h"
#include "services/ironwood_resident_params.h"

static bool test_orchard_nullifier_kat(void)
{
    uint8_t w1[12000], w2[12000], sk0[32] = {0}, nf[32] = {0};
    size_t n1 = read_v6_fixture("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", w1, sizeof w1);
    size_t n2 = read_v6_fixture("tests/fixtures/ironwood/postnu63-h1-reward-withdrawal.v6", w2, sizeof w2);
    struct v6_wire_view v1, v2;
    if (!n1 || !n2 || v6_core_parse(w1, n1, &v1) != V6_WIRE_OK ||
        v6_core_parse(w2, n2, &v2) != V6_WIRE_OK || v1.ironwood.count != 2)
        return false;
    struct ironwood_keyset ks = {0};
    struct ironwood_payment_address addr0 = {0};
    const uint8_t *act1 = v1.ironwood.actions.data + 820;
    struct ironwood_public_recipient_output out = {0};
    struct ironwood_public_recipient_note note = {0};
    memcpy(out.cmx, act1 + 96, 32);
    memcpy(out.epk, act1 + 128, 32);
    memcpy(out.enc_ciphertext, act1 + 160, 580);
    bool ok = ironwood_keyset_derive(sk0, &ks).ok &&
              ironwood_address_derive(ks.dk, ks.ivk, 0, &addr0).ok &&
              ironwood_public_recipient_recover(&out, ks.ivk, act1 + 32, &note).ok;
    struct ironwood_note_commitment_public ncp = { .value = note.value };
    memcpy(ncp.pkd, addr0.pk_d, 32);
    memcpy(ncp.rho, act1 + 32, 32);
    if (ok) ok = ironwood_diversify_hash_public(note.diversifier, ncp.gd).ok &&
                 ironwood_note_derive_public(&ncp, note.rseed, &ncp).ok &&
                 ironwood_derive_nullifier(ks.fvk.nk, &ncp, nf).ok;
    bool matched = false;
    for (size_t i = 0; ok && i < v2.ironwood.count; ++i)
        if (memcmp(nf, v2.ironwood.actions.data + i * 820 + 32, 32) == 0) matched = true;
    ironwood_keyset_wipe(&ks);
    return ok && matched;
}

static bool test_witness_multi_append(struct ironwood_note_witness *w0,
                                      struct ironwood_note_witness *w1,
                                      struct ironwood_note_frontier *fr,
                                      const uint8_t *params, size_t psize)
{
    uint8_t r0[32], r1[32], fa[32];
    for (uint8_t k = 1; k <= 6; ++k) {
        uint8_t leaf[1][32] = {{0}};
        leaf[0][0] = (uint8_t)(10u + k);
        if (!ironwood_witness_append(w0, leaf[0]).ok ||
            !ironwood_witness_append(w1, leaf[0]).ok ||
            !ironwood_note_frontier_extend(fr, leaf, 1, params, psize, fa).ok ||
            !ironwood_witness_root(w0, r0).ok || !ironwood_witness_root(w1, r1).ok ||
            memcmp(r0, fa, 32) != 0 || memcmp(r1, fa, 32) != 0)
            return false;
    }
    return true;
}

static bool test_sinsemilla_witness_kat(void)
{
    uint8_t w1[12000], cmx0[1][32], cmx1[1][32], r0[32], r1[32], want[32], fa[32];
    size_t n1 = read_v6_fixture("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", w1, sizeof w1);
    struct v6_wire_view v1;
    if (!n1 || v6_core_parse(w1, n1, &v1) != V6_WIRE_OK || v1.ironwood.count != 2) return false;
    memcpy(cmx0[0], v1.ironwood.actions.data + 96, 32);
    memcpy(cmx1[0], v1.ironwood.actions.data + 820 + 96, 32);
    struct ironwood_note_frontier fr = {0};
    struct ironwood_note_witness wit0 = {0}, wit1 = {0};
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    if (!zcl_hex_decode("382ccad224a7e382b6e18d38beb6f518ef9a30ea0a0cc259aa9021737d41cf22", want, 32) ||
        !ironwood_witness_init(&wit0, &fr, cmx0[0]).ok ||
        !ironwood_note_frontier_extend(&fr, cmx0, 1, params, psize, fa).ok ||
        !ironwood_witness_init(&wit1, &fr, cmx1[0]).ok ||
        !ironwood_witness_append(&wit0, cmx1[0]).ok ||
        !ironwood_note_frontier_extend(&fr, cmx1, 1, params, psize, fa).ok)
        return false;
    return ironwood_witness_root(&wit0, r0).ok && ironwood_witness_root(&wit1, r1).ok &&
           memcmp(r0, want, 32) == 0 && memcmp(r1, want, 32) == 0 &&
           test_witness_multi_append(&wit0, &wit1, &fr, params, psize);
}

int test_ironwood_keys(void)
{
    if (!test_chainparams_hrp_and_seeds() || !test_orchard_kat_derivation() ||
        !test_fvk_and_key_rejections() || !test_bech32m_ziron_codec() ||
        !test_redpallas_sign_and_binding() || !test_orchard_nullifier_kat() || !test_sinsemilla_witness_kat()) {
        fprintf(stderr, "FAIL: test_ironwood_keys\n");
        return 1;
    }
    return 0;
}
