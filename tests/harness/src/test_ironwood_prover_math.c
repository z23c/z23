/* purpose: Test pure C23 Vesta curve/MSM, Pallas Fp NTT/coset, and Halo2 multiopen+IPA proving. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */

#include "chain/chainparams.h"
#include "keys/key.h"
#include "script/standard.h"
#include "jobs/ironwood_context_auth.h"
#include "primitives/transaction_v6_wire.h"
#include "script/script.h"
#include "script/script_flags.h"
#include "services/ironwood_keys.h"
#include "services/ironwood_multiopen.h"
#include "services/ironwood_multiopen_commitment.h"
#include "services/ironwood_note_frontier.h"
#include "services/ironwood_nullifier.h"
#include "services/ironwood_opening_equation.h"
#include "services/ironwood_postnu63.h"
#include "services/ironwood_public_recipient.h"
#include "services/ironwood_resident_params.h"
#include "services/ironwood_tx_builder.h"
#include "services/ironwood_verification_setup.h"
#include "../../engine/services/src/ironwood_field_accel.h"
#include "../../engine/services/src/ironwood_halo2_open.h"
#include "../../engine/services/src/ironwood_halo2_prover.h"
#include "../../engine/services/src/ironwood_ntt.h"
#include "../../engine/services/src/ironwood_parallel.h"
#include "../../engine/services/src/ironwood_vesta_point.h"

#include "platform/clock.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool check_vesta_roundtrip(const uint8_t *raw, size_t count, struct vesta_affine *out)
{
    for (size_t i = 0; i < count; ++i) {
        struct vesta_affine a;
        struct vesta_point pt;
        uint8_t enc[32] = {0};
        if (!vesta_point_decode(raw + i * 32, &a).ok) return false;
        vesta_point_from_affine(&pt, &a);
        if (!vesta_point_encode(&pt, enc).ok || memcmp(enc, raw + i * 32, 32) != 0)
            return false;
        if (out) out[i] = a;
    }
    return true;
}

static bool check_msm_vs_naive(const struct vesta_affine *bases,
                               const struct pallas_fp *scalars, size_t n)
{
    struct vesta_point msm_pt, naive_pt;
    vesta_point_identity(&naive_pt);
    for (size_t i = 0; i < n; ++i) {
        struct vesta_point bpt, term;
        vesta_point_from_affine(&bpt, &bases[i]);
        vesta_point_mul(&term, &bpt, &scalars[i]);
        vesta_point_add(&naive_pt, &naive_pt, &term);
    }
    uint8_t e1[32] = {0}, e2[32] = {0};
    return vesta_msm_pippenger(bases, scalars, n, &msm_pt).ok &&
           vesta_point_encode(&msm_pt, e1).ok &&
           vesta_point_encode(&naive_pt, e2).ok &&
           memcmp(e1, e2, 32) == 0;
}

static bool test_vesta_generators_and_msm(void)
{
    const uint8_t *gbytes = ironwood_resident_basis.generators[0];
    struct vesta_affine *bases = calloc(2048, sizeof *bases);
    struct pallas_fp *scalars = calloc(2048, sizeof *scalars);
    if (!bases || !scalars) { free(bases); free(scalars); return false; }
    for (size_t i = 0; i < 2048; ++i) scalars[i].limb[0] = (uint64_t)(i + 1u);

    struct vesta_point full_pt;
    uint8_t enc[32] = {0};
    bool ok = check_vesta_roundtrip(gbytes, 2048, bases) &&
              check_vesta_roundtrip(ironwood_resident_basis.u, 1, NULL) &&
              check_vesta_roundtrip(ironwood_resident_basis.w, 1, NULL) &&
              check_msm_vs_naive(bases, scalars, 16) &&
              vesta_msm_pippenger(bases, scalars, 2048, &full_pt).ok &&
              vesta_point_encode(&full_pt, enc).ok && !vesta_point_is_identity(&full_pt);
    free(bases);
    free(scalars);
    return ok;
}

static bool check_coset_vs_horner(const struct pallas_fp *orig, const struct pallas_fp *ext)
{
    struct pallas_fp bad, zero = {{0, 0, 0, 0}};
    memset(&bad, 0xaa, sizeof bad);
    if (pallas_fp_omega(33, &bad).ok || memcmp(&bad, &zero, sizeof bad) != 0) return false;
    struct pallas_fp w14, five = {{5, 0, 0, 0}};
    if (!pallas_fp_omega(14, &w14).ok) return false;
    for (size_t j = 0; j < 8; ++j) {
        struct pallas_fp wj, x, direct;
        pallas_fp_pow_u64(&wj, &w14, (uint64_t)j);
        pallas_fp_mul(&x, &five, &wj);
        pallas_poly_eval(orig, 2048, &x, &direct);
        if (memcmp(&direct, &ext[j], sizeof direct) != 0) return false;
    }
    return true;
}

static bool check_synthetic_div_and_batch_inv(const struct pallas_fp *orig)
{
    struct pallas_fp *q = calloc(2048, sizeof *q);
    if (!q) return false;
    struct pallas_fp z = {{99, 0, 0, 0}}, t = {{12345, 0, 0, 0}};
    struct pallas_fp fz, ft, qt, lhs, rhs, tz;
    pallas_poly_div_x_minus_z(orig, 2048, &z, q);
    pallas_poly_eval(orig, 2048, &z, &fz);
    pallas_poly_eval(orig, 2048, &t, &ft);
    pallas_poly_eval(q, 2048, &t, &qt);
    pallas_fp_sub(&lhs, &ft, &fz);
    pallas_fp_sub(&tz, &t, &z);
    pallas_fp_mul(&rhs, &qt, &tz);
    bool ok = memcmp(&lhs, &rhs, sizeof lhs) == 0;
    free(q);

    struct pallas_fp vals[4] = {{{2,0,0,0}}, {{0,0,0,0}}, {{7,0,0,0}}, {{42,0,0,0}}};
    struct pallas_fp save[4];
    memcpy(save, vals, sizeof vals);
    ok = ok && pallas_fp_batch_invert(vals, 4).ok && pallas_fp_is_zero(&vals[1]);
    for (size_t i = 0; ok && i < 4; ++i) {
        if (i == 1) continue;
        struct pallas_fp prod;
        pallas_fp_mul(&prod, &vals[i], &save[i]);
        if (prod.limb[0] != 1u || (prod.limb[1] | prod.limb[2] | prod.limb[3]) != 0) ok = false;
    }
    return ok;
}

static bool test_ntt_and_coset(void)
{
    static const uint8_t want_omega[32] = {
        0x13,0x78,0xa1,0xad,0x5a,0x54,0x28,0xef,0x4e,0xc2,0xa1,0xaa,0xbc,0x88,0x9b,0x7a,
        0x0b,0x60,0x6d,0x42,0x95,0xd3,0xcb,0x31,0x9e,0x11,0x32,0x5f,0xad,0x50,0x1b,0x18
    };
    struct pallas_fp w11;
    uint8_t got[32] = {0};
    if (!pallas_fp_omega(11, &w11).ok) return false;
    pallas_fp_write(got, &w11);
    if (memcmp(got, want_omega, 32) != 0) return false;

    struct pallas_fp *poly = calloc(2048, sizeof *poly);
    struct pallas_fp *orig = calloc(2048, sizeof *orig);
    struct pallas_fp *ext = calloc(16384, sizeof *ext);
    if (!poly || !orig || !ext) { free(poly); free(orig); free(ext); return false; }
    for (size_t i = 0; i < 2048; ++i) {
        poly[i].limb[0] = (uint64_t)(i * 37u + 13u);
        orig[i] = poly[i];
    }
    bool ok = pallas_ntt_forward(poly, 11).ok && pallas_ntt_inverse(poly, 11).ok &&
              memcmp(poly, orig, 2048 * sizeof *poly) == 0 &&
              pallas_ntt_coset_eval(orig, 2048, 14, ext).ok &&
              check_coset_vs_horner(orig, ext) &&
              pallas_ntt_coset_to_coeffs(ext, 14).ok &&
              memcmp(ext, orig, 2048 * sizeof *orig) == 0 &&
              check_synthetic_div_and_batch_inv(orig);
    free(poly); free(orig); free(ext);
    return ok;
}

static bool test_instance_basis_commitments(void)
{
    const struct ironwood_verification_setup *setup = ironwood_postnu63_verification_setup();
    struct pallas_fp *lag = calloc(IRONWOOD_HALO2_DOMAIN_N, sizeof *lag);
    if (!lag) return false;
    struct pallas_fp zero = {{0, 0, 0, 0}};
    bool ok = true;
    for (size_t row = 0; ok && row < 10u; ++row) {
        memset(lag, 0, IRONWOOD_HALO2_DOMAIN_N * sizeof *lag);
        lag[row].limb[0] = 1u;
        uint8_t wire[32], aff[64];
        ok = pallas_ntt_inverse(lag, IRONWOOD_HALO2_DOMAIN_K).ok &&
             ironwood_halo2_commit_coeff(lag, &zero, wire, aff).ok &&
             memcmp(wire, setup->instance_basis[row], 32) == 0;
    }
    free(lag);
    return ok;
}

static bool verify_multiopen_opening(const struct ironwood_postnu63_stage *stage,
                                     const struct pallas_fp *x,
                                     const struct pallas_fp q_polys[5][IRONWOOD_HALO2_DOMAIN_N],
                                     const struct ironwood_multiopen_commitment items[5])
{
    static const unsigned card[5] = {1, 2, 3, 3, 2};
    static const unsigned ridx[5][3] = {{0}, {0,1}, {0,1,2}, {0,1,3}, {0,2}};
    struct ironwood_postnu63_opening opening = {0};
    if (!ironwood_postnu63_opening_transcript(stage, &opening).ok) return false;

    struct pallas_fp w11, w11_inv, w11_m6, rot[4];
    if (!pallas_fp_omega(11, &w11).ok || !pallas_fp_invert(&w11_inv, &w11).ok) return false;
    pallas_fp_pow_u64(&w11_m6, &w11_inv, 6u);
    rot[0] = *x;
    pallas_fp_mul(&rot[1], x, &w11);
    pallas_fp_mul(&rot[2], x, &w11_inv);
    pallas_fp_mul(&rot[3], x, &w11_m6);

    struct ironwood_multiopen_set sets[5] = {0};
    for (unsigned s = 0; s < 5u; ++s) {
        sets[s].count = card[s];
        memcpy(sets[s].u, opening.set_evaluations[s], 32);
        for (unsigned j = 0; j < card[s]; ++j) {
            struct pallas_fp ev;
            pallas_poly_eval(q_polys[s], IRONWOOD_HALO2_DOMAIN_N, &rot[ridx[s][j]], &ev);
            pallas_fp_write(sets[s].points[j], &rot[ridx[s][j]]);
            pallas_fp_write(sets[s].evaluations[j], &ev);
        }
    }

    uint8_t c_comb[32], v_comb[32], one_x1[32] = {1};
    bool holds = false;
    bool ok = ironwood_multiopen_commitment_fold(items, 5u,
                  stage->proof.buffer + opening.quotient_commitment_offset,
                  one_x1, opening.x4, c_comb).ok &&
              ironwood_multiopen_value(sets, opening.x2, opening.x3, opening.x4, v_comb).ok &&
              ironwood_opening_equation(stage, &ironwood_resident_basis,
                                        c_comb, v_comb, &holds).ok &&
              holds;
    if (!ok) return false;

    /* Tamper with one opening scalar and verify rejection. */
    uint8_t bad_v[32];
    memcpy(bad_v, v_comb, 32);
    bad_v[0] ^= 1u;
    bool bad_holds = true;
    struct zcl_result br = ironwood_opening_equation(stage, &ironwood_resident_basis,
                                                     c_comb, bad_v, &bad_holds);
    return !br.ok || !bad_holds;
}

static bool test_multiopen_ipa_prover(void)
{
    struct pallas_fp (*q_polys)[IRONWOOD_HALO2_DOMAIN_N] =
        calloc(IRONWOOD_MULTIOPEN_SETS, sizeof *q_polys);
    uint8_t *proof = calloc(4992u, 1);
    if (!q_polys || !proof) { free(proof); free(q_polys); return false; }

    static const uint8_t seed[32] = {0x42, 0x23, 0x19, 0x77};
    struct ironwood_halo2_rng rng;
    struct ironwood_halo2_transcript t = {0};
    struct pallas_fp q_blinds[5], x, x1;
    struct ironwood_multiopen_commitment items[5] = {0};

    bool ok = ironwood_halo2_rng_init(&rng, seed).ok && ironwood_halo2_transcript_init(&t).ok;
    for (unsigned s = 0; ok && s < 5u; ++s) {
        for (size_t i = 0; ok && i < IRONWOOD_HALO2_DOMAIN_N; ++i)
            ok = ironwood_halo2_rng_fp(&rng, &q_polys[s][i]).ok;
        uint8_t aff[64];
        items[s].group = s;
        items[s].kind = IRONWOOD_MULTIOPEN_PROOF_POINT;
        if (ok) ok = ironwood_halo2_commit_nonidentity(q_polys[s], &rng, &q_blinds[s],
                                                       items[s].point, aff).ok;
    }
    if (ok) ok = ironwood_halo2_squeeze_scalar(&t, &x).ok &&
                 ironwood_halo2_squeeze_scalar(&t, &x1).ok;

    struct ironwood_postnu63_stage stage = {0};
    if (ok) {
        stage.transcript = t;
        stage.actions = 1u;
        stage.phase = IRONWOOD_POSTNU63_EVAL_X1;
        pallas_fp_write(stage.x, &x);
        pallas_fp_write(stage.x1, &x1);
        zcl_codec_reader_init(&stage.proof, proof, 4992u);
        stage.proof.position = 4000u;

        struct ironwood_proof_writer w = { .buf = proof, .cap = 4992u, .pos = 4000u };
        ok = ironwood_halo2_multiopen_ipa_prove(&t, &w, &rng, &x, q_polys, q_blinds).ok &&
             w.pos == 4992u &&
             verify_multiopen_opening(&stage, &x, q_polys, items);
    }

    free(proof);
    free(q_polys);
    return ok;
}

struct iw_test_utxo_set {
    struct ironwood_tx_t_input ins[2];
};

static bool iw_test_utxo_lookup(const struct uint256 *txid, uint32_t vout,
                                struct utxo_apply_lookup *out, void *user)
{
    const struct iw_test_utxo_set *u = user;
    memset(out, 0, sizeof *out);
    for (size_t i = 0; i < 2; ++i) {
        if (memcmp(txid->data, u->ins[i].prev_hash, 32) == 0 && vout == u->ins[i].prev_n) {
            out->found = true;
            out->value = u->ins[i].value;
            memcpy(out->script, u->ins[i].script_pub_key, u->ins[i].script_len);
            out->script_len = u->ins[i].script_len;
            return true;
        }
    }
    return true;
}

static void iw_make_test_utxos(struct iw_test_utxo_set *u, struct script *chg_spk)
{
    memset(u, 0, sizeof *u);
    for (size_t i = 0; i < 2; ++i) {
        struct privkey sk = {0};
        sk.vch[0] = (uint8_t)(0x11u + i);
        sk.vch[31] = 0x23u;
        sk.fValid = true;
        sk.fCompressed = true;
        struct pubkey pk;
        privkey_get_pubkey(&sk, &pk);
        struct tx_destination dest = { .type = DEST_KEY_ID, .id.key = pubkey_get_id(&pk) };
        struct script spk;
        script_for_destination(&spk, &dest);
        u->ins[i].prev_hash[0] = (uint8_t)(0xa1u + i);
        u->ins[i].prev_n = (uint32_t)i;
        u->ins[i].sequence = 0xffffffffu;
        u->ins[i].value = (i == 0) ? 500000 : 300000;
        memcpy(u->ins[i].script_pub_key, spk.data, spk.size);
        u->ins[i].script_len = spk.size;
        memcpy(u->ins[i].privkey, sk.vch, 32);
        u->ins[i].compressed = true;
        if (i == 0) *chg_spk = spk;
    }
}

static bool iw_recover_tx1_note(const struct transaction *tx1, const uint8_t ivk[32],
                                const struct ironwood_note_frontier *empty_f,
                                struct ironwood_public_recipient_note *rec,
                                struct ironwood_note_witness *wit,
                                uint8_t rho0[32], uint8_t anchor2[32])
{
    struct v6_wire_view v1;
    if (v6_core_parse(tx1->v6_wire.data, tx1->v6_wire.size, &v1) != V6_WIRE_OK ||
        v1.ironwood.count != 2u) return false;
    const uint8_t *a0 = v1.ironwood.actions.data;
    const uint8_t *a1 = a0 + 820u;
    memcpy(rho0, a0 + 32u, 32u);
    struct ironwood_public_recipient_output wire_o0;
    memcpy(wire_o0.cmx, a0 + 96u, 32u);
    memcpy(wire_o0.epk, a0 + 128u, 32u);
    memcpy(wire_o0.enc_ciphertext, a0 + 160u, 580u);
    return ironwood_public_recipient_recover(&wire_o0, ivk, rho0, rec).ok &&
           rec->value == 600000u && rec->memo[0] == 'I' && rec->memo[1] == 'W' &&
           ironwood_witness_init(wit, empty_f, wire_o0.cmx).ok &&
           ironwood_witness_append(wit, a1 + 96u).ok &&
           ironwood_witness_root(wit, anchor2).ok;
}

static bool iw_run_tx2_shielded_spend(uint32_t branch, unsigned int flags,
                                      const uint8_t sk_bytes[32],
                                      const struct ironwood_keyset *ks,
                                      const struct ironwood_payment_address *pa,
                                      const struct script *chg_spk,
                                      const struct ironwood_public_recipient_note *rec,
                                      const struct ironwood_note_witness *wit,
                                      const uint8_t rho0[32], const uint8_t anchor2[32])
{
    uint8_t int_ivk[32], int_dk[32], int_ovk[32];
    struct ironwood_payment_address chg_pa = {0};
    if (!ironwood_fvk_derive_internal(&ks->fvk, int_ivk, int_dk, int_ovk).ok ||
        !ironwood_address_derive(int_dk, int_ivk, 1u, &chg_pa).ok) return false;

    struct ironwood_tx_spend sp2 = { .value = 600000, .pos = (uint32_t)wit->position };
    memcpy(sp2.sk, sk_bytes, 32);
    memcpy(sp2.diversifier, rec->diversifier, 11);
    memcpy(sp2.pk_d, pa->pk_d, 32);
    memcpy(sp2.rho, rho0, 32);
    memcpy(sp2.rseed, rec->rseed, 32);
    memcpy(sp2.path, wit->auth_path, sizeof sp2.path);

    struct ironwood_tx_t_output t_out2 = {
        .value = 200000, .script_pub_key = chg_spk->data, .script_len = chg_spk->size
    };
    struct ironwood_tx_output iw_outs2[2] = {
        { .value = 250000, .has_ovk = true },
        { .value = 149900, .has_ovk = true }
    };
    memcpy(iw_outs2[0].diversifier, pa->d, 11);
    memcpy(iw_outs2[0].pk_d, pa->pk_d, 32);
    memcpy(iw_outs2[0].ovk, ks->ovk, 32);
    memcpy(iw_outs2[1].diversifier, chg_pa.d, 11);
    memcpy(iw_outs2[1].pk_d, chg_pa.pk_d, 32);
    memcpy(iw_outs2[1].ovk, int_ovk, 32);

    struct ironwood_tx_build_request req2 = {
        .branch_id = branch, .lock_time = 0, .expiry_height = 60,
        .t_outputs = &t_out2, .n_t_outputs = 1,
        .iw_spends = &sp2, .n_iw_spends = 1,
        .iw_outputs = iw_outs2, .n_iw_outputs = 2,
        .enable_spends = true, .enable_outputs = true,
    };
    memcpy(req2.anchor, anchor2, 32);
    struct transaction tx2;
    transaction_init(&tx2);
    uint64_t t2_0 = clock_now_monotonic_ns();
    bool ok = ironwood_tx_build(&req2, &tx2).ok;
    uint64_t t2_1 = clock_now_monotonic_ns();
    if (ok) {
        ok = ironwood_context_authenticate(&tx2, branch, flags, NULL, NULL) ==
                 IRONWOOD_CONTEXT_COMPONENTS_OK;
    }
    uint64_t t2_2 = clock_now_monotonic_ns();
    printf("INFO: ironwood warm 2-action tx_build=%.1f ms, verify=%.1f ms\n",
           (double)(t2_1 - t2_0) / 1e6, (double)(t2_2 - t2_1) / 1e6);
    transaction_free(&tx2);
    return ok;
}

static bool test_v6_tx_builder_e2e(void)
{
    if (!chain_research_profile_select(CHAIN_RESEARCH_IRONWOOD_RELEASE2)) return false;
    const struct chain_research_descriptor *d = chain_research_profile_current();
    uint32_t branch = (d && d->release) ? d->release->signing_branch_id : 0u;
    struct iw_test_utxo_set u;
    struct script chg_spk = {0};
    iw_make_test_utxos(&u, &chg_spk);

    uint8_t sk_bytes[32] = {0x55, 0x23, 0x77, 0x99}, empty_root[32];
    struct ironwood_keyset ks = {0};
    struct ironwood_payment_address pa = {0};
    size_t psize = 0;
    const uint8_t *params = ironwood_resident_merkle_parameters(&psize);
    struct ironwood_note_frontier empty_f = {0};
    bool ok = branch != 0u && ironwood_keyset_derive(sk_bytes, &ks).ok &&
              ironwood_address_derive(ks.dk, ks.ivk, 0u, &pa).ok &&
              ironwood_note_frontier_extend(&empty_f, NULL, 0, params, psize, empty_root).ok;

    struct ironwood_tx_t_output t_out1 = {
        .value = 199900, .script_pub_key = chg_spk.data, .script_len = chg_spk.size
    };
    struct ironwood_tx_output iw_out1 = { .value = 600000, .has_ovk = true };
    memcpy(iw_out1.diversifier, pa.d, 11);
    memcpy(iw_out1.pk_d, pa.pk_d, 32);
    memcpy(iw_out1.ovk, ks.ovk, 32);
    iw_out1.memo[0] = 'I'; iw_out1.memo[1] = 'W';

    struct ironwood_tx_build_request req1 = {
        .branch_id = branch, .lock_time = 0, .expiry_height = 50,
        .t_inputs = u.ins, .n_t_inputs = 2,
        .t_outputs = &t_out1, .n_t_outputs = 1,
        .iw_outputs = &iw_out1, .n_iw_outputs = 1,
        .enable_spends = true, .enable_outputs = true,
    };
    memcpy(req1.anchor, empty_root, 32);

    struct transaction tx1;
    transaction_init(&tx1);
    unsigned int flags = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    uint64_t t1_0 = clock_now_monotonic_ns();
    if (ok) ok = ironwood_tx_build(&req1, &tx1).ok;
    uint64_t t1_1 = clock_now_monotonic_ns();
    if (ok) ok = ironwood_context_authenticate(&tx1, branch, flags, iw_test_utxo_lookup, &u) ==
                     IRONWOOD_CONTEXT_COMPONENTS_OK;
    uint64_t t1_2 = clock_now_monotonic_ns();
    printf("INFO: ironwood cold 2-action tx_build(incl PK)=%.1f ms, verify=%.1f ms\n",
           (double)(t1_1 - t1_0) / 1e6, (double)(t1_2 - t1_1) / 1e6);

    struct ironwood_public_recipient_note rec = {0};
    struct ironwood_note_witness wit = {0};
    uint8_t rho0[32] = {0}, anchor2[32] = {0};
    if (ok) ok = iw_recover_tx1_note(&tx1, ks.ivk, &empty_f, &rec, &wit, rho0, anchor2);
    if (ok) ok = iw_run_tx2_shielded_spend(branch, flags, sk_bytes, &ks, &pa, &chg_spk,
                                           &rec, &wit, rho0, anchor2);

    transaction_free(&tx1);
    ironwood_keyset_wipe(&ks);
    chain_params_select(CHAIN_MAIN);
    return ok;
}

static bool test_accel_and_determinism(void)
{
    if (!iw_accel_self_test().ok) return false;
    struct pallas_fp (*q_polys)[IRONWOOD_HALO2_DOMAIN_N] =
        calloc(IRONWOOD_MULTIOPEN_SETS, sizeof *q_polys);
    uint8_t *p1 = calloc(4992u, 1), *p2 = calloc(4992u, 1);
    if (!q_polys || !p1 || !p2) { free(p2); free(p1); free(q_polys); return false; }

    static const uint8_t seed[32] = {0x91, 0x23, 0x55, 0xaa};
    struct pallas_fp q_blinds[5] = {0}, x = {{77, 0, 0, 0}};
    for (unsigned s = 0; s < 5u; ++s) {
        q_blinds[s].limb[0] = (uint64_t)(s + 11u);
        for (size_t i = 0; i < IRONWOOD_HALO2_DOMAIN_N; ++i)
            q_polys[s][i].limb[0] = (uint64_t)((s + 1u) * (i + 3u));
    }

    struct ironwood_halo2_rng r1, r2;
    struct ironwood_halo2_transcript t1 = {0}, t2 = {0};
    struct ironwood_proof_writer w1 = { .buf = p1, .cap = 4992u, .pos = 4000u };
    struct ironwood_proof_writer w2 = { .buf = p2, .cap = 4992u, .pos = 4000u };

    ironwood_prover_set_threads(1u);
    bool ok = ironwood_halo2_rng_init(&r1, seed).ok &&
              ironwood_halo2_transcript_init(&t1).ok &&
              ironwood_halo2_multiopen_ipa_prove(&t1, &w1, &r1, &x, q_polys, q_blinds).ok;
    ironwood_prover_set_threads(0u);
    if (ok) {
        ok = ironwood_halo2_rng_init(&r2, seed).ok &&
             ironwood_halo2_transcript_init(&t2).ok &&
             ironwood_halo2_multiopen_ipa_prove(&t2, &w2, &r2, &x, q_polys, q_blinds).ok &&
             w1.pos == w2.pos && memcmp(p1, p2, 4992u) == 0;
    }
    free(p2); free(p1); free(q_polys);
    return ok;
}

int test_ironwood_prover_math(void)
{
    int failures = 0;
    printf("INFO: ironwood prover accel: %s (%u threads)\n",
           iw_accel_tier_name(), ironwood_prover_threads());
    if (!test_accel_and_determinism()) {
        fprintf(stderr, "FAIL: test_ironwood_prover_math: accel_and_determinism\n");
        failures++;
    }
    if (!test_vesta_generators_and_msm()) {
        fprintf(stderr, "FAIL: test_ironwood_prover_math: vesta_generators_and_msm\n");
        failures++;
    }
    if (!test_ntt_and_coset()) {
        fprintf(stderr, "FAIL: test_ironwood_prover_math: ntt_and_coset\n");
        failures++;
    }
    if (!test_instance_basis_commitments()) {
        fprintf(stderr, "FAIL: test_ironwood_prover_math: instance_basis_commitments\n");
        failures++;
    }
    if (!test_multiopen_ipa_prover()) {
        fprintf(stderr, "FAIL: test_ironwood_prover_math: multiopen_ipa_prover\n");
        failures++;
    }
    if (!test_v6_tx_builder_e2e()) {
        fprintf(stderr, "FAIL: test_ironwood_prover_math: v6_tx_builder_e2e\n");
        failures++;
    }
    if (failures == 0)
        printf("PASS: test_ironwood_prover_math (6/6 suites)\n");
    return failures;
}
