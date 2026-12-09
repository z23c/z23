/* purpose: Pure C23 Orchard PostNu6_3 action witness synthesis and Halo2 bundle prover. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_circuit.h"
#include "ironwood_circuit_commit.h"
#include "ironwood_circuit_gadgets.h"
#include "ironwood_circuit_pk.h"
#include "ironwood_halo2_prover.h"
#include "util/safe_alloc.h"
#include "base/cleanse.h"
#include <stdlib.h>
#include <string.h>

static struct zcl_result iw_parse_pt(const uint8_t xb[32], const uint8_t yb[32],
                                     struct pallas_affine *out) {
    struct zcl_result res = pallas_fp_read(&out->x, xb);
    if (!res.ok) return res;
    res = pallas_fp_read(&out->y, yb);
    if (!res.ok) return res;
    out->infinity = iw_fp_is_zero(&out->x) && iw_fp_is_zero(&out->y);
    return ZCL_OK;
}

struct iw_parsed_action {
    struct pallas_fp path[32];
    uint32_t pos;
    struct pallas_affine gd_old, pkd_old, cm_old, ak_p, gd_new, pkd_new;
    struct pallas_fp v_old, v_new, rho_old, psi_old, nk, psi_new, anchor;
    struct pallas_fq rcm_old, alpha, rivk, rcm_new, rcv;
    uint64_t v_old_u64, v_new_u64;
    bool enable_spends, enable_outputs, disable_cross;
};

static struct zcl_result iw_parse_points(const struct ironwood_action_witness_input *in,
                                         struct iw_parsed_action *p) {
    struct zcl_result r = iw_parse_pt(in->g_d_old_x, in->g_d_old_y, &p->gd_old);
    if (!r.ok) return r;
    r = iw_parse_pt(in->pk_d_old_x, in->pk_d_old_y, &p->pkd_old);
    if (!r.ok) return r;
    r = iw_parse_pt(in->cm_old_x, in->cm_old_y, &p->cm_old);
    if (!r.ok) return r;
    r = iw_parse_pt(in->ak_x, in->ak_y, &p->ak_p);
    if (!r.ok) return r;
    r = iw_parse_pt(in->g_d_new_x, in->g_d_new_y, &p->gd_new);
    if (!r.ok) return r;
    return iw_parse_pt(in->pk_d_new_x, in->pk_d_new_y, &p->pkd_new);
}

static struct zcl_result iw_parse_scalars(const struct ironwood_action_witness_input *in,
                                          struct iw_parsed_action *p) {
    struct zcl_result r = pallas_fp_read(&p->rho_old, in->rho_old);
    if (!r.ok) return r;
    r = pallas_fp_read(&p->psi_old, in->psi_old);
    if (!r.ok) return r;
    r = pallas_fp_read(&p->nk, in->nk);
    if (!r.ok) return r;
    r = pallas_fp_read(&p->psi_new, in->psi_new);
    if (!r.ok) return r;
    r = pallas_fp_read(&p->anchor, in->anchor);
    if (!r.ok) return r;
    r = pallas_fq_read(&p->rcm_old, in->rcm_old);
    if (!r.ok) return r;
    r = pallas_fq_read(&p->alpha, in->alpha);
    if (!r.ok) return r;
    r = pallas_fq_read(&p->rivk, in->rivk);
    if (!r.ok) return r;
    r = pallas_fq_read(&p->rcm_new, in->rcm_new);
    if (!r.ok) return r;
    return pallas_fq_read(&p->rcv, in->rcv);
}

static struct zcl_result iw_parse_action(const struct ironwood_action_witness_input *in,
                                         struct iw_parsed_action *p) {
    for (size_t i = 0u; i < 32u; i++) {
        struct zcl_result r = pallas_fp_read(&p->path[i], in->path[i]);
        if (!r.ok) return r;
    }
    p->pos = in->pos;
    struct zcl_result r = iw_parse_points(in, p);
    if (!r.ok) return r;
    r = iw_parse_scalars(in, p);
    if (!r.ok) return r;
    p->v_old_u64 = in->v_old;
    p->v_new_u64 = in->v_new;
    p->v_old = iw_fp_u64(in->v_old);
    p->v_new = iw_fp_u64(in->v_new);
    p->enable_spends = in->enable_spends;
    p->enable_outputs = in->enable_outputs;
    p->disable_cross = in->disable_cross_address;
    return ZCL_OK;
}

static void iw_synth_final_checks(struct iw_grid *g, const struct iw_parsed_action *p,
                                  struct pallas_fp v_mag, struct pallas_fp v_sign,
                                  struct pallas_fp root, struct pallas_fp en_sp,
                                  struct pallas_fp en_out, struct pallas_fp dis_xa) {
    size_t r = iw_next_reg(g);
    g->adv[0][r] = p->v_old;
    g->adv[1][r] = p->v_new;
    g->adv[2][r] = v_mag;
    g->adv[3][r] = v_sign;
    g->adv[4][r] = root;
    g->adv[5][r] = p->anchor;
    g->adv[6][r] = en_sp;
    g->adv[7][r] = en_out;

    size_t rx = iw_next_reg(g);
    struct pallas_fp old_c[4] = {p->gd_old.x, p->gd_old.y, p->pkd_old.x, p->pkd_old.y};
    struct pallas_fp new_c[4] = {p->gd_new.x, p->gd_new.y, p->pkd_new.x, p->pkd_new.y};
    struct pallas_fp zero = iw_fp_u64(0u), one = iw_fp_u64(1u);
    for (size_t i = 0u; i < 4u; i++) {
        g->adv[0][rx + i] = dis_xa;
        g->adv[1][rx + i] = zero;
        g->adv[2][rx + i] = dis_xa;
        g->adv[3][rx + i] = one;
        g->adv[4][rx + i] = old_c[i];
        g->adv[5][rx + i] = new_c[i];
        g->adv[6][rx + i] = one;
        g->adv[7][rx + i] = one;
        g->adv[8][rx + i] = dis_xa;
        g->adv[9][rx + i] = dis_xa;
    }
}

static struct zcl_result iw_synth_body_part1(struct iw_grid *g, const struct iw_parsed_action *p,
                                             struct pallas_fp *root_out,
                                             struct pallas_fp *v_mag_out,
                                             struct pallas_fp *v_sign_out,
                                             struct pallas_affine *cv_out,
                                             struct pallas_fp *nf_out,
                                             struct pallas_affine *rk_out) {
    iw_assign_free(g, 0u, p->psi_old);
    iw_assign_free(g, 0u, p->rho_old);
    iw_witness_pt(g, p->cm_old);
    iw_witness_pt(g, p->gd_old);
    iw_witness_pt(g, p->ak_p);
    iw_assign_free(g, 0u, p->nk);
    iw_assign_free(g, 0u, p->v_old);
    iw_assign_free(g, 0u, p->v_new);

    struct zcl_result res = iw_synth_merkle(g, p->cm_old.x, p->path, p->pos, root_out);
    if (!res.ok) return res;

    struct pallas_fp one = iw_fp_u64(1u);
    if (p->v_old_u64 >= p->v_new_u64) {
        *v_mag_out = iw_fp_u64(p->v_old_u64 - p->v_new_u64);
        *v_sign_out = one;
    } else {
        *v_mag_out = iw_fp_u64(p->v_new_u64 - p->v_old_u64);
        iw_fp_neg(v_sign_out, &one);
    }
    iw_assign_free(g, 9u, *v_mag_out);
    iw_assign_free(g, 9u, *v_sign_out);
    struct pallas_affine v_com, r_com;
    res = iw_mul_fixed_short(g, IW_BASE_VALUE_COMMIT_V, *v_mag_out, *v_sign_out, &v_com);
    if (!res.ok) return res;
    res = iw_mul_fixed_full(g, IW_BASE_VALUE_COMMIT_R, &p->rcv, &r_com);
    if (!res.ok) return res;
    iw_add_complete(g, v_com, r_com, cv_out);

    struct pallas_fp prf_nf, nf_scalar;
    iw_poseidon_hash2(g, p->nk, p->rho_old, &prf_nf);
    iw_add_cell(g, prf_nf, p->psi_old, &nf_scalar);
    struct pallas_affine nf_prod, nf_pt;
    res = iw_mul_fixed_base(g, IW_BASE_NULLIFIER_K, nf_scalar, &nf_prod);
    if (!res.ok) return res;
    iw_add_complete(g, p->cm_old, nf_prod, &nf_pt);
    *nf_out = nf_pt.x;

    struct pallas_affine alpha_com;
    res = iw_mul_fixed_full(g, IW_BASE_SPEND_AUTH_G, &p->alpha, &alpha_com);
    if (!res.ok) return res;
    iw_add_complete(g, alpha_com, p->ak_p, rk_out);
    return ZCL_OK;
}

static struct zcl_result iw_synth_action_fp_body(const struct iw_parsed_action *p,
                                                 struct pallas_fp instances[10],
                                                 struct pallas_fp adv[IW_CIRCUIT_COLS][IW_CIRCUIT_ROWS]) {

    const struct ironwood_sinsemilla_generators *sins = NULL;
    struct zcl_result res = ironwood_sinsemilla_table_get(&sins);
    if (!res.ok) return res;

    memset(adv, 0, sizeof(struct pallas_fp) * IW_CIRCUIT_COLS * IW_CIRCUIT_ROWS);
    struct iw_grid g = {.adv = adv, .reg = 0u, .sins = sins};

    struct pallas_fp root, v_mag, v_sign, nf_old;
    struct pallas_affine cv_net, rk;
    res = iw_synth_body_part1(&g, p, &root, &v_mag, &v_sign, &cv_net, &nf_old, &rk);
    if (!res.ok) return res;

    struct pallas_fp ivk;
    res = iw_synth_commit_ivk(&g, p->ak_p.x, p->nk, &p->rivk, &ivk);
    if (!res.ok) return res;
    struct pallas_affine derived_pkd_old, derived_cm_old, cm_new;
    res = iw_mul_var_base(&g, ivk, p->gd_old, &derived_pkd_old);
    if (!res.ok) return res;
    iw_witness_pt(&g, p->pkd_old);
    iw_constrain_eq(&g);

    res = iw_synth_note_commit(&g, 0u, p->gd_old, p->pkd_old, p->v_old, p->rho_old, p->psi_old,
                               &p->rcm_old, &derived_cm_old);
    if (!res.ok) return res;
    iw_constrain_eq(&g);

    iw_witness_pt(&g, p->gd_new);
    iw_witness_pt(&g, p->pkd_new);
    iw_assign_free(&g, 0u, p->psi_new);
    res = iw_synth_note_commit(&g, 1u, p->gd_new, p->pkd_new, p->v_new, nf_old, p->psi_new,
                               &p->rcm_new, &cm_new);
    if (!res.ok) return res;

    struct pallas_fp en_sp = iw_fp_u64(p->enable_spends ? 1u : 0u);
    struct pallas_fp en_out = iw_fp_u64(p->enable_outputs ? 1u : 0u);
    struct pallas_fp dis_xa = iw_fp_u64(p->disable_cross ? 1u : 0u);
    iw_synth_final_checks(&g, p, v_mag, v_sign, root, en_sp, en_out, dis_xa);
    if (g.reg != IW_CIRCUIT_REGIONS) {
        return ZCL_ERR(-1, "ironwood: circuit region cursor mismatch");
    }

    instances[0] = p->anchor;
    instances[1] = cv_net.x;
    instances[2] = cv_net.y;
    instances[3] = nf_old;
    instances[4] = rk.x;
    instances[5] = rk.y;
    instances[6] = cm_new.x;
    instances[7] = en_sp;
    instances[8] = en_out;
    instances[9] = dis_xa;
    return ZCL_OK;
}

static struct zcl_result iw_synth_action_fp(const struct ironwood_action_witness_input *in,
                                            struct pallas_fp instances[10],
                                            struct pallas_fp adv[IW_CIRCUIT_COLS][IW_CIRCUIT_ROWS]) {
    struct iw_parsed_action p = {0};
    struct zcl_result res = iw_parse_action(in, &p);
    if (res.ok) res = iw_synth_action_fp_body(&p, instances, adv);
    memory_cleanse(&p, sizeof p);
    return res;
}

struct zcl_result ironwood_circuit_synthesize_action_bytes(
    const struct ironwood_action_witness_input *in,
    uint8_t instances_out[10][32],
    uint8_t *advice_out) {
    if (!in || !instances_out) {
        return ZCL_ERR(-1, "ironwood: null synthesize argument");
    }
    struct pallas_fp (*adv)[IW_CIRCUIT_ROWS] = zcl_calloc(IW_CIRCUIT_COLS, sizeof(*adv), "iw_adv");
    if (!adv) return ZCL_ERR(-1, "ironwood: advice alloc failed");
    struct pallas_fp inst[10];
    struct zcl_result res = iw_synth_action_fp(in, inst, adv);
    if (res.ok) {
        for (size_t i = 0u; i < 10u; i++) pallas_fp_write(instances_out[i], &inst[i]);
        if (advice_out) {
            for (size_t c = 0u; c < IW_CIRCUIT_COLS; c++) {
                for (size_t r = 0u; r < IW_CIRCUIT_ROWS; r++) {
                    pallas_fp_write(advice_out + (c * IW_CIRCUIT_ROWS + r) * 32u, &adv[c][r]);
                }
            }
        }
    }
    memory_cleanse(adv, sizeof(*adv) * IW_CIRCUIT_COLS);
    free(adv);
    return res;
}

struct zcl_result ironwood_circuit_prove_bundle(
    const struct ironwood_action_witness_input *actions,
    size_t n_actions,
    uint8_t *proof_out,
    size_t proof_cap,
    size_t *proof_len_out) {
    if (!actions || n_actions == 0u || n_actions > 256u || !proof_out || !proof_len_out) {
        return ZCL_ERR(-1, "ironwood: invalid prove_bundle args");
    }
    size_t need = 2720u + 2272u * n_actions;
    if (proof_cap < need) {
        return ZCL_ERR(-1, "ironwood: proof buffer too small");
    }
    const struct ironwood_proving_key *pk = NULL;
    struct zcl_result res = ironwood_circuit_pk_get(&pk);
    if (!res.ok) return res;

    struct ironwood_action_witness *wits = zcl_calloc(n_actions, sizeof(*wits), "iw_wits");
    if (!wits) return ZCL_ERR(-1, "ironwood: witness array alloc failed");

    for (size_t i = 0u; i < n_actions; i++) {
        res = iw_synth_action_fp(&actions[i], wits[i].instances, wits[i].advice);
        if (!res.ok) {
            memory_cleanse(wits, n_actions * sizeof(*wits));
            free(wits);
            return res;
        }
    }
    res = ironwood_halo2_prove(pk, wits, n_actions, NULL, proof_out, need);
            memory_cleanse(wits, n_actions * sizeof(*wits));
            free(wits);
    if (res.ok) *proof_len_out = need;
    return res;
}
