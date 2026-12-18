/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Content-addressed distributed C23 translation-unit build DAG,
 *          sticky encrypted-worker HRW partitioning, Ed25519 TU receipts,
 *          commutative Merkle build proofs, and divergence detection. */

#include "vcs/zcode_tu_dag.h"

#include "zcode_factory_internal.h"

#include "base/bytes.h"

#include "crypto/common.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"

#include <limits.h>
#include <string.h>

#define ZCTU_MAGIC "ZCTR"
#define ZCTU_RTT_BUCKET_US INT64_C(10000)

const char *vcs_zcode_tu_result_string(enum vcs_zcode_tu_result result)
{
    static const char *const k_names[] = {
        [VCS_ZCODE_TU_OK] = "ok",
        [VCS_ZCODE_TU_BAD_INPUT] = "bad-input",
        [VCS_ZCODE_TU_BAD_ACTION] = "bad-action",
        [VCS_ZCODE_TU_BAD_WIRE] = "bad-wire",
        [VCS_ZCODE_TU_BAD_SIGNATURE] = "bad-signature",
        [VCS_ZCODE_TU_DUPLICATE_ACTION] = "duplicate-action",
        [VCS_ZCODE_TU_NO_ENCRYPTED_WORKER] = "no-encrypted-worker",
        [VCS_ZCODE_TU_UNAUTHORIZED_WORKER] = "unauthorized-worker",
        [VCS_ZCODE_TU_STALE_RECEIPT] = "stale-receipt",
        [VCS_ZCODE_TU_UNKNOWN_ACTION] = "unknown-action",
        [VCS_ZCODE_TU_TOOLCHAIN_MISMATCH] = "toolchain-mismatch",
        [VCS_ZCODE_TU_WORKER_EQUIVOCATION] = "worker-equivocation",
        [VCS_ZCODE_TU_DIVERGENCE] = "build-divergence",
        [VCS_ZCODE_TU_INCOMPLETE] = "build-incomplete",
    };
    return (unsigned)result < sizeof(k_names) / sizeof(k_names[0])
        ? k_names[result] : "unknown";
}

static bool zctu_valid_seg(const char *s, size_t n)
{
    if (n == 0)
        return false;
    if (n == 1u && s[0] == '.')
        return false;
    return !(n == 2u && s[0] == '.' && s[1] == '.');
}

static bool zctu_valid_c_path(const char *path, size_t max_buf)
{
    size_t len = strnlen(path, max_buf);
    if (len < 3u || len >= max_buf || path[0] == '/' ||
        path[len - 2u] != '.' || path[len - 1u] != 'c')
        return false;
    size_t start = 0;
    for (size_t i = 0; i <= len; i++) {
        unsigned char c = (unsigned char)path[i];
        if (i < len && (c < 0x20u || c == 0x7fu || c == '\\'))
            return false;
        if (i == len || c == '/') {
            if (!zctu_valid_seg(path + start, i - start))
                return false;
            start = i + 1u;
        }
    }
    return true;
}

enum vcs_zcode_tu_result vcs_zcode_tu_action_validate(
    const struct vcs_zcode_tu_action_v1 *action)
{
    if (!action)
        return VCS_ZCODE_TU_BAD_INPUT;
    if (action->schema_version != VCS_ZCODE_TU_DAG_VERSION ||
        !zcl_bytes_any_set(action->toolchain_capsule_root, 32u) ||
        !zcl_bytes_any_set(action->flags_root, 32u) ||
        !zcl_bytes_any_set(action->source_sha3, 32u) ||
        !zcl_bytes_any_set(action->header_closure_root, 32u) ||
        !zctu_valid_c_path(action->rel_path, sizeof(action->rel_path)))
        return VCS_ZCODE_TU_BAD_ACTION;
    return VCS_ZCODE_TU_OK;
}

enum vcs_zcode_tu_result vcs_zcode_tu_action_root(
    const struct vcs_zcode_tu_action_v1 *action, uint8_t out_root[32])
{
    if (out_root)
        memset(out_root, 0, 32u);
    if (!action || !out_root)
        return VCS_ZCODE_TU_BAD_INPUT;
    enum vcs_zcode_tu_result vr = vcs_zcode_tu_action_validate(action);
    if (vr != VCS_ZCODE_TU_OK)
        return vr;
    uint8_t ver_le[2], plen_le[2];
    size_t plen = strlen(action->rel_path);
    WriteLE16(ver_le, action->schema_version);
    WriteLE16(plen_le, (uint16_t)plen);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)VCS_ZCODE_TU_ACTION_DOMAIN,
                   strlen(VCS_ZCODE_TU_ACTION_DOMAIN));
    sha3_256_write(&ctx, ver_le, sizeof(ver_le));
    sha3_256_write(&ctx, action->toolchain_capsule_root, 32u);
    sha3_256_write(&ctx, action->flags_root, 32u);
    sha3_256_write(&ctx, action->source_sha3, 32u);
    sha3_256_write(&ctx, action->header_closure_root, 32u);
    sha3_256_write(&ctx, plen_le, sizeof(plen_le));
    sha3_256_write(&ctx, (const uint8_t *)action->rel_path, plen);
    sha3_256_finalize(&ctx, out_root);
    return VCS_ZCODE_TU_OK;
}

/* ── Sticky encrypted-worker HRW partitioning ─────────────────────── */

static bool zctu_worker_usable(const struct vcs_zcode_tu_worker_v1 *w)
{
    return w->noise_established && zcl_bytes_any_set(w->worker_pubkey, 32u) &&
           zcl_bytes_any_set(w->noise_fingerprint, 32u);
}

static uint16_t zctu_worker_weight(uint16_t w)
{
    if (w == 0)
        return 1u;
    return w > VCS_ZCODE_TU_WORKER_WEIGHT_CAP
        ? (uint16_t)VCS_ZCODE_TU_WORKER_WEIGHT_CAP : w;
}

static void zctu_worker_hrw_best(const struct vcs_zcode_tu_action_v1 *action,
                                 const struct vcs_zcode_tu_worker_v1 *worker,
                                 uint8_t best_out[32])
{
    uint16_t slots = zctu_worker_weight(worker->weight);
    size_t plen = strlen(action->rel_path);
    memset(best_out, 0, 32u);
    for (uint16_t s = 0; s < slots; s++) {
        uint8_t slot_le[2], digest[32];
        WriteLE16(slot_le, s);
        struct sha3_256_ctx ctx;
        sha3_256_init(&ctx);
        sha3_256_write(&ctx, (const uint8_t *)VCS_ZCODE_TU_HRW_DOMAIN,
                       strlen(VCS_ZCODE_TU_HRW_DOMAIN));
        sha3_256_write(&ctx, action->toolchain_capsule_root, 32u);
        sha3_256_write(&ctx, (const uint8_t *)action->rel_path, plen);
        sha3_256_write(&ctx, worker->noise_fingerprint, 32u);
        sha3_256_write(&ctx, slot_le, sizeof(slot_le));
        sha3_256_finalize(&ctx, digest);
        if (s == 0 || memcmp(digest, best_out, 32u) > 0)
            memcpy(best_out, digest, 32u);
    }
}

struct zctu_worker_rank {
    int transport_tier; /* 2 = direct Noise/TCP, 1 = Noise over Tor */
    int64_t time_cost; /* RTT bucket or predicted completion, lower wins */
    uint8_t hrw[32];    /* sticky weighted SHA3-256 score, higher wins */
};

static bool zctu_rank_better(const struct zctu_worker_rank *cand,
                             const struct zctu_worker_rank *best)
{
    if (cand->time_cost != best->time_cost)
        return cand->time_cost < best->time_cost;
    if (cand->transport_tier != best->transport_tier)
        return cand->transport_tier > best->transport_tier;
    return memcmp(cand->hrw, best->hrw, 32u) > 0;
}

static bool zctu_assign_one(const struct vcs_zcode_tu_action_v1 *action,
                            const struct vcs_zcode_tu_worker_v1 *workers,
                            size_t worker_count, size_t *best_idx_out)
{
    bool found = false;
    size_t best_idx = 0;
    struct zctu_worker_rank best_rank;
    for (size_t j = 0; j < worker_count; j++) {
        if (!zctu_worker_usable(&workers[j]))
            continue;
        struct zctu_worker_rank rank;
        rank.transport_tier = workers[j].via_tor ? 1 : 2;
        rank.time_cost = workers[j].rtt_us > 0
            ? workers[j].rtt_us / ZCTU_RTT_BUCKET_US : INT64_MAX;
        zctu_worker_hrw_best(action, &workers[j], rank.hrw);
        if (!found || rank.transport_tier > best_rank.transport_tier ||
            (rank.transport_tier == best_rank.transport_tier &&
             zctu_rank_better(&rank, &best_rank))) {
            found = true;
            best_idx = j;
            best_rank = rank;
        }
    }
    if (found)
        *best_idx_out = best_idx;
    return found;
}

enum vcs_zcode_tu_result vcs_zcode_tu_plan_assign(
    const struct vcs_zcode_tu_action_v1 *actions, size_t action_count,
    const struct vcs_zcode_tu_worker_v1 *workers, size_t worker_count,
    size_t *assigned_worker_idx)
{
    if (assigned_worker_idx && action_count <= VCS_ZCODE_TU_DAG_MAX_ACTIONS)
        memset(assigned_worker_idx, 0, action_count * sizeof(size_t));
    if (!actions || !workers || !assigned_worker_idx || action_count == 0 ||
        action_count > VCS_ZCODE_TU_DAG_MAX_ACTIONS || worker_count == 0 ||
        worker_count > VCS_ZCODE_TU_DAG_MAX_WORKERS)
        return VCS_ZCODE_TU_BAD_INPUT;
    size_t tmp[VCS_ZCODE_TU_DAG_MAX_ACTIONS];
    for (size_t i = 0; i < action_count; i++) {
        enum vcs_zcode_tu_result vr = vcs_zcode_tu_action_validate(&actions[i]);
        if (vr != VCS_ZCODE_TU_OK)
            return vr;
        if (!zctu_assign_one(&actions[i], workers, worker_count, &tmp[i]))
            return VCS_ZCODE_TU_NO_ENCRYPTED_WORKER;
    }
    memcpy(assigned_worker_idx, tmp, action_count * sizeof(size_t));
    return VCS_ZCODE_TU_OK;
}

/* ── Signed 224-byte TU compile receipts ──────────────────────────── */

static bool zctu_receipt_fields_ok(const struct vcs_zcode_tu_receipt_v1 *r)
{
    return r && r->schema_version == VCS_ZCODE_TU_DAG_VERSION &&
           zcl_bytes_any_set(r->tu_action_root, 32u) &&
           zcl_bytes_any_set(r->toolchain_capsule_root, 32u) &&
           zcl_bytes_any_set(r->obj_sha3, 32u) && r->obj_bytes > 0 &&
           r->compiled_unix > 0 && zcode_factory_pubkey_strong(r->worker_pubkey);
}

static void zctu_encode_body(const struct vcs_zcode_tu_receipt_v1 *r,
                             uint8_t body[VCS_ZCODE_TU_RECEIPT_BODY_BYTES])
{
    memcpy(body, ZCTU_MAGIC, 4u);
    WriteLE16(body + 4, r->schema_version);
    WriteLE16(body + 6, 0u);
    memcpy(body + 8, r->tu_action_root, 32u);
    memcpy(body + 40, r->toolchain_capsule_root, 32u);
    memcpy(body + 72, r->obj_sha3, 32u);
    WriteLE64(body + 104, r->obj_bytes);
    WriteLE64(body + 112, r->compile_us);
    WriteLE64(body + 120, (uint64_t)r->compiled_unix);
    memcpy(body + 128, r->worker_pubkey, 32u);
}

static void zctu_receipt_sig_digest(
    const uint8_t body[VCS_ZCODE_TU_RECEIPT_BODY_BYTES], uint8_t digest[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)VCS_ZCODE_TU_RECEIPT_DOMAIN,
                   strlen(VCS_ZCODE_TU_RECEIPT_DOMAIN));
    sha3_256_write(&ctx, body, VCS_ZCODE_TU_RECEIPT_BODY_BYTES);
    sha3_256_finalize(&ctx, digest);
}

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_seal(
    struct vcs_zcode_tu_receipt_v1 *receipt,
    const uint8_t secret[32], const uint8_t pubkey[32])
{
    if (!receipt || !secret || !pubkey || !zcl_bytes_any_set(pubkey, 32u))
        return VCS_ZCODE_TU_BAD_INPUT;
    memcpy(receipt->worker_pubkey, pubkey, 32u);
    if (!zctu_receipt_fields_ok(receipt))
        return VCS_ZCODE_TU_BAD_INPUT;
    uint8_t body[VCS_ZCODE_TU_RECEIPT_BODY_BYTES], digest[32];
    zctu_encode_body(receipt, body);
    zctu_receipt_sig_digest(body, digest);
    ed25519_sign(receipt->signature, digest, sizeof(digest), secret, pubkey);
    return VCS_ZCODE_TU_OK;
}

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_serialize(
    const struct vcs_zcode_tu_receipt_v1 *receipt,
    uint8_t out[VCS_ZCODE_TU_RECEIPT_WIRE_BYTES])
{
    if (!receipt || !out)
        return VCS_ZCODE_TU_BAD_INPUT;
    enum vcs_zcode_tu_result vr = vcs_zcode_tu_receipt_verify(receipt);
    if (vr != VCS_ZCODE_TU_OK)
        return vr;
    zctu_encode_body(receipt, out);
    memcpy(out + VCS_ZCODE_TU_RECEIPT_BODY_BYTES, receipt->signature, 64u);
    return VCS_ZCODE_TU_OK;
}

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_tu_receipt_v1 *out)
{
    if (!wire || !out)
        return VCS_ZCODE_TU_BAD_INPUT;
    memset(out, 0, sizeof(*out));
    if (wire_len != VCS_ZCODE_TU_RECEIPT_WIRE_BYTES ||
        memcmp(wire, ZCTU_MAGIC, 4u) != 0 || ReadLE16(wire + 6) != 0)
        return VCS_ZCODE_TU_BAD_WIRE;
    struct vcs_zcode_tu_receipt_v1 r;
    memset(&r, 0, sizeof(r));
    r.schema_version = ReadLE16(wire + 4);
    memcpy(r.tu_action_root, wire + 8, 32u);
    memcpy(r.toolchain_capsule_root, wire + 40, 32u);
    memcpy(r.obj_sha3, wire + 72, 32u);
    r.obj_bytes = ReadLE64(wire + 104);
    r.compile_us = ReadLE64(wire + 112);
    r.compiled_unix = (int64_t)ReadLE64(wire + 120);
    memcpy(r.worker_pubkey, wire + 128, 32u);
    memcpy(r.signature, wire + 160, 64u);
    if (!zctu_receipt_fields_ok(&r))
        return VCS_ZCODE_TU_BAD_WIRE;
    enum vcs_zcode_tu_result vr = vcs_zcode_tu_receipt_verify(&r);
    if (vr != VCS_ZCODE_TU_OK)
        return vr;
    *out = r;
    return VCS_ZCODE_TU_OK;
}

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_verify(
    const struct vcs_zcode_tu_receipt_v1 *receipt)
{
    if (!zctu_receipt_fields_ok(receipt))
        return VCS_ZCODE_TU_BAD_INPUT;
    uint8_t body[VCS_ZCODE_TU_RECEIPT_BODY_BYTES], digest[32];
    zctu_encode_body(receipt, body);
    zctu_receipt_sig_digest(body, digest);
    return ed25519_verify(receipt->signature, digest, sizeof(digest),
                          receipt->worker_pubkey)
        ? VCS_ZCODE_TU_OK : VCS_ZCODE_TU_BAD_SIGNATURE;
}

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_root(
    const struct vcs_zcode_tu_receipt_v1 *receipt, uint8_t out_root[32])
{
    if (out_root)
        memset(out_root, 0, 32u);
    if (!receipt || !out_root)
        return VCS_ZCODE_TU_BAD_INPUT;
    uint8_t wire[VCS_ZCODE_TU_RECEIPT_WIRE_BYTES];
    enum vcs_zcode_tu_result sr = vcs_zcode_tu_receipt_serialize(receipt, wire);
    if (sr != VCS_ZCODE_TU_OK)
        return sr;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)VCS_ZCODE_TU_RECEIPT_ROOT_DOMAIN,
                   strlen(VCS_ZCODE_TU_RECEIPT_ROOT_DOMAIN));
    sha3_256_write(&ctx, wire, sizeof(wire));
    sha3_256_finalize(&ctx, out_root);
    return VCS_ZCODE_TU_OK;
}

/* ── Commutative Merkle build assembly & divergence detection ─────── */

struct zctu_slot {
    uint8_t action_root[32];
    uint8_t toolchain_root[32];
    bool has_obj;
    uint8_t obj_sha3[32];
    uint64_t obj_bytes;
    uint8_t first_worker[32];
    uint8_t workers[VCS_ZCODE_TU_DAG_MAX_WORKERS][32];
    size_t worker_count;
};

static enum vcs_zcode_tu_result zctu_init_slots(
    const struct vcs_zcode_tu_action_v1 *actions, size_t action_count,
    struct zctu_slot *slots)
{
    for (size_t i = 0; i < action_count; i++) {
        memset(&slots[i], 0, sizeof(slots[i]));
        enum vcs_zcode_tu_result rr =
            vcs_zcode_tu_action_root(&actions[i], slots[i].action_root);
        if (rr != VCS_ZCODE_TU_OK)
            return rr;
        memcpy(slots[i].toolchain_root, actions[i].toolchain_capsule_root, 32u);
        for (size_t j = 0; j < i; j++) {
            if (memcmp(slots[j].action_root, slots[i].action_root, 32u) == 0 ||
                strcmp(actions[j].rel_path, actions[i].rel_path) == 0)
                return VCS_ZCODE_TU_DUPLICATE_ACTION;
        }
    }
    return VCS_ZCODE_TU_OK;
}

static int zctu_find_slot(const struct zctu_slot *slots, size_t count,
                          const uint8_t action_root[32])
{
    for (size_t i = 0; i < count; i++) {
        if (memcmp(slots[i].action_root, action_root, 32u) == 0)
            return (int)i;
    }
    return -1;
}

static bool zctu_slot_has_worker(const struct zctu_slot *slot,
                                 const uint8_t worker[32])
{
    for (size_t i = 0; i < slot->worker_count; i++) {
        if (memcmp(slot->workers[i], worker, 32u) == 0)
            return true;
    }
    return false;
}

static void zctu_record_divergence(
    struct vcs_zcode_tu_divergence_v1 *div,
    const struct zctu_slot *slot,
    const struct vcs_zcode_tu_receipt_v1 *r, bool same_worker)
{
    memcpy(div->tu_action_root, slot->action_root, 32u);
    memcpy(div->worker_a_pubkey,
           same_worker ? r->worker_pubkey : slot->first_worker, 32u);
    memcpy(div->obj_a_sha3, slot->obj_sha3, 32u);
    div->obj_a_bytes = slot->obj_bytes;
    memcpy(div->worker_b_pubkey, r->worker_pubkey, 32u);
    memcpy(div->obj_b_sha3, r->obj_sha3, 32u);
    div->obj_b_bytes = r->obj_bytes;
}

static enum vcs_zcode_tu_result zctu_batch_verify_receipts(
    const struct vcs_zcode_tu_receipt_v1 *receipts, size_t count)
{
    if (count == 0)
        return VCS_ZCODE_TU_OK;
    uint8_t digests[VCS_ZCODE_TU_DAG_MAX_RECEIPTS][32];
    const uint8_t *msgs[VCS_ZCODE_TU_DAG_MAX_RECEIPTS];
    size_t lens[VCS_ZCODE_TU_DAG_MAX_RECEIPTS];
    const uint8_t *sigs[VCS_ZCODE_TU_DAG_MAX_RECEIPTS];
    const uint8_t *pks[VCS_ZCODE_TU_DAG_MAX_RECEIPTS];
    for (size_t i = 0; i < count; i++) {
        if (!zctu_receipt_fields_ok(&receipts[i]))
            return VCS_ZCODE_TU_BAD_INPUT;
        uint8_t body[VCS_ZCODE_TU_RECEIPT_BODY_BYTES];
        zctu_encode_body(&receipts[i], body);
        zctu_receipt_sig_digest(body, digests[i]);
        msgs[i] = digests[i];
        lens[i] = 32u;
        sigs[i] = receipts[i].signature;
        pks[i] = receipts[i].worker_pubkey;
    }
    return ed25519_verify_batch(msgs, lens, sigs, pks, count)
        ? VCS_ZCODE_TU_OK : VCS_ZCODE_TU_BAD_SIGNATURE;
}

static enum vcs_zcode_tu_result zctu_check_receipt_meta(
    const struct vcs_zcode_tu_receipt_v1 *r,
    const struct vcs_zcode_tu_assembly_policy_v1 *policy, int64_t now_unix)
{
    if (!zcode_factory_key_allowed(policy->require_allowlist,
            policy->allowed_workers, policy->allowed_worker_count, r->worker_pubkey))
        return VCS_ZCODE_TU_UNAUTHORIZED_WORKER;
    if (r->compiled_unix > now_unix)
        return VCS_ZCODE_TU_STALE_RECEIPT;
    if (policy->max_receipt_age_seconds > 0 &&
        (uint64_t)(now_unix - r->compiled_unix) >
            (uint64_t)policy->max_receipt_age_seconds)
        return VCS_ZCODE_TU_STALE_RECEIPT;
    return VCS_ZCODE_TU_OK;
}

static enum vcs_zcode_tu_result zctu_apply_receipt(
    struct zctu_slot *slots, size_t slot_count,
    const struct vcs_zcode_tu_receipt_v1 *r,
    const struct vcs_zcode_tu_assembly_policy_v1 *policy,
    int64_t now_unix, struct vcs_zcode_tu_build_proof_v1 *proof_out)
{
    enum vcs_zcode_tu_result mr = zctu_check_receipt_meta(r, policy, now_unix);
    if (mr != VCS_ZCODE_TU_OK)
        return mr;
    int idx = zctu_find_slot(slots, slot_count, r->tu_action_root);
    if (idx < 0)
        return VCS_ZCODE_TU_UNKNOWN_ACTION;
    struct zctu_slot *slot = &slots[idx];
    if (memcmp(slot->toolchain_root, r->toolchain_capsule_root, 32u) != 0)
        return VCS_ZCODE_TU_TOOLCHAIN_MISMATCH;
    if (!slot->has_obj) {
        slot->has_obj = true;
        memcpy(slot->obj_sha3, r->obj_sha3, 32u);
        slot->obj_bytes = r->obj_bytes;
        memcpy(slot->first_worker, r->worker_pubkey, 32u);
        memcpy(slot->workers[slot->worker_count++], r->worker_pubkey, 32u);
        proof_out->verified_receipts++;
        return VCS_ZCODE_TU_OK;
    }
    bool same_obj = memcmp(slot->obj_sha3, r->obj_sha3, 32u) == 0 &&
                    slot->obj_bytes == r->obj_bytes;
    bool seen_worker = zctu_slot_has_worker(slot, r->worker_pubkey);
    if (!same_obj) {
        zctu_record_divergence(&proof_out->divergence, slot, r, seen_worker);
        return seen_worker ? VCS_ZCODE_TU_WORKER_EQUIVOCATION
                           : VCS_ZCODE_TU_DIVERGENCE;
    }
    if (!seen_worker && slot->worker_count < VCS_ZCODE_TU_DAG_MAX_WORKERS) {
        memcpy(slot->workers[slot->worker_count++], r->worker_pubkey, 32u);
        proof_out->verified_receipts++;
    }
    return VCS_ZCODE_TU_OK;
}

static void zctu_sort_slots(struct zctu_slot *slots, size_t count)
{
    for (size_t i = 1; i < count; i++) {
        struct zctu_slot key = slots[i];
        size_t j = i;
        while (j > 0 &&
               memcmp(slots[j - 1u].action_root, key.action_root, 32u) > 0) {
            slots[j] = slots[j - 1u];
            j--;
        }
        slots[j] = key;
    }
}

static void zctu_hash_build_proof(struct zctu_slot *slots, size_t count,
                                  uint8_t out_root[32])
{
    zctu_sort_slots(slots, count);
    uint8_t cnt_le[4], bytes_le[8];
    WriteLE32(cnt_le, (uint32_t)count);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)VCS_ZCODE_TU_BUILD_PROOF_DOMAIN,
                   strlen(VCS_ZCODE_TU_BUILD_PROOF_DOMAIN));
    sha3_256_write(&ctx, cnt_le, sizeof(cnt_le));
    for (size_t i = 0; i < count; i++) {
        WriteLE64(bytes_le, slots[i].obj_bytes);
        sha3_256_write(&ctx, slots[i].action_root, 32u);
        sha3_256_write(&ctx, slots[i].toolchain_root, 32u);
        sha3_256_write(&ctx, slots[i].obj_sha3, 32u);
        sha3_256_write(&ctx, bytes_le, sizeof(bytes_le));
    }
    sha3_256_finalize(&ctx, out_root);
}

static bool zctu_assemble_args_ok(
    const struct vcs_zcode_tu_action_v1 *actions, size_t action_count,
    const struct vcs_zcode_tu_receipt_v1 *receipts, size_t receipt_count,
    const struct vcs_zcode_tu_assembly_policy_v1 *policy,
    const struct vcs_zcode_tu_build_proof_v1 *proof_out)
{
    if (!actions || !policy || !proof_out || action_count == 0 ||
        action_count > VCS_ZCODE_TU_DAG_MAX_ACTIONS)
        return false;
    if ((receipt_count > 0 && !receipts) ||
        receipt_count > VCS_ZCODE_TU_DAG_MAX_RECEIPTS ||
        policy->min_matching_workers == 0)
        return false;
    return !policy->require_allowlist ||
           (policy->allowed_workers && policy->allowed_worker_count > 0);
}

enum vcs_zcode_tu_result vcs_zcode_tu_build_assemble(
    const struct vcs_zcode_tu_action_v1 *actions, size_t action_count,
    const struct vcs_zcode_tu_receipt_v1 *receipts, size_t receipt_count,
    const struct vcs_zcode_tu_assembly_policy_v1 *policy,
    int64_t now_unix,
    struct vcs_zcode_tu_build_proof_v1 *proof_out)
{
    if (proof_out)
        memset(proof_out, 0, sizeof(*proof_out));
    if (!zctu_assemble_args_ok(actions, action_count, receipts, receipt_count,
                               policy, proof_out))
        return VCS_ZCODE_TU_BAD_INPUT;
    proof_out->total_actions = (uint32_t)action_count;
    struct zctu_slot slots[VCS_ZCODE_TU_DAG_MAX_ACTIONS];
    enum vcs_zcode_tu_result ir = zctu_init_slots(actions, action_count, slots);
    if (ir != VCS_ZCODE_TU_OK)
        return ir;
    enum vcs_zcode_tu_result br =
        zctu_batch_verify_receipts(receipts, receipt_count);
    if (br != VCS_ZCODE_TU_OK)
        return br;
    for (size_t i = 0; i < receipt_count; i++) {
        enum vcs_zcode_tu_result ar = zctu_apply_receipt(
            slots, action_count, &receipts[i], policy, now_unix, proof_out);
        if (ar != VCS_ZCODE_TU_OK)
            return ar;
    }
    for (size_t i = 0; i < action_count; i++) {
        if (slots[i].worker_count >= policy->min_matching_workers)
            proof_out->satisfied_actions++;
        else
            proof_out->missing_actions++;
    }
    if (proof_out->missing_actions > 0)
        return VCS_ZCODE_TU_INCOMPLETE;
    zctu_hash_build_proof(slots, action_count, proof_out->build_proof_root);
    return VCS_ZCODE_TU_OK;
}

/* Optional completion-time placement. Keep the original HRW and receipt
 * domains unchanged. One RTT covers request and response, even on cache hits. */
static uint64_t zctu_ceil_div(uint64_t n, uint32_t d)
{
    return n / d + (n % d != 0);
}

static bool zctu_batch_valid(const struct vcs_zcode_tu_batch_v1 *b, bool accepting)
{
    return b && b->actions && b->costs && b->workers && b->loads &&
           b->action_count && b->action_count <= VCS_ZCODE_TU_DAG_MAX_ACTIONS &&
           b->worker_count && b->worker_count <= VCS_ZCODE_TU_DAG_MAX_WORKERS &&
           b->policy && b->policy->require_allowlist && b->policy->min_matching_workers &&
           (b->policy->allowed_worker_count ? b->policy->allowed_workers != NULL : accepting);
}

static bool zctu_live(const struct vcs_zcode_tu_batch_v1 *b, size_t j)
{
    const struct vcs_zcode_tu_worker_v1 *w = &b->workers[j];
    return zctu_worker_usable(w) && zcode_factory_pubkey_strong(w->worker_pubkey) &&
           b->loads[j].reachable && b->loads[j].healthy &&
           !b->loads[j].thermally_throttled &&
           zcode_factory_key_allowed(true, b->policy->allowed_workers,
                                     b->policy->allowed_worker_count, w->worker_pubkey);
}

static bool zctu_roster_valid(const struct vcs_zcode_tu_batch_v1 *b,
                               const struct vcs_zcode_tu_plan_v1 *plan)
{
    if (plan->worker_count && (plan->worker_count != b->worker_count ||
                              plan->action_count != b->action_count))
        return false;
    for (size_t j = 0; j < b->worker_count; j++) {
        const uint8_t *key = b->workers[j].worker_pubkey;
        if (plan->worker_count && memcmp(key, plan->keys[j], 32u))
            return false;
        for (size_t k = 0; k < j; k++)
            if (!memcmp(key, b->workers[k].worker_pubkey, 32u))
                return false;
    }
    return true;
}

static enum vcs_zcode_tu_result zctu_priority(
    const struct vcs_zcode_tu_batch_v1 *b, struct vcs_zcode_tu_plan_v1 *plan,
    size_t *priority)
{
    for (size_t i = 0; i < b->action_count; i++) {
        if (plan->placements[i].conflict)
            return plan->placements[i].conflict;
        uint8_t root[32];
        enum vcs_zcode_tu_result rc = vcs_zcode_tu_action_root(&b->actions[i], root);
        if (rc != VCS_ZCODE_TU_OK)
            return rc;
        if (!b->costs[i].cpu_us)
            return VCS_ZCODE_TU_BAD_INPUT;
        if (plan->action_count && memcmp(root, plan->placements[i].action_root, 32u))
            return VCS_ZCODE_TU_BAD_ACTION;
        memcpy(plan->placements[i].action_root, root, 32u);
        for (size_t k = 0; k < i; k++)
            if (!strcmp(b->actions[k].rel_path, b->actions[i].rel_path))
                return VCS_ZCODE_TU_DUPLICATE_ACTION;
        size_t k = i;
        while (k && b->costs[priority[k - 1u]].cpu_us < b->costs[i].cpu_us) {
            priority[k] = priority[k - 1u];
            k--;
        }
        priority[k] = i;
    }
    return VCS_ZCODE_TU_OK;
}

struct zctu_queue {
    uint64_t delay;
    uint32_t jobs;
};

/* With 32-bit byte counts, rates >= 1 and <= 64 actions even the sum
 * of all transfers at one byte per second fits comfortably in uint64_t. */
static uint64_t zctu_finish(const struct vcs_zcode_tu_batch_v1 *b,
                             size_t i, size_t j, uint64_t delay)
{
    const struct vcs_zcode_tu_cost_v1 *cost = &b->costs[i];
    const struct vcs_zcode_tu_worker_v1 *w = &b->workers[j];
    uint32_t rate = b->loads[j].bytes_per_second;
    uint64_t input = (cost->warm_workers & (UINT32_C(1) << j)) ? 0 :
        zctu_ceil_div(cost->input_bytes * UINT64_C(1000000), rate);
    uint64_t output = zctu_ceil_div(cost->result_bytes * UINT64_C(1000000), rate);
    return delay + input + zctu_ceil_div(cost->cpu_us, zctu_worker_weight(w->weight))
           + output + (uint64_t)w->rtt_us;
}

static bool zctu_available(const struct vcs_zcode_tu_batch_v1 *b,
                           size_t i, size_t j, const struct zctu_queue *q)
{
    const struct vcs_zcode_tu_load_v1 *l = &b->loads[j];
    return zctu_live(b, j) && l->available_ram_mib >= b->costs[i].required_ram_mib &&
           l->bytes_per_second && b->workers[j].rtt_us > 0 &&
           b->workers[j].rtt_us <= UINT32_MAX && l->in_flight < l->capacity &&
           q->jobs < l->capacity - l->in_flight;
}

static void zctu_rank_candidates(const struct vcs_zcode_tu_batch_v1 *b,
                                  size_t i, const struct zctu_queue *queues,
                                  struct vcs_zcode_tu_placement_v1 *p)
{
    /* A reserved primary stays first while the remaining slots are reranked. */
    size_t fixed = p->ranked_count;
    struct zctu_worker_rank ranks[VCS_ZCODE_TU_DAG_MAX_WORKERS];
    for (size_t j = 0; j < b->worker_count; j++) {
        if ((fixed && j == p->ranked[0]) ||
            (p->retired_workers & (UINT32_C(1) << j)) ||
            !zctu_available(b, i, j, &queues[j]))
            continue;
        ranks[j].transport_tier = b->workers[j].via_tor ? 1 : 2;
        ranks[j].time_cost = (int64_t)zctu_finish(b, i, j, queues[j].delay);
        zctu_worker_hrw_best(&b->actions[i], &b->workers[j], ranks[j].hrw);
        size_t k = p->ranked_count++;
        while (k > fixed && zctu_rank_better(&ranks[j], &ranks[p->ranked[k - 1u]])) {
            p->ranked[k] = p->ranked[k - 1u];
            k--;
        }
        p->ranked[k] = (uint8_t)j;
    }
    if (!fixed && p->ranked_count)
        p->predicted_completion_us = (uint64_t)ranks[p->ranked[0]].time_cost;
}

static bool zctu_pending(const struct vcs_zcode_tu_batch_v1 *b,
                         size_t i, struct vcs_zcode_tu_placement_v1 *p,
                         struct zctu_queue *queues)
{
    if (p->complete) {
        p->ranked_count = 0;
        return false;
    }
    if (!p->ranked_count)
        return true;
    size_t j = p->ranked[0];
    if (zctu_available(b, i, j, &queues[j])) {
        p->service_us = zctu_finish(b, i, j, 0);
        queues[j].jobs++;
        queues[j].delay += p->service_us;
        p->predicted_completion_us = queues[j].delay;
        return false;
    }
    p->retired_workers |= UINT32_C(1) << j;
    p->ranked_count = 0;
    p->predicted_completion_us = 0;
    p->service_us = 0;
    return true;
}

enum vcs_zcode_tu_result vcs_zcode_tu_dispatch(
    const struct vcs_zcode_tu_batch_v1 *b, int64_t now_unix,
    struct vcs_zcode_tu_plan_v1 *plan)
{
    if (plan)
        plan->order_count = 0;
    if (!plan || now_unix <= 0 || !zctu_batch_valid(b, false) || !zctu_roster_valid(b, plan))
        return VCS_ZCODE_TU_BAD_INPUT;
    size_t priority[VCS_ZCODE_TU_DAG_MAX_ACTIONS];
    enum vcs_zcode_tu_result rc = zctu_priority(b, plan, priority);
    if (rc != VCS_ZCODE_TU_OK)
        return rc;
    plan->action_count = b->action_count;
    plan->worker_count = b->worker_count;
    struct zctu_queue queues[VCS_ZCODE_TU_DAG_MAX_WORKERS] = {0};
    for (size_t j = 0; j < b->worker_count; j++) {
        memcpy(plan->keys[j], b->workers[j].worker_pubkey, 32u);
        queues[j].delay = b->loads[j].queue_delay_us;
    }
    bool pending[VCS_ZCODE_TU_DAG_MAX_ACTIONS];
    for (size_t n = 0; n < b->action_count; n++) {
        size_t i = priority[n];
        pending[i] = zctu_pending(b, i, &plan->placements[i], queues);
    }
    for (size_t n = 0; n < b->action_count; n++) {
        size_t i = priority[n];
        if (!pending[i])
            continue;
        struct vcs_zcode_tu_placement_v1 *p = &plan->placements[i];
        zctu_rank_candidates(b, i, queues, p);
        if (!p->ranked_count) {
            rc = VCS_ZCODE_TU_INCOMPLETE;
            continue;
        }
        p->dispatched_unix = now_unix;
        plan->order[plan->order_count++] = i;
        p->service_us = p->predicted_completion_us - queues[p->ranked[0]].delay;
        queues[p->ranked[0]].delay = p->predicted_completion_us;
        queues[p->ranked[0]].jobs++;
    }
    /* Backups compete for capacity left after all primary reservations. */
    for (size_t i = 0; i < b->action_count; i++) {
        struct vcs_zcode_tu_placement_v1 *p = &plan->placements[i];
        if (p->ranked_count) {
            p->ranked_count = 1;
            zctu_rank_candidates(b, i, queues, p);
        }
    }
    return rc;
}

static enum vcs_zcode_tu_result zctu_check_attempt(
    const struct vcs_zcode_tu_batch_v1 *b, size_t i,
    const struct vcs_zcode_tu_placement_v1 *p,
    const struct vcs_zcode_tu_receipt_v1 *r)
{
    enum vcs_zcode_tu_result rc = vcs_zcode_tu_receipt_verify(r);
    if (rc != VCS_ZCODE_TU_OK)
        return rc;
    uint8_t root[32];
    if (vcs_zcode_tu_action_root(&b->actions[i], root) != VCS_ZCODE_TU_OK ||
        memcmp(root, p->action_root, 32u) || memcmp(root, r->tu_action_root, 32u))
        return VCS_ZCODE_TU_UNKNOWN_ACTION;
    if (memcmp(b->actions[i].toolchain_capsule_root, r->toolchain_capsule_root, 32u))
        return VCS_ZCODE_TU_TOOLCHAIN_MISMATCH;
    return VCS_ZCODE_TU_OK;
}

/* A roster entry or backup ranking alone is not an assignment. */
static bool zctu_known_signer(const struct vcs_zcode_tu_placement_v1 *p,
                              const struct vcs_zcode_tu_receipt_v1 *r,
                              size_t j, uint32_t bit)
{
    if (bit)
        return ((p->retired_workers | p->observed_workers) & bit) ||
               (p->ranked_count && p->ranked[0] == j);
    return p->observed.schema_version &&
           !memcmp(p->observed.worker_pubkey, r->worker_pubkey, 32u);
}

static enum vcs_zcode_tu_result zctu_observe(
    const struct vcs_zcode_tu_plan_v1 *plan, struct vcs_zcode_tu_placement_v1 *p,
    const struct vcs_zcode_tu_receipt_v1 *r, enum vcs_zcode_tu_result meta,
    struct vcs_zcode_tu_divergence_v1 *witness)
{
    /* Attempt freshness fences acceptance only. Compare verified observations
     * even in the gap between retirement and a new dispatch. */
    size_t j = 0;
    while (j < plan->worker_count && memcmp(r->worker_pubkey, plan->keys[j], 32u))
        j++;
    uint32_t bit = j < plan->worker_count ? UINT32_C(1) << j : 0;
    const struct vcs_zcode_tu_receipt_v1 *first = &p->observed;
    if (meta != VCS_ZCODE_TU_OK && !zctu_known_signer(p, r, j, bit))
        return meta;
    if (!first->schema_version) {
        p->observed = *r;
    } else if (memcmp(first->obj_sha3, r->obj_sha3, 32u) ||
               first->obj_bytes != r->obj_bytes) {
        bool same = (p->observed_workers & bit) ||
                    !memcmp(first->worker_pubkey, r->worker_pubkey, 32u);
        struct zctu_slot slot = {0};
        memcpy(slot.action_root, p->action_root, 32u);
        memcpy(slot.first_worker, first->worker_pubkey, 32u);
        memcpy(slot.obj_sha3, first->obj_sha3, 32u);
        slot.obj_bytes = first->obj_bytes;
        zctu_record_divergence(witness, &slot, r, same);
        enum vcs_zcode_tu_result rc = same ? VCS_ZCODE_TU_WORKER_EQUIVOCATION
                                           : VCS_ZCODE_TU_DIVERGENCE;
        if (!p->conflict) {
            p->conflict = rc;
            p->conflict_witness = *witness;
        }
        return rc;
    }
    if (p->conflict) {
        *witness = p->conflict_witness;
        return p->conflict;
    }
    p->observed_workers |= bit;
    return meta;
}

enum vcs_zcode_tu_result vcs_zcode_tu_accept(
    const struct vcs_zcode_tu_batch_v1 *b, int64_t now_unix,
    struct vcs_zcode_tu_plan_v1 *plan, size_t action_idx,
    const struct vcs_zcode_tu_receipt_v1 *r,
    struct vcs_zcode_tu_divergence_v1 *witness)
{
    if (witness)
        memset(witness, 0, sizeof(*witness));
    if (!plan || !witness || !r || !zctu_batch_valid(b, true) ||
        action_idx >= plan->action_count || !zctu_roster_valid(b, plan))
        return VCS_ZCODE_TU_BAD_INPUT;
    struct vcs_zcode_tu_placement_v1 *p = &plan->placements[action_idx];
    enum vcs_zcode_tu_result rc = zctu_check_attempt(b, action_idx, p, r);
    if (rc != VCS_ZCODE_TU_OK)
        return rc;
    rc = zctu_observe(plan, p, r, zctu_check_receipt_meta(r, b->policy, now_unix), witness);
    if (rc != VCS_ZCODE_TU_OK)
        return rc;
    if (p->complete || !p->ranked_count || r->compiled_unix < p->dispatched_unix)
        return VCS_ZCODE_TU_STALE_RECEIPT;
    size_t j = p->ranked[0];
    if (memcmp(r->worker_pubkey, plan->keys[j], 32u) || !zctu_live(b, j))
        return VCS_ZCODE_TU_STALE_RECEIPT;
    p->accepted = *r;
    p->complete = true;
    return VCS_ZCODE_TU_OK;
}
