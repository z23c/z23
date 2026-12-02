/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Zero-malloc pure-C23 cryptographic input-frontier memoization and
 *          signed cross-host proof-cache engine (SHA3-256 + Ed25519). */

#include "vcs/zcode_merkle_memo.h"

#include "zcode_factory_internal.h"

#include "base/bytes.h"
#include "base/cleanse.h"
#include "crypto/common.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"

#include <string.h>

#define ZMEMO_MAGIC "ZCMM"
#define ZMEMO_INPUT_DOM    "zcl.memo.input.v1"
#define ZMEMO_NODE_DOM     "zcl.memo.node.v1"
#define ZMEMO_FRONTIER_DOM "zcl.memo.frontier.v1"
#define ZMEMO_KEY_DOM      "zcl.memo.key.v1"
#define ZMEMO_RECEIPT_DOM  "zcl.memo.receipt.v1"
#define ZMEMO_AUDIT_DOM    "zcl.memo.audit.v1"

static const char *zmemo_label(unsigned idx, const char *const *table, size_t count)
{
    if (idx < count && table[idx])
        return table[idx];
    return "unknown";
}

const char *vcs_zcode_memo_result_string(enum vcs_zcode_memo_result result)
{
    static const char *const k_names[] = {
        [VCS_ZCODE_MEMO_OK] = "ok",
        [VCS_ZCODE_MEMO_ERR_BAD_INPUT] = "bad-input",
        [VCS_ZCODE_MEMO_ERR_UNSORTED] = "unsorted-inputs",
        [VCS_ZCODE_MEMO_ERR_BAD_PATH] = "bad-path",
        [VCS_ZCODE_MEMO_ERR_BAD_WIRE] = "bad-wire",
        [VCS_ZCODE_MEMO_ERR_BAD_SIGNATURE] = "bad-signature",
        [VCS_ZCODE_MEMO_ERR_CAPACITY] = "capacity",
    };
    return zmemo_label((unsigned)result, k_names, sizeof(k_names) / sizeof(k_names[0]));
}

const char *vcs_zcode_memo_decision_string(enum vcs_zcode_memo_decision decision)
{
    static const char *const k_names[] = {
        [VCS_ZCODE_MEMO_DECISION_MISS] = "miss",
        [VCS_ZCODE_MEMO_DECISION_REUSE_OK] = "reuse-ok",
        [VCS_ZCODE_MEMO_DECISION_AUDIT_RECOMPUTE] = "audit-recompute",
        [VCS_ZCODE_MEMO_DECISION_FAIL_RECORDED] = "fail-recorded",
        [VCS_ZCODE_MEMO_DECISION_DIVERGENCE] = "divergence",
    };
    return zmemo_label((unsigned)decision, k_names, sizeof(k_names) / sizeof(k_names[0]));
}

static bool zmemo_chars_allowed(const char *s, size_t n, bool allow_colon)
{
    for (size_t i = 0u; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' ||
                  c == '.' || c == '/' || (allow_colon && c == ':');
        if (!ok)
            return false;
    }
    return true;
}

static bool zmemo_valid_path_seg(const char *s, size_t n)
{
    if (n == 0u || (n == 1u && s[0] == '.') || (n == 2u && s[0] == '.' && s[1] == '.'))
        return false;
    return zmemo_chars_allowed(s, n, false);
}

static bool zmemo_valid_rel_path(const char *p, size_t *len_out)
{
    if (!p)
        return false;
    size_t len = strnlen(p, VCS_ZCODE_MEMO_PATH_MAX);
    if (len == 0u || len >= VCS_ZCODE_MEMO_PATH_MAX ||
        p[0] == '/' || p[len - 1u] == '/')
        return false;
    size_t seg_start = 0u;
    for (size_t i = 0u; i <= len; i++) {
        if (i == len || p[i] == '/') {
            if (!zmemo_valid_path_seg(p + seg_start, i - seg_start))
                return false;
            seg_start = i + 1u;
        }
    }
    *len_out = len;
    return true;
}

static bool zmemo_valid_target(const char *t, size_t *len_out)
{
    size_t len = strnlen(t, VCS_ZCODE_MEMO_TARGET_MAX);
    if (len == 0u || len >= VCS_ZCODE_MEMO_TARGET_MAX ||
        !zmemo_chars_allowed(t, len, true))
        return false;
    *len_out = len;
    return true;
}

static void zmemo_hash_pair(const uint8_t *dom, size_t dom_len,
                            const uint8_t a[32], const uint8_t b[32],
                            uint8_t out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, dom, dom_len);
    sha3_256_write(&ctx, a, 32u);
    sha3_256_write(&ctx, b, 32u);
    sha3_256_finalize(&ctx, out);
}

static void zmemo_hash_leaf(const char *path, size_t plen,
                            const uint8_t content_sha3[32], uint8_t out[32])
{
    static const uint8_t dom[] = ZMEMO_INPUT_DOM;
    uint8_t plen_le[2];
    WriteLE16(plen_le, (uint16_t)plen);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, dom, sizeof(dom));
    sha3_256_write(&ctx, plen_le, sizeof(plen_le));
    sha3_256_write(&ctx, (const uint8_t *)path, plen);
    sha3_256_write(&ctx, content_sha3, 32u);
    sha3_256_finalize(&ctx, out);
}

static void zmemo_fold_peaks(const uint8_t peaks[64][32], uint64_t count,
                             uint8_t top_out[32])
{
    static const uint8_t ndom[] = ZMEMO_NODE_DOM;
    memset(top_out, 0, 32u);
    bool have = false;
    uint8_t acc[32] = {0};
    for (unsigned h = 0u; h < 64u; h++) {
        if (((count >> h) & 1u) == 0u)
            continue;
        if (!have) {
            memcpy(acc, peaks[h], 32u);
            have = true;
        } else {
            zmemo_hash_pair(ndom, sizeof(ndom), peaks[h], acc, acc);
        }
    }
    if (have)
        memcpy(top_out, acc, 32u);
}

enum vcs_zcode_memo_result vcs_zcode_memo_frontier_root(
    const struct vcs_zcode_memo_input_v1 *inputs, size_t input_count,
    uint8_t root_out[VCS_ZCODE_MEMO_HASH_BYTES])
{
    static const uint8_t ndom[] = ZMEMO_NODE_DOM;
    if (root_out)
        memset(root_out, 0, VCS_ZCODE_MEMO_HASH_BYTES);
    if (!root_out || (input_count > 0u && !inputs))
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;

    uint8_t peaks[64][32];
    for (size_t i = 0u; i < input_count; i++) {
        size_t plen = 0u;
        if (!zmemo_valid_rel_path(inputs[i].rel_path, &plen))
            return VCS_ZCODE_MEMO_ERR_BAD_PATH;
        if (!zcl_bytes_any_set(inputs[i].content_sha3, 32u))
            return VCS_ZCODE_MEMO_ERR_BAD_INPUT;
        if (i > 0u && strcmp(inputs[i - 1u].rel_path, inputs[i].rel_path) >= 0)
            return VCS_ZCODE_MEMO_ERR_UNSORTED;
        uint8_t cur[32];
        zmemo_hash_leaf(inputs[i].rel_path, plen, inputs[i].content_sha3, cur);
        uint64_t idx = (uint64_t)i;
        unsigned h = 0u;
        while (((idx >> h) & 1u) != 0u && h < 63u) {
            zmemo_hash_pair(ndom, sizeof(ndom), peaks[h], cur, cur);
            h++;
        }
        memcpy(peaks[h], cur, 32u);
    }

    uint8_t top[32], cnt_le[8];
    zmemo_fold_peaks(peaks, (uint64_t)input_count, top);
    WriteLE64(cnt_le, (uint64_t)input_count);
    static const uint8_t fdom[] = ZMEMO_FRONTIER_DOM;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, fdom, sizeof(fdom));
    sha3_256_write(&ctx, cnt_le, sizeof(cnt_le));
    sha3_256_write(&ctx, top, 32u);
    sha3_256_finalize(&ctx, root_out);
    return VCS_ZCODE_MEMO_OK;
}

enum vcs_zcode_memo_result vcs_zcode_memo_key_compute(
    const struct vcs_zcode_memo_key_v1 *key,
    uint8_t memo_key_out[VCS_ZCODE_MEMO_HASH_BYTES])
{
    if (memo_key_out)
        memset(memo_key_out, 0, VCS_ZCODE_MEMO_HASH_BYTES);
    if (!key || !memo_key_out)
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    size_t tlen = 0u;
    if (key->schema_version != VCS_ZCODE_MEMO_VERSION ||
        key->kind < VCS_ZCODE_MEMO_KIND_BUILD_TU ||
        key->kind > VCS_ZCODE_MEMO_KIND_RELEASE_PROOF ||
        !zcl_bytes_any_set(key->tool_binary_sha3, 32u) ||
        !zcl_bytes_any_set(key->platform_abi_root, 32u) ||
        !zcl_bytes_any_set(key->input_frontier_root, 32u) ||
        !zmemo_valid_target(key->target_name, &tlen))
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;

    static const uint8_t dom[] = ZMEMO_KEY_DOM;
    uint8_t ver_le[2], tlen_le[2];
    WriteLE16(ver_le, key->schema_version);
    WriteLE16(tlen_le, (uint16_t)tlen);
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, dom, sizeof(dom));
    sha3_256_write(&ctx, ver_le, sizeof(ver_le));
    sha3_256_write(&ctx, &key->kind, 1u);
    sha3_256_write(&ctx, key->tool_binary_sha3, 32u);
    sha3_256_write(&ctx, key->platform_abi_root, 32u);
    sha3_256_write(&ctx, key->input_frontier_root, 32u);
    sha3_256_write(&ctx, tlen_le, sizeof(tlen_le));
    sha3_256_write(&ctx, (const uint8_t *)key->target_name, tlen);
    sha3_256_finalize(&ctx, memo_key_out);
    return VCS_ZCODE_MEMO_OK;
}

/* ── Canonical 184-byte Ed25519 receipt codec & verification ────────── */

static bool zmemo_hash_eq(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff = 0u;
    for (size_t i = 0u; i < 32u; i++)
        diff |= (uint8_t)(a[i] ^ b[i]);
    return diff == 0u;
}

static bool zmemo_pubkey_canonical(const uint8_t pk[32])
{
    uint8_t norm[32];
    memcpy(norm, pk, 32u);
    norm[31] &= 0x7fu;
    unsigned weak = 0u;
    for (size_t i = 0u; i < 7u; i++)
        weak |= (unsigned)zmemo_hash_eq(norm, k_zcode_factory_small_order[i]);
    uint8_t hi_mask = (uint8_t)(norm[31] ^ 0x7fu);
    for (size_t i = 1u; i < 31u; i++)
        hi_mask |= (uint8_t)(norm[i] ^ 0xffu);
    unsigned y_lt_p = (unsigned)(hi_mask != 0u) | (unsigned)(norm[0] < 0xedu);
    return ((weak ^ 1u) & y_lt_p) != 0u;
}

static bool zmemo_host_allowed(const uint8_t (*keys)[32], size_t count,
                               const uint8_t key[32])
{
    bool matched = false;
    for (size_t i = 0u; i < count; i++)
        matched |= zmemo_hash_eq(keys[i], key);
    return matched;
}

static bool zmemo_receipt_fields_valid(const struct vcs_zcode_memo_receipt_v1 *r)
{
    return r &&
           r->schema_version == VCS_ZCODE_MEMO_VERSION &&
           r->verdict >= VCS_ZCODE_MEMO_VERDICT_PASS &&
           r->verdict <= VCS_ZCODE_MEMO_VERDICT_UNOBSERVED &&
           zcl_bytes_any_set(r->memo_key, 32u) &&
           r->observed_at_unix > 0 &&
           zmemo_pubkey_canonical(r->host_pubkey);
}

static void zmemo_encode_body(const struct vcs_zcode_memo_receipt_v1 *r,
                              uint8_t body[VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES])
{
    memcpy(body, ZMEMO_MAGIC, 4u);
    WriteLE16(body + 4u, r->schema_version);
    body[6u] = r->verdict;
    body[7u] = 0u;
    memcpy(body + 8u, r->memo_key, 32u);
    memcpy(body + 40u, r->output_artifact_root, 32u);
    WriteLE64(body + 72u, r->elapsed_us);
    WriteLE64(body + 80u, (uint64_t)r->observed_at_unix);
    memcpy(body + 88u, r->host_pubkey, 32u);
}

static void zmemo_signing_input(const uint8_t body[VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES],
                                uint8_t msg[sizeof(ZMEMO_RECEIPT_DOM) + VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES])
{
    static const uint8_t dom[] = ZMEMO_RECEIPT_DOM;
    memcpy(msg, dom, sizeof(dom));
    memcpy(msg + sizeof(dom), body, VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES);
}

enum vcs_zcode_memo_result vcs_zcode_memo_receipt_serialize(
    const struct vcs_zcode_memo_receipt_v1 *receipt,
    uint8_t wire_out[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES])
{
    if (wire_out)
        memset(wire_out, 0, VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES);
    if (!receipt || !wire_out || !zmemo_receipt_fields_valid(receipt))
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    zmemo_encode_body(receipt, wire_out);
    memcpy(wire_out + VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES,
           receipt->signature, VCS_ZCODE_MEMO_SIG_BYTES);
    return VCS_ZCODE_MEMO_OK;
}

enum vcs_zcode_memo_result vcs_zcode_memo_receipt_sign(
    struct vcs_zcode_memo_receipt_v1 *receipt,
    const uint8_t host_seed[32],
    uint8_t wire_out[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES])
{
    if (wire_out)
        memset(wire_out, 0, VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES);
    if (receipt) {
        memset(receipt->host_pubkey, 0, 32u);
        memset(receipt->signature, 0, VCS_ZCODE_MEMO_SIG_BYTES);
    }
    if (!receipt || !host_seed || !zcl_bytes_any_set(host_seed, 32u))
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    uint8_t pub[32], sk[32];
    ed25519_keypair(pub, sk, host_seed);
    memcpy(receipt->host_pubkey, pub, 32u);
    if (!zmemo_receipt_fields_valid(receipt)) {
        memset(receipt->host_pubkey, 0, 32u);
        memory_cleanse(sk, sizeof(sk));
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    }
    uint8_t body[VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES];
    uint8_t msg[sizeof(ZMEMO_RECEIPT_DOM) + VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES];
    zmemo_encode_body(receipt, body);
    zmemo_signing_input(body, msg);
    ed25519_sign(receipt->signature, msg, sizeof(msg), sk, receipt->host_pubkey);
    memory_cleanse(sk, sizeof(sk));
    if (wire_out) {
        memcpy(wire_out, body, sizeof(body));
        memcpy(wire_out + sizeof(body), receipt->signature, VCS_ZCODE_MEMO_SIG_BYTES);
    }
    return VCS_ZCODE_MEMO_OK;
}

enum vcs_zcode_memo_result vcs_zcode_memo_receipt_verify(
    const struct vcs_zcode_memo_receipt_v1 *receipt)
{
    if (!receipt || !zmemo_receipt_fields_valid(receipt))
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;
    uint8_t body[VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES];
    uint8_t msg[sizeof(ZMEMO_RECEIPT_DOM) + VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES];
    zmemo_encode_body(receipt, body);
    zmemo_signing_input(body, msg);
    if (!ed25519_verify(receipt->signature, msg, sizeof(msg), receipt->host_pubkey))
        return VCS_ZCODE_MEMO_ERR_BAD_SIGNATURE;
    return VCS_ZCODE_MEMO_OK;
}

enum vcs_zcode_memo_result vcs_zcode_memo_receipt_parse_verify(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_memo_receipt_v1 *receipt_out)
{
    if (receipt_out)
        memset(receipt_out, 0, sizeof(*receipt_out));
    if (!wire || !receipt_out || wire_len != VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES)
        return VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    if (memcmp(wire, ZMEMO_MAGIC, 4u) != 0 || wire[7u] != 0u)
        return VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    struct vcs_zcode_memo_receipt_v1 r;
    memset(&r, 0, sizeof(r));
    r.schema_version = ReadLE16(wire + 4u);
    r.verdict = wire[6u];
    memcpy(r.memo_key, wire + 8u, 32u);
    memcpy(r.output_artifact_root, wire + 40u, 32u);
    r.elapsed_us = ReadLE64(wire + 72u);
    uint64_t obs_u = ReadLE64(wire + 80u);
    if (obs_u == 0u || obs_u > (uint64_t)INT64_MAX)
        return VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    r.observed_at_unix = (int64_t)obs_u;
    memcpy(r.host_pubkey, wire + 88u, 32u);
    memcpy(r.signature, wire + VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES,
           VCS_ZCODE_MEMO_SIG_BYTES);
    if (!zmemo_receipt_fields_valid(&r))
        return VCS_ZCODE_MEMO_ERR_BAD_WIRE;
    enum vcs_zcode_memo_result vr = vcs_zcode_memo_receipt_verify(&r);
    if (vr != VCS_ZCODE_MEMO_OK)
        return vr;
    *receipt_out = r;
    return VCS_ZCODE_MEMO_OK;
}

/* ── Quorum + divergence + deterministic spot-check audit evaluation ── */

static bool zmemo_time_fresh(int64_t observed_at,
                             const struct vcs_zcode_memo_policy_v1 *p)
{
    if (observed_at <= 0)
        return false;
    if (observed_at > p->now_unix) {
        uint64_t ahead = (uint64_t)observed_at - (uint64_t)p->now_unix;
        return ahead <= (uint64_t)p->max_future_skew_sec;
    }
    uint64_t age = (uint64_t)p->now_unix - (uint64_t)observed_at;
    return age <= (uint64_t)p->max_age_sec;
}

static uint16_t zmemo_audit_roll(const uint8_t memo_key[32],
                                 const uint8_t audit_nonce[32])
{
    static const uint8_t dom[] = ZMEMO_AUDIT_DOM;
    uint8_t digest[32];
    zmemo_hash_pair(dom, sizeof(dom), memo_key, audit_nonce, digest);
    return (uint16_t)(ReadLE64(digest) % VCS_ZCODE_MEMO_AUDIT_BPS_MAX);
}

struct zmemo_host_vote {
    uint8_t pubkey[32];
    uint8_t verdict;
    uint8_t artifact_root[32];
};

struct zmemo_tally {
    struct zmemo_host_vote votes[VCS_ZCODE_MEMO_MAX_HOSTS];
    size_t count;
    size_t pass_hosts;
    size_t fail_hosts;
    size_t ignored;
    bool have_pass_art;
    uint8_t pass_art[32];
    bool divergence;
};

static enum vcs_zcode_memo_result zmemo_record_vote(
    struct zmemo_tally *t, const struct vcs_zcode_memo_receipt_v1 *r)
{
    for (size_t i = 0u; i < t->count; i++) {
        if (!zmemo_hash_eq(t->votes[i].pubkey, r->host_pubkey))
            continue;
        if (t->votes[i].verdict != r->verdict ||
            !zmemo_hash_eq(t->votes[i].artifact_root, r->output_artifact_root))
            t->divergence = true;
        return VCS_ZCODE_MEMO_OK;
    }
    if (t->count >= VCS_ZCODE_MEMO_MAX_HOSTS)
        return VCS_ZCODE_MEMO_ERR_CAPACITY;
    struct zmemo_host_vote *v = &t->votes[t->count++];
    memcpy(v->pubkey, r->host_pubkey, 32u);
    v->verdict = r->verdict;
    memcpy(v->artifact_root, r->output_artifact_root, 32u);
    if (r->verdict == VCS_ZCODE_MEMO_VERDICT_PASS) {
        if (!t->have_pass_art) {
            memcpy(t->pass_art, r->output_artifact_root, 32u);
            t->have_pass_art = true;
        } else if (!zmemo_hash_eq(t->pass_art, r->output_artifact_root)) {
            t->divergence = true;
        }
        t->pass_hosts++;
    } else if (r->verdict == VCS_ZCODE_MEMO_VERDICT_FAIL) {
        t->fail_hosts++;
    }
    if (t->pass_hosts > 0u && t->fail_hosts > 0u)
        t->divergence = true;
    return VCS_ZCODE_MEMO_OK;
}

static bool zmemo_policy_valid(const struct vcs_zcode_memo_policy_v1 *p)
{
    return p &&
           p->allowed_hosts && p->allowed_host_count > 0u &&
           p->quorum_k > 0u && p->quorum_k <= VCS_ZCODE_MEMO_MAX_HOSTS &&
           p->now_unix > 0 && p->max_age_sec >= 0 &&
           p->max_future_skew_sec >= 0 &&
           p->audit_bps <= VCS_ZCODE_MEMO_AUDIT_BPS_MAX;
}

static bool zmemo_receipt_eligible(const struct vcs_zcode_memo_receipt_v1 *r,
                                   const uint8_t expected_memo_key[32],
                                   const struct vcs_zcode_memo_policy_v1 *policy)
{
    return zmemo_hash_eq(r->memo_key, expected_memo_key) &&
           r->verdict != VCS_ZCODE_MEMO_VERDICT_UNOBSERVED &&
           zmemo_host_allowed(policy->allowed_hosts,
                              policy->allowed_host_count,
                              r->host_pubkey) &&
           zmemo_time_fresh(r->observed_at_unix, policy) &&
           vcs_zcode_memo_receipt_verify(r) == VCS_ZCODE_MEMO_OK;
}

static void zmemo_finalize_eval(const struct zmemo_tally *t,
                                const struct vcs_zcode_memo_policy_v1 *policy,
                                const uint8_t expected_memo_key[32],
                                struct vcs_zcode_memo_eval_v1 *eval_out)
{
    eval_out->valid_pass_hosts = t->pass_hosts;
    eval_out->valid_fail_hosts = t->fail_hosts;
    eval_out->ignored_receipts = t->ignored;
    eval_out->audit_roll_bps = zmemo_audit_roll(expected_memo_key, policy->audit_nonce);

    if (t->divergence) {
        eval_out->decision = VCS_ZCODE_MEMO_DECISION_DIVERGENCE;
        return;
    }
    if (t->fail_hosts > 0u) {
        eval_out->decision = VCS_ZCODE_MEMO_DECISION_FAIL_RECORDED;
        return;
    }
    if (t->pass_hosts < policy->quorum_k) {
        eval_out->decision = VCS_ZCODE_MEMO_DECISION_MISS;
        return;
    }
    memcpy(eval_out->selected_artifact_root, t->pass_art, 32u);
    eval_out->decision = (policy->audit_bps > 0u &&
                          eval_out->audit_roll_bps < policy->audit_bps)
        ? VCS_ZCODE_MEMO_DECISION_AUDIT_RECOMPUTE
        : VCS_ZCODE_MEMO_DECISION_REUSE_OK;
}

enum vcs_zcode_memo_result vcs_zcode_memo_evaluate(
    const uint8_t expected_memo_key[VCS_ZCODE_MEMO_HASH_BYTES],
    const struct vcs_zcode_memo_receipt_v1 *receipts, size_t receipt_count,
    const struct vcs_zcode_memo_policy_v1 *policy,
    struct vcs_zcode_memo_eval_v1 *eval_out)
{
    if (eval_out)
        memset(eval_out, 0, sizeof(*eval_out));
    if (!expected_memo_key || !eval_out || !zmemo_policy_valid(policy) ||
        !zcl_bytes_any_set(expected_memo_key, 32u) ||
        (receipt_count > 0u && !receipts))
        return VCS_ZCODE_MEMO_ERR_BAD_INPUT;

    struct zmemo_tally t;
    memset(&t, 0, sizeof(t));
    for (size_t i = 0u; i < receipt_count; i++) {
        if (!zmemo_receipt_eligible(&receipts[i], expected_memo_key, policy)) {
            t.ignored++;
            continue;
        }
        enum vcs_zcode_memo_result rr = zmemo_record_vote(&t, &receipts[i]);
        if (rr != VCS_ZCODE_MEMO_OK)
            return rr;
    }
    zmemo_finalize_eval(&t, policy, expected_memo_key, eval_out);
    return VCS_ZCODE_MEMO_OK;
}
