/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Persistent Merkle world/plugin hot-swap DAG, ABI-hash-locked
 *          stateless plugin slots, epoch RCU swap/rollback, and latency receipts. */

#include "vcs/zcode_hotswap_graph.h"
#include "zcode_factory_internal.h"

#include "base/bytes.h"
#include "codec/cursor.h"
#include "crypto/ed25519.h"
#include "crypto/sha3.h"

#include <string.h>

static const uint8_t k_hs_magic[4] = {'Z', 'C', 'P', 'M'};
static const char k_hs_sig_domain[] = "zcl.zcode.hotswap.module.v1";
static const char k_hs_world_domain[] = "zcl.zcode.world_graph.v1";

static bool zchs_slot_id_valid(const char *id, size_t max_buf)
{
    if (!id)
        return false;
    size_t len = strnlen(id, max_buf);
    if (len == 0u || len >= max_buf)
        return false;
    for (size_t i = 0; i < len; i++) {
        char c = id[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok)
            return false;
    }
    return true;
}

static bool zchs_module_roots_ok(const struct vcs_zcode_plugin_module_v1 *m)
{
    return zcl_bytes_any_set(m->abi_root, 32u) &&
           zcl_bytes_any_set(m->code_root, 32u) &&
           zcl_bytes_any_set(m->state_schema_root, 32u) &&
           zcl_bytes_any_set(m->toolchain_root, 32u) &&
           zcode_factory_pubkey_strong(m->author_pubkey);
}

static bool zchs_module_fields_ok(const struct vcs_zcode_plugin_module_v1 *m)
{
    if (!m || m->version != VCS_ZCODE_HOTSWAP_VERSION)
        return false;
    if ((m->required_caps & ~VCS_ZCODE_PCAP_V1_MASK) != 0u)
        return false;
    if (m->created_unix <= 0 || m->expires_unix <= m->created_unix)
        return false;
    return zchs_slot_id_valid(m->slot_id, sizeof(m->slot_id)) &&
           zchs_module_roots_ok(m);
}

static bool zchs_write_module_bindings(struct zcl_codec_writer *w,
                                       const struct vcs_zcode_plugin_module_v1 *m)
{
    return zcl_codec_write_bytes(w, m->abi_root, 32u) &&
           zcl_codec_write_bytes(w, m->code_root, 32u) &&
           zcl_codec_write_bytes(w, m->state_schema_root, 32u) &&
           zcl_codec_write_bytes(w, m->toolchain_root, 32u) &&
           zcl_codec_write_bytes(w, m->author_pubkey, 32u) &&
           zcl_codec_write_i64le(w, m->created_unix) &&
           zcl_codec_write_i64le(w, m->expires_unix);
}

static bool zchs_write_module_body(const struct vcs_zcode_plugin_module_v1 *m,
                                   uint8_t *out, size_t cap, size_t *len_out)
{
    size_t slen = strlen(m->slot_id);
    struct zcl_codec_writer w;
    zcl_codec_writer_init(&w, out, cap);
    bool ok = zcl_codec_write_bytes(&w, k_hs_magic, 4u) &&
              zcl_codec_write_u16le(&w, m->version) &&
              zcl_codec_write_u16le(&w, (uint16_t)slen) &&
              zcl_codec_write_u32le(&w, m->required_caps) &&
              zcl_codec_write_u32le(&w, m->shadow_replay_frames) &&
              zcl_codec_write_u32le(&w, m->max_observed_frame_us) &&
              zchs_write_module_bindings(&w, m) &&
              zcl_codec_write_bytes(&w, (const uint8_t *)m->slot_id, slen);
    return ok && zcl_codec_writer_finish(&w, len_out);
}

static void zchs_module_sig_digest(const uint8_t *body, size_t body_len,
                                   uint8_t digest_out[32])
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)k_hs_sig_domain,
                   sizeof(k_hs_sig_domain) - 1u);
    sha3_256_write(&ctx, body, body_len);
    sha3_256_finalize(&ctx, digest_out);
}

enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_seal(
    struct vcs_zcode_plugin_module_v1 *mod,
    const uint8_t secret[32], const uint8_t pubkey[32],
    uint8_t *wire_out, size_t wire_cap, size_t *wire_len_out)
{
    if (wire_len_out)
        *wire_len_out = 0u;
    if (!mod || !secret || !pubkey || !zcode_factory_pubkey_strong(pubkey))
        return VCS_ZCODE_HS_BAD_INPUT;
    mod->version = VCS_ZCODE_HOTSWAP_VERSION;
    memcpy(mod->author_pubkey, pubkey, 32u);
    if (!zchs_module_fields_ok(mod))
        return VCS_ZCODE_HS_BAD_INPUT;
    uint8_t body[VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
    size_t body_len = 0u;
    if (!zchs_write_module_body(mod, body, sizeof(body), &body_len) ||
        body_len + 64u > VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE)
        return VCS_ZCODE_HS_BAD_WIRE;
    uint8_t digest[32];
    zchs_module_sig_digest(body, body_len, digest);
    ed25519_sign(mod->signature, digest, sizeof(digest), secret, pubkey);
    if (wire_out) {
        if (wire_cap < body_len + 64u)
            return VCS_ZCODE_HS_BAD_WIRE;
        memcpy(wire_out, body, body_len);
        memcpy(wire_out + body_len, mod->signature, 64u);
    }
    if (wire_len_out)
        *wire_len_out = body_len + 64u;
    return VCS_ZCODE_HS_OK;
}

static bool zchs_read_module_bindings(struct zcl_codec_reader *r,
                                      struct vcs_zcode_plugin_module_v1 *out)
{
    return zcl_codec_read_bytes(r, out->abi_root, 32u) &&
           zcl_codec_read_bytes(r, out->code_root, 32u) &&
           zcl_codec_read_bytes(r, out->state_schema_root, 32u) &&
           zcl_codec_read_bytes(r, out->toolchain_root, 32u) &&
           zcl_codec_read_bytes(r, out->author_pubkey, 32u) &&
           zcl_codec_read_i64le(r, &out->created_unix) &&
           zcl_codec_read_i64le(r, &out->expires_unix);
}

static bool zchs_read_module_header(struct zcl_codec_reader *r,
                                    struct vcs_zcode_plugin_module_v1 *out,
                                    uint16_t *slen_out)
{
    uint8_t magic[4];
    return zcl_codec_read_bytes(r, magic, 4u) &&
           memcmp(magic, k_hs_magic, 4u) == 0 &&
           zcl_codec_read_u16le(r, &out->version) &&
           zcl_codec_read_u16le(r, slen_out) &&
           *slen_out > 0u && *slen_out < sizeof(out->slot_id) &&
           zcl_codec_read_u32le(r, &out->required_caps) &&
           zcl_codec_read_u32le(r, &out->shadow_replay_frames) &&
           zcl_codec_read_u32le(r, &out->max_observed_frame_us);
}

enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_plugin_module_v1 *out)
{
    if (out)
        memset(out, 0, sizeof(*out));
    if (!wire || !out)
        return VCS_ZCODE_HS_BAD_INPUT;
    if (wire_len == 0u || wire_len > VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE)
        return VCS_ZCODE_HS_BAD_WIRE;
    struct zcl_codec_reader r;
    zcl_codec_reader_init(&r, wire, wire_len);
    uint16_t slen = 0u;
    bool ok = zchs_read_module_header(&r, out, &slen) &&
              zchs_read_module_bindings(&r, out) &&
              zcl_codec_read_bytes(&r, (uint8_t *)out->slot_id, slen) &&
              memchr(out->slot_id, '\0', slen) == NULL &&
              zcl_codec_read_bytes(&r, out->signature, 64u) &&
              zcl_codec_reader_finish(&r);
    if (!ok || !zchs_module_fields_ok(out)) {
        memset(out, 0, sizeof(*out));
        return VCS_ZCODE_HS_BAD_WIRE;
    }
    return VCS_ZCODE_HS_OK;
}

enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_verify(
    const struct vcs_zcode_plugin_module_v1 *mod, int64_t now_unix)
{
    if (!zchs_module_fields_ok(mod) || now_unix <= 0)
        return VCS_ZCODE_HS_BAD_INPUT;
    uint8_t body[VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
    size_t body_len = 0u;
    if (!zchs_write_module_body(mod, body, sizeof(body), &body_len))
        return VCS_ZCODE_HS_BAD_WIRE;
    uint8_t digest[32];
    zchs_module_sig_digest(body, body_len, digest);
    if (!ed25519_verify(mod->signature, digest, sizeof(digest),
                        mod->author_pubkey))
        return VCS_ZCODE_HS_BAD_SIGNATURE;
    if (now_unix < mod->created_unix || now_unix > mod->expires_unix)
        return VCS_ZCODE_HS_EXPIRED;
    return VCS_ZCODE_HS_OK;
}

enum vcs_zcode_hotswap_result vcs_zcode_plugin_module_verify_batch(
    const struct vcs_zcode_plugin_module_v1 *mods, size_t count,
    int64_t now_unix)
{
    if (now_unix <= 0)
        return VCS_ZCODE_HS_BAD_INPUT;
    if (count == 0u)
        return VCS_ZCODE_HS_OK;
    if (!mods || count > VCS_ZCODE_HOTSWAP_MAX_BATCH)
        return VCS_ZCODE_HS_BAD_INPUT;
    uint8_t digests[VCS_ZCODE_HOTSWAP_MAX_BATCH][32];
    const uint8_t *msg_ptrs[VCS_ZCODE_HOTSWAP_MAX_BATCH];
    size_t msg_lens[VCS_ZCODE_HOTSWAP_MAX_BATCH];
    const uint8_t *sig_ptrs[VCS_ZCODE_HOTSWAP_MAX_BATCH];
    const uint8_t *pk_ptrs[VCS_ZCODE_HOTSWAP_MAX_BATCH];
    for (size_t i = 0; i < count; i++) {
        uint8_t body[VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
        size_t body_len = 0u;
        if (!zchs_module_fields_ok(&mods[i]) ||
            !zchs_write_module_body(&mods[i], body, sizeof(body), &body_len))
            return VCS_ZCODE_HS_BAD_INPUT;
        if (now_unix < mods[i].created_unix || now_unix > mods[i].expires_unix)
            return VCS_ZCODE_HS_EXPIRED;
        zchs_module_sig_digest(body, body_len, digests[i]);
        msg_ptrs[i] = digests[i];
        msg_lens[i] = 32u;
        sig_ptrs[i] = mods[i].signature;
        pk_ptrs[i] = mods[i].author_pubkey;
    }
    return ed25519_verify_batch(msg_ptrs, msg_lens, sig_ptrs, pk_ptrs, count)
        ? VCS_ZCODE_HS_OK : VCS_ZCODE_HS_BAD_SIGNATURE;
}

static bool zchs_slot_spec_valid(const struct vcs_zcode_hotswap_slot_spec *s)
{
    return s && zchs_slot_id_valid(s->slot_id, sizeof(s->slot_id)) &&
           zcl_bytes_any_set(s->abi_root, 32u) &&
           zcl_bytes_any_set(s->initial_code_root, 32u) &&
           (s->allowed_caps & ~VCS_ZCODE_PCAP_V1_MASK) == 0u &&
           s->max_frame_us > 0u;
}

static void zchs_sort_slots(struct vcs_zcode_hotswap_slot_state *slots,
                            size_t count)
{
    for (size_t i = 1; i < count; i++) {
        struct vcs_zcode_hotswap_slot_state key = slots[i];
        size_t j = i;
        while (j > 0u && strcmp(slots[j - 1u].spec.slot_id, key.spec.slot_id) > 0) {
            slots[j] = slots[j - 1u];
            j--;
        }
        slots[j] = key;
    }
}

enum vcs_zcode_hotswap_result vcs_zcode_hotswap_world_root(
    const struct vcs_zcode_hotswap_world *world, uint8_t out_root[32])
{
    if (out_root)
        memset(out_root, 0, 32u);
    if (!world || !out_root || world->slot_count == 0u ||
        world->slot_count > VCS_ZCODE_HOTSWAP_MAX_SLOTS)
        return VCS_ZCODE_HS_BAD_INPUT;
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    sha3_256_write(&ctx, (const uint8_t *)k_hs_world_domain,
                   sizeof(k_hs_world_domain) - 1u);
    sha3_256_write(&ctx, world->asset_graph_root, 32u);
    sha3_256_write(&ctx, world->state_schema_root, 32u);
    uint8_t count_buf[4];
    struct zcl_codec_writer cw;
    zcl_codec_writer_init(&cw, count_buf, sizeof(count_buf));
    (void)zcl_codec_write_u32le(&cw, (uint32_t)world->slot_count);
    sha3_256_write(&ctx, count_buf, sizeof(count_buf));
    for (size_t i = 0; i < world->slot_count; i++) {
        const struct vcs_zcode_hotswap_slot_state *st = &world->slots[i];
        size_t slen = strlen(st->spec.slot_id);
        uint8_t meta_buf[10];
        struct zcl_codec_writer mw;
        zcl_codec_writer_init(&mw, meta_buf, sizeof(meta_buf));
        (void)zcl_codec_write_u16le(&mw, (uint16_t)slen);
        (void)zcl_codec_write_u32le(&mw, st->spec.allowed_caps);
        (void)zcl_codec_write_u32le(&mw, st->spec.max_frame_us);
        sha3_256_write(&ctx, meta_buf, sizeof(meta_buf));
        sha3_256_write(&ctx, (const uint8_t *)st->spec.slot_id, slen);
        sha3_256_write(&ctx, st->spec.abi_root, 32u);
        sha3_256_write(&ctx, st->active_code_root, 32u);
    }
    sha3_256_finalize(&ctx, out_root);
    return VCS_ZCODE_HS_OK;
}

enum vcs_zcode_hotswap_result vcs_zcode_hotswap_world_init(
    struct vcs_zcode_hotswap_world *world,
    const uint8_t asset_graph_root[32],
    const uint8_t state_schema_root[32],
    const struct vcs_zcode_hotswap_slot_spec *specs, size_t spec_count)
{
    if (world)
        memset(world, 0, sizeof(*world));
    if (!world || !asset_graph_root || !state_schema_root || !specs ||
        spec_count == 0u || spec_count > VCS_ZCODE_HOTSWAP_MAX_SLOTS ||
        !zcl_bytes_any_set(asset_graph_root, 32u) ||
        !zcl_bytes_any_set(state_schema_root, 32u))
        return VCS_ZCODE_HS_BAD_INPUT;
    memcpy(world->asset_graph_root, asset_graph_root, 32u);
    memcpy(world->state_schema_root, state_schema_root, 32u);
    world->slot_count = spec_count;
    for (size_t i = 0; i < spec_count; i++) {
        if (!zchs_slot_spec_valid(&specs[i])) {
            memset(world, 0, sizeof(*world));
            return VCS_ZCODE_HS_BAD_INPUT;
        }
        world->slots[i].spec = specs[i];
        memcpy(world->slots[i].active_code_root, specs[i].initial_code_root, 32u);
    }
    zchs_sort_slots(world->slots, spec_count);
    for (size_t i = 1; i < spec_count; i++) {
        if (strcmp(world->slots[i - 1u].spec.slot_id,
                   world->slots[i].spec.slot_id) == 0) {
            memset(world, 0, sizeof(*world));
            return VCS_ZCODE_HS_BAD_INPUT;
        }
    }
    return vcs_zcode_hotswap_world_root(world, world->world_root);
}

static int zchs_find_slot(const struct vcs_zcode_hotswap_world *world,
                          const char *slot_id)
{
    if (!world || !slot_id)
        return -1;
    for (size_t i = 0; i < world->slot_count; i++) {
        if (strcmp(world->slots[i].spec.slot_id, slot_id) == 0)
            return (int)i;
    }
    return -1;
}

static bool zchs_is_quarantined(const struct vcs_zcode_hotswap_world *world,
                                const uint8_t code_root[32])
{
    if (world->quarantine_saturated)
        return true;
    for (size_t i = 0; i < world->quarantine_count; i++) {
        if (memcmp(world->quarantined_code_roots[i], code_root, 32u) == 0)
            return true;
    }
    return false;
}

static enum vcs_zcode_hotswap_result zchs_check_shadow_evidence(
    const struct vcs_zcode_hotswap_slot_state *slot,
    const struct vcs_zcode_plugin_module_v1 *mod,
    const struct vcs_zcode_shadow_observation *obs,
    const struct vcs_zcode_hotswap_policy *policy)
{
    if (policy->min_shadow_frames > 0u) {
        if (!obs || memcmp(obs->code_root, mod->code_root, 32u) != 0 ||
            obs->fault_code != 0u ||
            obs->frames_replayed < policy->min_shadow_frames)
            return VCS_ZCODE_HS_SHADOW_REQUIRED;
        if (obs->max_frame_us > slot->spec.max_frame_us)
            return VCS_ZCODE_HS_BUDGET_EXCEEDED;
    }
    if (mod->max_observed_frame_us > slot->spec.max_frame_us)
        return VCS_ZCODE_HS_BUDGET_EXCEEDED;
    return VCS_ZCODE_HS_OK;
}

static enum vcs_zcode_hotswap_result zchs_check_slot_contract(
    const struct vcs_zcode_hotswap_world *world,
    const struct vcs_zcode_hotswap_slot_state *slot,
    const struct vcs_zcode_plugin_module_v1 *mod,
    const struct vcs_zcode_shadow_observation *shadow_obs,
    const struct vcs_zcode_hotswap_policy *policy)
{
    if (zchs_is_quarantined(world, mod->code_root))
        return VCS_ZCODE_HS_QUARANTINED;
    if (memcmp(mod->abi_root, slot->spec.abi_root, 32u) != 0)
        return VCS_ZCODE_HS_ABI_MISMATCH;
    if (memcmp(mod->state_schema_root, world->state_schema_root, 32u) != 0)
        return VCS_ZCODE_HS_SCHEMA_MISMATCH;
    if ((mod->required_caps & ~slot->spec.allowed_caps) != 0u)
        return VCS_ZCODE_HS_CAPABILITY_DENIED;
    return zchs_check_shadow_evidence(slot, mod, shadow_obs, policy);
}

enum vcs_zcode_hotswap_result vcs_zcode_hotswap_stage(
    struct vcs_zcode_hotswap_world *world,
    const struct vcs_zcode_plugin_module_v1 *mod,
    const struct vcs_zcode_shadow_observation *shadow_obs,
    const struct vcs_zcode_hotswap_policy *policy,
    int64_t now_unix)
{
    if (!world || !mod || !policy)
        return VCS_ZCODE_HS_BAD_INPUT;
    enum vcs_zcode_hotswap_result vr =
        vcs_zcode_plugin_module_verify(mod, now_unix);
    if (vr != VCS_ZCODE_HS_OK)
        return vr;
    if (!zcode_factory_key_allowed(
            policy->require_allowlist, policy->allowed_authors,
            policy->allowed_authors ? policy->allowed_author_count : 0u,
            mod->author_pubkey))
        return VCS_ZCODE_HS_UNAUTHORIZED;
    int idx = zchs_find_slot(world, mod->slot_id);
    if (idx < 0)
        return VCS_ZCODE_HS_UNKNOWN_SLOT;
    enum vcs_zcode_hotswap_result cr = zchs_check_slot_contract(
        world, &world->slots[idx], mod, shadow_obs, policy);
    if (cr != VCS_ZCODE_HS_OK)
        return cr;
    memcpy(world->slots[idx].staged_code_root, mod->code_root, 32u);
    world->slots[idx].has_staged = true;
    return VCS_ZCODE_HS_OK;
}

enum vcs_zcode_hotswap_result vcs_zcode_hotswap_commit_frame(
    struct vcs_zcode_hotswap_world *world, const char *slot_id,
    const struct vcs_zcode_hotswap_policy *policy,
    uint32_t fetch_us, uint32_t compile_us, uint32_t verify_us,
    uint32_t shadow_us, uint32_t commit_us,
    struct vcs_zcode_hotswap_receipt_v1 *receipt_out)
{
    if (receipt_out)
        memset(receipt_out, 0, sizeof(*receipt_out));
    if (!world || !slot_id || !policy || world->epoch == UINT64_MAX)
        return VCS_ZCODE_HS_BAD_INPUT;
    int idx = zchs_find_slot(world, slot_id);
    if (idx < 0)
        return VCS_ZCODE_HS_UNKNOWN_SLOT;
    struct vcs_zcode_hotswap_slot_state *st = &world->slots[idx];
    if (!st->has_staged)
        return VCS_ZCODE_HS_NOTHING_STAGED;
    if (zchs_is_quarantined(world, st->staged_code_root)) {
        memset(st->staged_code_root, 0, 32u);
        st->has_staged = false;
        return VCS_ZCODE_HS_QUARANTINED;
    }
    uint8_t prev_world[32], prev_code[32];
    memcpy(prev_world, world->world_root, 32u);
    memcpy(prev_code, st->active_code_root, 32u);
    if (memcmp(st->active_code_root, st->staged_code_root, 32u) != 0) {
        memcpy(st->rollback_code_root, st->active_code_root, 32u);
        st->has_rollback = true;
    }
    memcpy(st->active_code_root, st->staged_code_root, 32u);
    memset(st->staged_code_root, 0, 32u);
    st->has_staged = false;
    world->epoch++;
    st->active_epoch = world->epoch;
    (void)vcs_zcode_hotswap_world_root(world, world->world_root);
    if (receipt_out) {
        memcpy(receipt_out->slot_id, st->spec.slot_id,
               sizeof(receipt_out->slot_id));
        receipt_out->epoch = world->epoch;
        memcpy(receipt_out->prev_world_root, prev_world, 32u);
        memcpy(receipt_out->new_world_root, world->world_root, 32u);
        memcpy(receipt_out->prev_code_root, prev_code, 32u);
        memcpy(receipt_out->new_code_root, st->active_code_root, 32u);
        receipt_out->fetch_us = fetch_us;
        receipt_out->compile_us = compile_us;
        receipt_out->verify_us = verify_us;
        receipt_out->shadow_us = shadow_us;
        receipt_out->commit_us = commit_us;
        receipt_out->commit_budget_exceeded =
            policy->max_commit_us > 0u && commit_us > policy->max_commit_us;
    }
    return VCS_ZCODE_HS_OK;
}

static void zchs_quarantine_add(struct vcs_zcode_hotswap_world *world,
                                const uint8_t code_root[32])
{
    if (zchs_is_quarantined(world, code_root))
        return;
    if (world->quarantine_count < VCS_ZCODE_HOTSWAP_MAX_QUARANTINE) {
        memcpy(world->quarantined_code_roots[world->quarantine_count++],
               code_root, 32u);
        return;
    }
    world->quarantine_saturated = true;
}

static bool zchs_rollback_target_safe(
    const struct vcs_zcode_hotswap_world *world,
    const struct vcs_zcode_hotswap_slot_state *st)
{
    return st->has_rollback &&
        memcmp(st->rollback_code_root, st->active_code_root, 32u) != 0 &&
        !zchs_is_quarantined(world, st->rollback_code_root);
}

enum vcs_zcode_hotswap_result vcs_zcode_hotswap_report_health(
    struct vcs_zcode_hotswap_world *world, const char *slot_id,
    uint32_t observed_frame_us, uint32_t fault_code,
    uint8_t active_code_root_out[32])
{
    if (active_code_root_out)
        memset(active_code_root_out, 0, 32u);
    if (!world || !slot_id || world->epoch == UINT64_MAX)
        return VCS_ZCODE_HS_BAD_INPUT;
    int idx = zchs_find_slot(world, slot_id);
    if (idx < 0)
        return VCS_ZCODE_HS_UNKNOWN_SLOT;
    struct vcs_zcode_hotswap_slot_state *st = &world->slots[idx];
    if (fault_code == 0u && observed_frame_us <= st->spec.max_frame_us) {
        if (active_code_root_out)
            memcpy(active_code_root_out, st->active_code_root, 32u);
        return VCS_ZCODE_HS_OK;
    }
    if (!zchs_rollback_target_safe(world, st)) {
        zchs_quarantine_add(world, st->active_code_root);
        return VCS_ZCODE_HS_NO_ROLLBACK;
    }
    zchs_quarantine_add(world, st->active_code_root);
    if (st->has_staged &&
        zchs_is_quarantined(world, st->staged_code_root)) {
        memset(st->staged_code_root, 0, 32u);
        st->has_staged = false;
    }
    memcpy(st->active_code_root, st->rollback_code_root, 32u);
    memset(st->rollback_code_root, 0, 32u);
    st->has_rollback = false;
    world->epoch++;
    st->active_epoch = world->epoch;
    (void)vcs_zcode_hotswap_world_root(world, world->world_root);
    if (active_code_root_out)
        memcpy(active_code_root_out, st->active_code_root, 32u);
    return VCS_ZCODE_HS_ROLLED_BACK;
}
