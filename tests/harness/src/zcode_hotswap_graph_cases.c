/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Adversarial tests for persistent Merkle 3D world/plugin hot-swap
 *          graph, host-observed shadow replay, ABI/capability gates, Straus
 *          batch verify, and automatic frame-boundary rollback + quarantine. */

#include "test/test_core.h"

#include "crypto/ed25519.h"
#include "vcs/zcode_hotswap_graph.h"

#include <stdio.h>
#include <string.h>

static void zchs_fill32(uint8_t out[32], uint8_t tag)
{
    for (size_t i = 0; i < 32u; i++)
        out[i] = (uint8_t)(tag * 29u + (uint8_t)i * 7u + 5u);
}

static void zchs_keypair(uint8_t tag, uint8_t pub[32], uint8_t sec[32])
{
    uint8_t seed[32];
    zchs_fill32(seed, tag);
    ed25519_keypair(pub, sec, seed);
}

static struct vcs_zcode_hotswap_slot_spec zchs_make_spec(
    const char *slot_id, uint8_t abi_tag, uint8_t init_code_tag,
    uint32_t allowed_caps, uint32_t max_frame_us)
{
    struct vcs_zcode_hotswap_slot_spec s;
    memset(&s, 0, sizeof(s));
    (void)snprintf(s.slot_id, sizeof(s.slot_id), "%s", slot_id);
    zchs_fill32(s.abi_root, abi_tag);
    zchs_fill32(s.initial_code_root, init_code_tag);
    s.allowed_caps = allowed_caps;
    s.max_frame_us = max_frame_us;
    return s;
}

static struct vcs_zcode_plugin_module_v1 zchs_make_mod(
    const char *slot_id, uint8_t abi_tag, uint8_t code_tag, uint8_t schema_tag,
    uint32_t caps, uint32_t shadow_frames, uint32_t max_frame_us, int64_t now,
    const uint8_t sec[32], const uint8_t pub[32],
    uint8_t *wire_out, size_t wire_cap, size_t *wire_len_out)
{
    struct vcs_zcode_plugin_module_v1 m;
    memset(&m, 0, sizeof(m));
    m.version = VCS_ZCODE_HOTSWAP_VERSION;
    m.required_caps = caps;
    m.shadow_replay_frames = shadow_frames;
    m.max_observed_frame_us = max_frame_us;
    zchs_fill32(m.abi_root, abi_tag);
    zchs_fill32(m.code_root, code_tag);
    zchs_fill32(m.state_schema_root, schema_tag);
    zchs_fill32(m.toolchain_root, 0x99u);
    m.created_unix = now - 10;
    m.expires_unix = now + 600;
    (void)snprintf(m.slot_id, sizeof(m.slot_id), "%s", slot_id);
    (void)vcs_zcode_plugin_module_seal(&m, sec, pub, wire_out, wire_cap,
                                       wire_len_out);
    return m;
}

static struct vcs_zcode_shadow_observation zchs_make_shadow(
    const uint8_t code_root[32], uint32_t frames, uint32_t max_us,
    uint32_t fault)
{
    struct vcs_zcode_shadow_observation obs;
    memset(&obs, 0, sizeof(obs));
    memcpy(obs.code_root, code_root, 32u);
    obs.frames_replayed = frames;
    obs.max_frame_us = max_us;
    obs.fault_code = fault;
    return obs;
}

static int zchs_case_module_wire_batch_and_crypto(void)
{
    int failures = 0;
    TEST_CASE("zcode_hotswap: signed plugin wire, Straus batch verify, small-order & NUL refused") {
        const int64_t now = 1796204000;
        static const char *const k_slots[4] = {
            "render.shader.water", "sim.physics.rigidbody",
            "ai.boss.dragon", "audio.dsp.reverb",
        };
        struct vcs_zcode_plugin_module_v1 mods[4];
        uint8_t wires[4][VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
        size_t wlens[4];
        for (size_t i = 0; i < 4u; i++) {
            uint8_t pub[32], sec[32];
            zchs_keypair((uint8_t)(i + 1u), pub, sec);
            (void)zchs_make_mod(k_slots[i], (uint8_t)(0x10u + i),
                                (uint8_t)(0x20u + i), 0x50u,
                                VCS_ZCODE_PCAP_ECS_READ, 120u, 800u, now,
                                sec, pub, wires[i], sizeof(wires[i]), &wlens[i]);
            ASSERT_EQ(vcs_zcode_plugin_module_parse(wires[i], wlens[i], &mods[i]),
                      VCS_ZCODE_HS_OK);
            ASSERT_EQ(vcs_zcode_plugin_module_verify(&mods[i], now),
                      VCS_ZCODE_HS_OK);
        }
        ASSERT_EQ(vcs_zcode_plugin_module_verify_batch(mods, 4u, now),
                  VCS_ZCODE_HS_OK);

        /* Tamper 1 field -> both single & Straus batch verify refuse. */
        mods[2].max_observed_frame_us = 1u;
        ASSERT_EQ(vcs_zcode_plugin_module_verify(&mods[2], now),
                  VCS_ZCODE_HS_BAD_SIGNATURE);
        ASSERT_EQ(vcs_zcode_plugin_module_verify_batch(mods, 4u, now),
                  VCS_ZCODE_HS_BAD_SIGNATURE);
        mods[2].max_observed_frame_us = 800u;
        ASSERT_EQ(vcs_zcode_plugin_module_verify_batch(mods, 4u, now),
                  VCS_ZCODE_HS_OK);

        /* Fail-closed expiry & nonpositive now_unix. */
        ASSERT_EQ(vcs_zcode_plugin_module_verify(&mods[0], 0),
                  VCS_ZCODE_HS_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_plugin_module_verify_batch(mods, 4u, -1),
                  VCS_ZCODE_HS_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_plugin_module_verify(&mods[0], now + 601),
                  VCS_ZCODE_HS_EXPIRED);
        ASSERT_EQ(vcs_zcode_plugin_module_verify_batch(mods, 4u, now + 601),
                  VCS_ZCODE_HS_EXPIRED);

        /* Small-order Ed25519 keys (identity + order-2 with both sign bits)
         * rejected in both single and batch verify. */
        struct vcs_zcode_plugin_module_v1 forged = mods[0];
        memset(forged.author_pubkey, 0, 32u);
        forged.author_pubkey[0] = 0x01u;
        memset(forged.signature, 0, 64u);
        forged.signature[0] = 0x01u;
        ASSERT_EQ(vcs_zcode_plugin_module_verify(&forged, now),
                  VCS_ZCODE_HS_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_plugin_module_verify_batch(&forged, 1u, now),
                  VCS_ZCODE_HS_BAD_INPUT);
        memset(forged.author_pubkey, 0xff, 32u);
        forged.author_pubkey[0] = 0xecu;
        forged.author_pubkey[31] = 0xffu; /* order-2 with sign bit set */
        ASSERT_EQ(vcs_zcode_plugin_module_verify(&forged, now),
                  VCS_ZCODE_HS_BAD_INPUT);

        /* Embedded NUL, truncated wire, and trailing garbage bytes refused. */
        uint8_t bad_wire[VCS_ZCODE_PLUGIN_MODULE_MAX_WIRE];
        memcpy(bad_wire, wires[0], wlens[0]);
        bad_wire[wlens[0] - 64u - 2u] = '\0';
        struct vcs_zcode_plugin_module_v1 parsed;
        ASSERT_EQ(vcs_zcode_plugin_module_parse(bad_wire, wlens[0], &parsed),
                  VCS_ZCODE_HS_BAD_WIRE);
        ASSERT_EQ(vcs_zcode_plugin_module_parse(wires[0], wlens[0] - 1u, &parsed),
                  VCS_ZCODE_HS_BAD_WIRE);
        memcpy(bad_wire, wires[0], wlens[0]);
        bad_wire[wlens[0]] = 0x42u;
        ASSERT_EQ(vcs_zcode_plugin_module_parse(bad_wire, wlens[0] + 1u, &parsed),
                  VCS_ZCODE_HS_BAD_WIRE);
    } TEST_END
    return failures;
}

static int zchs_case_world_merkle_and_atomic_swap(void)
{
    int failures = 0;
    TEST_CASE("zcode_hotswap: order-invariant world_root, stage, <50us atomic swap") {
        const int64_t now = 1796204000;
        uint8_t assets[32], schema[32], pub[32], sec[32];
        zchs_fill32(assets, 0xA0u);
        zchs_fill32(schema, 0x50u);
        zchs_keypair(0x31u, pub, sec);

        struct vcs_zcode_hotswap_slot_spec specs[4] = {
            zchs_make_spec("render.shader.water", 0x11u, 0x21u,
                           VCS_ZCODE_PCAP_ECS_READ | VCS_ZCODE_PCAP_GPU_SHADER, 2500u),
            zchs_make_spec("sim.physics.rigidbody", 0x12u, 0x22u,
                           VCS_ZCODE_PCAP_ECS_READ | VCS_ZCODE_PCAP_ECS_WRITE, 2000u),
            zchs_make_spec("ai.boss.dragon", 0x13u, 0x23u,
                           VCS_ZCODE_PCAP_ECS_READ | VCS_ZCODE_PCAP_ECS_WRITE, 1500u),
            zchs_make_spec("audio.dsp.reverb", 0x14u, 0x24u,
                           VCS_ZCODE_PCAP_AUDIO_DSP, 1000u),
        };
        struct vcs_zcode_hotswap_slot_spec rev[4] = {
            specs[3], specs[2], specs[1], specs[0],
        };
        struct vcs_zcode_hotswap_world w_fwd, w_rev;
        ASSERT_EQ(vcs_zcode_hotswap_world_init(&w_fwd, assets, schema, specs, 4u),
                  VCS_ZCODE_HS_OK);
        ASSERT_EQ(vcs_zcode_hotswap_world_init(&w_rev, assets, schema, rev, 4u),
                  VCS_ZCODE_HS_OK);
        ASSERT(memcmp(w_fwd.world_root, w_rev.world_root, 32u) == 0);

        uint8_t root_v1[32];
        memcpy(root_v1, w_fwd.world_root, 32u);

        struct vcs_zcode_hotswap_policy pol = {
            .min_shadow_frames = 120u,
            .max_commit_us = 250u,
            .require_allowlist = true,
            .allowed_authors = (const uint8_t (*)[32])&pub,
            .allowed_author_count = 1u,
        };
        struct vcs_zcode_plugin_module_v1 mod_v2 = zchs_make_mod(
            "ai.boss.dragon", 0x13u, 0x77u, 0x50u,
            VCS_ZCODE_PCAP_ECS_READ | VCS_ZCODE_PCAP_ECS_WRITE,
            120u, 900u, now, sec, pub, NULL, 0u, NULL);
        struct vcs_zcode_shadow_observation obs =
            zchs_make_shadow(mod_v2.code_root, 120u, 850u, 0u);

        /* Staging does NOT mutate live world_root or active epoch. */
        ASSERT_EQ(vcs_zcode_hotswap_stage(&w_fwd, &mod_v2, &obs, &pol, now),
                  VCS_ZCODE_HS_OK);
        ASSERT_EQ(w_fwd.epoch, 0u);
        ASSERT(memcmp(w_fwd.world_root, root_v1, 32u) == 0);

        /* Frame-boundary commit swaps atomically in 35us (<250us budget). */
        struct vcs_zcode_hotswap_receipt_v1 rec;
        ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                      &w_fwd, "ai.boss.dragon", &pol,
                      4200u, 48000u, 140u, 18000u, 35u, &rec),
                  VCS_ZCODE_HS_OK);
        ASSERT_EQ(w_fwd.epoch, 1u);
        ASSERT_EQ(rec.epoch, 1u);
        ASSERT(!rec.commit_budget_exceeded);
        ASSERT(memcmp(rec.prev_world_root, root_v1, 32u) == 0);
        ASSERT(memcmp(rec.new_world_root, w_fwd.world_root, 32u) == 0);
        ASSERT(memcmp(rec.new_world_root, root_v1, 32u) != 0);
        ASSERT(memcmp(rec.new_code_root, mod_v2.code_root, 32u) == 0);
        ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                      &w_fwd, "ai.boss.dragon", &pol, 0u, 0u, 0u, 0u, 10u, &rec),
                  VCS_ZCODE_HS_NOTHING_STAGED);
        ASSERT_EQ(rec.epoch, 0u);
    } TEST_END
    return failures;
}

static int zchs_case_security_gates_and_instant_rollback(void)
{
    int failures = 0;
    TEST_CASE("zcode_hotswap: ABI/schema/cap/host-shadow gates, rollback, quarantine & epoch guard") {
        const int64_t now = 1796204000;
        uint8_t assets[32], schema[32], pub[32], sec[32], rogue_pub[32], rogue_sec[32];
        zchs_fill32(assets, 0xA1u);
        zchs_fill32(schema, 0x51u);
        zchs_keypair(0x41u, pub, sec);
        zchs_keypair(0x42u, rogue_pub, rogue_sec);

        struct vcs_zcode_hotswap_slot_spec spec = zchs_make_spec(
            "ai.boss.dragon", 0x13u, 0x23u,
            VCS_ZCODE_PCAP_ECS_READ | VCS_ZCODE_PCAP_ECS_WRITE, 1500u);
        struct vcs_zcode_hotswap_world world;
        ASSERT_EQ(vcs_zcode_hotswap_world_init(&world, assets, schema, &spec, 1u),
                  VCS_ZCODE_HS_OK);
        uint8_t root_v1[32], code_v1[32];
        memcpy(root_v1, world.world_root, 32u);
        memcpy(code_v1, spec.initial_code_root, 32u);

        struct vcs_zcode_hotswap_policy pol = {
            .min_shadow_frames = 120u,
            .max_commit_us = 250u,
            .require_allowlist = true,
            .allowed_authors = (const uint8_t (*)[32])&pub,
            .allowed_author_count = 1u,
        };

        /* 1. Unauthorized author, ABI, schema, and capability escalation refused. */
        struct vcs_zcode_plugin_module_v1 bad = zchs_make_mod(
            "ai.boss.dragon", 0x13u, 0x81u, 0x51u, VCS_ZCODE_PCAP_ECS_READ,
            120u, 800u, now, rogue_sec, rogue_pub, NULL, 0u, NULL);
        struct vcs_zcode_shadow_observation obs =
            zchs_make_shadow(bad.code_root, 120u, 700u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &bad, &obs, &pol, now),
                  VCS_ZCODE_HS_UNAUTHORIZED);

        bad = zchs_make_mod("ai.boss.dragon", 0x99u, 0x82u, 0x51u,
                            VCS_ZCODE_PCAP_ECS_READ, 120u, 800u, now,
                            sec, pub, NULL, 0u, NULL);
        obs = zchs_make_shadow(bad.code_root, 120u, 700u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &bad, &obs, &pol, now),
                  VCS_ZCODE_HS_ABI_MISMATCH);

        bad = zchs_make_mod("ai.boss.dragon", 0x13u, 0x83u, 0x88u,
                            VCS_ZCODE_PCAP_ECS_READ, 120u, 800u, now,
                            sec, pub, NULL, 0u, NULL);
        obs = zchs_make_shadow(bad.code_root, 120u, 700u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &bad, &obs, &pol, now),
                  VCS_ZCODE_HS_SCHEMA_MISMATCH);

        bad = zchs_make_mod("ai.boss.dragon", 0x13u, 0x84u, 0x51u,
                            VCS_ZCODE_PCAP_ECS_READ | VCS_ZCODE_PCAP_GPU_SHADER,
                            120u, 800u, now, sec, pub, NULL, 0u, NULL);
        obs = zchs_make_shadow(bad.code_root, 120u, 700u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &bad, &obs, &pol, now),
                  VCS_ZCODE_HS_CAPABILITY_DENIED);

        /* 2. Host-observed shadow replay required: self-attested author values
         * alone CANNOT pass without matching fault-free host observation. */
        struct vcs_zcode_plugin_module_v1 v2 = zchs_make_mod(
            "ai.boss.dragon", 0x13u, 0x87u, 0x51u,
            VCS_ZCODE_PCAP_ECS_READ | VCS_ZCODE_PCAP_ECS_WRITE,
            120u, 1100u, now, sec, pub, NULL, 0u, NULL);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, NULL, &pol, now),
                  VCS_ZCODE_HS_SHADOW_REQUIRED);
        uint8_t wrong_code[32];
        zchs_fill32(wrong_code, 0xC1u);
        obs = zchs_make_shadow(wrong_code, 120u, 800u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_SHADOW_REQUIRED);
        obs = zchs_make_shadow(v2.code_root, 30u, 800u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_SHADOW_REQUIRED);
        obs = zchs_make_shadow(v2.code_root, 120u, 2200u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_BUDGET_EXCEEDED);
        obs = zchs_make_shadow(v2.code_root, 120u, 900u, 1u); /* shadow fault */
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_SHADOW_REQUIRED);

        /* 3. Stage & commit v2, then stage v2 AGAIN before reporting v2 unhealthy:
         * rollback MUST clear/block the staged copy so commit NEVER reactivates v2! */
        obs = zchs_make_shadow(v2.code_root, 120u, 900u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_OK);
        struct vcs_zcode_hotswap_receipt_v1 rec;
        ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                      &world, "ai.boss.dragon", &pol,
                      3000u, 32000u, 120u, 15000u, 400u, &rec),
                  VCS_ZCODE_HS_OK);
        ASSERT(rec.commit_budget_exceeded);
        /* Redundant commit of already-active v2 must preserve prior recovery
         * root code_v1 rather than overwriting rollback_code_root with v2! */
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_OK);
        ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                      &world, "ai.boss.dragon", &pol,
                      100u, 0u, 10u, 0u, 15u, &rec),
                  VCS_ZCODE_HS_OK);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_OK);

        uint8_t active_after[32];
        ASSERT_EQ(vcs_zcode_hotswap_report_health(
                      &world, "ai.boss.dragon", 3200u, 0u, active_after),
                  VCS_ZCODE_HS_ROLLED_BACK);
        ASSERT(memcmp(active_after, code_v1, 32u) == 0);
        ASSERT(memcmp(world.world_root, root_v1, 32u) == 0);
        ASSERT_EQ(world.epoch, 3u);
        ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                      &world, "ai.boss.dragon", &pol, 0u, 0u, 0u, 0u, 10u, &rec),
                  VCS_ZCODE_HS_NOTHING_STAGED);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &v2, &obs, &pol, now),
                  VCS_ZCODE_HS_QUARANTINED);

        /* Direct commit_frame quarantine recheck: if a staged root becomes
         * quarantined before commit, commit_frame refuses with QUARANTINED. */
        memcpy(world.slots[0].staged_code_root, v2.code_root, 32u);
        world.slots[0].has_staged = true;
        ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                      &world, "ai.boss.dragon", &pol, 0u, 0u, 0u, 0u, 10u, &rec),
                  VCS_ZCODE_HS_QUARANTINED);
        ASSERT(!world.slots[0].has_staged);

        /* 4. Quarantine saturation after 32 entries fails closed! */
        for (size_t i = 0; i < VCS_ZCODE_HOTSWAP_MAX_QUARANTINE; i++) {
            struct vcs_zcode_plugin_module_v1 m = zchs_make_mod(
                "ai.boss.dragon", 0x13u, (uint8_t)(0xB0u + i), 0x51u,
                VCS_ZCODE_PCAP_ECS_READ, 120u, 500u, now, sec, pub,
                NULL, 0u, NULL);
            struct vcs_zcode_shadow_observation so =
                zchs_make_shadow(m.code_root, 120u, 500u, 0u);
            enum vcs_zcode_hotswap_result sr =
                vcs_zcode_hotswap_stage(&world, &m, &so, &pol, now);
            if (sr == VCS_ZCODE_HS_QUARANTINED)
                break;
            ASSERT_EQ(sr, VCS_ZCODE_HS_OK);
            ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                          &world, "ai.boss.dragon", &pol, 0u, 0u, 0u, 0u, 10u,
                          NULL),
                      VCS_ZCODE_HS_OK);
            ASSERT_EQ(vcs_zcode_hotswap_report_health(
                          &world, "ai.boss.dragon", 100u, 9u, active_after),
                      VCS_ZCODE_HS_ROLLED_BACK);
        }
        ASSERT(world.quarantine_saturated);
        struct vcs_zcode_plugin_module_v1 fresh = zchs_make_mod(
            "ai.boss.dragon", 0x13u, 0xFEu, 0x51u,
            VCS_ZCODE_PCAP_ECS_READ, 120u, 500u, now, sec, pub, NULL, 0u, NULL);
        obs = zchs_make_shadow(fresh.code_root, 120u, 500u, 0u);
        ASSERT_EQ(vcs_zcode_hotswap_stage(&world, &fresh, &obs, &pol, now),
                  VCS_ZCODE_HS_QUARANTINED);

        /* 5. Epoch UINT64_MAX refuses commit/rollback without wrapping to 0. */
        world.quarantine_saturated = false;
        world.epoch = UINT64_MAX;
        ASSERT_EQ(vcs_zcode_hotswap_report_health(
                      &world, "ai.boss.dragon", 3200u, 1u, active_after),
                  VCS_ZCODE_HS_BAD_INPUT);
        ASSERT_EQ(vcs_zcode_hotswap_commit_frame(
                      &world, "ai.boss.dragon", &pol, 0u, 0u, 0u, 0u, 10u, &rec),
                  VCS_ZCODE_HS_BAD_INPUT);
    } TEST_END
    return failures;
}

int test_zcode_hotswap_graph_cases(void)
{
    int failures = 0;
    failures += zchs_case_module_wire_batch_and_crypto();
    failures += zchs_case_world_merkle_and_atomic_swap();
    failures += zchs_case_security_gates_and_instant_rollback();
    return failures;
}
