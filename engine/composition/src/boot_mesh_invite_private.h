/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Private framing and RPC entry points for Noise pairing invites. */
#ifndef ZCL_CONFIG_BOOT_MESH_INVITE_H
#define ZCL_CONFIG_BOOT_MESH_INVITE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The credential-bearing exchange has its own kinds so a legacy issuer
 * cannot consume an invite and then return a reply without a credential. */
#define MESH_INVITE_REDEEM 0x42u
#define MESH_INVITE_REPLY 0x43u

struct boot_svc_ctx;
struct json_value;
struct msg_processor;
struct p2p_node;

struct boot_mesh_redial_status {
    bool running;
    int64_t attempts;
    int64_t connected;
    int64_t failures;
};

struct boot_mesh_redial_status boot_mesh_redial_snapshot(void);
void boot_mesh_redial_start(struct boot_svc_ctx *svc);
void boot_mesh_redial_wake(void);
void boot_mesh_redial_shutdown(void);
bool boot_mesh_join_in_progress(void);

void boot_mesh_invite_frame(struct msg_processor *mp, struct p2p_node *peer,
                            uint8_t kind, const uint8_t *wire, size_t size,
                            struct boot_svc_ctx *svc);
bool rpc_mesh_pairing_invite(const struct json_value *params, bool help,
                             struct json_value *out);
bool rpc_mesh_pairing_join(const struct json_value *params, bool help,
                           struct json_value *out);
#ifdef ZCL_TESTING
bool boot_mesh_invite_test_rpc(struct boot_svc_ctx *svc, bool join,
                              const struct json_value *params,
                              struct json_value *out);
#endif
#endif
