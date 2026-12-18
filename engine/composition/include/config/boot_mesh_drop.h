/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Owner-authorized private file drops over authenticated mesh streams. */
#ifndef ZCL_CONFIG_BOOT_MESH_DROP_H
#define ZCL_CONFIG_BOOT_MESH_DROP_H

#include "json/json.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_DROP_SERVICE_NAME "privobj"
#define MESH_DROP_MAX_OBJECT_BYTES UINT64_C(16777216)
#define MESH_DROP_MAX_NAME_BYTES 128u
#define MESH_DROP_MAX_INBOX_ITEMS 64u
#define MESH_DROP_MAX_INBOX_BYTES UINT64_C(268435456)
#define MESH_DROP_TRANSFER_TIMEOUT_MS 60000

struct boot_svc_ctx;
struct rpc_table;

enum mesh_drop_result_code {
    MESH_DROP_RESULT_OK = 0,
    MESH_DROP_RESULT_INVALID,
    MESH_DROP_RESULT_NOT_PAIRED,
    MESH_DROP_RESULT_PERMISSION,
    MESH_DROP_RESULT_PEER_NOT_CONNECTED,
    MESH_DROP_RESULT_IDENTITY,
    MESH_DROP_RESULT_IO,
    MESH_DROP_RESULT_REFUSED,
    MESH_DROP_RESULT_TIMEOUT,
    MESH_DROP_RESULT_UNAVAILABLE,
};

struct mesh_drop_result {
    enum mesh_drop_result_code code;
    bool delivered;
    char refusal[96];
    char pairing_id[65];
    char name[MESH_DROP_MAX_NAME_BYTES + 1u];
    char sha256[65];
    uint64_t size;
};

void boot_mesh_drop_wire(struct boot_svc_ctx *svc);
void boot_mesh_drop_shutdown(void);
void boot_mesh_drop_register_rpc(struct rpc_table *table);

enum mesh_drop_result_code boot_mesh_drop_send(
    const char *to, const char *path, struct mesh_drop_result *out);
bool boot_mesh_drop_inbox_json(struct json_value *out);

#ifdef ZCL_TESTING
bool boot_mesh_drop_test_bind(struct boot_svc_ctx *svc);
void boot_mesh_drop_test_tick(const uint8_t remote_static[32]);
#endif

#endif /* ZCL_CONFIG_BOOT_MESH_DROP_H */
