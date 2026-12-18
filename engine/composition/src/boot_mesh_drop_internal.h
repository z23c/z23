/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Private contracts shared by the mesh drop composition files. */
#ifndef ZCL_BOOT_MESH_DROP_INTERNAL_H
#define ZCL_BOOT_MESH_DROP_INTERNAL_H

#include "config/boot_mesh_drop.h"
#include "config/mesh_stream.h"
#include "models/mesh_capability_grant.h"
#include "services/mesh_private_object_receiver.h"
#include "session/mesh_private_object_frame.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MESH_DROP_OPEN_FIXED_BYTES 638u
#define MESH_DROP_OPEN_MAX_BYTES \
    (MESH_DROP_OPEN_FIXED_BYTES + MESH_DROP_MAX_NAME_BYTES)
#define MESH_DROP_FRAGMENT_HEADER_BYTES 20u
#define MESH_DROP_FRAGMENT_PAYLOAD_BYTES 60000u
#define MESH_DROP_FRAGMENT_MAX \
    (MESH_DROP_FRAGMENT_HEADER_BYTES + MESH_DROP_FRAGMENT_PAYLOAD_BYTES)
#define MESH_DROP_RESPONSE_OK_PREFIX "drop_ok:"

struct mesh_drop_open {
    struct mesh_private_object_offer_v1 offer;
    uint8_t sha256[32];
    uint8_t grant_nonce[32];
    char name[MESH_DROP_MAX_NAME_BYTES + 1u];
};

struct mesh_drop_reassembly {
    uint8_t bytes[MESH_PRIVATE_OBJECT_FRAME_MAX];
    uint32_t expected;
    uint32_t received;
    uint16_t fragments;
    uint16_t next_fragment;
    uint8_t kind;
    bool ready;
};

struct mesh_drop_session {
    struct mesh_drop_open open;
    struct mesh_drop_reassembly assembly;
    struct mesh_drop_reassembly pending[4];
    uint8_t pending_head;
    uint8_t pending_tail;
    uint8_t pending_count;
    struct mesh_private_object_receiver *receiver;
    struct mesh_private_object_admission admission;
    uint8_t *sealed;
    uint8_t target_secret[32];
    uint8_t target_master[32];
    uint8_t target_noise[32];
    uint32_t next_chunk;
    enum mesh_drop_result_code code;
    char refusal[96];
    bool delivered;
    bool grant_saved;
    bool initialized;
    bool admitted;
    bool staged;
};

bool mesh_drop_name_valid(const char *name);
bool mesh_drop_open_finalize(struct mesh_drop_open *open,
                             const uint8_t online_seed[32], uint8_t *wire,
                             size_t wire_cap, size_t *wire_len);
bool mesh_drop_open_decode(struct mesh_drop_open *open, const uint8_t *wire,
                           size_t wire_len);
bool mesh_drop_grant_from_open(const struct mesh_drop_open *open,
                               struct db_mesh_capability_grant *grant);
bool mesh_drop_send_frame(struct mesh_stream *st, uint8_t kind,
                          const uint8_t *wire, size_t wire_len);
bool mesh_drop_fragment_accept(struct mesh_drop_reassembly *assembly,
                               const uint8_t *packet, size_t packet_len);

bool mesh_drop_store_prepare(const char *datadir);
bool mesh_drop_store_has_room(const char *datadir,
                              const struct mesh_drop_open *open);
bool mesh_drop_store_publish(const char *datadir,
                             const struct mesh_drop_open *open,
                             const uint8_t target_secret[32], char *final_path,
                             size_t final_path_cap, bool *existed);
bool mesh_drop_store_abandon(const char *final_path);
bool mesh_drop_store_finish_stage(const char *datadir,
                                  const struct mesh_drop_open *open);
bool mesh_drop_store_inbox_json(const char *datadir, struct json_value *out);

struct boot_svc_ctx *mesh_drop_service_context(void);

#ifdef ZCL_TESTING
bool boot_mesh_drop_test_grant_admit(struct boot_svc_ctx *svc,
    struct mesh_stream *st, struct mesh_drop_session *session);
#endif

#endif /* ZCL_BOOT_MESH_DROP_INTERNAL_H */
