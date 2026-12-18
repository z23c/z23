/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: signed per-part heads and local selection of retained revisions. */
#ifndef ZCL_PLUGIN_CHUNK_HEAD_H
#define ZCL_PLUGIN_CHUNK_HEAD_H

#include "plugin/plugin_chunk.h"
#include "slhdsa/slhdsa.h"

enum {
    PLUGIN_CHUNK_HEAD_PRIVATE = 0, PLUGIN_CHUNK_HEAD_PUBLIC = 1,
    PLUGIN_CHUNK_HEAD_HISTORY = 16,
    PLUGIN_CHUNK_HEAD_PK = ZCL_SLHDSA_SHAKE_128S_PUBLIC_KEY_SIZE,
    PLUGIN_CHUNK_HEAD_SK = ZCL_SLHDSA_SHAKE_128S_SECRET_KEY_SIZE,
    PLUGIN_CHUNK_HEAD_SIG = ZCL_SLHDSA_SHAKE_128S_SIGNATURE_SIZE,
    PLUGIN_CHUNK_HEAD_WIRE = 149 + PLUGIN_CHUNK_HEAD_PK + PLUGIN_CHUNK_HEAD_SIG
};

/* V1 wire is exactly the fields below in order, integers little endian.
 * Names are nonempty, NUL terminated and zero padded. Mode is signed
 * metadata only. Private distribution still requires a private transport. */
struct plugin_chunk_head_record {
    char part_name[64];
    uint64_t revision;
    uint8_t mode;
    uint8_t chunk_root[32], prev_root[32];
    uint64_t payload_bytes;
    uint32_t chunk_count;
    uint8_t slhdsa_pk[PLUGIN_CHUNK_HEAD_PK], slhdsa_sig[PLUGIN_CHUNK_HEAD_SIG];
};

/* Fill all fields except the signature. SHAKE-128s signs SHA3-256 of
 * "z23.plugin.chunk.head.v1" including NUL followed by wire through pk.
 * Verify checks the embedded key. Apply enforces the external pins. */
bool plugin_chunk_head_sign(struct plugin_chunk_head_record *record,
                            const uint8_t *sk, size_t sk_len);
bool plugin_chunk_head_verify(const struct plugin_chunk_head_record *record);

/* Structural codec only. Use disjoint buffers and exactly HEAD_WIRE bytes. */
bool plugin_chunk_head_encode(const struct plugin_chunk_head_record *record,
                              uint8_t *wire, size_t len);
bool plugin_chunk_head_decode(const uint8_t *wire, size_t len,
                              struct plugin_chunk_head_record *record);

/* Caller owns storage and serializes access. Treat initialized fields as
 * read-only. revision == 0 means empty, otherwise history[active] is live.
 * Local rollback never rewinds the network tip or its replay protection. */
struct plugin_chunk_head_slot {
    char part_name[64];
    uint8_t author_pk[PLUGIN_CHUNK_HEAD_PK];
    uint64_t revision;
    unsigned active, tip;
    struct plugin_chunk_head_record history[PLUGIN_CHUNK_HEAD_HISTORY];
};

bool plugin_chunk_head_slot_init(struct plugin_chunk_head_slot *slot,
    const char *part_name, const uint8_t author_pk[PLUGIN_CHUNK_HEAD_PK]);
/* Pass an independently packed or plugin_chunk_verify_manifest-verified
 * capsule. A head alone cannot authenticate local bytes or authorize code.
 * Genesis has zero prev_root. Later updates extend the latest accepted tip. */
bool plugin_chunk_head_slot_apply(struct plugin_chunk_head_slot *slot,
    const struct plugin_chunk_head_record *record, const struct plugin_chunk_capsule *verified);
/* Borrowed until the next successful apply. No copy, I/O or re-verification. */
bool plugin_chunk_head_slot_rollback(struct plugin_chunk_head_slot *slot,
    uint64_t target_rev, const struct plugin_chunk_head_record **out_record);
#endif
