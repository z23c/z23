/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Internal seam between state_offer_service and its bundle manifest
 *          cache/loader (state_offer_service_manifest.c). */

#ifndef ZCL_STATE_OFFER_SERVICE_INTERNAL_H
#define ZCL_STATE_OFFER_SERVICE_INTERNAL_H

#include "base/bytes.h"
#include "net/state_offer.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SOSVC_SUBSYS "state_offer"

/* Constant-time equality of two 32-byte digests; every digest compare in
 * state_offer_service and its manifest helper goes through this. */
static inline bool sosvc_digest_eq(const uint8_t a[32], const uint8_t b[32])
{
    uint8_t diff[32];
    for (size_t i = 0; i < 32; i++)
        diff[i] = (uint8_t)(a[i] ^ b[i]);
    return zcl_bytes_all_zero(diff, sizeof(diff));
}

/* One artifact this node holds and could offer. Everything except the tip and
 * the signature is stable for the life of the file, so it is cached. */
struct sosvc_artifact {
    bool used;
    int32_t bundle_height;
    uint8_t header_hash[32];
    uint8_t content_digest[32];
    uint8_t chunk_root[32];
    uint8_t producer_receipt_id[32];
    uint64_t content_bytes;
    uint32_t num_chunks;
    uint32_t chunk_size;
    uint8_t filename[STATE_OFFER_NAME_MAX];
    uint16_t filename_len;
};

struct sosvc_refresh_tally {
    uint32_t built;
    uint32_t opened;
    uint32_t cached;
    bool aborted;
};

bool sosvc_manifest_artifact_path(const char *datadir, char *out, size_t out_sz,
                                  const char *filename);
void sosvc_manifest_cache_reset(void);
void sosvc_manifest_cache_commit(void);
int sosvc_manifest_build_snapshot(const char *datadir,
                                  bool (*abort_fn)(void),
                                  struct sosvc_artifact out_build[STATE_OFFER_MAX_PER_PEER],
                                  struct sosvc_refresh_tally *t);

#endif /* ZCL_STATE_OFFER_SERVICE_INTERNAL_H */
