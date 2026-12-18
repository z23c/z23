/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

// one-result-type-ok:single-snapshot-manifest-result-enum — E2 (one way
// out): the validate_offer / validate_recovery / validate_common surface
// all return one domain type, enum snapshot_manifest_result, and parse()
// reports the same enum via its out-param. That enum is the wire-level
// contract callers switch on (snapshot_manifest_result_name maps each
// code), so it cannot collapse to zcl_result without losing the typed
// rejection reason that already travels with every failure.

#include "services/snapshot_manifest.h"

#include "core/serialize.h"
#include "net/fast_sync.h"
#include "validation/sync_evidence_policy.h"

#include <string.h>

/* Reads the manifest's fixed field sequence from s into out, stopping at
 * the first failing read; parse() turns a false here into the typed
 * truncated-manifest error. */
static bool snapshot_manifest_read_fields(struct snapshot_manifest *out,
                                          struct byte_stream *s)
{
    return stream_read_i32_le(s, &out->height) &&
           stream_read_bytes(s, out->block_hash, 32) &&
           stream_read_bytes(s, out->utxo_root, 32) &&
           stream_read_bytes(s, out->mmr_root, 32) &&
           stream_read_u64_le(s, &out->num_utxos) &&
           stream_read_u64_le(s, &out->total_bytes) &&
           stream_read_bytes(s, out->mmb_root, 32) &&
           stream_read_u32_le(s, &out->protocol_version) &&
           stream_read_u32_le(s, &out->snapshot_schema_version) &&
           stream_read_i32_le(s, &out->peer_tip_height) &&
           stream_read_bytes(s, out->chain_work, 32);
}

/* Local error-code band for this file: -1..-3 (one per failure path).
 * The typed enum out-param still travels with every failure (the
 * wire-level rejection reason callers switch on, per the file header);
 * the struct zcl_result return adds the Law 2 (one way out) message. */
struct zcl_result snapshot_manifest_parse(struct snapshot_manifest *out,
                                struct byte_stream *s,
                                enum snapshot_manifest_result *result)
{
    struct snapshot_manifest decoded;

    if (result)
        *result = SNAPSHOT_MANIFEST_OK;
    if (!out) {
        if (result)
            *result = SNAPSHOT_MANIFEST_NULL_ARG;
        return ZCL_ERR(-1, "Cannot read snapshot details: output or input is missing; "
                       "provide both before retrying (out=%p s=%p)",
                       (void *)out, (void *)s);
    }

    memset(out, 0, sizeof(*out));
    if (!s || (s->size > 0 && !s->data)) {
        if (result)
            *result = SNAPSHOT_MANIFEST_NULL_ARG;
        return ZCL_ERR(-1, "snapshot_manifest_parse: null arg out=%p s=%p",
                       (void *)out, (void *)s);
    }

    memset(&decoded, 0, sizeof(decoded));
    if (s->size > s->capacity ||
        !snapshot_manifest_read_fields(&decoded, s)) {
        if (result)
            *result = SNAPSHOT_MANIFEST_TRUNCATED;
        return ZCL_ERR(-2,
                       "Snapshot details are incomplete; request a new offer "
                       "from the peer (pos=%zu/%zu)",
                       s->read_pos, s->size);
    }

    if (s->read_pos != s->size) {
        if (result)
            *result = SNAPSHOT_MANIFEST_TRAILING_BYTES;
        return ZCL_ERR(-3,
                       "Snapshot details contain unexpected extra data; check "
                       "peer version compatibility before retrying (pos=%zu/%zu)",
                       s->read_pos, s->size);
    }
    *out = decoded;
    return ZCL_OK;
}

static bool snapshot_manifest_digest_equal(const uint8_t a[32],
                                           const uint8_t b[32])
{
    uint8_t difference = 0;

    for (size_t i = 0; i < 32; i++)
        difference |= (uint8_t)(a[i] ^ b[i]);
    return difference == 0;
}

static bool snapshot_manifest_digest_is_zero(const uint8_t digest[32])
{
    static const uint8_t zero[32];

    return snapshot_manifest_digest_equal(digest, zero);
}

static enum snapshot_manifest_result snapshot_manifest_validate_common(
    const struct snapshot_manifest *m)
{
    if (!m)
        return SNAPSHOT_MANIFEST_NULL_ARG;
    if (m->height < 0 ||
        m->num_utxos == 0 ||
        m->total_bytes == 0 ||
        m->num_utxos > 100000000ULL ||
        m->total_bytes > 100ULL * 1024 * 1024 * 1024)
        return SNAPSHOT_MANIFEST_RANGE;
    if (m->protocol_version != FAST_SYNC_PROTOCOL_VERSION ||
        m->snapshot_schema_version != FAST_SYNC_SNAPSHOT_SCHEMA_VERSION)
        return SNAPSHOT_MANIFEST_STALE_SCHEMA;
    if (!zcl_is_snapshot_anchor_acceptable(m->height, m->peer_tip_height))
        return SNAPSHOT_MANIFEST_UNFINAL;
    if (snapshot_manifest_digest_is_zero(m->chain_work))
        return SNAPSHOT_MANIFEST_WEAK_WORK;
    if (snapshot_manifest_digest_is_zero(m->mmr_root))
        return SNAPSHOT_MANIFEST_NO_MMR;
    if (snapshot_manifest_digest_is_zero(m->mmb_root))
        return SNAPSHOT_MANIFEST_NO_MMB;
    return SNAPSHOT_MANIFEST_OK;
}

enum snapshot_manifest_result snapshot_manifest_validate_offer(
    const struct snapshot_manifest *m,
    int32_t our_height)
{
    enum snapshot_manifest_result common =
        snapshot_manifest_validate_common(m);
    if (common != SNAPSHOT_MANIFEST_OK)
        return common;
    if ((int64_t)m->height <= (int64_t)our_height + 5000)
        return SNAPSHOT_MANIFEST_NOT_AHEAD;
    return SNAPSHOT_MANIFEST_OK;
}

enum snapshot_manifest_result snapshot_manifest_validate_recovery(
    const struct snapshot_manifest *m,
    int32_t target_height)
{
    enum snapshot_manifest_result common =
        snapshot_manifest_validate_common(m);
    if (common != SNAPSHOT_MANIFEST_OK)
        return common;
    if (target_height <= 0)
        return SNAPSHOT_MANIFEST_RANGE;
    if (m->height < target_height)
        return SNAPSHOT_MANIFEST_NOT_AHEAD;
    return SNAPSHOT_MANIFEST_OK;
}

const char *snapshot_manifest_result_name(
    enum snapshot_manifest_result result)
{
    switch (result) {
    case SNAPSHOT_MANIFEST_OK:             return "ok";
    case SNAPSHOT_MANIFEST_NULL_ARG:       return "null_arg";
    case SNAPSHOT_MANIFEST_TRUNCATED:      return "truncated";
    case SNAPSHOT_MANIFEST_TRAILING_BYTES: return "trailing_bytes";
    case SNAPSHOT_MANIFEST_RANGE:          return "range";
    case SNAPSHOT_MANIFEST_STALE_SCHEMA:   return "stale_schema";
    case SNAPSHOT_MANIFEST_UNFINAL:        return "unfinal";
    case SNAPSHOT_MANIFEST_WEAK_WORK:      return "weak_work";
    case SNAPSHOT_MANIFEST_NO_MMR:         return "no_mmr";
    case SNAPSHOT_MANIFEST_NO_MMB:         return "no_mmb";
    case SNAPSHOT_MANIFEST_NOT_AHEAD:      return "not_ahead";
    default:                                  return "unknown";
    }
}
