/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: restart-safe authenticated buyer retrieval and publication. */

#include "services/file_market_purchase_service.h"
#include "services/file_market_purchase_internal.h"
#include "services/market_moderation_service.h"

#include "base/hex.h"
#include "base/log_macros.h"
#include "crypto/sha3.h"
#include "models/database.h"
#include "models/file_offer.h"
#include "models/market_download.h"
#include "models/vault_intent.h"
#include "platform/private_file.h"
#include "platform/time_compat.h"
#include "support/cleanse.h"
#include "util/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MP_RETRIEVE_TAG "market.retrieve"

enum file_market_delivery_status market_purchase_fetch_endpoint(
    void *ctx, const uint8_t peer_ip[16], uint16_t peer_port,
    const uint8_t network_genesis[32], const uint8_t offer_id[32],
    uint32_t chunk_index, const uint8_t buyer_pubkey[32],
    const uint8_t buyer_seed[32], int64_t deadline_ms,
    struct file_market_delivery_chunk *out_chunk)
{
    (void)ctx;
    return file_market_delivery_fetch_endpoint_until(
        peer_ip, peer_port, network_genesis, offer_id, chunk_index,
        buyer_pubkey, buyer_seed, deadline_ms, out_chunk);
}

enum file_market_delivery_status market_purchase_fetch_onion_endpoint(
    void *ctx, const uint8_t seller_onion_pubkey[32],
    const uint8_t network_genesis[32], const uint8_t offer_id[32],
    uint32_t chunk_index, const uint8_t buyer_pubkey[32],
    const uint8_t buyer_seed[32], int64_t deadline_ms,
    struct file_market_delivery_chunk *out_chunk)
{
    (void)ctx;
    return file_market_delivery_fetch_onion_endpoint_until(
        seller_onion_pubkey, network_genesis, offer_id, chunk_index,
        buyer_pubkey, buyer_seed, deadline_ms, out_chunk);
}

static bool mp_private_paths(const uint8_t plan_id[32],
                             const char *destination,
                             char canonical[MARKET_DOWNLOAD_PATH_MAX],
                             char staging[MARKET_DOWNLOAD_PATH_MAX],
                             char parent[MARKET_DOWNLOAD_PATH_MAX])
{
    if (!plan_id || !destination ||
        strnlen(destination, MARKET_DOWNLOAD_PATH_MAX) >=
            MARKET_DOWNLOAD_PATH_MAX)
        return false; // raw-return-ok:pure bounded path parser
    const char *slash = strrchr(destination, '/');
#ifdef _WIN32
    const char *backslash = strrchr(destination, '\\');
    if (!slash || (backslash && backslash > slash)) slash = backslash;
#endif
    const char *base = slash ? slash + 1 : NULL;
    if (!slash || !base || !base[0] || strcmp(base, ".") == 0 ||
        strcmp(base, "..") == 0)
        return false; // raw-return-ok:pure bounded path parser
    if (!platform_private_path_resolve(destination, canonical,
                                       MARKET_DOWNLOAD_PATH_MAX, parent,
                                       MARKET_DOWNLOAD_PATH_MAX))
        return false; // raw-return-ok:caller returns private-path-safe error
    char plan_hex[65];
    zcl_hex_encode(plan_id, 32, plan_hex);
    /* Separator chosen outside the macro arguments: a directive inside an
     * argument list is UB (-Wembedded-directive). */
    const char sep =
#if defined(_WIN32)
        '\\';
#else
        '/';
#endif
    int s = snprintf(staging, MARKET_DOWNLOAD_PATH_MAX,
                     "%s%c.zclassic23-market-%s.part", parent, sep,
                     plan_hex);
    return s > 0 && s < (int)MARKET_DOWNLOAD_PATH_MAX;
}

static bool mp_read_exact_at(struct platform_private_file *file,
                             uint8_t *out, size_t size,
                             uint64_t offset)
{
    return platform_private_file_read_at(file, out, size, offset);
}

static bool mp_write_exact_at(struct platform_private_file *file,
                              const uint8_t *data, size_t size,
                              uint64_t offset)
{
    return platform_private_file_write_at(file, data, size, offset);
}

static uint32_t mp_chunk_size(const struct file_offer *offer, uint32_t index)
{
    uint64_t offset = (uint64_t)index * FILE_MARKET_CHUNK_SIZE;
    uint64_t remain = offer->size_bytes - offset;
    return remain < FILE_MARKET_CHUNK_SIZE
        ? (uint32_t)remain : (uint32_t)FILE_MARKET_CHUNK_SIZE;
}

static void mp_chunk_discard(struct file_market_delivery_chunk *chunk)
{
    if (!chunk)
        return;
    if (chunk->data && chunk->size > 0)
        memory_cleanse(chunk->data, chunk->size);
    free(chunk->data);
    memset(chunk, 0, sizeof(*chunk));
}

static bool mp_deadline_active(int64_t deadline_ms)
{
    int64_t now_ms = platform_time_monotonic_ms();
    return now_ms > 0 && now_ms < deadline_ms;
}

static bool mp_verify_staged(struct node_db *ndb,
                             const struct market_download_record *download,
                             struct platform_private_file *file)
{
    uint64_t file_size;
    if (!platform_private_file_size(file, &file_size))
        return false; // raw-return-ok:caller names staging verification error
    if (file_size > download->bytes_received &&
        !platform_private_file_truncate(file, download->bytes_received))
        return false; // raw-return-ok:caller names staging verification error
    if (file_size < download->bytes_received ||
        db_market_download_chunk_count(ndb, download->plan_id) !=
            (int)download->chunks_received)
        return false; // raw-return-ok:caller names staging verification error
    uint64_t offset = 0;
    for (uint32_t i = 0; i < download->chunks_received; i++) {
        struct market_download_chunk_record chunk;
        if (!db_market_download_chunk_find(ndb, download->plan_id, i,
                                            &chunk) ||
            chunk.size_bytes == 0 || offset > download->bytes_received ||
            chunk.size_bytes > download->bytes_received - offset)
            return false; // raw-return-ok:caller names staging verification error
        uint8_t *buffer = zcl_malloc(chunk.size_bytes,
                                     "market download resume buffer");
        if (!buffer)
            return false; // raw-return-ok:caller names bounded allocation error
        bool read_ok = mp_read_exact_at(file, buffer, chunk.size_bytes, offset);
        uint8_t digest[32];
        if (read_ok) sha3_256(buffer, chunk.size_bytes, digest);
        memory_cleanse(buffer, chunk.size_bytes);
        free(buffer);
        bool digest_ok = read_ok &&
            memcmp(digest, chunk.chunk_sha3, 32) == 0;
        memory_cleanse(digest, sizeof(digest));
        if (!digest_ok)
            return false; // raw-return-ok:caller names staging verification error
        offset += chunk.size_bytes;
    }
    return offset == download->bytes_received;
}

static bool mp_manifest_root(struct node_db *ndb,
                             const struct market_download_record *download,
                             uint8_t root[32])
{
    struct sha3_256_ctx sha;
    sha3_256_init(&sha);
    for (uint32_t i = 0; i < download->num_chunks; i++) {
        struct market_download_chunk_record chunk;
        if (!db_market_download_chunk_find(ndb, download->plan_id, i,
                                            &chunk))
            return false; // raw-return-ok:caller names incomplete manifest
        sha3_256_write(&sha, chunk.chunk_sha3, 32);
    }
    sha3_256_finalize(&sha, root);
    return true;
}

static struct zcl_result mp_download_initialize(
    const struct market_purchase_runtime *rt,
    const struct vault_intent_row *row, const struct file_offer *offer,
    const char *destination, struct market_download_record *download,
    char parent[MARKET_DOWNLOAD_PATH_MAX])
{
    char canonical[MARKET_DOWNLOAD_PATH_MAX];
    char staging[MARKET_DOWNLOAD_PATH_MAX];
    if (!mp_private_paths(row->plan_id, destination, canonical, staging,
                          parent))
        return ZCL_ERR(-60, "destination must name a file in an existing absolute directory");
    if (db_market_download_find(rt->node_db, row->plan_id, download)) {
        if (strcmp(download->private_destination, canonical) != 0 ||
            strcmp(download->private_staging, staging) != 0 ||
            memcmp(download->offer_id, offer->offer_id, 32) != 0 ||
            memcmp(download->root_hash, offer->root_hash, 32) != 0 ||
            download->size_bytes != offer->size_bytes ||
            download->num_chunks != offer->num_chunks)
            return ZCL_ERR(-61, "purchase download is already bound to different immutable terms");
        return ZCL_OK;
    }
    if (!platform_private_path_absent(canonical))
        return ZCL_ERR(-62, "destination already exists or cannot be inspected");
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(staging, &file))
        return ZCL_ERR(-63, "private staging file could not be created");
    platform_private_file_close(&file);
    memset(download, 0, sizeof(*download));
    memcpy(download->plan_id, row->plan_id, 32);
    memcpy(download->offer_id, offer->offer_id, 32);
    memcpy(download->root_hash, offer->root_hash, 32);
    snprintf(download->private_destination,
             sizeof(download->private_destination), "%s", canonical);
    snprintf(download->private_staging,
             sizeof(download->private_staging), "%s", staging);
    download->size_bytes = offer->size_bytes;
    download->num_chunks = offer->num_chunks;
    download->state = MARKET_DOWNLOAD_FETCHING;
    download->created_at = rt->now_unix;
    download->updated_at = rt->now_unix;
    if (!db_market_download_save(rt->node_db, download)) {
        (void)platform_private_file_unlink_missing_ok(staging);
        return ZCL_ERR(-64, "durable download could not be initialized");
    }
    return ZCL_OK;
}

static struct zcl_result mp_download_record_chunk(
    const struct market_purchase_runtime *rt,
    struct market_download_record *download, uint32_t index,
    const struct file_market_delivery_chunk *chunk)
{
    struct market_download_chunk_record record;
    memset(&record, 0, sizeof(record));
    memcpy(record.plan_id, download->plan_id, 32);
    record.chunk_index = index;
    record.size_bytes = chunk->size;
    memcpy(record.chunk_sha3, chunk->sha3, 32);
    record.created_at = rt->now_unix;
    if (!node_db_begin(rt->node_db))
        return ZCL_ERR(-65, "Could not start saving download progress. Try the download again.");
    bool saved = db_market_download_chunk_save(rt->node_db, &record);
    if (saved) {
        download->chunks_received++;
        download->bytes_received += chunk->size;
        download->updated_at = rt->now_unix;
        saved = db_market_download_save(rt->node_db, download);
    }
    if (!saved || !node_db_commit(rt->node_db)) {
        (void)node_db_rollback(rt->node_db);
        return ZCL_ERR(-66, "Could not save download progress safely. Try the download again.");
    }
    return ZCL_OK;
}

static struct zcl_result mp_publish_download(
    const struct market_purchase_runtime *rt,
    struct market_download_record *download,
    struct platform_private_file *file, const char *parent)
{
    uint8_t root[32];
    if (download->chunks_received != download->num_chunks ||
        download->bytes_received != download->size_bytes ||
        !mp_manifest_root(rt->node_db, download, root) ||
        memcmp(root, download->root_hash, 32) != 0 ||
        !platform_private_file_truncate(file, download->size_bytes) ||
        !platform_private_file_flush(file))
        return ZCL_ERR(-67, "complete downloaded manifest failed verification");

    struct platform_private_file_identity staging_identity;
    if (!platform_private_file_identity(file, &staging_identity))
        return ZCL_ERR(-68, "private staging identity is unavailable");
    bool already_same = false;
    if (!platform_private_file_link_no_clobber(
            download->private_staging, download->private_destination,
            &staging_identity, &already_same))
        return ZCL_ERR(-69, "destination publication conflicted");
    if (!platform_private_parent_flush(parent))
        return ZCL_ERR(-70, "destination directory durability failed");
    download->state = MARKET_DOWNLOAD_COMPLETE;
    download->updated_at = rt->now_unix;
    if (!db_market_download_save(rt->node_db, download))
        return ZCL_ERR(-71, "published destination state could not be persisted");
    if (!platform_private_file_retire(file, download->private_staging))
        return ZCL_ERR(-72, "published staging reference could not be retired");
    if (!platform_private_parent_flush(parent))
        return ZCL_ERR(-73, "published directory cleanup was not durable");
    return ZCL_OK;
}

struct zcl_result market_purchase_delivery_error(
    const uint8_t offer_id[32],
    enum file_market_delivery_status status)
{
    struct market_moderation_serve_hide hide;
    if ((status == FILE_MARKET_DELIVERY_PAYMENT_UNKNOWN ||
         status == FILE_MARKET_DELIVERY_MODERATION_HIDDEN) &&
        market_moderation_retrieve_unreviewed_hide(offer_id, &hide)) {
        LOG_ERROR(MP_RETRIEVE_TAG,
                  "retrieve refused unreviewed hide: blocker=%s %s",
                  hide.blocker, hide.message);
        return ZCL_ERR(-76, "%s (%s)", hide.message, hide.blocker);
    }
    LOG_ERROR(MP_RETRIEVE_TAG, "seller delivery is %s",
              file_market_delivery_status_string(status));
    return ZCL_ERR(-76, "seller delivery is %s",
                   file_market_delivery_status_string(status));
}

static struct zcl_result mp_invalid_chunk_error(
    const uint8_t offer_id[32], enum file_market_delivery_status status,
    uint32_t index, const struct file_market_delivery_chunk *chunk,
    uint32_t expected)
{
    if (status != FILE_MARKET_DELIVERY_READY)
        return market_purchase_delivery_error(offer_id, status);
    const char *cause = !chunk->data ? "data missing" :
        chunk->size != expected ? "size mismatch" : "hash mismatch";
    LOG_ERROR(MP_RETRIEVE_TAG, "chunk=%u failed local verification: %s",
              index, cause);
    return ZCL_ERR(-76, "chunk=%u failed local verification: %s; "
                   "retry with a provider supplying valid chunk data", index, cause);
}

static struct zcl_result mp_retrieve_require_committed(
    const struct market_purchase_runtime *rt, const uint8_t plan_id[32],
    const char *destination_path, const struct market_purchase_view *out,
    struct vault_intent_row *row)
{
    if (!plan_id || !destination_path || !destination_path[0] || !out ||
        !rt->fetch)
        return ZCL_ERR(-58, "plan id, private destination, output, and fetch transport are required");
    if (!vault_intent_find(rt->node_db, plan_id, row) ||
        strcmp(row->application_kind, MARKET_PURCHASE_APPLICATION) != 0 ||
        !row->has_txid || row->state < VAULT_INTENT_MEMPOOL_ACCEPTED ||
        row->state > VAULT_INTENT_REORGED)
        return ZCL_ERR(-59, "purchase payment is absent or not committed");
    return ZCL_OK;
}

static struct zcl_result mp_retrieve_load_exact_offer(
    struct node_db *ndb,
    const struct market_purchase_private_payload *payload,
    const struct vault_intent_row *row, struct file_offer *offer)
{
    uint8_t recomputed_offer_id[32];
    int64_t exact_amount = 0;
    bool offer_ok = db_file_offer_find_by_id(ndb, payload->offer_id,
                                             offer) &&
        file_offer_auth_verify_signature(offer) == FILE_OFFER_AUTH_OK &&
        file_offer_auth_offer_id(offer, recomputed_offer_id) ==
            FILE_OFFER_AUTH_OK &&
        memcmp(recomputed_offer_id, payload->offer_id, 32) == 0 &&
        memcmp(offer->network_genesis, payload->network_genesis, 32) == 0 &&
        payload->chunk_start == 0 && payload->chunks_paid == offer->num_chunks &&
        file_market_offer_total_zat(offer, &exact_amount) &&
        exact_amount == payload->amount_zat &&
        exact_amount == row->recipient_value_zat;
    if (!offer_ok)
        return ZCL_ERR(-74, "only an exact full-file signed purchase can be retrieved");
    return ZCL_OK;
}

static struct zcl_result mp_retrieve_arm_deadline(
    const struct market_purchase_runtime *rt, const struct file_offer *offer,
    const struct market_download_record *download,
    int64_t retrieve_started_ms, bool *onion_endpoint,
    int64_t *retrieve_deadline_ms)
{
    /* The signed offer picks the delivery transport. An onion endpoint
     * requires a running embedded Tor and refuses outright — there is
     * never an automatic clearnet fallback against a signed onion offer. */
    *onion_endpoint =
        offer->endpoint_type == FILE_MARKET_ENDPOINT_ONION;
    if (*onion_endpoint && offer->num_chunks > download->chunks_received &&
        (!rt->onion_transport_ready || !rt->fetch_onion))
        return ZCL_ERR(-78, "signed offer names an onion endpoint but the embedded Tor client is not running (start the node with -tor)");
    *retrieve_deadline_ms = INT64_MAX;
    if (offer->num_chunks > download->chunks_received) {
        if (retrieve_started_ms <= 0 ||
            retrieve_started_ms >
                INT64_MAX - MARKET_PURCHASE_RETRIEVE_BUDGET_MS)
            return ZCL_ERR(-76, "seller delivery is %s",
                file_market_delivery_status_string(
                    FILE_MARKET_DELIVERY_RESOURCE_LIMIT));
        *retrieve_deadline_ms =
            retrieve_started_ms + MARKET_PURCHASE_RETRIEVE_BUDGET_MS;
    }
    return ZCL_OK;
}

static bool mp_delivered_chunk_exact(
    enum file_market_delivery_status status,
    const struct file_market_delivery_chunk *chunk, uint32_t expected)
{
    uint8_t actual[32];
    bool exact = status == FILE_MARKET_DELIVERY_READY && chunk->data &&
        chunk->size == expected;
    if (exact) {
        sha3_256(chunk->data, chunk->size, actual);
        exact = memcmp(actual, chunk->sha3, 32) == 0;
    }
    return exact;
}

static struct zcl_result mp_retrieve_one_chunk(
    const struct market_purchase_runtime *rt, const struct file_offer *offer,
    const struct market_purchase_private_payload *payload,
    struct market_download_record *download,
    struct platform_private_file *file, bool onion_endpoint,
    int64_t retrieve_deadline_ms, uint32_t index)
{
    struct file_market_delivery_chunk chunk;
    memset(&chunk, 0, sizeof(chunk));
    if (!mp_deadline_active(retrieve_deadline_ms))
        return ZCL_ERR(-76, "seller delivery is %s",
            file_market_delivery_status_string(
                FILE_MARKET_DELIVERY_RESOURCE_LIMIT));
    enum file_market_delivery_status status = onion_endpoint
        ? rt->fetch_onion(
            rt->fetch_onion_ctx, offer->onion_pubkey,
            offer->network_genesis, offer->offer_id, index,
            payload->buyer_pubkey, payload->buyer_seed,
            retrieve_deadline_ms, &chunk)
        : rt->fetch(
            rt->fetch_ctx, offer->peer_ip, offer->peer_port,
            offer->network_genesis, offer->offer_id, index,
            payload->buyer_pubkey, payload->buyer_seed,
            retrieve_deadline_ms, &chunk);
    if (!mp_deadline_active(retrieve_deadline_ms)) {
        mp_chunk_discard(&chunk);
        return ZCL_ERR(-76, "seller delivery is %s",
            file_market_delivery_status_string(
                FILE_MARKET_DELIVERY_RESOURCE_LIMIT));
    }
    uint32_t expected = mp_chunk_size(offer, index);
    if (!mp_delivered_chunk_exact(status, &chunk, expected)) {
        struct zcl_result bad = mp_invalid_chunk_error(
            offer->offer_id, status, index, &chunk, expected);
        mp_chunk_discard(&chunk);
        return bad;
    }
    uint64_t offset = (uint64_t)index * FILE_MARKET_CHUNK_SIZE;
    if (!mp_write_exact_at(file, chunk.data, chunk.size, offset) ||
        !platform_private_file_flush(file)) {
        mp_chunk_discard(&chunk);
        return ZCL_ERR(-77, "downloaded chunk could not be durably staged");
    }
    if (!mp_deadline_active(retrieve_deadline_ms)) {
        mp_chunk_discard(&chunk);
        return ZCL_ERR(-76, "seller delivery is %s",
            file_market_delivery_status_string(
                FILE_MARKET_DELIVERY_RESOURCE_LIMIT));
    }
    struct zcl_result recorded = mp_download_record_chunk(
        rt, download, index, &chunk);
    mp_chunk_discard(&chunk);
    if (!recorded.ok)
        return recorded;
    return ZCL_OK;
}

static struct zcl_result mp_retrieve_remaining_chunks(
    const struct market_purchase_runtime *rt, const struct file_offer *offer,
    const struct market_purchase_private_payload *payload,
    struct market_download_record *download,
    struct platform_private_file *file, bool onion_endpoint,
    int64_t retrieve_deadline_ms)
{
    for (uint32_t i = download->chunks_received; i < offer->num_chunks; i++) {
        struct zcl_result one = mp_retrieve_one_chunk(
            rt, offer, payload, download, file, onion_endpoint,
            retrieve_deadline_ms, i);
        if (!one.ok)
            return one;
    }
    return ZCL_OK;
}

struct zcl_result market_purchase_retrieve(
    const struct market_purchase_runtime *rt, const uint8_t plan_id[32],
    const char *destination_path, struct market_purchase_view *out)
{
    ZCL_CHECK(market_purchase_runtime_validate(rt, false, false));
    int64_t retrieve_started_ms = platform_time_monotonic_ms();
    struct vault_intent_row row;
    struct zcl_result required = mp_retrieve_require_committed(
        rt, plan_id, destination_path, out, &row);
    if (!required.ok)
        return required;
    uint8_t plain[MARKET_PURCHASE_PAYLOAD_MAX]; size_t plain_len = 0;
    struct market_purchase_private_payload payload;
    struct zcl_result decrypted = market_purchase_payload_decrypt(rt, &row, &payload,
                                              plain, &plain_len);
    if (!decrypted.ok) {
        memory_cleanse(plain, sizeof(plain));
        memory_cleanse(&payload, sizeof(payload));
        return decrypted;
    }
    struct file_offer offer;
    struct zcl_result exact = mp_retrieve_load_exact_offer(
        rt->node_db, &payload, &row, &offer);
    if (!exact.ok) {
        memory_cleanse(plain, sizeof(plain));
        memory_cleanse(&payload, sizeof(payload));
        return exact;
    }
    struct market_download_record download;
    char parent[MARKET_DOWNLOAD_PATH_MAX];
    struct zcl_result initialized = mp_download_initialize(
        rt, &row, &offer, destination_path, &download, parent);
    if (!initialized.ok) {
        memory_cleanse(plain, sizeof(plain));
        memory_cleanse(&payload, sizeof(payload));
        return initialized;
    }
    market_purchase_view_from_row(&row, &payload, out);
    if (download.state == MARKET_DOWNLOAD_COMPLETE) {
        market_purchase_view_add_download(&download, out);
        out->idempotent_replay = true;
        memory_cleanse(plain, sizeof(plain));
        memory_cleanse(&payload, sizeof(payload));
        return ZCL_OK;
    }
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_locked(download.private_staging, &file) ||
        !mp_verify_staged(rt->node_db, &download, &file)) {
        platform_private_file_close(&file);
        memory_cleanse(plain, sizeof(plain));
        memory_cleanse(&payload, sizeof(payload));
        return ZCL_ERR(-75, "durable staging bytes failed restart verification");
    }
    bool onion_endpoint = false;
    int64_t retrieve_deadline_ms = INT64_MAX;
    struct zcl_result armed = mp_retrieve_arm_deadline(
        rt, &offer, &download, retrieve_started_ms, &onion_endpoint,
        &retrieve_deadline_ms);
    if (!armed.ok) {
        platform_private_file_close(&file);
        memory_cleanse(plain, sizeof(plain));
        memory_cleanse(&payload, sizeof(payload));
        return armed;
    }
    struct zcl_result result = mp_retrieve_remaining_chunks(
        rt, &offer, &payload, &download, &file, onion_endpoint,
        retrieve_deadline_ms);
    if (result.ok)
        result = mp_publish_download(rt, &download, &file, parent);
    platform_private_file_close(&file);
    market_purchase_view_add_download(&download, out);
    memory_cleanse(plain, sizeof(plain));
    memory_cleanse(&payload, sizeof(payload));
    return result;
}
