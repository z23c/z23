/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Durable bounded state machine for incoming private objects. */

#include "services/mesh_private_object_receiver.h"

#include "base/cleanse.h"
#include "base/hex.h"
#include "platform/directory_transaction.h"
#include "session/mesh_private_object_crypto.h"
#include "session/mesh_private_object_root.h"
#include "session/mesh_private_object_schedule.h"
#include "session/mesh_private_object_stage.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <stdlib.h>
#include <string.h>

struct mesh_private_object_receive_slot {
    bool used;
    uint64_t peer_token;
    uint8_t transfer_id[32];
    struct mesh_private_object_offer_v1 offer;
    struct mesh_private_object_admission admission;
    struct platform_directory_transaction directory;
    struct mesh_private_object_stage *stage;
    struct mesh_private_object_schedule_v1 schedule;
    uint32_t next_chunk;
};

struct mesh_private_object_receiver {
    char private_root[4096];
    uint8_t target_secret[32];
    struct mesh_private_object_receive_slot
        slots[MESH_PRIVATE_OBJECT_RECEIVER_MAX_TRANSFERS];
};

static struct zcl_result receiver_reply(
    enum mesh_private_object_receiver_result *out,
    enum mesh_private_object_receiver_result result)
{
    if (!out) return ZCL_ERR(-1, "private-object receiver requires output");
    *out = result;
    return ZCL_OK;
}

static bool receiver_digest_equal(const uint8_t a[32], const uint8_t b[32])
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++)
        diff = (uint8_t)(diff | (a[i] ^ b[i]));
    return diff == 0;
}

struct zcl_result mesh_private_object_receiver_create(
    const char *private_root, const uint8_t target_secret[32],
    struct mesh_private_object_receiver **out)
{
    if (!out)
        return ZCL_ERR(-1, "private-object receiver requires output");
    *out = NULL;
    if (!private_root || !private_root[0] || !target_secret ||
        strlen(private_root) >= 4096)
        return ZCL_ERR(-1, "private-object receiver context is invalid");
    struct mesh_private_object_receiver *receiver =
        zcl_calloc(1, sizeof(*receiver), "mesh_private_object_receiver");
    if (!receiver)
        return ZCL_ERR(-2, "There is not enough memory to receive private files. Close unused applications and try again.");
    memcpy(receiver->private_root, private_root, strlen(private_root) + 1u);
    memcpy(receiver->target_secret, target_secret, 32);
    *out = receiver;
    return ZCL_OK;
}

static void receiver_slot_clear(struct mesh_private_object_receive_slot *slot)
{
    mesh_private_object_stage_close(slot->stage);
    platform_directory_transaction_close(&slot->directory);
    memory_cleanse(slot, sizeof(*slot));
}

enum { RECEIVER_STAGE_PREFIX_BYTES = 5 + 64 };

static void receiver_stage_prefix(char *leaf, const uint8_t transfer_id[32])
{
    memcpy(leaf, "mpos-", 5);
    zcl_hex_encode(transfer_id, 32, leaf + 5);
}

/* The stage's per-transfer lock protects these names until slot_clear. */
static bool receiver_remove_stage(struct mesh_private_object_receive_slot *slot)
{
    char leaf[RECEIVER_STAGE_PREFIX_BYTES + sizeof(".journal")];
    receiver_stage_prefix(leaf, slot->transfer_id);
    memcpy(leaf + RECEIVER_STAGE_PREFIX_BYTES, ".journal", sizeof(".journal"));
    bool journal = platform_directory_child_unlink(&slot->directory, leaf, true);
    memcpy(leaf + RECEIVER_STAGE_PREFIX_BYTES, ".data", sizeof(".data"));
    bool data = platform_directory_child_unlink(&slot->directory, leaf, true);
    return journal && data;
}

static bool receiver_discard(struct mesh_private_object_receive_slot *slot)
{
    bool removed = receiver_remove_stage(slot);
    receiver_slot_clear(slot);
    return removed;
}

static struct zcl_result receiver_discard_reply(
    struct mesh_private_object_receive_slot *slot,
    enum mesh_private_object_receiver_result *out,
    enum mesh_private_object_receiver_result result)
{
    if (!receiver_discard(slot))
        return ZCL_ERR(-2, "private-object stage cleanup failed (receiver result %d)",
                       (int)result);
    return receiver_reply(out, result);
}

static struct zcl_result receiver_discard_error(
    struct mesh_private_object_receive_slot *slot, const char *reason)
{
    bool removed = receiver_discard(slot);
    return ZCL_ERR(-2, "private-object transfer failed: %s (stage cleanup %s)",
                   reason, removed ? "succeeded" : "failed");
}

static bool receiver_discard_peer(
    struct mesh_private_object_receiver *receiver, uint64_t peer_token)
{
    bool ok = true;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_RECEIVER_MAX_TRANSFERS; i++) {
        struct mesh_private_object_receive_slot *slot = &receiver->slots[i];
        if (slot->used && (!peer_token || slot->peer_token == peer_token) &&
            !receiver_discard(slot))
            ok = false;
    }
    return ok;
}

struct zcl_result mesh_private_object_receiver_disconnect(
    struct mesh_private_object_receiver *receiver, uint64_t peer_token)
{
    if (!receiver || !peer_token)
        return ZCL_ERR(-1, "private-object disconnect context is invalid");
    if (!receiver_discard_peer(receiver, peer_token))
        return ZCL_ERR(-2, "private-object disconnect stage cleanup failed");
    return ZCL_OK;
}

void mesh_private_object_receiver_free(
    struct mesh_private_object_receiver *receiver)
{
    if (!receiver) return;
    if (!receiver_discard_peer(receiver, 0))
        LOG_ERROR("mesh_private_object_receiver", "shutdown stage cleanup failed");
    memory_cleanse(receiver, sizeof(*receiver));
    free(receiver);
}

static struct mesh_private_object_receive_slot *receiver_find(
    struct mesh_private_object_receiver *receiver,
    const uint8_t transfer_id[32])
{
    if (!receiver || !transfer_id) return NULL;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_RECEIVER_MAX_TRANSFERS; i++)
        if (receiver->slots[i].used &&
            receiver_digest_equal(receiver->slots[i].transfer_id, transfer_id))
            return &receiver->slots[i];
    return NULL;
}

static struct mesh_private_object_receive_slot *receiver_free_slot(
    struct mesh_private_object_receiver *receiver)
{
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_RECEIVER_MAX_TRANSFERS; i++)
        if (!receiver->slots[i].used) return &receiver->slots[i];
    return NULL;
}

static bool receiver_admission_success(
    const struct mesh_private_object_admission *admission)
{
    return admission &&
        (admission->reason == MESH_PRIVATE_OBJECT_ADMISSION_NEW ||
         admission->reason == MESH_PRIVATE_OBJECT_ADMISSION_RESUME);
}

static bool receiver_admission_matches(
    const struct mesh_private_object_receive_slot *slot,
    const struct mesh_private_object_admission *admission)
{
    return slot && receiver_admission_success(admission) &&
        receiver_digest_equal(slot->transfer_id, admission->transfer_id) &&
        receiver_digest_equal(slot->admission.offer_root, admission->offer_root) &&
        slot->admission.pairing_revocation_generation ==
            admission->pairing_revocation_generation &&
        slot->admission.grant_revocation_generation ==
            admission->grant_revocation_generation;
}

static bool receiver_schedule_reset(
    struct mesh_private_object_receive_slot *slot, uint64_t first_request_id)
{
    if (!mesh_private_object_schedule_v1_init(
            &slot->schedule, slot->offer.chunk_count, first_request_id))
        return false;
    for (uint32_t i = 0; i < slot->next_chunk; i++)
        if (!mesh_private_object_stage_has_v1(slot->stage, i) ||
            !mesh_private_object_schedule_v1_complete_chunk(
                &slot->schedule, i))
            return false;
    return true;
}

struct receiver_verification {
    struct mesh_private_object_root_v1 ciphertext;
    struct mesh_private_object_root_v1 plaintext;
    uint8_t sealed[MESH_PRIVATE_OBJECT_CHUNK_BYTES];
    uint8_t plain[MESH_PRIVATE_OBJECT_CHUNK_PLAINTEXT_BYTES];
};

static uint64_t receiver_chunk_offset(uint32_t index)
{
    return (uint64_t)index * MESH_PRIVATE_OBJECT_CHUNK_BYTES;
}

static size_t receiver_chunk_bytes(
    const struct mesh_private_object_offer_v1 *offer, uint64_t offset)
{
    if (offset >= offer->ciphertext_size_bytes)
        return 0;
    uint64_t remaining = offer->ciphertext_size_bytes - offset;
    return remaining < MESH_PRIVATE_OBJECT_CHUNK_BYTES
        ? (size_t)remaining : MESH_PRIVATE_OBJECT_CHUNK_BYTES;
}

static bool receiver_hash_chunk(
    struct receiver_verification *check, struct platform_directory_child *data,
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t target_secret[32], uint32_t index)
{
    size_t plain_len;
    uint64_t offset = receiver_chunk_offset(index);
    size_t sealed_len = receiver_chunk_bytes(offer, offset);
    return sealed_len != 0 &&
        platform_directory_child_read_exact(
            data, check->sealed, sealed_len, offset) &&
        mesh_private_object_chunk_open_v1(
            offer, target_secret, index, check->sealed, sealed_len,
            check->plain, sizeof(check->plain), &plain_len) ==
            MESH_PRIVATE_OBJECT_CHUNK_OK &&
        mesh_private_object_root_v1_update(
            &check->ciphertext, index, check->sealed, sealed_len) ==
            MESH_PRIVATE_OBJECT_ROOT_OK &&
        mesh_private_object_root_v1_update(
            &check->plaintext, index, check->plain, plain_len) ==
            MESH_PRIVATE_OBJECT_ROOT_OK;
}

static bool receiver_root_matches(struct mesh_private_object_root_v1 *root,
                                  const uint8_t expected[32])
{
    uint8_t digest[32];
    bool ok = mesh_private_object_root_v1_finalize(root, digest) ==
        MESH_PRIVATE_OBJECT_ROOT_OK && receiver_digest_equal(digest, expected);
    memory_cleanse(digest, sizeof(digest));
    return ok;
}

static enum mesh_private_object_receiver_result receiver_verify_roots(
    struct receiver_verification *check, struct platform_directory_child *data,
    const struct mesh_private_object_offer_v1 *offer,
    const uint8_t target_secret[32])
{
    if (mesh_private_object_root_v1_init(
            &check->ciphertext, MESH_PRIVATE_OBJECT_ROOT_CIPHERTEXT,
            offer->object_size_bytes, offer->ciphertext_size_bytes,
            offer->chunk_count) != MESH_PRIVATE_OBJECT_ROOT_OK ||
        mesh_private_object_root_v1_init(
            &check->plaintext, MESH_PRIVATE_OBJECT_ROOT_PLAINTEXT,
            offer->object_size_bytes, offer->ciphertext_size_bytes,
            offer->chunk_count) != MESH_PRIVATE_OBJECT_ROOT_OK)
        return MESH_PRIVATE_OBJECT_RECEIVER_CORRUPT;
    for (uint32_t i = 0; i < offer->chunk_count; i++)
        if (!receiver_hash_chunk(check, data, offer, target_secret, i))
            return MESH_PRIVATE_OBJECT_RECEIVER_CORRUPT;
    bool ciphertext = receiver_root_matches(
        &check->ciphertext, offer->ciphertext_root);
    bool plaintext = receiver_root_matches(
        &check->plaintext, offer->plaintext_root);
    return ciphertext && plaintext ? MESH_PRIVATE_OBJECT_RECEIVER_STAGED
                                   : MESH_PRIVATE_OBJECT_RECEIVER_AUTH;
}

static struct zcl_result receiver_staged_if_complete(
    struct mesh_private_object_receive_slot *slot,
    const uint8_t target_secret[32],
    enum mesh_private_object_receiver_result *out)
{
    if (slot->next_chunk != slot->offer.chunk_count)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_OK);
    struct receiver_verification *check =
        zcl_calloc(1, sizeof(*check), "mesh_private_object_verification");
    if (!check) return receiver_discard_error(slot, "verification allocation");
    char leaf[RECEIVER_STAGE_PREFIX_BYTES + sizeof(".data")];
    receiver_stage_prefix(leaf, slot->transfer_id);
    memcpy(leaf + RECEIVER_STAGE_PREFIX_BYTES, ".data", sizeof(".data"));
    struct platform_directory_child data;
    struct platform_directory_child_info info;
    platform_directory_child_init(&data);
    bool readable = platform_directory_child_open(&slot->directory, leaf, &data) &&
        platform_directory_child_info(&data, &info) &&
        info.size == slot->offer.ciphertext_size_bytes;
    enum mesh_private_object_receiver_result verified = readable
        ? receiver_verify_roots(check, &data, &slot->offer, target_secret)
        : MESH_PRIVATE_OBJECT_RECEIVER_CORRUPT;
    platform_directory_child_close(&data);
    memory_cleanse(check, sizeof(*check));
    free(check);
    if (verified != MESH_PRIVATE_OBJECT_RECEIVER_STAGED)
        return receiver_discard_reply(slot, out, verified);
    receiver_slot_clear(slot);
    return receiver_reply(out, verified);
}

static bool receiver_admission_binds_offer(
    const struct mesh_private_object_offer_v1 *offer,
    const struct mesh_private_object_admission *admission,
    uint8_t transfer_id[32])
{
    uint8_t offer_root[32];
    return receiver_admission_success(admission) &&
        offer->object_size_bytes <= MESH_PRIVATE_OBJECT_MAX_OBJECT_BYTES &&
        offer->ciphertext_size_bytes <= MESH_PRIVATE_OBJECT_MAX_CIPHERTEXT_BYTES &&
        mesh_private_object_offer_v1_validate(offer) ==
            MESH_PRIVATE_OBJECT_PROTO_OK &&
        mesh_private_object_offer_transfer_id_v1(offer, transfer_id) ==
            MESH_PRIVATE_OBJECT_PROTO_OK &&
        mesh_private_object_offer_v1_root(offer, offer_root) ==
            MESH_PRIVATE_OBJECT_PROTO_OK &&
        receiver_digest_equal(transfer_id, admission->transfer_id) &&
        receiver_digest_equal(offer_root, admission->offer_root);
}

static void receiver_slot_bind(
    struct mesh_private_object_receive_slot *slot,
    const struct mesh_private_object_offer_v1 *offer,
    const struct mesh_private_object_admission *admission,
    uint64_t peer_token)
{
    slot->offer = *offer;
    slot->admission = *admission;
    slot->peer_token = peer_token;
}

static bool receiver_slot_bound(
    const struct mesh_private_object_receive_slot *slot, uint64_t peer_token,
    const uint8_t offer_request_id[32])
{
    return slot->peer_token == peer_token &&
        receiver_digest_equal(slot->offer.request_id, offer_request_id);
}

static struct zcl_result receiver_admit_resume(
    struct mesh_private_object_receive_slot *slot,
    const struct mesh_private_object_offer_v1 *offer,
    const struct mesh_private_object_admission *admission,
    uint64_t peer_token, uint64_t first_request_id,
    enum mesh_private_object_receiver_result *out)
{
    if (!receiver_admission_matches(slot, admission))
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
    if (slot->peer_token != peer_token)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
    receiver_slot_bind(slot, offer, admission, peer_token);
    if (!receiver_schedule_reset(slot, first_request_id))
        return receiver_discard_error(slot, "resume schedule");
    return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_RESUME);
}

static struct zcl_result receiver_stage_open_failed(
    enum mesh_private_object_stage_error opened,
    enum mesh_private_object_receiver_result *out)
{
    if (opened == MESH_PRIVATE_OBJECT_STAGE_BUSY)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BUSY);
    if (opened == MESH_PRIVATE_OBJECT_STAGE_AUTH)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
    if (opened == MESH_PRIVATE_OBJECT_STAGE_IDENTITY ||
        opened == MESH_PRIVATE_OBJECT_STAGE_CORRUPT)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_CORRUPT);
    return ZCL_ERR(-2, "Could not open temporary storage for this private file. Check available disk space and folder permissions, then try again: %s",
                   mesh_private_object_stage_error_string(opened));
}

/* Stage open releases its lock on failure. Serialize receiver opens until
 * any half-created or unreadable files can be removed under that same lock. */
static bool receiver_recover_failed_open(
    struct mesh_private_object_receive_slot *slot,
    enum mesh_private_object_stage_error opened)
{
    if (opened != MESH_PRIVATE_OBJECT_STAGE_IO &&
        opened != MESH_PRIVATE_OBJECT_STAGE_CORRUPT)
        return true;
    char leaf[RECEIVER_STAGE_PREFIX_BYTES + sizeof(".lock")];
    receiver_stage_prefix(leaf, slot->transfer_id);
    memcpy(leaf + RECEIVER_STAGE_PREFIX_BYTES, ".lock", sizeof(".lock"));
    struct platform_directory_lock lock;
    platform_directory_lock_init(&lock);
    enum platform_directory_result locked = platform_directory_lock_acquire(
        &slot->directory, leaf, false, PLATFORM_DIRECTORY_LOCK_EXCLUSIVE, &lock);
    if (locked == PLATFORM_DIRECTORY_MISSING)
        return true; /* Stage open must acquire the lock before any write. */
    if (locked != PLATFORM_DIRECTORY_OK)
        return false;
    bool removed = receiver_remove_stage(slot);
    platform_directory_lock_release(&lock);
    return removed;
}

static struct zcl_result receiver_open_stage(
    struct mesh_private_object_receiver *receiver,
    struct mesh_private_object_receive_slot *slot,
    enum mesh_private_object_stage_error *opened)
{
    struct platform_directory_lock lock;
    platform_directory_lock_init(&lock);
    enum platform_directory_result locked = platform_directory_lock_acquire(
        &slot->directory, "mpos-receiver.lock", true,
        PLATFORM_DIRECTORY_LOCK_EXCLUSIVE, &lock);
    if (locked == PLATFORM_DIRECTORY_REFUSED) {
        *opened = MESH_PRIVATE_OBJECT_STAGE_BUSY;
        return ZCL_OK;
    }
    if (locked != PLATFORM_DIRECTORY_OK)
        return ZCL_ERR(-2, "private-object receiver open lock failed (%d)",
                       (int)locked);
    *opened = mesh_private_object_stage_open_v1(
        &slot->stage, receiver->private_root, &slot->offer,
        receiver->target_secret);
    bool recovered = receiver_recover_failed_open(slot, *opened);
    platform_directory_lock_release(&lock);
    if (!recovered)
        return ZCL_ERR(-2, "private-object stage open and cleanup failed: %s",
                       mesh_private_object_stage_error_string(*opened));
    return ZCL_OK;
}

static struct zcl_result receiver_admit_fresh(
    struct mesh_private_object_receiver *receiver,
    struct mesh_private_object_receive_slot *slot,
    const struct mesh_private_object_offer_v1 *offer,
    const struct mesh_private_object_admission *admission,
    const uint8_t transfer_id[32], uint64_t peer_token,
    uint64_t first_request_id,
    enum mesh_private_object_receiver_result *out)
{
    platform_directory_transaction_init(&slot->directory);
    if (!platform_directory_transaction_open(&slot->directory,
                                             receiver->private_root))
        return ZCL_ERR(-2, "private-object stage directory open failed");
    memcpy(slot->transfer_id, transfer_id, 32);
    receiver_slot_bind(slot, offer, admission, peer_token);
    enum mesh_private_object_stage_error opened = MESH_PRIVATE_OBJECT_STAGE_NULL;
    struct zcl_result result = receiver_open_stage(receiver, slot, &opened);
    if (!result.ok || opened != MESH_PRIVATE_OBJECT_STAGE_OK) {
        receiver_slot_clear(slot);
        return result.ok ? receiver_stage_open_failed(opened, out) : result;
    }
    if (mesh_private_object_stage_cancelled_v1(slot->stage, NULL)) {
        receiver_slot_clear(slot);
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
    }
    slot->used = true;
    slot->next_chunk = mesh_private_object_stage_count_v1(slot->stage);
    if (!receiver_schedule_reset(slot, first_request_id))
        return receiver_discard_reply(
            slot, out, MESH_PRIVATE_OBJECT_RECEIVER_CORRUPT);
    if (slot->next_chunk == offer->chunk_count)
        return receiver_staged_if_complete(slot, receiver->target_secret, out);
    return receiver_reply(out, slot->next_chunk
        ? MESH_PRIVATE_OBJECT_RECEIVER_RESUME
        : MESH_PRIVATE_OBJECT_RECEIVER_OK);
}

struct zcl_result mesh_private_object_receiver_admit(
    struct mesh_private_object_receiver *receiver,
    const struct mesh_private_object_offer_v1 *offer,
    const struct mesh_private_object_admission *admission,
    uint64_t peer_token, uint64_t first_request_id,
    enum mesh_private_object_receiver_result *out)
{
    if (!out) return ZCL_ERR(-1, "private-object admit requires output");
    *out = MESH_PRIVATE_OBJECT_RECEIVER_INVALID;
    if (!receiver || !offer || !admission || peer_token == 0 ||
        first_request_id == 0)
        return ZCL_ERR(-1, "private-object admit context is invalid");
    uint8_t transfer_id[32];
    if (!receiver_admission_binds_offer(offer, admission, transfer_id))
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
    if (first_request_id > UINT64_MAX - offer->chunk_count)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_EXHAUSTED);
    struct mesh_private_object_receive_slot *slot =
        receiver_find(receiver, transfer_id);
    if (slot)
        return receiver_admit_resume(slot, offer, admission, peer_token,
                                     first_request_id, out);
    slot = receiver_free_slot(receiver);
    if (!slot) return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BUSY);
    return receiver_admit_fresh(receiver, slot, offer, admission, transfer_id,
                                peer_token, first_request_id, out);
}

static bool receiver_drive_emit_request(
    struct mesh_private_object_receive_slot *slot,
    const struct mesh_private_object_scheduled_request *scheduled,
    mesh_private_object_request_emit_fn emit, void *emit_context)
{
    struct mesh_private_object_chunk_request_v1 request = {
        .chunk_request_id = scheduled->request_id,
        .chunk_index = scheduled->chunk_index,
    };
    memcpy(request.transfer_id, slot->transfer_id, 32);
    memcpy(request.offer_request_id, slot->offer.request_id, 32);
    return emit(&request, emit_context);
}

static struct zcl_result receiver_drive_backpressure(
    struct mesh_private_object_receive_slot *slot, uint64_t request_id,
    enum mesh_private_object_receiver_result *out)
{
    if (!mesh_private_object_schedule_v1_unissue(&slot->schedule, request_id))
        return receiver_discard_error(slot, "unsent request rollback");
    return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BACKPRESSURE);
}

static bool receiver_drive_waiting_for_last_requests(
    struct mesh_private_object_schedule_v1 *schedule, uint64_t now_ms)
{
    uint8_t pending = schedule->inflight_count;
    return mesh_schedule_reclaim_timed_out(
               schedule, now_ms, MESH_PRIVATE_OBJECT_REQUEST_TIMEOUT_MS) < pending;
}

/* One scheduler step. *more is true only after one request was emitted;
 * otherwise the returned result is the drive's final answer. */
static struct zcl_result receiver_drive_step(
    struct mesh_private_object_receive_slot *slot, uint64_t now_ms,
    mesh_private_object_request_emit_fn emit, void *emit_context,
    size_t *emitted_out, enum mesh_private_object_receiver_result *out,
    bool *more)
{
    *more = false;
    struct mesh_private_object_scheduled_request scheduled;
    enum mesh_private_object_schedule_result next = MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED;
    if (slot->schedule.next_request_id != UINT64_MAX) {
        next = mesh_private_object_schedule_v1_next(
            &slot->schedule, now_ms, &scheduled);
    } else if (receiver_drive_waiting_for_last_requests(&slot->schedule, now_ms)) {
        next = MESH_PRIVATE_OBJECT_SCHEDULE_WAIT;
    }
    if (next == MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED &&
        slot->schedule.inflight_count != 0)
        next = MESH_PRIVATE_OBJECT_SCHEDULE_WAIT;
    if (next == MESH_PRIVATE_OBJECT_SCHEDULE_EXHAUSTED)
        return receiver_discard_reply(
            slot, out, MESH_PRIVATE_OBJECT_RECEIVER_EXHAUSTED);
    if (next == MESH_PRIVATE_OBJECT_SCHEDULE_WAIT)
        return receiver_reply(out, *emitted_out
            ? MESH_PRIVATE_OBJECT_RECEIVER_OK
            : MESH_PRIVATE_OBJECT_RECEIVER_WAIT);
    if (next != MESH_PRIVATE_OBJECT_SCHEDULE_REQUEST)
        return receiver_discard_error(slot, "invalid scheduler state");
    if (!receiver_drive_emit_request(slot, &scheduled, emit, emit_context))
        return receiver_drive_backpressure(slot, scheduled.request_id, out);
    (*emitted_out)++;
    *more = true;
    return ZCL_OK;
}

struct zcl_result mesh_private_object_receiver_drive(
    struct mesh_private_object_receiver *receiver,
    const struct mesh_private_object_admission *admission,
    uint64_t peer_token, uint64_t now_ms,
    mesh_private_object_request_emit_fn emit, void *emit_context,
    size_t *emitted_out, enum mesh_private_object_receiver_result *out)
{
    if (!out || !emitted_out)
        return ZCL_ERR(-1, "private-object drive requires outputs");
    *out = MESH_PRIVATE_OBJECT_RECEIVER_INVALID;
    *emitted_out = 0;
    if (!receiver || !admission || !emit || peer_token == 0 || now_ms == 0)
        return ZCL_ERR(-1, "private-object drive context is invalid");
    struct mesh_private_object_receive_slot *slot =
        receiver_find(receiver, admission->transfer_id);
    if (!slot) return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_NOT_FOUND);
    if (slot->peer_token != peer_token)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
    if (!receiver_admission_matches(slot, admission))
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
    for (;;) {
        bool more = false;
        struct zcl_result step = receiver_drive_step(
            slot, now_ms, emit, emit_context, emitted_out, out, &more);
        if (!more) return step;
    }
}

static bool receiver_chunk_args_valid(
    const struct mesh_private_object_receiver *receiver,
    const struct mesh_private_object_chunk_v1 *chunk,
    const struct mesh_private_object_admission *admission,
    uint64_t peer_token)
{
    return receiver && chunk && admission &&
        chunk->chunk_request_id != 0 && peer_token != 0;
}

static struct zcl_result receiver_store_chunk(
    struct mesh_private_object_receive_slot *slot,
    const struct mesh_private_object_chunk_v1 *chunk,
    const uint8_t target_secret[32],
    enum mesh_private_object_receiver_result *out)
{
    size_t expected = receiver_chunk_bytes(
        &slot->offer, receiver_chunk_offset(chunk->chunk_index));
    if (!chunk->sealed || expected == 0 || chunk->sealed_len != expected)
        return receiver_discard_reply(
            slot, out, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
    enum mesh_private_object_stage_error stored =
        mesh_private_object_stage_put_v1(
            slot->stage, chunk->chunk_index, chunk->sealed, chunk->sealed_len);
    if (stored == MESH_PRIVATE_OBJECT_STAGE_AUTH)
        return receiver_discard_reply(slot, out, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
    if (stored == MESH_PRIVATE_OBJECT_STAGE_CORRUPT)
        return receiver_discard_reply(slot, out, MESH_PRIVATE_OBJECT_RECEIVER_CORRUPT);
    if (stored != MESH_PRIVATE_OBJECT_STAGE_OK)
        return receiver_discard_error(
            slot, mesh_private_object_stage_error_string(stored));
    if (!mesh_private_object_schedule_v1_complete_chunk(
            &slot->schedule, chunk->chunk_index))
        return receiver_discard_error(slot, "durable schedule update");
    slot->next_chunk++;
    return receiver_staged_if_complete(slot, target_secret, out);
}

struct zcl_result mesh_private_object_receiver_chunk(
    struct mesh_private_object_receiver *receiver,
    const struct mesh_private_object_chunk_v1 *chunk,
    const struct mesh_private_object_admission *admission,
    uint64_t peer_token, enum mesh_private_object_receiver_result *out)
{
    if (!out) return ZCL_ERR(-1, "private-object chunk requires output");
    *out = MESH_PRIVATE_OBJECT_RECEIVER_INVALID;
    if (!receiver_chunk_args_valid(receiver, chunk, admission, peer_token))
        return ZCL_ERR(-1, "private-object chunk context is invalid");
    struct mesh_private_object_receive_slot *slot =
        receiver_find(receiver, chunk->transfer_id);
    if (!slot) return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_NOT_FOUND);
    if (!receiver_slot_bound(slot, peer_token, chunk->offer_request_id))
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
    if (!receiver_admission_matches(slot, admission))
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_AUTH);
    if (chunk->chunk_index != slot->next_chunk ||
        !mesh_private_object_schedule_v1_accepts_response(
            &slot->schedule, chunk->chunk_index, chunk->chunk_request_id))
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_CORRELATION);
    return receiver_store_chunk(slot, chunk, receiver->target_secret, out);
}

struct zcl_result mesh_private_object_receiver_cancel(
    struct mesh_private_object_receiver *receiver,
    const struct mesh_private_object_cancel_v1 *cancel, uint64_t peer_token,
    enum mesh_private_object_receiver_result *out)
{
    if (!out) return ZCL_ERR(-1, "private-object cancel requires output");
    *out = MESH_PRIVATE_OBJECT_RECEIVER_INVALID;
    if (!receiver || !cancel || cancel->cancel_id == 0 || peer_token == 0)
        return ZCL_ERR(-1, "private-object cancel context is invalid");
    struct mesh_private_object_receive_slot *slot =
        receiver_find(receiver, cancel->transfer_id);
    if (!slot) return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_NOT_FOUND);
    if (!receiver_slot_bound(slot, peer_token, cancel->offer_request_id))
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
    enum mesh_private_object_stage_error stored =
        mesh_private_object_stage_cancel_v1(slot->stage, cancel);
    if (stored == MESH_PRIVATE_OBJECT_STAGE_IDENTITY ||
        stored == MESH_PRIVATE_OBJECT_STAGE_OFFER)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_BINDING);
    if (stored == MESH_PRIVATE_OBJECT_STAGE_CANCELLED)
        return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
    if (stored != MESH_PRIVATE_OBJECT_STAGE_OK) {
        bool removed = receiver_discard(slot);
        return ZCL_ERR(-2, "private-object cancel persistence failed: %s (stage cleanup %s)",
                       mesh_private_object_stage_error_string(stored),
                       removed ? "succeeded" : "failed");
    }
    receiver_slot_clear(slot);
    return receiver_reply(out, MESH_PRIVATE_OBJECT_RECEIVER_CANCELLED);
}

size_t mesh_private_object_receiver_active(
    const struct mesh_private_object_receiver *receiver)
{
    size_t count = 0;
    if (!receiver) return 0;
    for (size_t i = 0; i < MESH_PRIVATE_OBJECT_RECEIVER_MAX_TRANSFERS; i++)
        count += receiver->slots[i].used;
    return count;
}
