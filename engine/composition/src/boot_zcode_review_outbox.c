/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Durable bounded signed review result outbox. */
#include "boot_zcode_review_outbox.h"
#include "codec/cursor.h"
#include "crypto/sha3.h"
#include "models/database.h"
#include "vcs/zcode_work_output.h"
#include "vcs/zcode_work_review_output.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define OUTBOX_CONTENT_MAX (VCS_ZCODE_REVIEW_WIRE_BYTES + VCS_ZCODE_WORK_REVIEW_FINDINGS_MAX)
#define OUTBOX_WIRE_MAX (16u + 3u * VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES + OUTBOX_CONTENT_MAX)
struct outbox_record {
    struct boot_review_outbox_item item;
    uint8_t content[OUTBOX_CONTENT_MAX];
    size_t content_len;
};
static bool outbox_key(unsigned slot, char key[48])
{
    int n = snprintf(key, 48, "zcode.review.outbox.v1.%02u", slot);
    return slot < BOOT_REVIEW_OUTBOX_SLOTS && n > 0 && n < 48;
}
static bool outbox_frame_write(struct zcl_codec_writer *w, uint8_t type,
    const struct boot_review_outbox_item *item)
{
    struct vcs_zcode_work_swarm_message m = {.type = type};
    if (type == VCS_ZCODE_WORK_SWARM_REQUEST) m.body.request = item->request;
    else if (type == VCS_ZCODE_WORK_SWARM_ADMISSION) m.body.admission = item->admission;
    else m.body.review_result = item->result;
    uint8_t bytes[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES]; size_t len = 0;
    return vcs_zcode_work_swarm_serialize(&m, bytes, sizeof(bytes), &len) &&
        zcl_codec_write_u16_bytes(w, bytes, len);
}
static bool outbox_encode(const struct outbox_record *r, uint8_t *wire, size_t *len)
{
    struct zcl_codec_writer w; zcl_codec_writer_init(&w, wire, OUTBOX_WIRE_MAX);
    return zcl_codec_write_bytes(&w, "ZCROUT01", 8) &&
        outbox_frame_write(&w, VCS_ZCODE_WORK_SWARM_REQUEST, &r->item) &&
        outbox_frame_write(&w, VCS_ZCODE_WORK_SWARM_ADMISSION, &r->item) &&
        outbox_frame_write(&w, VCS_ZCODE_WORK_SWARM_REVIEW_RESULT, &r->item) &&
        zcl_codec_write_u16_bytes(&w, r->content, r->content_len) &&
        zcl_codec_writer_finish(&w, len);
}
static bool outbox_frame_read(struct zcl_codec_reader *r, uint8_t type,
    struct boot_review_outbox_item *item)
{
    uint8_t bytes[VCS_ZCODE_WORK_SWARM_MAX_WIRE_BYTES]; uint16_t len = 0;
    struct vcs_zcode_work_swarm_message m;
    if (!zcl_codec_read_u16_bytes(r, bytes, sizeof(bytes), &len) ||
        !vcs_zcode_work_swarm_parse(bytes, len, &m) || m.type != type) return false;
    if (type == VCS_ZCODE_WORK_SWARM_REQUEST) item->request = m.body.request;
    else if (type == VCS_ZCODE_WORK_SWARM_ADMISSION) item->admission = m.body.admission;
    else item->result = m.body.review_result;
    return true;
}
static bool outbox_decode(const uint8_t *wire, size_t len, struct outbox_record *out)
{
    struct zcl_codec_reader r; uint8_t magic[8]; uint16_t content_len = 0;
    zcl_codec_reader_init(&r, wire, len);
    bool ok = zcl_codec_read_bytes(&r, magic, 8) && !memcmp(magic, "ZCROUT01", 8) &&
        outbox_frame_read(&r, VCS_ZCODE_WORK_SWARM_REQUEST, &out->item) &&
        outbox_frame_read(&r, VCS_ZCODE_WORK_SWARM_ADMISSION, &out->item) &&
        outbox_frame_read(&r, VCS_ZCODE_WORK_SWARM_REVIEW_RESULT, &out->item) &&
        zcl_codec_read_u16_bytes(&r, out->content, sizeof(out->content), &content_len) &&
        zcl_codec_reader_finish(&r);
    out->content_len = content_len;
    return ok;
}
static bool outbox_receipt_limits(const struct outbox_record *r)
{
    const struct boot_review_outbox_item *i = &r->item;
    return r->content_len > VCS_ZCODE_REVIEW_WIRE_BYTES &&
        r->content_len <= i->request.max_output_bytes &&
        i->result.result.receipt.finished_unix < i->request.deadline_unix &&
        i->result.result.receipt.finished_unix < i->admission.deadline_unix;
}
static bool outbox_review_valid(const struct outbox_record *r, struct vcs_zcode_review_v1 *review)
{
    const struct boot_review_outbox_item *i = &r->item;
    uint8_t lease[32], root[32], findings[32];
    if (!outbox_receipt_limits(r) ||
        !vcs_zcode_work_request_verify(&i->request) ||
        !vcs_zcode_work_review_lease_id(&i->request, &i->admission,
            i->admission.worker_signer, lease) ||
        memcmp(lease, i->result.result.receipt.lease_id, 32) ||
        !vcs_zcode_work_review_result_verify(&i->request, &i->result, i->admission.worker_signer) ||
        vcs_zcode_review_parse(r->content, VCS_ZCODE_REVIEW_WIRE_BYTES, review) != VCS_ZCODE_DEV_OK ||
        vcs_zcode_review_root(review, root) != VCS_ZCODE_DEV_OK) return false;
    sha3_256(r->content + VCS_ZCODE_REVIEW_WIRE_BYTES,
             r->content_len - VCS_ZCODE_REVIEW_WIRE_BYTES, findings);
    return memcmp(root, i->result.result.receipt.output_root, 32) == 0 &&
        memcmp(findings, review->findings_root, 32) == 0 &&
        memcmp(review->task_root, i->request.task_root, 32) == 0 &&
        memcmp(review->candidate_root, i->request.candidate_root, 32) == 0 &&
        memcmp(review->proof_policy_root, i->request.proof_policy_root, 32) == 0 &&
        memcmp(review->proof_set_root, i->result.result.receipt.evidence_root, 32) == 0 &&
        memcmp(review->reviewer_pubkey, i->admission.worker_signer, 32) == 0;
}
static bool outbox_carrier_restore(struct vcs_package_store *store, const struct outbox_record *r)
{
    uint8_t root[32];
    return vcs_zcode_work_output_put(store, r->item.request.action_root, r->content,
        r->content_len, root) == VCS_ZCODE_WORK_OUTPUT_OK &&
        memcmp(root, r->item.result.carrier_root, 32) == 0;
}
static enum boot_review_outbox_status outbox_read(struct node_db *ndb, unsigned slot,
    struct outbox_record *r)
{
    char key[48]; uint8_t wire[OUTBOX_WIRE_MAX + 1u]; size_t len = 0; bool exists = false;
    if (!outbox_key(slot, key) || !node_db_state_contains(ndb, key, &exists)) return BOOT_REVIEW_OUTBOX_IO;
    if (!exists) return BOOT_REVIEW_OUTBOX_EMPTY;
    bool present = false; struct vcs_zcode_review_v1 review;
    if (!node_db_state_read(ndb, key, wire, sizeof(wire), &len, &present) || !present ||
        len > OUTBOX_WIRE_MAX || !outbox_decode(wire, len, r) || !outbox_review_valid(r, &review)) return BOOT_REVIEW_OUTBOX_INVALID;
    return BOOT_REVIEW_OUTBOX_OK;
}
enum boot_review_outbox_status boot_review_outbox_load(struct node_db *ndb,
    struct vcs_package_store *store, unsigned slot, struct boot_review_outbox_item *out)
{
    if (!ndb || !store || !out) return BOOT_REVIEW_OUTBOX_INVALID;
    struct outbox_record r; enum boot_review_outbox_status status = outbox_read(ndb, slot, &r);
    if (status != BOOT_REVIEW_OUTBOX_OK) return status;
    if (!outbox_carrier_restore(store, &r)) return BOOT_REVIEW_OUTBOX_IO;
    *out = r.item; return BOOT_REVIEW_OUTBOX_OK;
}
static bool outbox_prepare(struct vcs_package_store *store, const struct boot_review_outbox_item *item,
    uint8_t verdict, const uint8_t *findings, size_t findings_len, struct outbox_record *r)
{
    uint8_t *content = NULL; size_t len = 0; struct vcs_zcode_review_v1 review;
    if (!findings || !findings_len || findings_len > VCS_ZCODE_WORK_REVIEW_FINDINGS_MAX ||
        vcs_zcode_work_output_get_bounded(store, item->result.carrier_root, item->request.action_root,
            sizeof(r->content), &content, &len) != VCS_ZCODE_WORK_OUTPUT_OK) return false;
    r->item = *item; r->content_len = len; memcpy(r->content, content, len); free(content);
    return outbox_review_valid(r, &review) && review.verdict == verdict &&
        len == VCS_ZCODE_REVIEW_WIRE_BYTES + findings_len &&
        !memcmp(r->content + VCS_ZCODE_REVIEW_WIRE_BYTES, findings, findings_len);
}
static enum boot_review_outbox_status outbox_find(struct node_db *ndb,
    const struct outbox_record *candidate, unsigned *slot, struct outbox_record *existing)
{
    int vacant = -1; uint8_t root[32], other[32];
    if (!vcs_zcode_work_review_request_root(&candidate->item.request, root)) return BOOT_REVIEW_OUTBOX_INVALID;
    for (unsigned i = 0; i < BOOT_REVIEW_OUTBOX_SLOTS; i++) {
        enum boot_review_outbox_status st = outbox_read(ndb, i, existing);
        if (st == BOOT_REVIEW_OUTBOX_EMPTY) { if (vacant < 0) vacant = (int)i; continue; }
        if (st != BOOT_REVIEW_OUTBOX_OK) return st;
        if (!vcs_zcode_work_review_request_root(&existing->item.request, other)) return BOOT_REVIEW_OUTBOX_INVALID;
        if (memcmp(root, other, 32)) continue;
        *slot = i;
        struct vcs_zcode_review_v1 a, b;
        if (!outbox_review_valid(candidate, &a) || !outbox_review_valid(existing, &b)) return BOOT_REVIEW_OUTBOX_INVALID;
        return a.verdict == b.verdict && !memcmp(a.findings_root, b.findings_root, 32)
            ? BOOT_REVIEW_OUTBOX_OK : BOOT_REVIEW_OUTBOX_CONFLICT;
    }
    if (vacant < 0) return BOOT_REVIEW_OUTBOX_FULL;
    *slot = (unsigned)vacant; return BOOT_REVIEW_OUTBOX_EMPTY;
}
static bool outbox_save_args(const struct node_db *ndb, const struct vcs_package_store *store,
    const struct boot_review_outbox_item *item, const unsigned *slot,
    const struct boot_review_outbox_item *saved)
{
    return ndb && store && item && slot && saved;
}
enum boot_review_outbox_status boot_review_outbox_save(struct node_db *ndb,
    struct vcs_package_store *store, const struct boot_review_outbox_item *item,
    uint8_t verdict, const uint8_t *findings, size_t findings_len,
    unsigned *slot, struct boot_review_outbox_item *saved)
{
    if (!outbox_save_args(ndb, store, item, slot, saved)) return BOOT_REVIEW_OUTBOX_INVALID;
    struct outbox_record r, existing;
    if (!outbox_prepare(store, item, verdict, findings, findings_len, &r)) return BOOT_REVIEW_OUTBOX_INVALID;
    if (!node_db_begin_immediate(ndb)) return BOOT_REVIEW_OUTBOX_IO;
    enum boot_review_outbox_status st = outbox_find(ndb, &r, slot, &existing);
    if (st == BOOT_REVIEW_OUTBOX_OK) { *saved = existing.item; }
    else if (st == BOOT_REVIEW_OUTBOX_EMPTY) {
        uint8_t wire[OUTBOX_WIRE_MAX]; size_t len = 0; char key[48];
        if (!outbox_encode(&r, wire, &len) || !outbox_key(*slot, key) ||
            !node_db_state_set(ndb, key, wire, len)) st = BOOT_REVIEW_OUTBOX_IO;
        else { *saved = r.item; st = BOOT_REVIEW_OUTBOX_OK; }
    }
    if (st == BOOT_REVIEW_OUTBOX_OK && node_db_commit(ndb)) return st;
    (void)node_db_rollback(ndb);
    return st == BOOT_REVIEW_OUTBOX_OK ? BOOT_REVIEW_OUTBOX_IO : st;
}
static bool outbox_lookup_args(const struct node_db *ndb, const struct vcs_package_store *store,
    const uint8_t *root, const uint8_t *findings, size_t len, const unsigned *slot,
    const struct boot_review_outbox_item *out)
{
    return ndb && store && root && findings && len &&
        len <= VCS_ZCODE_WORK_REVIEW_FINDINGS_MAX && slot && out;
}
enum boot_review_outbox_status boot_review_outbox_lookup(struct node_db *ndb,
    struct vcs_package_store *store, const uint8_t request_root[32], uint8_t verdict,
    const uint8_t *findings, size_t findings_len, unsigned *slot,
    struct boot_review_outbox_item *out)
{
    if (!outbox_lookup_args(ndb, store, request_root, findings, findings_len, slot, out))
        return BOOT_REVIEW_OUTBOX_INVALID;
    uint8_t findings_root[32]; sha3_256(findings, findings_len, findings_root);
    for (unsigned i = 0; i < BOOT_REVIEW_OUTBOX_SLOTS; i++) {
        struct outbox_record r; uint8_t root[32]; struct vcs_zcode_review_v1 review;
        enum boot_review_outbox_status st = outbox_read(ndb, i, &r);
        if (st == BOOT_REVIEW_OUTBOX_EMPTY) continue;
        if (st != BOOT_REVIEW_OUTBOX_OK) return st;
        if (!vcs_zcode_work_review_request_root(&r.item.request, root))
            return BOOT_REVIEW_OUTBOX_INVALID;
        if (memcmp(root, request_root, 32)) continue;
        if (!outbox_review_valid(&r, &review)) return BOOT_REVIEW_OUTBOX_INVALID;
        if (review.verdict != verdict || memcmp(review.findings_root, findings_root, 32))
            return BOOT_REVIEW_OUTBOX_CONFLICT;
        if (!outbox_carrier_restore(store, &r)) return BOOT_REVIEW_OUTBOX_IO;
        *slot = i; *out = r.item; return BOOT_REVIEW_OUTBOX_OK;
    }
    return BOOT_REVIEW_OUTBOX_EMPTY;
}
