/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Durable bounded signed review result outbox. */
#ifndef ZCL_BOOT_ZCODE_REVIEW_OUTBOX_H
#define ZCL_BOOT_ZCODE_REVIEW_OUTBOX_H
#include "vcs/zcode_work_swarm.h"
#include <stddef.h>
#include <stdint.h>
struct node_db;
struct vcs_package_store;
#define BOOT_REVIEW_OUTBOX_SLOTS 64u
struct boot_review_outbox_item {
    struct vcs_zcode_work_request_v1 request;
    struct vcs_zcode_work_admission_v1 admission;
    struct vcs_zcode_work_review_result_v1 result;
};
enum boot_review_outbox_status {
    BOOT_REVIEW_OUTBOX_OK, BOOT_REVIEW_OUTBOX_EMPTY,
    BOOT_REVIEW_OUTBOX_CONFLICT, BOOT_REVIEW_OUTBOX_FULL,
    BOOT_REVIEW_OUTBOX_INVALID, BOOT_REVIEW_OUTBOX_IO
};
/* Store before send. Repeated identical decisions return their original item. */
enum boot_review_outbox_status boot_review_outbox_save(struct node_db *,
    struct vcs_package_store *, const struct boot_review_outbox_item *,
    uint8_t verdict, const uint8_t *findings, size_t findings_len,
    unsigned *slot, struct boot_review_outbox_item *saved);
/* Restore exact signed frames and action-bound content without signing keys. */
enum boot_review_outbox_status boot_review_outbox_load(struct node_db *,
    struct vcs_package_store *, unsigned slot, struct boot_review_outbox_item *);
enum boot_review_outbox_status boot_review_outbox_lookup(struct node_db *,
    struct vcs_package_store *, const uint8_t request_root[32], uint8_t verdict,
    const uint8_t *findings, size_t findings_len, unsigned *slot,
    struct boot_review_outbox_item *);
#endif
