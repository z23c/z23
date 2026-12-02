/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Bounded immutable world state publication and rollback. */
#ifndef VCS_ZCODE_WORLD_EPOCH_H
#define VCS_ZCODE_WORLD_EPOCH_H
#include "vcs/zcode_hotswap_graph.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define VCS_WORLD_EPOCH_PAGES 64u
#define VCS_WORLD_EPOCH_ITEMS 256u
/* Capacity or another outstanding operation; no state changed. */
#define VCS_WORLD_EPOCH_BUSY ((enum vcs_zcode_hotswap_result)(VCS_ZCODE_HS_ROLLED_BACK + 1))
/* Writers and teardown are externally serialized except that health may race
 * a prepared publish; its CAS invalidates stale candidates. A single prepare
 * may be outstanding. Acquire returns a pinned immutable view; release it
 * before destroy, and stop all concurrent calls before destroy. Publication
 * uses bounded atomics without the bookkeeping mutex; acquisition and
 * reclamation use the mutex. Failed preparation or stale publication leaves
 * the active snapshot unchanged. Capacity exhaustion returns failure. */
struct vcs_world_epoch;
struct vcs_world_snapshot;
/* Input arrays contain PAGES * ITEMS host-endian values in page order. */
struct vcs_world_epoch *vcs_world_epoch_create(const struct vcs_zcode_hotswap_world *world,
                                               const uint64_t *x, const uint64_t *y);
bool vcs_world_epoch_destroy(struct vcs_world_epoch *epoch);
const struct vcs_world_snapshot *vcs_world_epoch_acquire(struct vcs_world_epoch *epoch);
void vcs_world_epoch_release(struct vcs_world_epoch *epoch, const struct vcs_world_snapshot *snapshot);
/* Prepare copies and hashes the page and stages any module in a private copy.
 * Only one preparation may exist. A second module transition is refused
 * while a rollback snapshot is retained. S15 receipt output is omitted; the
 * zero timing arguments are placeholders, not observed timing or budget proof.
 * The caller must measure publication and retain its own timing evidence. */
enum vcs_zcode_hotswap_result vcs_world_epoch_prepare(
    struct vcs_world_epoch *epoch, size_t page, const uint64_t *x, const uint64_t *y,
    const struct vcs_zcode_plugin_module_v1 *module,
    const struct vcs_zcode_shadow_observation *observation,
    const struct vcs_zcode_hotswap_policy *policy, int64_t now);
bool vcs_world_epoch_publish(struct vcs_world_epoch *epoch);
/* Atomically consume the prepared candidate and publish only if its tuple
 * matches the authenticated expected root and its base is still active.
 * Failure consumes that candidate and leaves the active snapshot unchanged.
 * The expected bytes must remain valid for the duration of the call. */
bool vcs_world_epoch_publish_expected(struct vcs_world_epoch *epoch,
                                      const uint8_t expected_tuple[32]);
void vcs_world_epoch_cancel(struct vcs_world_epoch *epoch);
bool vcs_world_epoch_retire(struct vcs_world_epoch *epoch, const char *slot);
/* BUSY or BAD_INPUT means no health change was published; retry a fault. */
enum vcs_zcode_hotswap_result vcs_world_epoch_health(
    struct vcs_world_epoch *epoch, const char *slot, uint32_t observed_us, uint32_t fault);
bool vcs_world_snapshot_verify(const struct vcs_world_snapshot *snapshot);
bool vcs_world_snapshot_page(const struct vcs_world_snapshot *snapshot, size_t page,
                             uint64_t x[VCS_WORLD_EPOCH_ITEMS], uint64_t y[VCS_WORLD_EPOCH_ITEMS]);
void vcs_world_snapshot_roots(const struct vcs_world_snapshot *snapshot, uint8_t state[32],
                              uint8_t tuple[32], uint64_t *publication);
bool vcs_world_epoch_pointer_lock_free(struct vcs_world_epoch *epoch);
#if defined(VCS_WORLD_EPOCH_TESTING) || defined(ZCL_TESTING)
void vcs_world_epoch_test_pause(bool enabled);
void vcs_world_epoch_test_pause_copy(bool enabled);
bool vcs_world_epoch_test_copy_waiting(void);
bool vcs_world_epoch_test_waiting(void);
void vcs_world_epoch_test_lock(struct vcs_world_epoch *epoch);
void vcs_world_epoch_test_unlock(struct vcs_world_epoch *epoch);
#endif
#endif
