/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Node-wide mesh buffer reservation types, limits and lifecycle. */
#ifndef ZCL_SERVICES_MESH_BUFFER_BUDGET_H
#define ZCL_SERVICES_MESH_BUFFER_BUDGET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "base/result.h"
#include "util/sync.h"

#define MESH_BUFFER_BUDGET_BULK_DEFAULT (64u * 1024u * 1024u)
#define MESH_BUFFER_BUDGET_INTERACTIVE_RESERVE (4u * 1024u * 1024u)
#define MESH_BUFFER_BUDGET_PAIRED_STREAM_MAX (4u * 1024u * 1024u)
#define MESH_BUFFER_BUDGET_PAIRED_PEER_MAX (16u * 1024u * 1024u)
#define MESH_BUFFER_BUDGET_UNPAIRED_STREAM_MAX (256u * 1024u)
#define MESH_BUFFER_BUDGET_UNPAIRED_PEER_MAX (512u * 1024u)
/* One maximum-size swarm response, including its wire framing. */
#define MESH_BUFFER_BUDGET_SWARM_PEER_MAX (1024u * 1024u + 96u)
#define MESH_BUFFER_BUDGET_PAIRED_INTERACTIVE_PEER_MAX (1024u * 1024u)
#define MESH_BUFFER_BUDGET_UNPAIRED_INTERACTIVE_PEER_MAX (256u * 1024u)
#define MESH_BUFFER_BUDGET_PEERS_MAX 128u

enum mesh_buffer_class {
    MESH_BUFFER_CLASS_BULK = 0,
    MESH_BUFFER_CLASS_INTERACTIVE = 1,
};

enum mesh_buffer_tier {
    MESH_BUFFER_TIER_UNPAIRED = 0,
    MESH_BUFFER_TIER_PAIRED = 1,
    /* Bulk-only request liability for eligible swarm sessions. */
    MESH_BUFFER_TIER_SWARM = 2,
};

enum mesh_buffer_budget_error {
    MESH_BUFFER_BUDGET_INVALID = 1,
    MESH_BUFFER_BUDGET_CAPACITY,
};

struct mesh_buffer_budget;

/* One stable, zero-initialized object per receiver stream. Internal fields
 * cover all stages, including bytes transferred out of the WINDOW lease. */
struct mesh_buffer_stream {
    const struct mesh_buffer_budget *owner;
    uint64_t generation;
    uint64_t peer_id;
    uint64_t epoch;
    size_t reserved_bytes;
};

struct mesh_buffer_lease {
    uint64_t peer_id;
    enum mesh_buffer_class class_id;
    enum mesh_buffer_tier tier;
    size_t reserved_bytes;
    bool active;

    /* Internal ownership and lifecycle checks. */
    const struct mesh_buffer_lease *self;
    const struct mesh_buffer_budget *owner;
    uint64_t generation;
    size_t peer_slot;
    struct mesh_buffer_stream *stream;
    struct mesh_buffer_lease *next;
    struct mesh_buffer_lease **link;
};

struct mesh_buffer_budget_config {
    size_t bulk_limit_bytes;
    size_t interactive_limit_bytes;
};

struct mesh_buffer_budget_stats {
    size_t bulk_limit_bytes;
    size_t interactive_limit_bytes;
    size_t bulk_reserved_bytes;
    size_t interactive_reserved_bytes;
    size_t bulk_high_water_bytes;
    size_t interactive_high_water_bytes;
    size_t active_leases;
    uint64_t grants_full;
    uint64_t grants_partial;
    uint64_t refusals;
};

struct mesh_buffer_budget_peer {
    uint64_t id;
    size_t reserved_bytes;
    size_t unpaired_bytes;
    struct mesh_buffer_lease *windows;
};

struct mesh_buffer_budget {
    zcl_mutex_t lock;
    const struct mesh_buffer_budget *self;
    uint64_t generation;
    bool draining;
    struct mesh_buffer_budget_stats stats;
    struct mesh_buffer_budget_peer bulk_peers[MESH_BUFFER_BUDGET_PEERS_MAX];
    struct mesh_buffer_budget_peer interactive_peers[MESH_BUFFER_BUDGET_PEERS_MAX];
};

/* Zero-initialize budgets and leases before first use. Keep their addresses
 * stable and treat their fields as read-only to callers. Use one budget for
 * all stages in a node. Operations on a live budget serialize, including
 * those sharing a lease. Exclude concurrent lifecycle calls and reads of
 * lease fields while an operation can modify them. Serialize any reuse of a
 * lease storage location across different budgets.
 *
 * NULL config selects defaults. An explicit zero limit disables that class.
 * Destroy accepts zero or already-destroyed storage. It logs outstanding
 * reservations and invalidates their leases. Clear those leases and their
 * stream objects before reuse.
 */
struct zcl_result mesh_buffer_budget_init(
    struct mesh_buffer_budget *budget,
    const struct mesh_buffer_budget_config *config);
void mesh_buffer_budget_destroy(struct mesh_buffer_budget *budget);

/* Refuse new reservations and return the active lease count at that point.
 * The caller keeps the budget live for this and all subsequent operations. */
size_t mesh_buffer_budget_begin_drain(struct mesh_buffer_budget *budget);

/* min_bytes and desired_bytes are increments, and min_bytes must be positive.
 * The caller supplies trusted peer identity, classification and pairing tier.
 * Growth keeps peer and class fixed and permits promotion to paired on grant.
 * Each class has its own node limit, peer slots and per-peer byte caps.
 * Within each class, unpaired and swarm leases share unpaired accounting.
 * A swarm grant may use the larger swarm cap. Ordinary unpaired grants still
 * use the ordinary cap. Swarm leases cannot change tier.
 * Failed reservations on a live budget count in refusals. The output must
 * point to separate caller-owned storage. */
struct zcl_result mesh_buffer_budget_reserve(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease,
    uint64_t peer_id, enum mesh_buffer_class class_id,
    enum mesh_buffer_tier tier, size_t min_bytes, size_t desired_bytes,
    size_t *granted_out);

struct mesh_buffer_window {
    size_t bulk_available;
    size_t peer_available;
    size_t stream_available;
    size_t grant;
};

/* Bulk receiver WINDOW increments. Supply a nonzero connection epoch unique
 * for this peer and the downstream free bytes after outstanding credit.
 * With commit=false this is a snapshot only. With commit=true the returned
 * grant is already charged under the same lock. Advertise only committed
 * bytes. Zero grant is successful backpressure, including during drain.
 * Keep stream and lease storage stable until settled. Serialize reuse across
 * budgets and retire stale callbacks before reusing a stream address within
 * an epoch. Use this entry point
 * for all growth of a scoped lease. Output storage must be separate. */
struct zcl_result mesh_buffer_budget_window(
    struct mesh_buffer_budget *budget, struct mesh_buffer_stream *stream,
    struct mesh_buffer_lease *lease, uint64_t peer_id, uint64_t epoch,
    enum mesh_buffer_tier tier, size_t downstream, bool commit,
    struct mesh_buffer_window *out);

/* After quiescing the affected producers and discarding outstanding data,
 * abort one stream or pass NULL for every WINDOW stream of this peer epoch.
 * Returns bytes reclaimed, zero on stale scope or repeated cleanup. Never
 * touches ordinary reservations or the interactive reserve. */
size_t mesh_buffer_budget_reclaim(
    struct mesh_buffer_budget *budget, uint64_t peer_id, uint64_t epoch,
    struct mesh_buffer_stream *stream);

/* A full release clears the lease. release_all also accepts a cleared lease. */
struct zcl_result mesh_buffer_budget_release(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease,
    size_t bytes);
struct zcl_result mesh_buffer_budget_release_all(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *lease);

/* Move a positive increment. A cleared destination inherits peer, class and
 * tier and WINDOW scope. An active destination must match all four.
 * Full moves clear from. */
struct zcl_result mesh_buffer_budget_transfer(
    struct mesh_buffer_budget *budget, struct mesh_buffer_lease *from,
    struct mesh_buffer_lease *to, size_t bytes);

struct zcl_result mesh_buffer_budget_stats(
    struct mesh_buffer_budget *budget, struct mesh_buffer_budget_stats *out);

#endif
