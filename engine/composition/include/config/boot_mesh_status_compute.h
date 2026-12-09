/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Live compute block of the mesh-status capsule (ZMSTAT). A
 * paired machine advertises what it can actually offer right now -- CPU
 * cores, load, spare cores, RAM, C23 toolchain readiness and the local AI
 * CLIs -- inside the same signed capsule that already carries identity,
 * chain and sync facts, so a paired peer reads it with exactly the trust
 * and freshness of the receipt that delivered it. Zero SSH, zero roster
 * files, zero scheduler daemons: the block is a bounded-TTL cached snapshot
 * probed through platform seams with no subprocess ever spawned.
 *
 * Budget doctrine (identical to the plugins block): the compute block can
 * only ever be shed to protect the identity capsule, never displace it. */

#ifndef ZCL_CONFIG_BOOT_MESH_STATUS_COMPUTE_H
#define ZCL_CONFIG_BOOT_MESH_STATUS_COMPUTE_H

#include "session/mesh_status_proto.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Snapshot cadence: the responder path re-probes at most this often
 * (monotonic clock); every other render copies the cache under a short
 * mutex. Probes are bounded pseudo-file reads and access(2) checks, never
 * subprocesses. */
#define MESH_STATUS_COMPUTE_REFRESH_MS UINT64_C(5000)

/* Arch token: "<os>-<arch>" of the mesh_observation platform vocabulary
 * (for example "linux-x86_64"), always a short clean token. */
#define MESH_STATUS_COMPUTE_ARCH_LEN 23u

/* Local AI CLI names are short tokens; at most MESH_STATUS_COMPUTE_AI_MAX
 * of them are advertised. */
#define MESH_STATUS_COMPUTE_AI_MAX 8u
#define MESH_STATUS_COMPUTE_AI_LEN 15u

/* Unknown numeric facts stay negative so the renderer can omit them;
 * cpu_cores uses 0 because a core count is never negative. */
struct mesh_status_compute {
    char arch[MESH_STATUS_COMPUTE_ARCH_LEN + 1];
    int32_t cpu_cores;         /* 0 = unknown */
    int32_t load1_centi;       /* load1 * 100, -1 = unknown */
    int32_t spare_cores_centi; /* max(cores*100 - load1, 0), -1 = unknown */
    int32_t ram_total_mib;     /* -1 = unknown */
    int32_t ram_avail_mib;     /* -1 = unknown */
    bool c23_ready;            /* cc/gcc/clang found on PATH */
    size_t ai_count;
    char ai_drivers[MESH_STATUS_COMPUTE_AI_MAX][MESH_STATUS_COMPUTE_AI_LEN + 1];
};

/* Copy the current snapshot, re-probing only when the TTL (measured on the
 * monotonic clock) has expired. Never fails: unreadable facts stay at their
 * unknown sentinels. */
void mesh_status_compute_snapshot(struct mesh_status_compute *out);

/* Cache seams (tests, and any supervised refresh tick): install a forced
 * snapshot stamped `now_mono_ms`, or drop the cache so the next snapshot
 * re-probes. */
void mesh_status_compute_cache_set(
    const struct mesh_status_compute *snapshot, int64_t now_mono_ms);
void mesh_status_compute_cache_reset(void);

/* Append the compute block to the rendered identity capsule `base` (a JSON
 * object, <= the cap). ai_drivers rows are shed from the end, and
 * ai_truncated marks it, until the result fits; if not even the zero-driver
 * form fits, out is `base` byte for byte -- the identity capsule NEVER
 * yields to this block. Returns false only when base is not a JSON object.
 * Pure: no probe, no lock; the caller passes the snapshot it wants. */
bool mesh_status_capsule_with_compute(
    const char *base, size_t base_len,
    const struct mesh_status_compute *compute,
    uint8_t out[MESH_STATUS_CAPSULE_MAX], size_t *out_len);

#endif /* ZCL_CONFIG_BOOT_MESH_STATUS_COMPUTE_H */
