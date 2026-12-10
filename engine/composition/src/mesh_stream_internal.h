/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Internal helpers for the mesh stream implementation. */
#ifndef ZCL_MESH_STREAM_INTERNAL_H
#define ZCL_MESH_STREAM_INTERNAL_H

#include "config/mesh_stream.h"

#include <stdbool.h>

/* Inbound OPEN cadence, all under the stream lane lock. */
bool mesh_stream_open_admit_locked(const uint8_t peer_static[32],
                                   int64_t now_unix, bool *overflow);
bool mesh_stream_open_overflow_charge_locked(int64_t now_unix);
void mesh_stream_open_promote_locked(const uint8_t peer_static[32],
                                     int64_t now_unix);
void mesh_stream_open_demote_locked(const uint8_t peer_static[32],
                                    int64_t now_unix);
void mesh_stream_open_rate_clear_locked(void);

/* Check and consume a one-shot credit wake under the stream lane lock.
 * Returns true iff the stream had an armed wake whose threshold is now met. */
bool mesh_stream_wake_on_credit_locked(struct mesh_stream *st);

/* Notify the tunnel socket worker on its stream service's credit edge. */
void mesh_tunnel_credit_ready_locked(const struct mesh_stream *st);

/* Record sender credit-arrival to next-send delay once a woken stream sends. */
void mesh_stream_note_credit_send_locked(struct mesh_stream *st);

/* Clear wake state on stream close and log one compact summary line when any
 * credit wake occurred on this stream. */
void mesh_stream_clear_credit_wake_locked(struct mesh_stream *st);

#if defined(ZCL_TESTING) || defined(ZCL_FUZZ_SEAMS)
void mesh_stream_wake_test_reset(void);
#endif

#endif /* ZCL_MESH_STREAM_INTERNAL_H */
