/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Internal entry points for byte scheduling under the stream lock. */
#ifndef ZCL_MESH_STREAM_DRR_H
#define ZCL_MESH_STREAM_DRR_H

#include "config/mesh_stream.h"

/* The stream lane lock is held throughout these operations. */
void mesh_stream_drr_ready(struct mesh_stream *st,
                           const struct mesh_stream_service *service);
void mesh_stream_drr_detach(struct mesh_stream *st);
bool mesh_stream_drr_send_allowed(const struct mesh_stream *st, size_t payload_len);
void mesh_stream_drr_sent(struct mesh_stream *st,
                          const struct mesh_stream_service *service, uint32_t payload_len);
bool mesh_stream_drr_turn(void);

#endif
