/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSW_INTERNAL_H
#define ZSW_INTERNAL_H

#include "zsoundworld/zsoundworld.h"
#include "zspataudio/zspataudio.h"

void zsw_seat(zsw_world *w);
int zsw_v3_ok(zsw_v3 v);
int zsw_num_ok(double x);
zsw_status zsw_ready(zsw_world *w);
void zsw_scene_of(const zsw_world *w, zspa_scene *scene);
zsw_status zsw_find_room(zsw_world *w, zsw_v3 p, uint32_t *id);
int zsw_decay_of(const zsw_world *w, uint32_t room, double *low, double *high,
                 double *early);
int zsw_gain_along(const zsw_world *w, zsw_v3 from, zsw_v3 to, uint32_t src,
                   uint32_t dst, double *dist, double gain[ZSW_BANDS],
                   uint32_t *hops);
int zsw_emitter_ok(const zsw_emitter_desc *em);
int zsw_emitter_mono(zsw_world *w, uint32_t id, double ratio, double *sample);
int zsw_voice_pan(const zsw_world *w, uint32_t id, double *left, double *right);

#endif
