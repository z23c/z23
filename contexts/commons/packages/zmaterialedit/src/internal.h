/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZME_INTERNAL_H
#define ZME_INTERNAL_H

#include "zmaterialedit/zmaterialedit.h"

#define ZME_ROUGHNESS_MIN 0.04f

bool zme_ready(const zme_session *session);
bool zme_unit_rgb(zrc_vec3 color);
zme_status zme_publish_stage(zme_session *session, const zme_state *state);
bool zme_render(const zme_state *state, zme_preview *out);
uint32_t zme_warnings(const zme_material *material);
zme_material zme_sample(const zme_state *state, unsigned x, unsigned y);
zme_status zme_find_slot(const struct zshader_module *modules, size_t count,
                         zme_texture_slot slot);
#endif
