/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWRT_INTERNAL_H
#define ZWRT_INTERNAL_H
#include "zworldrt/zworldrt.h"
#include <math.h>
#include <string.h>

bool zwrt_valid_entity(const zwrt_entity *);
bool zwrt_valid_camera(const zwrt_camera *);
void zwrt_store(zwrt_state *, uint32_t, const zwrt_entity *);
void zwrt_stage(zwrt_world *);
bool zwrt_apply(zwrt_world *, const zwrt_edit *, size_t);
uint32_t zwrt_cull(const zwrt_world *, const zwrt_camera *, zwrt_instance *);
void zwrt_sort(zwrt_instance *, uint32_t);
#endif
