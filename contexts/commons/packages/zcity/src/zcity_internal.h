/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCITY_INTERNAL_H
#define ZCITY_INTERNAL_H

#include "zcity/zcity.h"

uint32_t zcity_draw(uint64_t *state);
void zcity_streets(const struct zcity_cfg *c, struct zcity_plan *p, uint32_t pitch,
                   uint64_t *seed);
void zcity_interiors(struct zcity_plan *p, uint32_t id);
bool zcity_roads(const struct zcity_layout_cfg *c, struct zcity_layout *out);
bool zcity_subdivide(const struct zcity_layout_cfg *c, struct zcity_layout *out,
                     uint32_t block);
bool zcity_mass(const struct zcity_layout_cfg *c, struct zcity_layout *out,
                struct zcity_lot *lot);

#endif
