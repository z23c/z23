/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsv_internal.h"

void zsv_validate_relations(const struct zsv_world *world,
                            const struct zsv_config *config,
                            struct zsv_sink *sink)
{
    if (config->rule_mask & ZSV_MASK_MISSING_ASSET_REF) {
        for (size_t i = 0; i < world->asset_ref_count; i++) {
            const struct zsv_asset_ref *ref = &world->asset_refs[i];
            zag_asset asset;
            if (zag_find_node(world->assets, ref->asset_id, &asset) != ZAG_OK)
                zsv_emit(sink, ZSV_MISSING_ASSET_REF, ref->node, ref->asset_id,
                         ref->asset_id);
        }
    }
    if (config->rule_mask & ZSV_MASK_DANGLING_LINK) {
        for (size_t i = 0; i < world->link_count; i++) {
            const struct zsv_link *link = &world->links[i];
            if (!zscene_node_exists(world->scene, link->target))
                zsv_emit(sink, ZSV_DANGLING_LINK, link->node, link->target, 0.0);
        }
    }
}
