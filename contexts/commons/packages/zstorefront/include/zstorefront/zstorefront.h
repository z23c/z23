/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSTOREFRONT_H
#define ZSTOREFRONT_H

#include "zcontract/zcontract.h"
#include "zmaterial/zmaterial.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned modular downtown storefronts and strict Snowplow GLB
 * asset-contract validator. Produces parametric display windows, illuminated
 * interior depth boxes, emissive neon/backlit signage, snow-dusted awnings,
 * and zmaterial PBR presets, and validates the 6 Snowplow GLB files and all
 * 24 required Z23_Snowplow_Truck.glb named nodes. */

enum {
    ZSTF_ASSET_COUNT = 6,
    ZSTF_TRUCK_NODE_COUNT = 24,
    ZSTF_MAX_STOREFRONTS = 64,
    ZSTF_TRUCK_ALL_NODES_MASK = 0x00FFFFFFu,
    ZSTF_ALL_ASSETS_MASK = 0x3Fu,
    ZSTF_GLB_MAGIC = 0x46546C67u,
    ZSTF_GLB_VERSION = 2u,
    ZSTF_GLB_CHUNK_JSON = 0x4E4F534Au,
    ZSTF_GLB_CHUNK_BIN = 0x004E4942u
};

enum zstf_shop_type {
    ZSTF_SHOP_BAKERY = 0,
    ZSTF_SHOP_CAFE = 1,
    ZSTF_SHOP_BOOKSHOP = 2,
    ZSTF_SHOP_HARDWARE = 3,
    ZSTF_SHOP_PHARMACY = 4,
    ZSTF_SHOP_CIVIC_LOBBY = 5,
    ZSTF_SHOP_COUNT = 6
};

enum zstf_sign_style {
    ZSTF_SIGN_NEON_TUBE = 0,
    ZSTF_SIGN_BACKLIT_BOX = 1,
    ZSTF_SIGN_HALO_CHANNEL = 2,
    ZSTF_SIGN_ENGRAVED_STONE = 3,
    ZSTF_SIGN_STYLE_COUNT = 4
};

enum zstf_material_role {
    ZSTF_MAT_DISPLAY_GLASS = 0,
    ZSTF_MAT_FACADE_BRICK = 1,
    ZSTF_MAT_EMISSIVE_SIGN = 2,
    ZSTF_MAT_AWNING_FABRIC = 3,
    ZSTF_MAT_SNOW_DUST = 4,
    ZSTF_MAT_INTERIOR_WARM = 5,
    ZSTF_MAT_ROLE_COUNT = 6
};

enum zstf_asset_id {
    ZSTF_ASSET_TRUCK = 0,
    ZSTF_ASSET_CABIN = 1,
    ZSTF_ASSET_DOWNTOWN = 2,
    ZSTF_ASSET_TRAFFIC = 3,
    ZSTF_ASSET_STREET_FURNITURE = 4,
    ZSTF_ASSET_VEGETATION = 5
};

enum zstf_glb_status {
    ZSTF_GLB_OK = 0,
    ZSTF_GLB_ERR_HEADER = 1,
    ZSTF_GLB_ERR_VERSION = 2,
    ZSTF_GLB_ERR_LENGTH = 3,
    ZSTF_GLB_ERR_CHUNK = 4,
    ZSTF_GLB_ERR_JSON = 5,
    ZSTF_GLB_ERR_MISSING_NODES = 6,
    ZSTF_GLB_ERR_WRONG_ASSET_NAME = 7
};

struct zstf_window_box {
    float width_m;
    float height_m;
    float sill_height_m;
    float interior_depth_m;
    uint32_t bay_count;
    float interior_rgb[3];
    float interior_lux;
    float mullion_width_m;
};

struct zstf_signage {
    enum zstf_sign_style style;
    float width_m;
    float height_m;
    float mount_y_m;
    float color_rgb[3];
    float emissive_nits;
    float pulse_hz;
};

struct zstf_awning {
    bool present;
    float width_m;
    float projection_m;
    float pitch_deg;
    float mount_y_m;
    float snow_depth_m;
    float snow_coverage;
    float fabric_rgb[3];
};

struct zstf_materials {
    zmat_pbr glass;
    zmat_pbr brick;
    zmat_pbr emissive_sign;
    zmat_pbr awning;
    zmat_pbr snow_cap;
    zmat_pbr interior_wall;
};

struct zstf_storefront {
    uint32_t id;
    enum zstf_shop_type type;
    float origin[3];
    float yaw_rad;
    float facade_width_m;
    float facade_height_m;
    struct zstf_window_box window;
    struct zstf_signage sign;
    struct zstf_awning awning;
    struct zstf_materials materials;
};

struct zstf_block_row {
    struct zstf_storefront shops[ZSTF_MAX_STOREFRONTS];
    uint32_t count;
};

struct zstf_glb_report {
    enum zstf_glb_status status;
    enum zstf_asset_id asset_id;
    uint32_t total_bytes;
    uint32_t json_chunk_bytes;
    uint32_t bin_chunk_bytes;
    uint32_t nodes_found;
    uint32_t required_nodes_mask;
    uint32_t missing_count;
};

struct zstf_asset_bundle_report {
    struct zstf_glb_report assets[ZSTF_ASSET_COUNT];
    uint32_t present_mask;
    uint32_t valid_mask;
    bool all_valid;
};

const char *zstf_shop_type_name(enum zstf_shop_type type);
const char *zstf_asset_filename(enum zstf_asset_id id);
const char *zstf_truck_node_name(uint32_t index);

enum zcontract_err zstf_asset_id_from_name(const char *filename,
                                           enum zstf_asset_id *out_id);

enum zcontract_err zstf_material_preset(enum zstf_shop_type shop,
                                        enum zstf_material_role role,
                                        float snow_factor,
                                        zmat_pbr *out);

enum zcontract_err zstf_storefront_build(enum zstf_shop_type type,
                                         uint32_t id,
                                         const float origin[3],
                                         float yaw_rad,
                                         float facade_width_m,
                                         float snow_depth_m,
                                         struct zstf_storefront *out);

enum zcontract_err zstf_block_row_init(struct zstf_block_row *row);

enum zcontract_err zstf_block_row_generate(struct zstf_block_row *row,
                                           const float start_pos[3],
                                           float yaw_rad,
                                           float block_length_m,
                                           float snow_depth_m,
                                           uint32_t seed);

enum zcontract_err zstf_storefront_digest(const struct zstf_storefront *sf,
                                          uint64_t *out_digest);

enum zcontract_err zstf_block_row_digest(const struct zstf_block_row *row,
                                         uint64_t *out_digest);

enum zcontract_err zstf_validate_glb_memory(enum zstf_asset_id expected_asset,
                                            const uint8_t *bytes,
                                            size_t size,
                                            struct zstf_glb_report *out);

enum zcontract_err zstf_validate_asset_bundle(const char *const filenames[ZSTF_ASSET_COUNT],
                                              const uint8_t *const buffers[ZSTF_ASSET_COUNT],
                                              const size_t sizes[ZSTF_ASSET_COUNT],
                                              struct zstf_asset_bundle_report *out);

enum zcontract_err zstf_glb_missing_node_names(const struct zstf_glb_report *report,
                                               const char **out_names,
                                               uint32_t cap,
                                               uint32_t *out_count);

#ifdef __cplusplus
}
#endif

#endif
