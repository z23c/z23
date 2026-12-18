/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPROJECTKIT_H
#define ZPROJECTKIT_H

#include "zpersistence/zpersistence.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ZPK_HASH_BYTES 32u
#define ZPK_NAME_BYTES 64u
#define ZPK_PATH_BYTES 96u
#define ZPK_ORIGIN_BYTES 128u
#define ZPK_REVISION_BYTES 64u
#define ZPK_SEMVER_BYTES 32u
#define ZPK_MAX_DEPENDENCIES 32u
#define ZPK_MAX_DEPENDENCY_EDGES 64u
#define ZPK_MAX_ASSETS 32u
#define ZPK_MAX_MODULES 32u
#define ZPK_MAX_EXPORT_ENTRIES (ZPK_MAX_ASSETS + ZPK_MAX_MODULES + 2u)
#define ZPK_MAX_SAVE_SLOTS (1u + ZPK_MAX_DEPENDENCIES + \
                            ZPK_MAX_DEPENDENCY_EDGES + ZPK_MAX_ASSETS + ZPK_MAX_MODULES)
#define ZPK_BUDGET_MAX_BYTES (UINT64_C(1) << 40)
#define ZPK_LOCKFILE_MAX_BYTES (16u + ZPK_MAX_DEPENDENCIES * 160u + \
                                ZPK_MAX_DEPENDENCY_EDGES * 140u)
#define ZPK_PROVENANCE_MAX_BYTES (8u + ZPK_MAX_ASSETS * 384u)
#define ZPK_EXPORT_BUFFER_MAX (ZPK_LOCKFILE_MAX_BYTES + ZPK_PROVENANCE_MAX_BYTES)
#define ZPK_LOCKFILE_PATH "build/dependency.lock"
#define ZPK_PROVENANCE_PATH "build/provenance.ledger"

typedef enum zpk_status {
    ZPK_OK = 0,
    ZPK_ERR_INVALID_ARGUMENT,
    ZPK_ERR_STATE,
    ZPK_ERR_TEMPLATE,
    ZPK_ERR_BUDGET,
    ZPK_ERR_SEMVER,
    ZPK_ERR_CAPACITY,
    ZPK_ERR_DUPLICATE,
    ZPK_ERR_CONFLICT,
    ZPK_ERR_NOT_FOUND,
    ZPK_ERR_CYCLE,
    ZPK_ERR_AUDIT,
    ZPK_ERR_CORRUPT,
    ZPK_ERR_OVERFLOW,
    ZPK_ERR_INTERNAL
} zpk_status;

typedef enum zpk_template {
    ZPK_TEMPLATE_NONE = 0,
    ZPK_TEMPLATE_BLANK_WORLD = 1,
    ZPK_TEMPLATE_INTERIOR_HOUSE = 2,
    ZPK_TEMPLATE_NEIGHBORHOOD_CITY = 3,
    ZPK_TEMPLATE_VEHICLE_TEST_TRACK = 4,
    ZPK_TEMPLATE_FLIGHT_AIRPORT = 5
} zpk_template;

typedef enum zpk_target {
    ZPK_TARGET_DESKTOP_64 = 1u << 0,
    ZPK_TARGET_MOBILE_64 = 1u << 1,
    ZPK_TARGET_HEADLESS_64 = 1u << 2
} zpk_target;

typedef enum zpk_license {
    ZPK_LICENSE_UNKNOWN = 0,
    ZPK_LICENSE_APACHE_2_0 = 1,
    ZPK_LICENSE_MIT = 2,
    ZPK_LICENSE_BSD_3 = 3,
    ZPK_LICENSE_CC0_1_0 = 4,
    ZPK_LICENSE_CC_BY_4_0 = 5,
    ZPK_LICENSE_PROPRIETARY_FORBIDDEN = 6
} zpk_license;

typedef enum zpk_violation_code {
    ZPK_VIOLATION_NONE = 0,
    ZPK_VIOLATION_INVALID_DESCRIPTOR,
    ZPK_VIOLATION_INVALID_DEPENDENCY,
    ZPK_VIOLATION_INVALID_SEMVER,
    ZPK_VIOLATION_DUPLICATE_DEPENDENCY,
    ZPK_VIOLATION_CONFLICTING_PIN,
    ZPK_VIOLATION_DUPLICATE_EDGE,
    ZPK_VIOLATION_MISSING_DEPENDENCY,
    ZPK_VIOLATION_DEPENDENCY_CYCLE,
    ZPK_VIOLATION_INVALID_ASSET,
    ZPK_VIOLATION_DUPLICATE_ASSET,
    ZPK_VIOLATION_MISSING_PROVENANCE,
    ZPK_VIOLATION_UNKNOWN_LICENSE,
    ZPK_VIOLATION_FORBIDDEN_LICENSE,
    ZPK_VIOLATION_HASH_MISMATCH,
    ZPK_VIOLATION_INVALID_MODULE,
    ZPK_VIOLATION_DUPLICATE_MODULE,
    ZPK_VIOLATION_DUPLICATE_EXPORT_PATH
} zpk_violation_code;

typedef struct zpk_violation {
    zpk_violation_code code;
    uint32_t index;
    uint32_t related_index;
    char subject[ZPK_PATH_BYTES];
} zpk_violation;

typedef struct zpk_audit_report {
    zpk_violation violation;
    uint32_t dependency_count;
    uint32_t edge_count;
    uint32_t asset_count;
    uint32_t module_count;
} zpk_audit_report;

typedef struct zpk_descriptor {
    char name[ZPK_NAME_BYTES];
    zpk_template template;
    uint32_t engine_abi_major;
    uint32_t engine_abi_minor;
    uint32_t entry_world_cell;
    uint32_t target_platforms;
    uint64_t ram_budget_bytes;
    uint64_t vram_budget_bytes;
} zpk_descriptor;

typedef struct zpk_dependency {
    char name[ZPK_NAME_BYTES];
    char semver_range[ZPK_SEMVER_BYTES];
    uint8_t sha3[ZPK_HASH_BYTES];
    uint64_t content_hash;
} zpk_dependency;

/* parent depends on child; child may be absent until the closure audit. */
typedef struct zpk_dependency_edge {
    char parent[ZPK_NAME_BYTES];
    char child[ZPK_NAME_BYTES];
} zpk_dependency_edge;

typedef struct zpk_asset {
    char path[ZPK_PATH_BYTES];
    char upstream_url_or_origin[ZPK_ORIGIN_BYTES];
    char pinned_revision[ZPK_REVISION_BYTES];
    zpk_license spdx_license;
    uint8_t declared_sha3[ZPK_HASH_BYTES];
    uint8_t content_sha3[ZPK_HASH_BYTES];
    uint64_t content_hash;
} zpk_asset;

typedef struct zpk_module {
    char path[ZPK_PATH_BYTES];
    uint8_t sha3[ZPK_HASH_BYTES];
    uint64_t content_hash;
} zpk_module;

typedef struct zpk_project {
    zpk_descriptor descriptor;
    zpk_dependency dependencies[ZPK_MAX_DEPENDENCIES];
    zpk_dependency_edge edges[ZPK_MAX_DEPENDENCY_EDGES];
    zpk_asset assets[ZPK_MAX_ASSETS];
    zpk_module modules[ZPK_MAX_MODULES];
    uint32_t dependency_count;
    uint32_t edge_count;
    uint32_t asset_count;
    uint32_t module_count;
    uint32_t state;
} zpk_project;

typedef enum zpk_export_kind {
    ZPK_EXPORT_CODE_MODULE = 1,
    ZPK_EXPORT_COOKED_ASSET = 2,
    ZPK_EXPORT_LOCKFILE = 3,
    ZPK_EXPORT_PROVENANCE = 4
} zpk_export_kind;

typedef struct zpk_export_entry {
    zpk_export_kind kind;
    char path[ZPK_PATH_BYTES];
    uint8_t sha3[ZPK_HASH_BYTES];
    uint64_t content_hash;
} zpk_export_entry;

typedef struct zpk_export_manifest {
    zpk_export_entry *entries;
    size_t entry_count;
    uint8_t *bytes;
    size_t byte_count;
    size_t lockfile_bytes;
    size_t provenance_bytes;
    uint8_t bundle_root_sha3[ZPK_HASH_BYTES];
    uint64_t digest;
    zpk_violation violation;
} zpk_export_manifest;

zpk_status zpk_project_init(zpk_project *project);
zpk_status zpk_template_descriptor(zpk_template which, zpk_descriptor *out);
zpk_status zpk_scaffold(zpk_project *project, const zpk_descriptor *descriptor);

bool zpk_semver_range_valid(const char *range);
zpk_status zpk_add_dependency(zpk_project *project, const zpk_dependency *dependency);
zpk_status zpk_update_dependency(zpk_project *project, const zpk_dependency *dependency);
zpk_status zpk_link_dependency(zpk_project *project, const char *parent, const char *child);

/* Policy-invalid provenance is storable so zpk_audit can identify its exact cause. */
zpk_status zpk_add_asset(zpk_project *project, const zpk_asset *asset);
zpk_status zpk_update_asset(zpk_project *project, const zpk_asset *asset);
zpk_status zpk_add_module(zpk_project *project, const zpk_module *module);
zpk_status zpk_update_module(zpk_project *project, const zpk_module *module);

zpk_status zpk_audit(const zpk_project *project, zpk_audit_report *out);

/* The lockfile is a length-prefixed little-endian binary, sorted by strict ASCII. */
zpk_status zpk_lockfile_size(const zpk_project *project, size_t *out);
zpk_status zpk_export_lockfile(const zpk_project *project, uint8_t *out,
                               size_t capacity, size_t *size_out);

/* bytes is scratch during construction and holds the canonical manifest on success.
 * entries and bytes must be disjoint from each other, project and out. On a policy
 * failure, only out->violation is populated and no export bytes are emitted. */
zpk_status zpk_build_export_manifest(const zpk_project *project,
                                     zpk_export_entry *entries, size_t entry_capacity,
                                     uint8_t *bytes, size_t byte_capacity,
                                     zpk_export_manifest *out);

/* Each slot holds one checksummed dual-bank record. Save sorts records first.
 * Load stages a complete project and leaves the destination untouched on failure. */
zpk_status zpk_save_slots_required(const zpk_project *project, size_t *out);
zpk_status zpk_save(const zpk_project *project, zpers_slot *slots,
                    size_t slot_capacity, size_t *slot_count_out);
zpk_status zpk_load(zpk_project *project, const zpers_slot *slots, size_t slot_count);

const char *zpk_status_name(zpk_status status);
const char *zpk_violation_name(zpk_violation_code code);

#ifdef __cplusplus
}
#endif

#endif
