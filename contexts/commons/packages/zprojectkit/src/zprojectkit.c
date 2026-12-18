/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zpk_internal.h"

#include <string.h>

#define ZPK_MIB (UINT64_C(1) << 20)

size_t zpk_text_length(const char *text, size_t capacity)
{
    size_t length = 0;
    if (!text)
        return 0;
    while (length < capacity && text[length])
        ++length;
    return length;
}

bool zpk_text_valid(const char *text, size_t capacity, bool allow_empty)
{
    size_t length = zpk_text_length(text, capacity);
    if (!text || length == capacity || (!allow_empty && length == 0))
        return false;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c < 32u || c > 126u)
            return false;
    }
    return true;
}

bool zpk_name_valid(const char *name)
{
    size_t length = zpk_text_length(name, ZPK_NAME_BYTES);
    if (!zpk_text_valid(name, ZPK_NAME_BYTES, false))
        return false;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)name[i];
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '/';
        if (!ok)
            return false;
    }
    return true;
}

static bool path_character(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '/';
}

static bool path_characters(const char *path, size_t length)
{
    for (size_t i = 0; i < length; ++i)
        if (!path_character((unsigned char)path[i]))
            return false;
    return true;
}

static bool path_segments(const char *path, size_t length)
{
    size_t segment = 0;
    for (size_t i = 0; i <= length; ++i) {
        if (i < length && path[i] != '/') {
            ++segment;
            continue;
        }
        if (segment == 0 || (segment == 1 && path[i - 1] == '.') ||
            (segment == 2 && path[i - 1] == '.' && path[i - 2] == '.'))
            return false;
        segment = 0;
    }
    return true;
}

bool zpk_path_valid(const char *path)
{
    size_t length = zpk_text_length(path, ZPK_PATH_BYTES);
    if (!zpk_text_valid(path, ZPK_PATH_BYTES, false) || path[0] == '/')
        return false;
    return path_characters(path, length) && path_segments(path, length);
}

bool zpk_hash_present(const uint8_t hash[ZPK_HASH_BYTES])
{
    if (!hash)
        return false;
    uint8_t any = 0;
    for (size_t i = 0; i < ZPK_HASH_BYTES; ++i)
        any |= hash[i];
    return any != 0;
}

bool zpk_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    if (!a || !b || !a_size || !b_size)
        return false;
    uintptr_t ap = (uintptr_t)a, bp = (uintptr_t)b;
    if (a_size > UINTPTR_MAX - ap || b_size > UINTPTR_MAX - bp)
        return true;
    return ap < bp + b_size && bp < ap + a_size;
}

bool zpk_project_valid(const zpk_project *project)
{
    return project && project->state == ZPK_STATE_VALUE &&
           project->dependency_count <= ZPK_MAX_DEPENDENCIES &&
           project->edge_count <= ZPK_MAX_DEPENDENCY_EDGES &&
           project->asset_count <= ZPK_MAX_ASSETS &&
           project->module_count <= ZPK_MAX_MODULES;
}

bool zpk_descriptor_valid(const zpk_descriptor *d)
{
    return d && zpk_name_valid(d->name) &&
           d->template >= ZPK_TEMPLATE_BLANK_WORLD && d->template <= ZPK_TEMPLATE_FLIGHT_AIRPORT &&
           d->engine_abi_major && (d->target_platforms & ZPK_TARGET_MASK) &&
           !(d->target_platforms & ~ZPK_TARGET_MASK) && d->ram_budget_bytes &&
           d->vram_budget_bytes && d->ram_budget_bytes <= ZPK_BUDGET_MAX_BYTES &&
           d->vram_budget_bytes <= ZPK_BUDGET_MAX_BYTES;
}

bool zpk_dependency_valid(const zpk_dependency *dependency)
{
    return dependency && zpk_name_valid(dependency->name) &&
           zpk_semver_range_valid(dependency->semver_range) &&
           zpk_hash_present(dependency->sha3) && dependency->content_hash;
}

bool zpk_asset_shape_valid(const zpk_asset *asset)
{
    return asset && zpk_path_valid(asset->path) &&
           zpk_text_valid(asset->upstream_url_or_origin, ZPK_ORIGIN_BYTES, true) &&
           zpk_text_valid(asset->pinned_revision, ZPK_REVISION_BYTES, true) &&
           asset->spdx_license >= ZPK_LICENSE_UNKNOWN &&
           asset->spdx_license <= ZPK_LICENSE_PROPRIETARY_FORBIDDEN;
}

bool zpk_module_valid(const zpk_module *module)
{
    return module && zpk_path_valid(module->path) && zpk_hash_present(module->sha3) &&
           module->content_hash;
}

zpk_status zpk_project_init(zpk_project *project)
{
    if (!project)
        return ZPK_ERR_INVALID_ARGUMENT;
    memset(project, 0, sizeof *project);
    project->state = ZPK_STATE_VALUE;
    return ZPK_OK;
}

zpk_status zpk_template_descriptor(zpk_template which, zpk_descriptor *out)
{
    if (!out)
        return ZPK_ERR_INVALID_ARGUMENT;
    zpk_descriptor next = {0};
    next.template = which;
    next.engine_abi_major = 1;
    next.engine_abi_minor = 0;
    next.target_platforms = ZPK_TARGET_DESKTOP_64;
    next.ram_budget_bytes = 256 * ZPK_MIB;
    next.vram_budget_bytes = 128 * ZPK_MIB;
    const char *name = "";
    switch (which) {
    case ZPK_TEMPLATE_BLANK_WORLD: name = "blank-world"; next.entry_world_cell = 0; break;
    case ZPK_TEMPLATE_INTERIOR_HOUSE:
        name = "interior-house"; next.entry_world_cell = 1000; break;
    case ZPK_TEMPLATE_NEIGHBORHOOD_CITY:
        name = "neighborhood-city"; next.entry_world_cell = 2000;
        next.ram_budget_bytes = 1024 * ZPK_MIB; next.vram_budget_bytes = 512 * ZPK_MIB; break;
    case ZPK_TEMPLATE_VEHICLE_TEST_TRACK:
        name = "vehicle-test-track"; next.entry_world_cell = 3000;
        next.ram_budget_bytes = 512 * ZPK_MIB; next.vram_budget_bytes = 256 * ZPK_MIB; break;
    case ZPK_TEMPLATE_FLIGHT_AIRPORT:
        name = "flight-airport"; next.entry_world_cell = 4000;
        next.ram_budget_bytes = 1024 * ZPK_MIB; next.vram_budget_bytes = 512 * ZPK_MIB; break;
    default: return ZPK_ERR_TEMPLATE;
    }
    memcpy(next.name, name, strlen(name) + 1);
    *out = next;
    return ZPK_OK;
}

static zpk_status scaffold_ready(const zpk_project *project, const zpk_descriptor *descriptor)
{
    if (!zpk_project_valid(project) || !descriptor ||
        zpk_overlap(project, sizeof *project, descriptor, sizeof *descriptor))
        return ZPK_ERR_INVALID_ARGUMENT;
    if (project->descriptor.template != ZPK_TEMPLATE_NONE || project->dependency_count ||
        project->edge_count || project->asset_count || project->module_count)
        return ZPK_ERR_STATE;
    return ZPK_OK;
}

static zpk_status descriptor_status(const zpk_descriptor *descriptor)
{
    if (descriptor->template < ZPK_TEMPLATE_BLANK_WORLD ||
        descriptor->template > ZPK_TEMPLATE_FLIGHT_AIRPORT)
        return ZPK_ERR_TEMPLATE;
    if (!descriptor->ram_budget_bytes || !descriptor->vram_budget_bytes ||
        descriptor->ram_budget_bytes > ZPK_BUDGET_MAX_BYTES ||
        descriptor->vram_budget_bytes > ZPK_BUDGET_MAX_BYTES)
        return ZPK_ERR_BUDGET;
    return zpk_descriptor_valid(descriptor) ? ZPK_OK : ZPK_ERR_INVALID_ARGUMENT;
}

zpk_status zpk_scaffold(zpk_project *project, const zpk_descriptor *descriptor)
{
    zpk_status status = scaffold_ready(project, descriptor);
    if (status == ZPK_OK)
        status = descriptor_status(descriptor);
    if (status == ZPK_OK)
        project->descriptor = *descriptor;
    return status;
}

zpk_status zpk_violation_status(zpk_audit_report *out, zpk_violation_code code,
                                uint32_t index, uint32_t related, const char *subject,
                                size_t subject_capacity)
{
    out->violation.code = code;
    out->violation.index = index;
    out->violation.related_index = related;
    if (subject) {
        size_t length = zpk_text_length(subject, subject_capacity);
        if (length >= sizeof out->violation.subject)
            length = sizeof out->violation.subject - 1;
        memcpy(out->violation.subject, subject, length);
        out->violation.subject[length] = 0;
    }
    return ZPK_ERR_AUDIT;
}

const char *zpk_status_name(zpk_status status)
{
    static const char *const names[] = {
        "OK", "INVALID_ARGUMENT", "STATE", "TEMPLATE", "BUDGET", "SEMVER",
        "CAPACITY", "DUPLICATE", "CONFLICT", "NOT_FOUND", "CYCLE", "AUDIT",
        "CORRUPT", "OVERFLOW", "INTERNAL"
    };
    return (unsigned)status < sizeof names / sizeof names[0] ? names[status] : "INVALID";
}

const char *zpk_violation_name(zpk_violation_code code)
{
    static const char *const names[] = {
        "NONE", "INVALID_DESCRIPTOR", "INVALID_DEPENDENCY", "INVALID_SEMVER",
        "DUPLICATE_DEPENDENCY", "CONFLICTING_PIN", "DUPLICATE_EDGE",
        "MISSING_DEPENDENCY", "DEPENDENCY_CYCLE", "INVALID_ASSET", "DUPLICATE_ASSET",
        "MISSING_PROVENANCE", "UNKNOWN_LICENSE", "FORBIDDEN_LICENSE",
        "HASH_MISMATCH", "INVALID_MODULE", "DUPLICATE_MODULE", "DUPLICATE_EXPORT_PATH"
    };
    return (unsigned)code < sizeof names / sizeof names[0] ? names[code] : "INVALID";
}
