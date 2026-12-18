/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "zprojectkit/zprojectkit.h"

#define GOLDEN_DIGEST UINT64_C(0x1a0b2b2f80d700e2)
static const uint8_t golden_bundle_root[ZPK_HASH_BYTES] = {
    0xb1, 0xca, 0x2a, 0x7d, 0x04, 0xfb, 0xdc, 0x7e, 0x18, 0x2e, 0xea, 0xfd, 0x31, 0x90, 0x59, 0x12,
    0xaf, 0xe7, 0x1f, 0x33, 0x1b, 0x2d, 0xd2, 0x7b, 0x0c, 0x38, 0x09, 0x51, 0xf2, 0x15, 0x70, 0x08,
};

typedef struct export_fixture {
    zpk_export_entry entries[ZPK_MAX_EXPORT_ENTRIES];
    uint8_t bytes[ZPK_EXPORT_BUFFER_MAX];
    zpk_export_manifest manifest;
} export_fixture;

static void hash(uint8_t out[ZPK_HASH_BYTES], unsigned seed)
{
    for (unsigned i = 0; i < ZPK_HASH_BYTES; ++i)
        out[i] = (uint8_t)(seed + i * 17u);
}

static zpk_dependency dependency(unsigned index)
{
    static const char names[][ZPK_NAME_BYTES] = {"base/types", "city/world", "render/core"};
    static const char ranges[][ZPK_SEMVER_BYTES] = {"^1.2.3", ">=2.0.0 <3.0.0", "~0.4.2"};
    zpk_dependency value = {0};
    memcpy(value.name, names[index], sizeof value.name);
    memcpy(value.semver_range, ranges[index], sizeof value.semver_range);
    hash(value.sha3, 20u + index * 40u);
    value.content_hash = UINT64_C(0x1001) + index;
    return value;
}

static zpk_asset asset(unsigned index)
{
    static const char paths[][ZPK_PATH_BYTES] = {"world/city.mesh", "textures/road.tex"};
    static const char origins[][ZPK_ORIGIN_BYTES] = {"catalog/city-mesh", "catalog/road-texture"};
    zpk_asset value = {0};
    memcpy(value.path, paths[index], sizeof value.path);
    memcpy(value.upstream_url_or_origin, origins[index], sizeof value.upstream_url_or_origin);
    memcpy(value.pinned_revision, index ? "rev-22" : "rev-11", sizeof "rev-11");
    value.spdx_license = index ? ZPK_LICENSE_MIT : ZPK_LICENSE_CC0_1_0;
    hash(value.declared_sha3, 80u + index * 30u);
    memcpy(value.content_sha3, value.declared_sha3, ZPK_HASH_BYTES);
    value.content_hash = UINT64_C(0x2002) + index;
    return value;
}

static zpk_module module(unsigned index)
{
    zpk_module value = {0};
    memcpy(value.path, index ? "src/world.c" : "src/entry.c", sizeof "src/entry.c");
    hash(value.sha3, 160u + index * 20u);
    value.content_hash = UINT64_C(0x3003) + index;
    return value;
}

static void make_project(zpk_project *p, bool reverse)
{
    assert(zpk_project_init(p) == ZPK_OK);
    zpk_descriptor d;
    assert(zpk_template_descriptor(ZPK_TEMPLATE_NEIGHBORHOOD_CITY, &d) == ZPK_OK);
    memcpy(d.name, "acceptance-city", sizeof "acceptance-city");
    assert(zpk_scaffold(p, &d) == ZPK_OK);
    for (unsigned n = 0; n < 3; ++n) {
        zpk_dependency value = dependency(reverse ? 2 - n : n);
        assert(zpk_add_dependency(p, &value) == ZPK_OK);
    }
    for (unsigned n = 0; n < 2; ++n) {
        zpk_asset a = asset(reverse ? 1 - n : n);
        zpk_module m = module(reverse ? 1 - n : n);
        assert(zpk_add_asset(p, &a) == ZPK_OK);
        assert(zpk_add_module(p, &m) == ZPK_OK);
    }
    assert(zpk_link_dependency(p, "city/world", reverse ? "render/core" : "base/types") == ZPK_OK);
    assert(zpk_link_dependency(p, "city/world", reverse ? "base/types" : "render/core") == ZPK_OK);
}

static zpk_status export_one(const zpk_project *p, export_fixture *fixture)
{
    return zpk_build_export_manifest(p, fixture->entries, ZPK_MAX_EXPORT_ENTRIES,
        fixture->bytes, sizeof fixture->bytes, &fixture->manifest);
}

static void reproducible_export(void)
{
    zpk_project a, b;
    export_fixture ea, eb;
    uint8_t lock_a[ZPK_LOCKFILE_MAX_BYTES], lock_b[ZPK_LOCKFILE_MAX_BYTES];
    size_t lock_a_size = 0, lock_b_size = 0;
    make_project(&a, false); make_project(&b, true);
    assert(zpk_export_lockfile(&a, lock_a, sizeof lock_a, &lock_a_size) == ZPK_OK);
    assert(zpk_export_lockfile(&b, lock_b, sizeof lock_b, &lock_b_size) == ZPK_OK);
    assert(lock_a_size == lock_b_size && !memcmp(lock_a, lock_b, lock_a_size));
    assert(export_one(&a, &ea) == ZPK_OK && export_one(&b, &eb) == ZPK_OK);
    assert(ea.manifest.digest == eb.manifest.digest);
    assert(ea.manifest.byte_count == eb.manifest.byte_count);
    assert(!memcmp(ea.manifest.bytes, eb.manifest.bytes, ea.manifest.byte_count));
    assert(!memcmp(ea.manifest.bundle_root_sha3, eb.manifest.bundle_root_sha3, ZPK_HASH_BYTES));
    assert(!memcmp(ea.manifest.bundle_root_sha3, golden_bundle_root, sizeof golden_bundle_root));
    assert(ea.manifest.digest == GOLDEN_DIGEST);
}

static void expect_violation(zpk_project *p, const zpk_asset *value,
                             zpk_violation_code code)
{
    zpk_project before = *p;
    zpk_audit_report audit;
    export_fixture fixture;
    assert(zpk_update_asset(p, value) == ZPK_OK);
    assert(zpk_audit(p, &audit) == ZPK_ERR_AUDIT && audit.violation.code == code);
    assert(export_one(p, &fixture) == ZPK_ERR_AUDIT);
    assert(fixture.manifest.violation.code == code && fixture.manifest.digest == 0);
    *p = before;
}

static void provenance_gate(void)
{
    zpk_project p;
    make_project(&p, false);
    zpk_asset value = asset(0);
    value.spdx_license = ZPK_LICENSE_UNKNOWN;
    expect_violation(&p, &value, ZPK_VIOLATION_UNKNOWN_LICENSE);
    value.spdx_license = ZPK_LICENSE_PROPRIETARY_FORBIDDEN;
    expect_violation(&p, &value, ZPK_VIOLATION_FORBIDDEN_LICENSE);
    value = asset(0); value.pinned_revision[0] = 0;
    expect_violation(&p, &value, ZPK_VIOLATION_MISSING_PROVENANCE);
    value = asset(0); value.content_sha3[0] ^= 1;
    expect_violation(&p, &value, ZPK_VIOLATION_HASH_MISMATCH);
    value = asset(0);
    assert(zpk_update_asset(&p, &value) == ZPK_OK);
    zpk_audit_report audit;
    export_fixture fixture;
    assert(zpk_audit(&p, &audit) == ZPK_OK && export_one(&p, &fixture) == ZPK_OK);
}

#include "test_audit_codes.h"

static void expect_corrupt(zpk_project *destination, const zpers_slot *slots, size_t count)
{
    unsigned char before[sizeof *destination];
    memcpy(before, destination, sizeof before);
    assert(zpk_load(destination, slots, count) == ZPK_ERR_CORRUPT);
    assert(!memcmp(destination, before, sizeof before));
}

static void check_persistence_corruption(zpk_project *p, zpk_project *destination,
                                         const zpers_slot *slots, size_t count)
{
    enum { DEPENDENCY_SLOT = 1, MODULE_SLOT = 9, CONTENT_HASH_KEY = 13, DIGEST_KEY = 3 };
    zpers_slot changed[10];
    memcpy(changed, slots, sizeof changed);
    zpk_dependency dep = dependency(0);
    ++dep.content_hash;
    assert(zpk_update_dependency(p, &dep) == ZPK_OK);
    size_t saved;
    assert(zpk_save(p, changed, count, &saved) == ZPK_OK && saved == count);
    zpk_project reloaded;
    assert(zpk_project_init(&reloaded) == ZPK_OK);
    assert(zpk_load(&reloaded, changed, count) == ZPK_OK);
    assert(reloaded.dependencies[0].content_hash == dep.content_hash);

    /* Splice an unchanged module whose slot header binds the newer snapshot. */
    zpers_snapshot newer, older;
    assert(zpers_load(&changed[MODULE_SLOT], &newer));
    assert(zpers_load(&slots[MODULE_SLOT], &older));
    assert(zpers_get(&newer.record, DIGEST_KEY)->u64 !=
           zpers_get(&older.record, DIGEST_KEY)->u64);
    zpers_slot module_slot = changed[MODULE_SLOT];
    memcpy(changed, slots, sizeof changed);
    changed[MODULE_SLOT] = module_slot;
    for (size_t i = 0; i < count; ++i)
        assert(zpers_load(&changed[i], &newer));
    expect_corrupt(destination, changed, count);

    /* Keep the original header and let the slot layer checksum the altered pin. */
    changed[MODULE_SLOT] = slots[MODULE_SLOT];
    assert(zpers_load(&changed[DEPENDENCY_SLOT], &older));
    assert(zpers_put(&older.record, (zpers_field){.key = CONTENT_HASH_KEY,
                    .type = ZPERS_U64, .u64 = dep.content_hash}));
    assert(zpers_commit(&changed[DEPENDENCY_SLOT], older.schema_version, &older.record,
                        NULL, NULL));
    assert(zpers_load(&changed[DEPENDENCY_SLOT], &newer));
    assert(zpers_get(&newer.record, CONTENT_HASH_KEY)->u64 == dep.content_hash);
    expect_corrupt(destination, changed, count);

    /* A later slot with a newer schema refuses the save before slot zero commits. */
    memcpy(changed, slots, sizeof changed);
    assert(zpers_load(&changed[MODULE_SLOT], &older));
    assert(zpers_commit(&changed[MODULE_SLOT], older.schema_version + 1, &older.record,
                        NULL, NULL));
    saved = 77;
    assert(zpk_save(p, changed, count, &saved) == ZPK_ERR_STATE && saved == 77);
    assert(!memcmp(&changed[0], &slots[0], sizeof slots[0]));
    assert(zpers_load(&changed[DEPENDENCY_SLOT], &newer));
    assert(zpers_get(&newer.record, CONTENT_HASH_KEY)->u64 == dep.content_hash);
}

static void embedded_nul(const zpers_slot *slots, size_t count, zpk_project *destination)
{
    const size_t targets[] = {0, 9}; /* Descriptor name and split module path. */
    for (size_t i = 0; i < sizeof targets / sizeof targets[0]; ++i) {
        zpers_slot changed[10];
        memcpy(changed, slots, sizeof changed);
        zpers_slot *slot = &changed[targets[i]];
        zpers_snapshot snapshot;
        assert(zpers_load(slot, &snapshot));
        zpers_field field = *zpers_get(&snapshot.record, 10);
        assert(field.type == ZPERS_BYTES && field.bytes.len < ZPERS_BYTES_MAX);
        field.bytes.data[field.bytes.len++] = 0;
        assert(zpers_put(&snapshot.record, field));
        assert(zpers_commit(slot, snapshot.schema_version, &snapshot.record, NULL, NULL));
        assert(zpers_load(slot, &snapshot));
        expect_corrupt(destination, changed, count);
    }
}

static void closure_and_persistence(void)
{
    zpk_project p, before, loaded;
    make_project(&p, false); before = p;
    zpk_dependency duplicate = dependency(0);
    assert(zpk_add_dependency(&p, &duplicate) == ZPK_ERR_DUPLICATE);
    assert(!memcmp(&p, &before, sizeof p));
    ++duplicate.content_hash;
    assert(zpk_add_dependency(&p, &duplicate) == ZPK_ERR_CONFLICT);
    assert(!memcmp(&p, &before, sizeof p));
    assert(zpk_link_dependency(&p, "base/types", "city/world") == ZPK_ERR_CYCLE);
    assert(!memcmp(&p, &before, sizeof p));
    assert(zpk_link_dependency(&p, "city/world", "missing/package") == ZPK_OK);
    zpk_audit_report audit;
    export_fixture bad;
    assert(zpk_audit(&p, &audit) == ZPK_ERR_AUDIT);
    assert(audit.violation.code == ZPK_VIOLATION_MISSING_DEPENDENCY);
    assert(export_one(&p, &bad) == ZPK_ERR_AUDIT);

    size_t count;
    assert(zpk_save_slots_required(&before, &count) == ZPK_OK && count == 10);
    zpers_slot slots[10];
    memset(slots, 0, sizeof slots);
    size_t saved = 0;
    assert(zpk_save(&before, slots, 10, &saved) == ZPK_OK && saved == count);
    assert(zpk_project_init(&loaded) == ZPK_OK);
    assert(zpk_load(&loaded, slots, saved) == ZPK_OK);
    export_fixture original, restored;
    assert(export_one(&before, &original) == ZPK_OK && export_one(&loaded, &restored) == ZPK_OK);
    assert(original.manifest.digest == restored.manifest.digest);
    assert(!memcmp(original.manifest.bytes, restored.manifest.bytes,
                   original.manifest.byte_count));
    zpers_slot corrupt[10];
    memcpy(corrupt, slots, sizeof slots);
    corrupt[0].bank[0][40] ^= 1; corrupt[0].bank[1][40] ^= 1;
    expect_corrupt(&loaded, corrupt, saved);
    embedded_nul(slots, saved, &loaded);
    check_persistence_corruption(&before, &loaded, slots, saved);
}

static void update_module(void)
{
    zpk_project p;
    make_project(&p, false);
    zpk_module value = module(0);
    ++value.content_hash;
    assert(zpk_update_module(&p, &value) == ZPK_OK);
    assert(p.module_count == 2 && p.modules[0].content_hash == value.content_hash);
    export_fixture fixture;
    assert(export_one(&p, &fixture) == ZPK_OK);
    const zpk_export_entry *entry = &fixture.entries[2];
    assert(!strcmp(entry->path, value.path) && entry->content_hash == value.content_hash);
}

static void capacity_case(void)
{
    zpk_project p;
    assert(zpk_project_init(&p) == ZPK_OK);
    zpk_descriptor d;
    assert(zpk_template_descriptor(ZPK_TEMPLATE_BLANK_WORLD, &d) == ZPK_OK);
    assert(zpk_scaffold(&p, &d) == ZPK_OK);
    zpk_dependency value = dependency(0);
    for (unsigned i = 0; i < ZPK_MAX_DEPENDENCIES; ++i) {
        snprintf(value.name, sizeof value.name, "pkg/%02u", i);
        assert(zpk_add_dependency(&p, &value) == ZPK_OK);
    }
    zpk_project before = p;
    memcpy(value.name, "pkg/overflow", sizeof "pkg/overflow");
    assert(zpk_add_dependency(&p, &value) == ZPK_ERR_CAPACITY);
    assert(!memcmp(&p, &before, sizeof p));
}

static void fail_closed(void)
{
    assert(zpk_project_init(NULL) == ZPK_ERR_INVALID_ARGUMENT);
    assert(zpk_template_descriptor((zpk_template)99, &(zpk_descriptor){0}) == ZPK_ERR_TEMPLATE);
    zpk_project p;
    assert(zpk_project_init(&p) == ZPK_OK);
    zpk_descriptor d;
    assert(zpk_template_descriptor(ZPK_TEMPLATE_BLANK_WORLD, &d) == ZPK_OK);
    d.ram_budget_bytes = 0;
    zpk_project before = p;
    assert(zpk_scaffold(&p, &d) == ZPK_ERR_BUDGET && !memcmp(&p, &before, sizeof p));
    d.ram_budget_bytes = 1024; d.template = (zpk_template)77;
    assert(zpk_scaffold(&p, &d) == ZPK_ERR_TEMPLATE && !memcmp(&p, &before, sizeof p));
    assert(zpk_template_descriptor(ZPK_TEMPLATE_BLANK_WORLD, &d) == ZPK_OK);
    assert(zpk_scaffold(&p, &d) == ZPK_OK);
    const char bad_ranges[][ZPK_SEMVER_BYTES] = {"1.02.3", ">=1.0.0 <1.0.0", "4294967296.0.0",
                                      "1.2.3garbage", "^1.2"};
    zpk_dependency dep = dependency(0);
    before = p;
    for (size_t i = 0; i < sizeof bad_ranges / sizeof bad_ranges[0]; ++i) {
        memcpy(dep.semver_range, bad_ranges[i], sizeof dep.semver_range);
        assert(zpk_add_dependency(&p, &dep) == ZPK_ERR_SEMVER);
        assert(!memcmp(&p, &before, sizeof p));
    }
    size_t size = 77;
    assert(zpk_export_lockfile(&p, (uint8_t *)&p, sizeof p, &size) == ZPK_ERR_INVALID_ARGUMENT);
    uint8_t tiny[4] = {1, 2, 3, 4};
    assert(zpk_export_lockfile(&p, tiny, sizeof tiny, &size) == ZPK_ERR_CAPACITY);
    assert(size == 77 && tiny[0] == 1);
    capacity_case();
}

int main(void)
{
    reproducible_export();
    provenance_gate();
    direct_audit();
    closure_and_persistence();
    update_module();
    fail_closed();
    puts("zprojectkit tests passed");
    return 0;
}
