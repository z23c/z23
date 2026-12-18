/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZD12_RUNTIME_FIXTURE_H
#define ZD12_RUNTIME_FIXTURE_H
#include <zd3d12/zd3d12.h>

static uint32_t mock_objects;
static bool mock_software_only;

static uint32_t ZD12_CALL mock_device_release(zd12_device *d)
{
    (void)d;
    return --mock_objects;
}

static zd12_hresult ZD12_CALL mock_caps(zd12_device *d, uint32_t feature, void *data, uint32_t size)
{
    (void)d;
    uint32_t *word = data;
    switch (feature) {
    case 0: assert(size == 60); word[4] = 3; break;
    case 7: assert(size == 4); assert(word[0] == 0x66); break;
    case 12: assert(size == 4); assert(word[0] == 2); break;
    case 16: assert(size == 20); word[2] = 0; break;
    case 27: assert(size == 12); word[2] = 11; break;
    case 32: assert(size == 8); word[0] = 10; break;
    case 41: assert(size == 12); word[1] = 1; break;
    default: return -1;
    }
    return 0;
}

static const zd12_device_vtbl mock_device_methods = {
    .release = mock_device_release, .check_feature = mock_caps
};
static zd12_device mock_device = {&mock_device_methods};

static uint32_t ZD12_CALL mock_adapter_release(zd12_adapter_com *a)
{
    (void)a;
    return --mock_objects;
}

static zd12_hresult ZD12_CALL mock_desc(zd12_adapter_com *a, zd12_adapter_desc1 *out)
{
    (void)a;
    *out = (zd12_adapter_desc1){.luid = {42, -2}, .dedicated_video = 123};
    if (mock_software_only)
        out->flags = 2;
    return 0;
}

static const zd12_adapter_vtbl mock_adapter_methods = {
    .release = mock_adapter_release, .get_desc1 = mock_desc
};
static zd12_adapter_com mock_adapter = {&mock_adapter_methods};

static uint32_t ZD12_CALL mock_factory_release(zd12_factory *f)
{
    (void)f;
    return --mock_objects;
}

static zd12_hresult ZD12_CALL mock_enum(zd12_factory *f, uint32_t i, uint32_t pref,
                                       const zd12_guid *guid, void **out)
{
    (void)f;
    assert(guid->a == 0x29038f61 && pref == 2);
    if (i || mock_software_only)
        return -2005270526;
    ++mock_objects;
    *out = &mock_adapter;
    return 0;
}

static zd12_hresult ZD12_CALL mock_luid(zd12_factory *f, zd12_luid luid,
                                        const zd12_guid *guid, void **out)
{
    assert(luid.low == 42 && luid.high == -2);
    return mock_enum(f, 0, 2, guid, out);
}

static zd12_hresult ZD12_CALL mock_warp(zd12_factory *f, const zd12_guid *guid, void **out)
{
    (void)f;
    assert(guid->a == 0x29038f61 && mock_software_only);
    ++mock_objects;
    *out = &mock_adapter;
    return 0;
}

static zd12_hresult ZD12_CALL mock_factory_feature(zd12_factory *f, uint32_t feature,
                                                   void *out, uint32_t size)
{
    (void)f;
    assert(feature == 0 && size == 4);
    *(int32_t *)out = 1;
    return 0;
}

static const zd12_factory_vtbl mock_factory_methods = {
    .release = mock_factory_release, .enum_luid = mock_luid, .enum_software = mock_warp,
    .check_feature = mock_factory_feature, .enum_adapter = mock_enum
};
static zd12_factory mock_factory = {&mock_factory_methods};

static zd12_hresult ZD12_CALL mock_create_factory(uint32_t flags, const zd12_guid *guid, void **out)
{
    assert(guid->a == 0xc1b6694f && flags == 0);
    ++mock_objects;
    *out = &mock_factory;
    return 0;
}

static zd12_hresult ZD12_CALL mock_create_device(zd12_adapter_com *a, uint32_t level,
                                                const zd12_guid *guid, void **out)
{
    assert(a == &mock_adapter && level == 0xb000 && guid->a == 0x189819f1);
    ++mock_objects;
    *out = &mock_device;
    return 0;
}

static void runtime_fixture(void)
{
    zd12_runtime runtime = {.create_factory = mock_create_factory, .create_device = mock_create_device};
    zd12_selection s;
    assert(zd12_runtime_select(&runtime, &s) == ZCONTRACT_OK && mock_objects == 0);
    assert(s.adapter.kind == ZD12_DISCRETE && s.adapter.tearing &&
           s.features == (ZD12_BINDLESS | ZD12_MESH | ZD12_RAY | ZD12_ENHANCED));
    zd12_device *device;
    assert(zd12_runtime_device(&runtime, &s, &device) == ZCONTRACT_OK && mock_objects == 1);
    assert(device->vtbl->release(device) == 0);
    mock_software_only = true;
    assert(zd12_runtime_select(&runtime, &s) == ZCONTRACT_OK && mock_objects == 0);
    assert(s.adapter.kind == ZD12_SOFTWARE && s.adapter.id == UINT32_MAX);
    assert(zd12_runtime_device(&runtime, &s, &device) == ZCONTRACT_OK && mock_objects == 1);
    assert(device->vtbl->release(device) == 0);
    zd12_runtime_close(&runtime);
#ifndef _WIN32
    assert(zd12_runtime_probe(&runtime) == ZCONTRACT_UNSUPPORTED && !runtime.create_factory);
#endif
}
#endif
