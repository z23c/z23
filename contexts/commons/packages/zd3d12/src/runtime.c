/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#ifdef _WIN32
#include <string.h>
typedef intptr_t (ZD12_CALL *zd12_proc)(void);
__declspec(dllimport) void *ZD12_CALL LoadLibraryExA(const char *, void *, uint32_t);
__declspec(dllimport) int32_t ZD12_CALL FreeLibrary(void *);
__declspec(dllimport) zd12_proc ZD12_CALL GetProcAddress(void *, const char *);
#endif

static const zd12_guid factory_iid = {
    0xc1b6694f, 0xff09, 0x44a9, {0xb0, 0x3c, 0x77, 0x90, 0x0a, 0x0a, 0x1d, 0x17}
};
static const zd12_guid adapter_iid = {
    0x29038f61, 0x3839, 0x4626, {0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05}
};
static const zd12_guid device_iid = {
    0x189819f1, 0x1db6, 0x4b57, {0xbe, 0x54, 0x18, 0x21, 0x33, 0x9b, 0x85, 0xf7}
};

enum {
    PREFER_PERFORMANCE = 2, ALLOW_TEARING = 0, SOFTWARE_FLAG = 2, FEATURE_LEVEL_11_0 = 0xb000,
    OPTIONS = 0, SHADER_MODEL = 7, ROOT_SIGNATURE = 12, ARCHITECTURE = 16,
    OPTIONS5 = 27, OPTIONS7 = 32, OPTIONS12 = 41
};
#define ADAPTER_NOT_FOUND ((zd12_hresult)-2005270526)

void zd12_runtime_close(zd12_runtime *r)
{
    if (!r)
        return;
#ifdef _WIN32
    if (r->dxgi)
        FreeLibrary(r->dxgi);
    if (r->d3d12)
        FreeLibrary(r->d3d12);
#endif
    *r = (zd12_runtime){0};
}

zd12_result zd12_runtime_probe(zd12_runtime *out)
{
    if (!out)
        return ZCONTRACT_INVALID_ARG;
#ifdef _WIN32
    const uint32_t system32 = 0x800;
    zd12_runtime r = {
        .d3d12 = LoadLibraryExA("d3d12.dll", NULL, system32),
        .dxgi = LoadLibraryExA("dxgi.dll", NULL, system32)
    };
    if (!r.d3d12 || !r.dxgi) {
        zd12_runtime_close(&r);
        return ZCONTRACT_UNSUPPORTED;
    }
    zd12_proc factory = GetProcAddress(r.dxgi, "CreateDXGIFactory2");
    zd12_proc device = GetProcAddress(r.d3d12, "D3D12CreateDevice");
    zd12_proc root = GetProcAddress(r.d3d12, "D3D12SerializeVersionedRootSignature");
    if (!factory || !device || !root) {
        zd12_runtime_close(&r);
        return ZCONTRACT_UNSUPPORTED;
    }
    static_assert(sizeof(factory) == sizeof(r.create_factory));
    static_assert(sizeof(device) == sizeof(r.create_device));
    static_assert(sizeof(root) == sizeof(r.serialize_root));
    memcpy(&r.create_factory, &factory, sizeof(factory));
    memcpy(&r.create_device, &device, sizeof(device));
    memcpy(&r.serialize_root, &root, sizeof(root));
    *out = r;
    return ZCONTRACT_OK;
#else
    return ZCONTRACT_UNSUPPORTED;
#endif
}

static zd12_factory *open_factory(const zd12_runtime *r)
{
    void *ptr = NULL;
    return r->create_factory(0, &factory_iid, &ptr) >= 0 ? ptr : NULL;
}

static zd12_device *open_device(const zd12_runtime *r, zd12_adapter_com *a)
{
    void *ptr = NULL;
    zd12_hresult hr = r->create_device(a, FEATURE_LEVEL_11_0, &device_iid, &ptr);
    return hr >= 0 ? ptr : NULL;
}

static uint32_t shader_model(zd12_device *device)
{
    for (uint32_t wanted = 0x66; wanted >= 0x60; --wanted) {
        uint32_t shader = wanted;
        if (device->vtbl->check_feature(device, SHADER_MODEL, &shader, sizeof(shader)) >= 0)
            return shader;
    }
    return 0;
}

static void query_caps(zd12_device *d, zd12_adapter *a)
{
    uint32_t arch[5] = {0};
    uint32_t options[15] = {0}, ray[3] = {0}, mesh[2] = {0}, enhanced[3] = {0};
    uint32_t root = 2;
    a->shader_model = shader_model(d);
    a->root11 = d->vtbl->check_feature(d, ROOT_SIGNATURE, &root, sizeof(root)) >= 0 && root == 2;
    if (d->vtbl->check_feature(d, ARCHITECTURE, arch, sizeof(arch)) >= 0) {
        if (a->kind != ZD12_SOFTWARE)
            a->kind = arch[2] ? ZD12_INTEGRATED : ZD12_DISCRETE;
    }
    if (d->vtbl->check_feature(d, OPTIONS, options, sizeof(options)) >= 0)
        a->binding_tier = options[4];
    if (d->vtbl->check_feature(d, OPTIONS5, ray, sizeof(ray)) >= 0)
        a->ray_tier = ray[2];
    if (d->vtbl->check_feature(d, OPTIONS7, mesh, sizeof(mesh)) >= 0)
        a->mesh_tier = mesh[0];
    if (d->vtbl->check_feature(d, OPTIONS12, enhanced, sizeof(enhanced)) >= 0)
        a->enhanced = enhanced[1] != 0;
}

static void inspect(const zd12_runtime *r, zd12_adapter_com *com, zd12_adapter *a)
{
    zd12_adapter_desc1 desc;
    if (com->vtbl->get_desc1(com, &desc) < 0)
        return;
    zd12_device *d = open_device(r, com);
    if (!d)
        return;
    a->luid = desc.luid;
    a->vram = desc.dedicated_video;
    a->kind = (desc.flags & SOFTWARE_FLAG) ? ZD12_SOFTWARE :
              (a->vram ? ZD12_DISCRETE : ZD12_INTEGRATED);
    query_caps(d, a);
    d->vtbl->release(d);
}

static zd12_hresult enumerate(zd12_factory *f, uint32_t id, void **out)
{
    if (id == UINT32_MAX)
        return f->vtbl->enum_software(f, &adapter_iid, out);
    return f->vtbl->enum_adapter(f, id, PREFER_PERFORMANCE, &adapter_iid, out);
}

static zd12_result select_native(const zd12_runtime *r, zd12_factory *f, zd12_selection *out)
{
    int32_t tearing = 0;
    bool can_tear = f->vtbl->check_feature(f, ALLOW_TEARING, &tearing, sizeof(tearing)) >= 0 && tearing;
    zd12_adapter best = {0};
    for (uint32_t id = 0; id != UINT32_MAX; ++id) {
        void *ptr = NULL;
        zd12_hresult hr = enumerate(f, id, &ptr);
        if (hr == ADAPTER_NOT_FOUND)
            break;
        if (hr < 0 || !ptr)
            return ZCONTRACT_DENIED;
        zd12_adapter_com *com = ptr;
        zd12_adapter candidates[2] = {best, {.id = id, .tearing = can_tear}};
        inspect(r, com, &candidates[1]);
        com->vtbl->release(com);
        zd12_selection ranked;
        if (zd12_select_adapter(candidates, 2, &ranked) == ZCONTRACT_OK)
            best = ranked.adapter;
    }
    if (!best.shader_model || best.kind == ZD12_SOFTWARE) {
        void *ptr = NULL;
        if (enumerate(f, UINT32_MAX, &ptr) >= 0 && ptr) {
            zd12_adapter_com *com = ptr;
            zd12_adapter candidates[2] = {best, {.id = UINT32_MAX, .tearing = can_tear}};
            inspect(r, com, &candidates[1]);
            com->vtbl->release(com);
            return zd12_select_adapter(candidates, 2, out);
        }
    }
    return zd12_select_adapter(&best, 1, out);
}

zd12_result zd12_runtime_select(const zd12_runtime *r, zd12_selection *out)
{
    if (!r || !out || !r->create_factory || !r->create_device)
        return ZCONTRACT_INVALID_ARG;
    zd12_factory *f = open_factory(r);
    if (!f)
        return ZCONTRACT_UNSUPPORTED;
    zd12_result rc = select_native(r, f, out);
    f->vtbl->release(f);
    return rc;
}

zd12_result zd12_runtime_device(const zd12_runtime *r, const zd12_selection *s, zd12_device **out)
{
    if (!r || !s || !out || !r->create_factory || !r->create_device)
        return ZCONTRACT_INVALID_ARG;
    zd12_factory *f = open_factory(r);
    if (!f)
        return ZCONTRACT_UNSUPPORTED;
    void *ptr = NULL;
    zd12_hresult hr = s->adapter.id == UINT32_MAX ? enumerate(f, UINT32_MAX, &ptr) :
                     f->vtbl->enum_luid(f, s->adapter.luid, &adapter_iid, &ptr);
    f->vtbl->release(f);
    if (hr < 0 || !ptr)
        return ZCONTRACT_NOT_FOUND;
    zd12_adapter_com *com = ptr;
    zd12_device *device = open_device(r, com);
    com->vtbl->release(com);
    if (!device)
        return ZCONTRACT_DEVICE_LOST;
    *out = device;
    return ZCONTRACT_OK;
}
