/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Enumerate Media Foundation codecs and probe D3D11 device manager support.
 */
#ifdef _WIN32
#include "media_hw_internal.h"

#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <d3d11.h>
#include <mfapi.h>
#include <mftransform.h>

struct mf_api {
    HRESULT (WINAPI *startup)(ULONG, DWORD);
    HRESULT (WINAPI *shutdown)(void);
    HRESULT (WINAPI *enumerate)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *,
        const MFT_REGISTER_TYPE_INFO *, IMFActivate ***, UINT32 *);
    HRESULT (WINAPI *create_manager)(UINT *, IMFDXGIDeviceManager **);
};

#define MF_SYMBOL(library, name) ((void (*)(void))GetProcAddress(library, name))

static enum media_hw_status windows_status(HRESULT hr, enum media_hw_status fallback)
{
    if (hr == E_ACCESSDENIED)
        return MEDIA_HW_PERMISSION_DENIED;
    if (hr == HRESULT_FROM_WIN32(ERROR_BUSY) || hr == HRESULT_FROM_WIN32(ERROR_SHARING_VIOLATION))
        return MEDIA_HW_BUSY;
    return fallback;
}

static HRESULT probe_d3d11(const struct mf_api *mf)
{
    if (!mf->create_manager)
        return E_NOINTERFACE;
    HMODULE library = LoadLibraryExW(L"d3d11.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!library)
        return HRESULT_FROM_WIN32(GetLastError());
    typeof(&D3D11CreateDevice) create_device =
        (typeof(&D3D11CreateDevice))MF_SYMBOL(library, "D3D11CreateDevice");
    ID3D11Device *device = NULL;
    HRESULT hr = create_device ? create_device(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL,
        D3D11_CREATE_DEVICE_VIDEO_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &device,
        NULL, NULL) : E_NOINTERFACE;
    if (SUCCEEDED(hr)) {
        UINT token;
        IMFDXGIDeviceManager *manager = NULL;
        hr = mf->create_manager(&token, &manager);
        if (SUCCEEDED(hr)) {
            hr = IMFDXGIDeviceManager_ResetDevice(manager, (IUnknown *)device, token);
            IMFDXGIDeviceManager_Release(manager);
        }
        ID3D11Device_Release(device);
    }
    FreeLibrary(library);
    return hr;
}

static void mf_query(const struct mf_api *mf, GUID category, const MFT_REGISTER_TYPE_INFO *type,
    struct media_hw_capability_row row, struct media_hw_probe *probe)
{
    bool encode = row.direction == MEDIA_DIR_ENCODE;
    bool hardware = row.impl_kind == MEDIA_IMPL_HARDWARE;
    UINT32 flags = hardware ? MFT_ENUM_FLAG_HARDWARE :
        (MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT);
    IMFActivate **entries = NULL;
    UINT32 count = 0;
    HRESULT hr = mf->enumerate(category, flags, encode ? NULL : type, encode ? type : NULL,
        &entries, &count);
    if (FAILED(hr)) {
        media_hw_record(probe, row.backend, windows_status(hr, MEDIA_HW_ERR), "MFTEnumEx", hr);
        return;
    }

    bool available = false;
    for (UINT32 i = 0; i < count; ++i) {
        if (hardware) {
            available = true;
        } else if (!available) {
            IMFTransform *transform = NULL;
            hr = IMFActivate_ActivateObject(entries[i], &IID_IMFTransform, (void **)&transform);
            if (SUCCEEDED(hr)) {
                available = true;
                IMFTransform_Release(transform);
                IMFActivate_ShutdownObject(entries[i]);
            } else {
                media_hw_record(probe, row.backend, windows_status(hr, MEDIA_HW_PARTIAL),
                    "activate software MFT", hr);
            }
        }
        IMFActivate_Release(entries[i]);
    }
    CoTaskMemFree(entries);
    if (available) {
        media_hw_add(probe, row);
        media_hw_record(probe, row.backend, MEDIA_HW_OK, "MFTEnumEx", 0);
    }
}

static void mf_codecs(const struct mf_api *mf, struct media_hw_probe *probe)
{
    const MFT_REGISTER_TYPE_INFO types[] = {
        {MFMediaType_Video, MFVideoFormat_AV1},
        {MFMediaType_Video, MFVideoFormat_H264},
        {MFMediaType_Audio, MFAudioFormat_Opus}
    };
    const GUID *categories[][2] = {
        {&MFT_CATEGORY_VIDEO_ENCODER, &MFT_CATEGORY_VIDEO_DECODER},
        {&MFT_CATEGORY_AUDIO_ENCODER, &MFT_CATEGORY_AUDIO_DECODER}
    };
    for (size_t i = 0; i < sizeof(types) / sizeof(*types); ++i) {
        for (size_t dir = MEDIA_DIR_ENCODE; dir <= MEDIA_DIR_DECODE; ++dir) {
            struct media_hw_capability_row row = {
                .codec = (enum media_codec)i, .direction = (enum media_direction)dir,
                .backend = MEDIA_BACKEND_MEDIA_FOUNDATION, .impl_kind = MEDIA_IMPL_HARDWARE,
                .device_ordinal = MEDIA_DEVICE_UNKNOWN
            };
            GUID category = *categories[i == MEDIA_CODEC_OPUS][dir];
            mf_query(mf, category, &types[i], row, probe);
            row.backend = MEDIA_BACKEND_SOFTWARE;
            row.impl_kind = MEDIA_IMPL_SOFTWARE;
            mf_query(mf, category, &types[i], row, probe);
        }
    }
    if (!probe->result->backends[MEDIA_BACKEND_MEDIA_FOUNDATION].operation)
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION, MEDIA_HW_UNSUPPORTED, "no hardware MFT", 0);
    if (!probe->result->backends[MEDIA_BACKEND_SOFTWARE].operation)
        media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, MEDIA_HW_UNSUPPORTED, "no software MFT", 0);
}

void media_hw_windows(void *self, struct media_hw_probe *probe)
{
    (void)self;
    HRESULT com = CoInitializeEx(NULL, COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE);
    if (FAILED(com)) {
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION, windows_status(com, MEDIA_HW_ERR),
            "CoInitializeEx (MTA worker)", com);
        return;
    }
    HMODULE platform = LoadLibraryExW(L"mfplat.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!platform) {
        DWORD error = GetLastError();
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION,
            windows_status(HRESULT_FROM_WIN32(error), MEDIA_HW_UNAVAILABLE), "load mfplat.dll", error);
        CoUninitialize();
        return;
    }

    const struct mf_api mf = {
        .startup = (typeof(mf.startup))MF_SYMBOL(platform, "MFStartup"),
        .shutdown = (typeof(mf.shutdown))MF_SYMBOL(platform, "MFShutdown"),
        .enumerate = (typeof(mf.enumerate))MF_SYMBOL(platform, "MFTEnumEx"),
        .create_manager = (typeof(mf.create_manager))MF_SYMBOL(platform, "MFCreateDXGIDeviceManager")
    };
    HRESULT hr = mf.startup && mf.shutdown && mf.enumerate ? mf.startup(MF_VERSION, MFSTARTUP_LITE) :
        E_NOINTERFACE;
    if (SUCCEEDED(hr)) {
        size_t start = probe->result->total;
        mf_codecs(&mf, probe);
        if (probe->result->total > start &&
            probe->result->backends[MEDIA_BACKEND_MEDIA_FOUNDATION].status == MEDIA_HW_OK) {
            hr = probe_d3d11(&mf);
            if (FAILED(hr))
                media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION,
                    windows_status(hr, MEDIA_HW_PARTIAL), "set up D3D11 DXGI device manager", hr);
        }
        hr = mf.shutdown();
        if (FAILED(hr))
            media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION,
                windows_status(hr, MEDIA_HW_PARTIAL), "MFShutdown", hr);
    } else {
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION,
            windows_status(hr, MEDIA_HW_UNAVAILABLE), "MFStartup or codec enumeration ABI", hr);
    }
    FreeLibrary(platform);
    CoUninitialize();
}

#else
typedef int media_hw_windows_nonempty_translation_unit;
#endif
