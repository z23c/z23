/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Enumerate Media Foundation codecs and probe D3D11 device manager support.
 */
#ifdef _WIN32
#include "media_hw_internal.h"

#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <objbase.h>
#include <d3d11.h>
#include <mfapi.h>
#include <mftransform.h>
#include <stdatomic.h>

struct mf_api {
    HRESULT (WINAPI *startup)(ULONG, DWORD);
    HRESULT (WINAPI *shutdown)(void);
    HRESULT (WINAPI *enumerate)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO *,
        const MFT_REGISTER_TYPE_INFO *, IMFActivate ***, UINT32 *);
    HRESULT (WINAPI *create_manager)(UINT *, IMFDXGIDeviceManager **);
};

static struct {
    SRWLOCK lock;
    size_t owners;
    HMODULE library;
    struct mf_api api;
#ifdef ZCL_TESTING
    uint64_t starts;
    uint64_t shutdowns;
#endif
} runtime = {.lock = SRWLOCK_INIT};

enum { MEDIA_MTA_FLAGS = COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE };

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

void *media_hw_windows_retain(void)
{
    AcquireSRWLockExclusive(&runtime.lock);
    ++runtime.owners;
    ReleaseSRWLockExclusive(&runtime.lock);
    return &runtime;
}

void media_hw_windows_destroy(void **self)
{
    if (!self || !*self)
        return;
    *self = NULL;

    AcquireSRWLockExclusive(&runtime.lock);
    if (--runtime.owners == 0 && runtime.library) {
        HRESULT hr = runtime.api.shutdown();
        FreeLibrary(runtime.library);
        runtime.library = NULL;
        runtime.api = (struct mf_api){0};
#ifdef ZCL_TESTING
        if (SUCCEEDED(hr))
            ++runtime.shutdowns;
#else
        (void)hr;
#endif
    }
    ReleaseSRWLockExclusive(&runtime.lock);
}

#ifdef ZCL_TESTING
void media_hw_windows_lifecycle_counts(uint64_t *starts, uint64_t *shutdowns)
{
    AcquireSRWLockExclusive(&runtime.lock);
    if (starts)
        *starts = runtime.starts;
    if (shutdowns)
        *shutdowns = runtime.shutdowns;
    ReleaseSRWLockExclusive(&runtime.lock);
}
#endif

static bool mf_start(struct media_hw_probe *probe)
{
    HMODULE platform = LoadLibraryExW(L"mfplat.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!platform) {
        DWORD error = GetLastError();
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION,
            windows_status(HRESULT_FROM_WIN32(error), MEDIA_HW_UNAVAILABLE), "load mfplat.dll", error);
        return false;
    }

    const struct mf_api mf = {
        .startup = (typeof(mf.startup))MF_SYMBOL(platform, "MFStartup"),
        .shutdown = (typeof(mf.shutdown))MF_SYMBOL(platform, "MFShutdown"),
        .enumerate = (typeof(mf.enumerate))MF_SYMBOL(platform, "MFTEnumEx"),
        .create_manager = (typeof(mf.create_manager))MF_SYMBOL(platform, "MFCreateDXGIDeviceManager")
    };
    HRESULT hr = mf.startup && mf.shutdown && mf.enumerate ? mf.startup(MF_VERSION, MFSTARTUP_LITE) :
        E_NOINTERFACE;
    if (FAILED(hr)) {
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION,
            windows_status(hr, MEDIA_HW_UNAVAILABLE), "MFStartup or codec enumeration ABI", hr);
        FreeLibrary(platform);
        return false;
    }
    runtime.library = platform;
    runtime.api = mf;
#ifdef ZCL_TESTING
    ++runtime.starts;
#endif
    return true;
}

static void mf_probe(struct media_hw_probe *probe, HRESULT com)
{
    if (FAILED(com)) {
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION, windows_status(com, MEDIA_HW_ERR),
            "CoInitializeEx (MTA)", com);
        return;
    }

    /* Cycling the platform around each snapshot retained process handles
     * on Windows 10. Keep it started until the last port owner is destroyed. */
    AcquireSRWLockExclusive(&runtime.lock);
    bool started = runtime.library || mf_start(probe);
    ReleaseSRWLockExclusive(&runtime.lock);
    if (started) {
        mf_codecs(&runtime.api, probe);
        if (probe->result->backends[MEDIA_BACKEND_MEDIA_FOUNDATION].status == MEDIA_HW_OK) {
            HRESULT hr = probe_d3d11(&runtime.api);
            if (FAILED(hr))
                media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION,
                    windows_status(hr, MEDIA_HW_PARTIAL), "set up D3D11 DXGI device manager", hr);
        }
    }
    CoUninitialize();
}

struct mf_worker {
    struct media_hw_probe *probe;
    atomic_bool done;
};

static DWORD WINAPI mf_probe_worker(void *arg)
{
    struct mf_worker *worker = arg;
    mf_probe(worker->probe, CoInitializeEx(NULL, MEDIA_MTA_FLAGS));
    atomic_store_explicit(&worker->done, true, memory_order_release);
    return 0;
}

static void mf_probe_from_sta(struct media_hw_probe *probe)
{
    struct mf_worker worker = {.probe = probe, .done = false};
    HANDLE thread = CreateThread(NULL, 0, mf_probe_worker, &worker, 0, NULL);
    if (!thread) {
        HRESULT hr = HRESULT_FROM_WIN32(GetLastError());
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION, windows_status(hr, MEDIA_HW_ERR),
            "CreateThread (Media Foundation MTA)", hr);
        return;
    }

    /* Let COM dispatch calls to an STA while the worker completes. */
    DWORD index;
    HRESULT hr = CoWaitForMultipleHandles(0, INFINITE, 1, &thread, &index);
    if (FAILED(hr) && WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0) {
        /* The worker must stop using caller-owned storage even if both waits fail. */
        while (!atomic_load_explicit(&worker.done, memory_order_acquire))
            Sleep(1);
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION, windows_status(hr, MEDIA_HW_ERR),
            "join Media Foundation MTA worker", hr);
    }
    CloseHandle(thread);
}

void media_hw_windows(void *self, struct media_hw_probe *probe)
{
    if (!self) {
        media_hw_record(probe, MEDIA_BACKEND_MEDIA_FOUNDATION, MEDIA_HW_ERR, "closed media port", 0);
        return;
    }

    HRESULT com = CoInitializeEx(NULL, MEDIA_MTA_FLAGS);
    if (com == RPC_E_CHANGED_MODE)
        mf_probe_from_sta(probe);
    else
        mf_probe(probe, com);
}

#else
typedef int media_hw_windows_nonempty_translation_unit;
#endif
