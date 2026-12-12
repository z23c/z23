/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Probe VideoToolbox codecs, IOSurface input, and AudioToolbox Opus.
 */
#ifdef __APPLE__
#include "media_hw_internal.h"

#include <AudioToolbox/AudioToolbox.h>
#include <CoreVideo/CoreVideo.h>
#include <VideoToolbox/VideoToolbox.h>
#include <dlfcn.h>
#include <stdatomic.h>
#include <string.h>

struct vt_api {
    typeof(&VTIsHardwareDecodeSupported) decode_supported;
    typeof(&VTCompressionSessionCreate) create;
    typeof(&VTCompressionSessionInvalidate) invalidate;
    typeof(&VTCompressionSessionEncodeFrame) encode;
    typeof(&VTCompressionSessionCompleteFrames) complete;
    const CFStringRef *require_hardware;
    const CFBooleanRef *enabled;
};

#define LOAD_FN(member, name) do { \
    void *symbol = dlsym(library, name); \
    static_assert(sizeof(api->member) == sizeof(symbol)); \
    memcpy(&api->member, &symbol, sizeof(symbol)); \
} while (0)

static void load_vt(void *library, struct vt_api *api)
{
    LOAD_FN(decode_supported, "VTIsHardwareDecodeSupported");
    LOAD_FN(create, "VTCompressionSessionCreate");
    LOAD_FN(invalidate, "VTCompressionSessionInvalidate");
    LOAD_FN(encode, "VTCompressionSessionEncodeFrame");
    LOAD_FN(complete, "VTCompressionSessionCompleteFrames");
    api->require_hardware = dlsym(library, "kVTVideoEncoderSpecification_RequireHardwareAcceleratedVideoEncoder");
    api->enabled = dlsym(RTLD_DEFAULT, "kCFBooleanTrue");
}

struct vt_encode_result {
    atomic_bool encoded;
    atomic_int error;
};

static void encoded_frame(void *opaque, void *frame, OSStatus status, VTEncodeInfoFlags flags,
    CMSampleBufferRef sample)
{
    (void)frame;
    (void)flags;
    struct vt_encode_result *result = opaque;
    atomic_store(&result->error, status);
    atomic_store(&result->encoded, status == noErr && sample != NULL);
}

enum { PROBE_WIDTH = 128, PROBE_HEIGHT = 128 };

static CVPixelBufferRef iosurface_buffer(void)
{
    CFDictionaryRef properties = CFDictionaryCreate(kCFAllocatorDefault, NULL, NULL, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!properties)
        return NULL;
    const void *keys[] = {kCVPixelBufferIOSurfacePropertiesKey};
    const void *values[] = {properties};
    CFDictionaryRef attrs = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFRelease(properties);
    if (!attrs)
        return NULL;
    CVPixelBufferRef buffer = NULL;
    CVReturn status = CVPixelBufferCreate(kCFAllocatorDefault, PROBE_WIDTH, PROBE_HEIGHT,
        kCVPixelFormatType_32BGRA, attrs, &buffer);
    CFRelease(attrs);
    if (status != kCVReturnSuccess)
        return NULL;
    if (!CVPixelBufferGetIOSurface(buffer) ||
        CVPixelBufferLockBaseAddress(buffer, 0) != kCVReturnSuccess) {
        CVPixelBufferRelease(buffer);
        return NULL;
    }
    void *base = CVPixelBufferGetBaseAddress(buffer);
    if (base)
        memset(base, 0, CVPixelBufferGetDataSize(buffer));
    CVReturn unlocked = CVPixelBufferUnlockBaseAddress(buffer, 0);
    if (!base || unlocked != kCVReturnSuccess) {
        CVPixelBufferRelease(buffer);
        return NULL;
    }
    return buffer;
}

static void verify_iosurface(const struct vt_api *api, VTCompressionSessionRef session,
    const struct vt_encode_result *result, struct media_hw_capability_row *row)
{
    if (!api->encode || !api->complete)
        return;
    CVPixelBufferRef buffer = iosurface_buffer();
    if (!buffer)
        return;

    OSStatus status = api->encode(session, buffer, CMTimeMake(0, 30), CMTimeMake(1, 30),
        NULL, NULL, NULL);
    if (status == noErr)
        status = api->complete(session, kCMTimeInvalid);
    CVPixelBufferRelease(buffer);
    if (status == noErr)
        status = atomic_load(&result->error);
    if (status == noErr && atomic_load(&result->encoded)) {
        row->surface_import_flags = MEDIA_SURF_IOSURFACE;
        row->evidence = MEDIA_EVIDENCE_VERIFIED;
    } else {
        row->native_error = status;
        row->diagnostic_status = MEDIA_HW_PARTIAL;
    }
}

static void probe_encoder(const struct vt_api *api, CMVideoCodecType native_codec,
    struct media_hw_capability_row row, struct media_hw_probe *probe)
{
    if (!api->create || !api->invalidate || !api->require_hardware || !api->enabled) {
        media_hw_record(probe, row.backend, MEDIA_HW_UNAVAILABLE, "VideoToolbox hardware encode ABI", 0);
        return;
    }
    const void *keys[] = {*api->require_hardware};
    const void *values[] = {*api->enabled};
    CFDictionaryRef spec = CFDictionaryCreate(kCFAllocatorDefault, keys, values, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!spec) {
        media_hw_record(probe, row.backend, MEDIA_HW_ERR, "allocate VideoToolbox encoder specification", 0);
        return;
    }

    VTCompressionSessionRef session = NULL;
    struct vt_encode_result result = {0};
    OSStatus status = api->create(kCFAllocatorDefault, PROBE_WIDTH, PROBE_HEIGHT, native_codec,
        spec, NULL, NULL, encoded_frame, &result, &session);
    CFRelease(spec);
    if (status == noErr) {
        row.evidence = MEDIA_EVIDENCE_CONFIGURED;
        verify_iosurface(api, session, &result, &row);
        api->invalidate(session);
        CFRelease(session);
        media_hw_add(probe, row);
        if (row.diagnostic_status != MEDIA_HW_OK)
            media_hw_record(probe, row.backend, row.diagnostic_status, "VideoToolbox IOSurface encode", row.native_error);
    } else if (status != kVTCouldNotFindVideoEncoderErr) {
        media_hw_record(probe, row.backend,
            status == kVTVideoEncoderNotAvailableNowErr ? MEDIA_HW_BUSY : MEDIA_HW_PARTIAL,
            "create hardware-required VideoToolbox session", status);
    }
}

static void probe_videotoolbox(struct media_hw_probe *probe)
{
    void *library = dlopen("/System/Library/Frameworks/VideoToolbox.framework/VideoToolbox",
        RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        media_hw_record(probe, MEDIA_BACKEND_VIDEOTOOLBOX, MEDIA_HW_UNAVAILABLE, "load VideoToolbox", 0);
        return;
    }
    struct vt_api api;
    load_vt(library, &api);
    if (!api.decode_supported)
        media_hw_record(probe, MEDIA_BACKEND_VIDEOTOOLBOX, MEDIA_HW_UNAVAILABLE,
            "VTIsHardwareDecodeSupported", 0);

    /* The AV1 FourCC also works with SDKs predating kCMVideoCodecType_AV1. */
    static const CMVideoCodecType codecs[] = {0x61763031u, kCMVideoCodecType_H264};
    size_t start = probe->result->total;
    for (size_t i = 0; i < sizeof(codecs) / sizeof(*codecs); ++i) {
        struct media_hw_capability_row row = {
            .codec = (enum media_codec)i, .backend = MEDIA_BACKEND_VIDEOTOOLBOX,
            .impl_kind = MEDIA_IMPL_HARDWARE, .device_ordinal = MEDIA_DEVICE_UNKNOWN
        };
        probe_encoder(&api, codecs[i], row, probe);
        if (api.decode_supported && api.decode_supported(codecs[i])) {
            row.direction = MEDIA_DIR_DECODE;
            media_hw_add(probe, row);
        }
    }
    media_hw_record(probe, MEDIA_BACKEND_VIDEOTOOLBOX,
        probe->result->total > start ? MEDIA_HW_OK : MEDIA_HW_UNSUPPORTED, "VideoToolbox codec probe", 0);
    (void)dlclose(library);
}

static void probe_audio_opus(struct media_hw_probe *probe)
{
    const AudioStreamBasicDescription pcm = {
        .mSampleRate = 48000, .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked,
        .mBytesPerPacket = 4, .mFramesPerPacket = 1, .mBytesPerFrame = 4,
        .mChannelsPerFrame = 2, .mBitsPerChannel = 16
    };
    const AudioStreamBasicDescription opus = {
        .mSampleRate = 48000, .mFormatID = kAudioFormatOpus,
        .mFramesPerPacket = 960, .mChannelsPerFrame = 2
    };
#ifdef kAppleSoftwareAudioCodecManufacturer
    const uint32_t manufacturer = kAppleSoftwareAudioCodecManufacturer;
#else
    const uint32_t manufacturer = ((uint32_t)0x6170706cu); /* 'appl' */
#endif
    for (enum media_direction dir = MEDIA_DIR_ENCODE; dir <= MEDIA_DIR_DECODE; ++dir) {
        bool encode = dir == MEDIA_DIR_ENCODE;
        const AudioClassDescription software = {
            encode ? kAudioEncoderComponentType : kAudioDecoderComponentType,
            kAudioFormatOpus, manufacturer
        };
        AudioConverterRef converter = NULL;
        OSStatus status = AudioConverterNewSpecific(encode ? &pcm : &opus,
            encode ? &opus : &pcm, 1, &software, &converter);
        if (status == noErr) {
            AudioConverterDispose(converter);
            media_hw_add(probe, (struct media_hw_capability_row){
                .codec = MEDIA_CODEC_OPUS, .direction = dir, .backend = MEDIA_BACKEND_SOFTWARE,
                .impl_kind = MEDIA_IMPL_SOFTWARE, .evidence = MEDIA_EVIDENCE_CONFIGURED,
                .device_ordinal = MEDIA_DEVICE_UNKNOWN, .sample_rate_hz = 48000
            });
        }
        media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, status == noErr ? MEDIA_HW_OK : MEDIA_HW_UNAVAILABLE,
            encode ? "AudioToolbox Opus encoder" : "AudioToolbox Opus decoder", status);
    }
}

void media_hw_macos(void *self, struct media_hw_probe *probe)
{
    (void)self;
    probe_videotoolbox(probe);
    probe_audio_opus(probe);
}

#else
typedef int media_hw_macos_nonempty_translation_unit;
#endif
