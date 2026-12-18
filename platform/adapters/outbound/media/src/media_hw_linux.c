/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Probe installed Linux media runtimes and DRM-bound VA-API configurations.
 */
#if defined(__linux__) && !defined(__ANDROID__)
#include "media_hw_internal.h"
#include "zgpu_loader_internal.h"

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Stable libva.so.2 C ABI subset, from libva/va.h and libva/va_drm.h.
 * The VA enum parameters and attribute types use the Linux 32-bit int ABI.
 * https://github.com/intel/libva/blob/master/va/va.h
 */
enum {
    VA_VLD = 1, VA_ENC_SLICE = 6, VA_ENC_SLICE_LP = 8,
    VA_RT_FORMAT = 0, VA_RATE_CONTROL = 5, VA_MAX_WIDTH = 18, VA_MAX_HEIGHT = 19,
    VA_CBR = 2, VA_VBR = 4, VA_CONSTRAINED_VBR = 0x20,
    VA_YUV420_8 = 1, VA_YUV420_10 = 0x100, VA_YUV420_12 = 0x1000,
    VA_SURFACE_BUSY = 0x10, VA_HW_BUSY = 0x22,
    VA_QUERY_LIMIT = 128
};
static const uint32_t va_attrib_unsupported = UINT32_C(0x80000000);

struct va_attribute {
    int type;
    uint32_t value;
};

struct va_api {
    void *(*display_drm)(int);
    int (*initialize)(void *, int *, int *);
    int (*terminate)(void *);
    const char *(*vendor)(void *);
    int (*max_profiles)(void *);
    int (*max_entrypoints)(void *);
    int (*profiles)(void *, int *, int *);
    int (*entrypoints)(void *, int, int *, int *);
    int (*attributes)(void *, int, int, struct va_attribute *, int);
    int (*create_config)(void *, int, int, struct va_attribute *, int, unsigned *);
    int (*destroy_config)(void *, unsigned);
};

#define LOAD_FN(target, library, name) do { \
    void *symbol = dlsym(library, name); \
    static_assert(sizeof(target) == sizeof(symbol)); \
    memcpy(&(target), &symbol, sizeof(symbol)); \
} while (0)

void *zgpu_linux_loader_open(void **entry)
{
    void *library = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    *entry = library ? dlsym(library, "vkGetInstanceProcAddr") : NULL;
    return library;
}

void zgpu_linux_loader_close(void *library)
{
    (void)dlclose(library);
}

static bool load_va(struct va_api *va, void *library, void *drm)
{
    LOAD_FN(va->display_drm, drm, "vaGetDisplayDRM");
    LOAD_FN(va->initialize, library, "vaInitialize");
    LOAD_FN(va->terminate, library, "vaTerminate");
    LOAD_FN(va->vendor, library, "vaQueryVendorString");
    LOAD_FN(va->max_profiles, library, "vaMaxNumProfiles");
    LOAD_FN(va->max_entrypoints, library, "vaMaxNumEntrypoints");
    LOAD_FN(va->profiles, library, "vaQueryConfigProfiles");
    LOAD_FN(va->entrypoints, library, "vaQueryConfigEntrypoints");
    LOAD_FN(va->attributes, library, "vaGetConfigAttributes");
    LOAD_FN(va->create_config, library, "vaCreateConfig");
    LOAD_FN(va->destroy_config, library, "vaDestroyConfig");
    return va->display_drm && va->initialize && va->terminate && va->vendor &&
        va->max_profiles && va->max_entrypoints && va->profiles && va->entrypoints &&
        va->attributes && va->create_config && va->destroy_config;
}

static const struct va_profile {
    int native;
    enum media_codec codec;
    uint32_t flag;
} va_profiles[] = {
    {5, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_BASELINE},
    {6, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_MAIN},
    {7, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_HIGH},
    {13, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_CONSTRAINED_BASELINE},
    {15, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_MULTIVIEW_HIGH},
    {16, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_STEREO_HIGH},
    {32, MEDIA_CODEC_AV1, MEDIA_PROFILE_AV1_MAIN},
    {33, MEDIA_CODEC_AV1, MEDIA_PROFILE_AV1_HIGH},
    {36, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_HIGH10},
    {39, MEDIA_CODEC_AV1, MEDIA_PROFILE_AV1_PROFESSIONAL},
    {40, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_HIGH422},
    {41, MEDIA_CODEC_H264, MEDIA_PROFILE_H264_HIGH444_PREDICTIVE}
};

static bool has_value(const int *list, int count, int value)
{
    for (int i = 0; i < count; ++i)
        if (list[i] == value)
            return true;
    return false;
}

static enum media_hw_status linux_status(int error)
{
    switch (error) {
    case EACCES: case EPERM: return MEDIA_HW_PERMISSION_DENIED;
    case EAGAIN: case EBUSY: return MEDIA_HW_BUSY;
    case ENOENT: case ENODEV: case ENXIO: return MEDIA_HW_UNAVAILABLE;
    default: return MEDIA_HW_ERR;
    }
}

static enum media_hw_status va_status(int status, enum media_hw_status fallback)
{
    return status == VA_SURFACE_BUSY || status == VA_HW_BUSY ? MEDIA_HW_BUSY : fallback;
}

static enum media_impl_kind va_implementation(const char *driver, uint32_t ordinal)
{
    char path[64];
    int length = snprintf(path, sizeof(path), "/sys/class/drm/renderD%u/device/vendor", ordinal);
    if (!driver || length < 0 || (size_t)length >= sizeof(path))
        return MEDIA_IMPL_UNKNOWN;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return MEDIA_IMPL_UNKNOWN;
    char vendor[7] = {0};
    ssize_t count = read(fd, vendor, sizeof(vendor) - 1);
    (void)close(fd);
    if (count != sizeof(vendor) - 1)
        return MEDIA_IMPL_UNKNOWN;
    if ((!strcmp(vendor, "0x8086") && strstr(driver, "Intel") &&
         (strstr(driver, "iHD") || strstr(driver, "i965"))) ||
        (!strcmp(vendor, "0x1002") && strstr(driver, "radeonsi")))
        return MEDIA_IMPL_HARDWARE;
    return MEDIA_IMPL_UNKNOWN;
}

static void va_row_formats(struct media_hw_capability_row *row, uint32_t formats)
{
    if (formats == va_attrib_unsupported)
        return;
    if (formats & VA_YUV420_8)
        row->bit_depth_mask |= MEDIA_BIT_DEPTH_8;
    if (formats & VA_YUV420_10)
        row->bit_depth_mask |= MEDIA_BIT_DEPTH_10;
    if (formats & VA_YUV420_12)
        row->bit_depth_mask |= MEDIA_BIT_DEPTH_12;
    if (row->bit_depth_mask)
        row->pixel_format_flags = MEDIA_PIXEL_YUV420;
}

static void va_row(const struct va_api *va, void *display, int entrypoint,
    const struct va_profile *profile, struct media_hw_capability_row row,
    struct media_hw_probe *probe)
{
    struct va_attribute attrs[] = {
        {VA_RT_FORMAT, va_attrib_unsupported}, {VA_RATE_CONTROL, va_attrib_unsupported},
        {VA_MAX_WIDTH, va_attrib_unsupported}, {VA_MAX_HEIGHT, va_attrib_unsupported}
    };
    row.codec = profile->codec;
    row.profile_flags = profile->flag;
    row.direction = entrypoint == VA_VLD ? MEDIA_DIR_DECODE : MEDIA_DIR_ENCODE;
    row.evidence = MEDIA_EVIDENCE_ENUMERATED;

    int status = va->attributes(display, profile->native, entrypoint, attrs,
        sizeof(attrs) / sizeof(*attrs));
    if (!status) {
        va_row_formats(&row, attrs[0].value);
        if (row.direction == MEDIA_DIR_ENCODE && attrs[1].value != va_attrib_unsupported) {
            row.cbr = attrs[1].value & VA_CBR ? MEDIA_YES : MEDIA_NO;
            row.vbr = attrs[1].value & (VA_VBR | VA_CONSTRAINED_VBR) ? MEDIA_YES : MEDIA_NO;
        }
        row.max_width = attrs[2].value == va_attrib_unsupported ? 0 : attrs[2].value;
        row.max_height = attrs[3].value == va_attrib_unsupported ? 0 : attrs[3].value;
    } else {
        row.native_error = status;
        row.diagnostic_status = va_status(status, MEDIA_HW_PARTIAL);
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, row.diagnostic_status,
            "vaGetConfigAttributes", status);
    }

    unsigned config;
    status = va->create_config(display, profile->native, entrypoint, NULL, 0, &config);
    if (!status) {
        row.evidence = MEDIA_EVIDENCE_CONFIGURED;
        status = va->destroy_config(display, config);
    }
    if (status) {
        row.native_error = status;
        row.diagnostic_status = va_status(status, MEDIA_HW_PARTIAL);
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, row.diagnostic_status,
            row.evidence == MEDIA_EVIDENCE_CONFIGURED ? "vaDestroyConfig" : "vaCreateConfig", status);
    }
    media_hw_add(probe, row);
}

static void va_profile_entries(const struct va_api *va, void *display, int entry_limit,
    const struct va_profile *profile, struct media_hw_capability_row row,
    struct media_hw_probe *probe)
{
    int entries[VA_QUERY_LIMIT];
    int count = 0;
    int status = va->entrypoints(display, profile->native, entries, &count);
    if (status || count < 0 || count > entry_limit) {
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, va_status(status, MEDIA_HW_ERR),
            "vaQueryConfigEntrypoints", status);
        return;
    }
    const int usable[] = {VA_VLD, VA_ENC_SLICE, VA_ENC_SLICE_LP};
    for (size_t i = 0; i < sizeof(usable) / sizeof(*usable); ++i)
        if (has_value(entries, count, usable[i]))
            va_row(va, display, usable[i], profile, row, probe);
}

static void va_enumerate(const struct va_api *va, void *display, uint32_t ordinal,
    struct media_hw_probe *probe)
{
    int profile_limit = va->max_profiles(display);
    int entry_limit = va->max_entrypoints(display);
    if (profile_limit <= 0 || profile_limit > VA_QUERY_LIMIT ||
        entry_limit <= 0 || entry_limit > VA_QUERY_LIMIT) {
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, MEDIA_HW_UNSUPPORTED, "libva query bounds", 0);
        return;
    }
    int profiles[VA_QUERY_LIMIT];
    int count = 0;
    int status = va->profiles(display, profiles, &count);
    if (status || count < 0 || count > profile_limit) {
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, va_status(status, MEDIA_HW_ERR),
            "vaQueryConfigProfiles", status);
        return;
    }
    const struct media_hw_capability_row row = {
        .backend = MEDIA_BACKEND_VAAPI, .device_ordinal = ordinal,
        .impl_kind = va_implementation(va->vendor(display), ordinal)
    };
    size_t start = probe->result->total;
    for (size_t i = 0; i < sizeof(va_profiles) / sizeof(*va_profiles); ++i) {
        const struct va_profile *profile = &va_profiles[i];
        if (has_value(profiles, count, profile->native))
            va_profile_entries(va, display, entry_limit, profile, row, probe);
    }
    media_hw_record(probe, MEDIA_BACKEND_VAAPI,
        probe->result->total > start ? MEDIA_HW_OK : MEDIA_HW_UNSUPPORTED,
        "VA-API AV1/H.264 profile and entrypoint query", 0);
}

static void va_probe_node(const struct va_api *va, int fd, uint32_t ordinal,
    struct media_hw_probe *probe)
{
    void *display = va->display_drm(fd);
    if (!display) {
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, MEDIA_HW_UNAVAILABLE, "vaGetDisplayDRM", 0);
        return;
    }
    int major = 0;
    int minor = 0;
    int status = va->initialize(display, &major, &minor);
    if (status || major != 1) {
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, va_status(status, MEDIA_HW_UNAVAILABLE),
            "vaInitialize (VA-API 1.x required)", status);
    } else {
        va_enumerate(va, display, ordinal, probe);
    }
    status = va->terminate(display);
    if (status)
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, va_status(status, MEDIA_HW_PARTIAL),
            "vaTerminate", status);
}

static void va_render_nodes(const struct va_api *va, struct media_hw_probe *probe)
{
    DIR *dir = opendir("/dev/dri");
    if (!dir) {
        int error = errno;
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, linux_status(error), "opendir /dev/dri", error);
        return;
    }
    bool found = false;
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno)
                media_hw_record(probe, MEDIA_BACKEND_VAAPI, linux_status(errno), "readdir /dev/dri", errno);
            break;
        }
        if (strncmp(entry->d_name, "renderD", 7) || entry->d_name[7] < '0' || entry->d_name[7] > '9')
            continue;
        char *end;
        unsigned long ordinal = strtoul(entry->d_name + 7, &end, 10);
        if (*end || ordinal >= MEDIA_DEVICE_UNKNOWN)
            continue;
        found = true;
        int fd = openat(dirfd(dir), entry->d_name, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) {
            int error = errno;
            media_hw_record(probe, MEDIA_BACKEND_VAAPI, linux_status(error), "open DRM render node", error);
            continue;
        }
        struct stat attrs;
        if (fstat(fd, &attrs) != 0)
            media_hw_record(probe, MEDIA_BACKEND_VAAPI, linux_status(errno), "fstat DRM render node", errno);
        else if (S_ISCHR(attrs.st_mode))
            va_probe_node(va, fd, (uint32_t)ordinal, probe);
        else
            media_hw_record(probe, MEDIA_BACKEND_VAAPI, MEDIA_HW_UNSUPPORTED, "DRM render node type", 0);
        (void)close(fd);
    }
    (void)closedir(dir);
    if (!found)
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, MEDIA_HW_UNAVAILABLE, "no DRM render nodes", 0);
}

static void probe_va(struct media_hw_probe *probe)
{
    void *library = dlopen("libva.so.2", RTLD_NOW | RTLD_LOCAL);
    void *drm = dlopen("libva-drm.so.2", RTLD_NOW | RTLD_LOCAL);
    struct va_api va;
    if (library && drm && load_va(&va, library, drm))
        va_render_nodes(&va, probe);
    else
        media_hw_record(probe, MEDIA_BACKEND_VAAPI, MEDIA_HW_UNAVAILABLE, "load libva DRM ABI", 0);
    if (drm)
        (void)dlclose(drm);
    if (library)
        (void)dlclose(library);
}

static void probe_optional(struct media_hw_probe *probe, enum media_backend backend,
    const char *library_name, const char *symbol_name)
{
    void *library = dlopen(library_name, RTLD_NOW | RTLD_LOCAL);
    if (library) {
        bool available = dlsym(library, symbol_name) != NULL;
        media_hw_record(probe, backend, available ? MEDIA_HW_UNSUPPORTED : MEDIA_HW_UNAVAILABLE,
            available ? "runtime entrypoint present; codec query ABI omitted" : symbol_name, 0);
        (void)dlclose(library);
    } else {
        media_hw_record(probe, backend, MEDIA_HW_UNAVAILABLE, library_name, 0);
    }
}

typedef struct AVCodec AVCodec;
typedef struct AVCodecContext AVCodecContext;
typedef struct AVDictionary AVDictionary;

struct avcodec_api {
    const AVCodec *(*encoder)(const char *);
    const AVCodec *(*decoder)(const char *);
    AVCodecContext *(*alloc)(const AVCodec *);
    void (*release)(AVCodecContext **);
    int (*option)(void *, const char *, const char *, int);
    int (*open)(AVCodecContext *, const AVCodec *, AVDictionary **);
};

static int software_video_open(const struct avcodec_api *av, const AVCodec *codec, bool encode)
{
    AVCodecContext *ctx = av->alloc(codec);
    if (!ctx)
        return -ENOMEM;
    int status = av->option(ctx, "threads", "1", 0);
    if (status >= 0 && encode)
        status = av->option(ctx, "video_size", "128x128", 0);
    if (status >= 0 && encode)
        status = av->option(ctx, "pixel_format", "yuv420p", 0);
    if (status >= 0 && encode)
        status = av->option(ctx, "time_base", "1/30", 0);
    if (status >= 0) {
        (void)av->option(ctx, "log_level_offset", "64", 0);
        status = av->open(ctx, codec, NULL);
    }
    av->release(&ctx);
    return status;
}

static void software_video_codecs(const struct avcodec_api *av, struct media_hw_probe *probe)
{
    static const char *const names[][2] = {
        [MEDIA_CODEC_AV1] = {"libaom-av1", "libdav1d"},
        [MEDIA_CODEC_H264] = {"libx264", "h264"}
    };
    size_t start = probe->result->total;
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
        for (size_t dir = MEDIA_DIR_ENCODE; dir <= MEDIA_DIR_DECODE; ++dir) {
            const char *name = names[i][dir];
            bool encode = dir == MEDIA_DIR_ENCODE;
            const AVCodec *codec = encode ? av->encoder(name) : av->decoder(name);
            if (!codec)
                continue;
            int status = software_video_open(av, codec, encode);
            if (status < 0) {
                media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, MEDIA_HW_PARTIAL, name, status);
                continue;
            }
            media_hw_add(probe, (struct media_hw_capability_row){
                .codec = (enum media_codec)i, .direction = (enum media_direction)dir,
                .backend = MEDIA_BACKEND_SOFTWARE, .impl_kind = MEDIA_IMPL_SOFTWARE,
                .evidence = MEDIA_EVIDENCE_CONFIGURED, .device_ordinal = MEDIA_DEVICE_UNKNOWN,
                .pixel_format_flags = encode ? MEDIA_PIXEL_YUV420 : 0,
                .bit_depth_mask = encode ? MEDIA_BIT_DEPTH_8 : 0
            });
        }
    }
    media_hw_record(probe, MEDIA_BACKEND_SOFTWARE,
        probe->result->total > start ? MEDIA_HW_OK : MEDIA_HW_UNAVAILABLE,
        "open libavcodec software codecs", 0);
}

static void probe_software_video(struct media_hw_probe *probe)
{
    static const char *const names[] = {
        "libavcodec.so.62", "libavcodec.so.61", "libavcodec.so.60", "libavcodec.so.59", "libavcodec.so.58"
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); ++i) {
        void *library = dlopen(names[i], RTLD_NOW | RTLD_LOCAL);
        if (!library)
            continue;
        struct avcodec_api av;
        LOAD_FN(av.encoder, library, "avcodec_find_encoder_by_name");
        LOAD_FN(av.decoder, library, "avcodec_find_decoder_by_name");
        LOAD_FN(av.alloc, library, "avcodec_alloc_context3");
        LOAD_FN(av.release, library, "avcodec_free_context");
        LOAD_FN(av.option, library, "av_opt_set");
        LOAD_FN(av.open, library, "avcodec_open2");
        if (av.encoder && av.decoder && av.alloc && av.release && av.option && av.open)
            software_video_codecs(&av, probe);
        else
            media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, MEDIA_HW_UNAVAILABLE, "libavcodec software ABI", 0);
        (void)dlclose(library);
        return;
    }
    media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, MEDIA_HW_UNAVAILABLE, "load libavcodec", 0);
}

typedef struct OpusEncoder OpusEncoder;
typedef struct OpusDecoder OpusDecoder;

enum { OPUS_PROBE_RATE = 48000, OPUS_PROBE_CHANNELS = 2 };

static void verify_opus(void *library, OpusEncoder *encoder, OpusDecoder *decoder,
    struct media_hw_capability_row *encode_row, struct media_hw_capability_row *decode_row)
{
    int (*encode)(OpusEncoder *, const int16_t *, int, unsigned char *, int32_t);
    int (*decode)(OpusDecoder *, const unsigned char *, int32_t, int16_t *, int, int);
    LOAD_FN(encode, library, "opus_encode");
    LOAD_FN(decode, library, "opus_decode");
    if (!encoder || !decoder || !encode || !decode)
        return;

    enum { FRAME_SAMPLES = 120 };
    int16_t pcm[FRAME_SAMPLES * OPUS_PROBE_CHANNELS] = {0};
    unsigned char packet[1275];
    int size = encode(encoder, pcm, FRAME_SAMPLES, packet, sizeof(packet));
    if (size <= 0) {
        encode_row->diagnostic_status = MEDIA_HW_PARTIAL;
        encode_row->native_error = size;
        return;
    }
    encode_row->evidence = MEDIA_EVIDENCE_VERIFIED;
    int samples = decode(decoder, packet, size, pcm, FRAME_SAMPLES, 0);
    if (samples == FRAME_SAMPLES) {
        decode_row->evidence = MEDIA_EVIDENCE_VERIFIED;
    } else {
        decode_row->diagnostic_status = MEDIA_HW_PARTIAL;
        decode_row->native_error = samples < 0 ? samples : 0;
    }
}

static void probe_opus(struct media_hw_probe *probe)
{
    void *library = dlopen("libopus.so.0", RTLD_NOW | RTLD_LOCAL);
    if (!library) {
        media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, MEDIA_HW_UNAVAILABLE, "libopus.so.0", 0);
        return;
    }
    OpusEncoder *(*encoder_create)(int32_t, int, int, int *);
    OpusDecoder *(*decoder_create)(int32_t, int, int *);
    void (*encoder_destroy)(OpusEncoder *);
    void (*decoder_destroy)(OpusDecoder *);
    LOAD_FN(encoder_create, library, "opus_encoder_create");
    LOAD_FN(decoder_create, library, "opus_decoder_create");
    LOAD_FN(encoder_destroy, library, "opus_encoder_destroy");
    LOAD_FN(decoder_destroy, library, "opus_decoder_destroy");
    if (encoder_create && decoder_create && encoder_destroy && decoder_destroy) {
        enum { OPUS_APPLICATION_AUDIO = 2049 };
        int enc_status = 0;
        int dec_status = 0;
        OpusEncoder *encoder = encoder_create(OPUS_PROBE_RATE, OPUS_PROBE_CHANNELS,
            OPUS_APPLICATION_AUDIO, &enc_status);
        OpusDecoder *decoder = decoder_create(OPUS_PROBE_RATE, OPUS_PROBE_CHANNELS, &dec_status);
        struct media_hw_capability_row encode_row = {
            .codec = MEDIA_CODEC_OPUS, .backend = MEDIA_BACKEND_SOFTWARE,
            .impl_kind = MEDIA_IMPL_SOFTWARE, .evidence = MEDIA_EVIDENCE_CONFIGURED,
            .device_ordinal = MEDIA_DEVICE_UNKNOWN, .sample_rate_hz = OPUS_PROBE_RATE
        };
        struct media_hw_capability_row decode_row = encode_row;
        decode_row.direction = MEDIA_DIR_DECODE;
        bool ready = encoder && decoder;
        verify_opus(library, encoder, decoder, &encode_row, &decode_row);
        if (encoder) {
            encoder_destroy(encoder);
            media_hw_add(probe, encode_row);
        }
        if (decoder) {
            decoder_destroy(decoder);
            media_hw_add(probe, decode_row);
        }
        if (encode_row.diagnostic_status != MEDIA_HW_OK)
            media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, encode_row.diagnostic_status,
                "opus_encode", encode_row.native_error);
        if (decode_row.diagnostic_status != MEDIA_HW_OK)
            media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, decode_row.diagnostic_status,
                "opus_decode", decode_row.native_error);
        media_hw_record(probe, MEDIA_BACKEND_SOFTWARE,
            ready ? MEDIA_HW_OK : MEDIA_HW_PARTIAL,
            ready ? "open libopus encoder and decoder" :
                (enc_status ? "opus_encoder_create" : "opus_decoder_create"),
            enc_status ? enc_status : dec_status);
    } else {
        media_hw_record(probe, MEDIA_BACKEND_SOFTWARE, MEDIA_HW_UNAVAILABLE, "libopus codec ABI", 0);
    }
    (void)dlclose(library);
}

void media_hw_linux(void *self, struct media_hw_probe *probe)
{
    (void)self;
    probe_va(probe);
    probe_optional(probe, MEDIA_BACKEND_NVENC, "libnvidia-encode.so.1", "NvEncodeAPIGetMaxSupportedVersion");
    probe_optional(probe, MEDIA_BACKEND_NVDEC, "libnvcuvid.so.1", "cuvidGetDecoderCaps");
    probe_optional(probe, MEDIA_BACKEND_QSV, "libvpl.so.2", "MFXLoad");
    probe_optional(probe, MEDIA_BACKEND_AMF, "libamfrt64.so.1", "AMFInit");
    probe_software_video(probe);
    probe_opus(probe);
}

#else
typedef int media_hw_linux_nonempty_translation_unit;
#endif
