/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Probe Android MediaCodec through the optional NDK runtime.
 */
#ifdef __ANDROID__
#include "media_hw_internal.h"

#include <dlfcn.h>
#include <media/NdkMediaCodec.h>
#include <string.h>

/* The codec store is optional on older NDKs and Android releases. */
typedef struct AMediaCodecInfo AMediaCodecInfo;
typedef media_status_t (*find_codec_fn)(const AMediaFormat *, const AMediaCodecInfo **);

enum codec_class {
    CODEC_SOFTWARE_ONLY = 1, CODEC_HARDWARE_ACCELERATED = 2,
    CODEC_SOFTWARE_WITH_DEVICE_ACCESS = 3
};

struct android_api {
    typeof(&AMediaCodec_createEncoderByType) encoder;
    typeof(&AMediaCodec_createDecoderByType) decoder;
    typeof(&AMediaCodec_createCodecByName) by_name;
    typeof(&AMediaCodec_delete) destroy;
    typeof(&AMediaCodec_configure) configure;
    typeof(&AMediaFormat_new) new_format;
    typeof(&AMediaFormat_delete) delete_format;
    typeof(&AMediaFormat_setString) set_string;
    typeof(&AMediaFormat_setInt32) set_int;
    find_codec_fn find_encoder;
    find_codec_fn find_decoder;
    const char *(*codec_name)(const AMediaCodecInfo *);
    enum codec_class (*codec_class)(const AMediaCodecInfo *);
};

#define LOAD_FN(member, name) do { \
    void *symbol = dlsym(library, name); \
    static_assert(sizeof(api->member) == sizeof(symbol)); \
    memcpy(&api->member, &symbol, sizeof(symbol)); \
} while (0)

static bool load_android(void *library, struct android_api *api)
{
    LOAD_FN(encoder, "AMediaCodec_createEncoderByType");
    LOAD_FN(decoder, "AMediaCodec_createDecoderByType");
    LOAD_FN(by_name, "AMediaCodec_createCodecByName");
    LOAD_FN(destroy, "AMediaCodec_delete");
    LOAD_FN(configure, "AMediaCodec_configure");
    LOAD_FN(new_format, "AMediaFormat_new");
    LOAD_FN(delete_format, "AMediaFormat_delete");
    LOAD_FN(set_string, "AMediaFormat_setString");
    LOAD_FN(set_int, "AMediaFormat_setInt32");
    LOAD_FN(find_encoder, "AMediaCodecStore_findNextEncoderForFormat");
    LOAD_FN(find_decoder, "AMediaCodecStore_findNextDecoderForFormat");
    LOAD_FN(codec_name, "AMediaCodecInfo_getCanonicalName");
    LOAD_FN(codec_class, "AMediaCodecInfo_getMediaCodecInfoType");
    return api->encoder && api->decoder && api->destroy && api->configure &&
        api->new_format && api->delete_format && api->set_string && api->set_int;
}

static enum media_hw_status android_status(media_status_t status)
{
    switch (status) {
    case AMEDIACODEC_ERROR_INSUFFICIENT_RESOURCE:
    case AMEDIACODEC_ERROR_RECLAIMED:
    case AMEDIA_ERROR_WOULD_BLOCK:
        return MEDIA_HW_BUSY;
    default:
        return MEDIA_HW_PARTIAL;
    }
}

static void probe_session(const struct android_api *api, AMediaCodec *codec, AMediaFormat *format,
    struct media_hw_capability_row *row, struct media_hw_probe *probe)
{
    if (!codec) {
        row->diagnostic_status = MEDIA_HW_PARTIAL;
        media_hw_record(probe, row->backend, MEDIA_HW_PARTIAL, "create AMediaCodec", 0);
        return;
    }
    bool encode = row->direction == MEDIA_DIR_ENCODE;
    if (row->codec == MEDIA_CODEC_OPUS) {
        api->set_int(format, "sample-rate", 48000);
        api->set_int(format, "channel-count", 2);
        if (encode)
            api->set_int(format, "bitrate", 64000);
    } else {
        api->set_int(format, "width", 128);
        api->set_int(format, "height", 128);
        if (encode) {
            api->set_int(format, "bitrate", 256000);
            api->set_int(format, "frame-rate", 30);
            api->set_int(format, "i-frame-interval", 1);
            api->set_int(format, "color-format", 0x7f420888); /* YUV420Flexible */
        }
    }
    media_status_t status = api->configure(codec, format, NULL, NULL,
        encode ? AMEDIACODEC_CONFIGURE_FLAG_ENCODE : 0);
    if (status == AMEDIA_OK) {
        row->evidence = MEDIA_EVIDENCE_CONFIGURED;
        if (row->codec == MEDIA_CODEC_OPUS)
            row->sample_rate_hz = 48000;
    } else {
        row->native_error = status;
        row->diagnostic_status = android_status(status);
        media_hw_record(probe, row->backend, row->diagnostic_status, "AMediaCodec_configure", status);
    }
    status = api->destroy(codec);
    if (status != AMEDIA_OK)
        media_hw_record(probe, row->backend, android_status(status), "AMediaCodec_delete", status);
}

static void probe_store(const struct android_api *api, find_codec_fn find, AMediaFormat *filter,
    AMediaFormat *session, struct media_hw_capability_row row, struct media_hw_probe *probe)
{
    const AMediaCodecInfo *info = NULL;
    size_t start = probe->result->total;
    media_status_t status;
    while ((status = find(filter, &info)) == AMEDIA_OK && info) {
        const char *name = api->codec_name(info);
        enum codec_class kind = api->codec_class(info);
        struct media_hw_capability_row found = row;
        if (kind == CODEC_HARDWARE_ACCELERATED) {
            found.impl_kind = MEDIA_IMPL_HARDWARE;
        } else if (kind == CODEC_SOFTWARE_ONLY || kind == CODEC_SOFTWARE_WITH_DEVICE_ACCESS) {
            found.impl_kind = MEDIA_IMPL_SOFTWARE;
            found.backend = MEDIA_BACKEND_SOFTWARE;
        }
        probe_session(api, name ? api->by_name(name) : NULL, session, &found, probe);
        media_hw_add(probe, found);
        media_hw_record(probe, found.backend, MEDIA_HW_OK, "AMediaCodecStore codec type query", 0);
    }
    /* AMEDIA_OK with no codec is a normal end of enumeration. */
    if (status != AMEDIA_OK && status != AMEDIA_ERROR_UNSUPPORTED)
        media_hw_record(probe, row.backend, android_status(status), "AMediaCodecStore query", status);
    else if (start == probe->result->total && !probe->result->backends[row.backend].operation)
        media_hw_record(probe, row.backend, MEDIA_HW_OK, "AMediaCodecStore found no matching codec", 0);
}

static void probe_codec(const struct android_api *api, const char *mime,
    struct media_hw_capability_row row, struct media_hw_probe *probe)
{
    AMediaFormat *filter = api->new_format();
    AMediaFormat *session = api->new_format();
    if (filter && session) {
        api->set_string(filter, "mime", mime);
        api->set_string(session, "mime", mime);
        bool encode = row.direction == MEDIA_DIR_ENCODE;
        find_codec_fn find = encode ? api->find_encoder : api->find_decoder;
        if (find && api->codec_name && api->codec_class && api->by_name) {
            probe_store(api, find, filter, session, row, probe);
        } else {
            AMediaCodec *codec = encode ? api->encoder(mime) : api->decoder(mime);
            if (codec) {
                probe_session(api, codec, session, &row, probe);
                media_hw_add(probe, row);
            }
            media_hw_record(probe, row.backend, MEDIA_HW_PARTIAL, "MediaCodecStore ABI unavailable", 0);
        }
    } else {
        media_hw_record(probe, row.backend, MEDIA_HW_ERR, "AMediaFormat_new", 0);
    }
    if (session)
        api->delete_format(session);
    if (filter)
        api->delete_format(filter);
}

static void probe_android(struct media_hw_probe *probe)
{
    void *library = dlopen("libmediandk.so", RTLD_NOW | RTLD_LOCAL);
    struct android_api api;
    if (library && load_android(library, &api)) {
        static const char *const mimes[] = {"video/av01", "video/avc", "audio/opus"};
        for (size_t i = 0; i < sizeof(mimes) / sizeof(*mimes); ++i) {
            struct media_hw_capability_row row = {
                .codec = (enum media_codec)i, .backend = MEDIA_BACKEND_MEDIACODEC,
                .device_ordinal = MEDIA_DEVICE_UNKNOWN
            };
            probe_codec(&api, mimes[i], row, probe);
            row.direction = MEDIA_DIR_DECODE;
            probe_codec(&api, mimes[i], row, probe);
        }
    } else {
        media_hw_record(probe, MEDIA_BACKEND_MEDIACODEC, MEDIA_HW_UNAVAILABLE, "load MediaCodec NDK ABI", 0);
    }
    if (library)
        (void)dlclose(library);
}

#else
#include "media_hw_internal.h"
#endif

void media_hw_android(void *self, struct media_hw_probe *probe)
{
    (void)self;
#ifdef __ANDROID__
    probe_android(probe);
#else
    (void)probe;
#endif
}
