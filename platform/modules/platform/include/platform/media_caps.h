/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Probe, negotiate and serialize bounded peer media capabilities.
 */
#ifndef Z23_PLATFORM_MEDIA_CAPS_H
#define Z23_PLATFORM_MEDIA_CAPS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#if defined(__linux__) && !defined(__ANDROID__)
#include <stdio.h>
#include <sys/stat.h>
#endif

/* Slot order is both the v1 wire order and the final backend tie breaker. */
enum platform_media_backend {
    PLATFORM_MEDIA_NVENC_NVDEC, PLATFORM_MEDIA_QSV, PLATFORM_MEDIA_AMF,
    PLATFORM_MEDIA_VIDEOTOOLBOX, PLATFORM_MEDIA_MEDIACODEC,
    PLATFORM_MEDIA_SOFTWARE, PLATFORM_MEDIA_COUNT
};

enum {
    PLATFORM_MEDIA_AV1 = 1, PLATFORM_MEDIA_H264 = 2, PLATFORM_MEDIA_OPUS = 4,
    PLATFORM_MEDIA_8BIT = 1, PLATFORM_MEDIA_10BIT = 2,
    PLATFORM_MEDIA_LOW_LATENCY = 1, PLATFORM_MEDIA_ZERO_COPY = 2,
    PLATFORM_MEDIA_WIRE_SIZE = 64, PLATFORM_MEDIA_MAX_ADAPTERS = 32
};

/* Advertise only the common envelope guaranteed for every listed video mode.
 * Empty and audio-only slots have zero video metadata. */
struct platform_media_profile {
    uint8_t encode, decode, depths, flags;
    uint16_t max_width, max_height, max_fps;
};

struct platform_media_caps {
    struct platform_media_profile backend[PLATFORM_MEDIA_COUNT];
};

static inline bool platform_media_profile_valid(struct platform_media_profile p)
{
    unsigned codecs = p.encode | p.decode;
    if ((codecs & ~7u) || (p.depths & ~3u) || (p.flags & ~3u))
        return false;
    if (!(codecs & (PLATFORM_MEDIA_AV1 | PLATFORM_MEDIA_H264)))
        return !(p.depths | p.flags | p.max_width | p.max_height | p.max_fps);
    return p.depths && p.max_width && p.max_width <= 16384 &&
           p.max_height && p.max_height <= 16384 && p.max_fps && p.max_fps <= 480;
}

static inline bool platform_media_valid(const struct platform_media_caps *caps)
{
    if (!caps)
        return false;
    for (unsigned i = 0; i < PLATFORM_MEDIA_COUNT; ++i)
        if (!platform_media_profile_valid(caps->backend[i]))
            return false;
    return true;
}

enum platform_media_source {
    PLATFORM_MEDIA_NONE, PLATFORM_MEDIA_LINUX_NVIDIA, PLATFORM_MEDIA_LINUX_DRM,
    PLATFORM_MEDIA_DXGI, PLATFORM_MEDIA_DARWIN_ARM64, PLATFORM_MEDIA_DARWIN_INTEL,
    PLATFORM_MEDIA_ANDROID
};

struct platform_media_adapter {
    enum platform_media_source source;
    uint16_t vendor;
    struct platform_media_profile confirmed;
};

/* Trusted local inventory only. Return zero for a missing slot. No driver,
 * shell or transport calls are required. Supply the actual software envelope
 * (possibly empty) when advertising on behalf of a codec implementation. */
struct platform_media_probe_ops {
    void *ctx;
    struct platform_media_adapter (*adapter)(void *ctx, unsigned index);
    struct platform_media_profile software;
};

static inline enum platform_media_backend
platform_media_backend_for(struct platform_media_adapter a)
{
    switch (a.source) {
    case PLATFORM_MEDIA_LINUX_NVIDIA: return PLATFORM_MEDIA_NVENC_NVDEC;
    case PLATFORM_MEDIA_LINUX_DRM:
    case PLATFORM_MEDIA_DXGI:
        switch (a.vendor) {
        case 0x10de: return PLATFORM_MEDIA_NVENC_NVDEC;
        case 0x8086: return PLATFORM_MEDIA_QSV;
        case 0x1002: return PLATFORM_MEDIA_AMF;
        default: return PLATFORM_MEDIA_COUNT;
        }
    case PLATFORM_MEDIA_DARWIN_ARM64:
    case PLATFORM_MEDIA_DARWIN_INTEL: return PLATFORM_MEDIA_VIDEOTOOLBOX;
    case PLATFORM_MEDIA_ANDROID: return PLATFORM_MEDIA_MEDIACODEC;
    default: return PLATFORM_MEDIA_COUNT;
    }
}

#if defined(__linux__) && !defined(__ANDROID__)
static inline uint16_t platform_media_drm_vendor(unsigned node)
{
    char path[96], value[7] = {0};
    int n = snprintf(path, sizeof(path), "/sys/class/drm/renderD%u/device/vendor", node);
    if (n < 0 || (size_t)n >= sizeof(path))
        return 0;
    FILE *file = fopen(path, "r");
    if (!file)
        return 0;
    size_t bytes = fread(value, 1, 6, file);
    if (fclose(file) || bytes != 6)
        return 0;
    if (!strcmp(value, "0x1002")) return 0x1002;
    if (!strcmp(value, "0x8086")) return 0x8086;
    if (!strcmp(value, "0x10de")) return 0x10de;
    return 0;
}
#endif

static inline struct platform_media_adapter
platform_media_local_adapter(void *ctx, unsigned index)
{
    (void)ctx;
    struct platform_media_adapter a = {0};
#if defined(__ANDROID__)
    if (!index) a.source = PLATFORM_MEDIA_ANDROID;
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(__arm64__))
    if (!index) a.source = PLATFORM_MEDIA_DARWIN_ARM64;
#elif defined(__APPLE__) && defined(__x86_64__)
    if (!index) a.source = PLATFORM_MEDIA_DARWIN_INTEL;
#elif defined(__linux__)
    char path[64];
    struct stat st;
    unsigned node = index / 2;
    bool drm = index % 2;
    int n = snprintf(path, sizeof(path), drm ? "/dev/dri/renderD%u" : "/dev/nvidia%u",
                     drm ? 128 + node : node);
    if (n > 0 && (size_t)n < sizeof(path) && !stat(path, &st) && S_ISCHR(st.st_mode)) {
        a.source = drm ? PLATFORM_MEDIA_LINUX_DRM : PLATFORM_MEDIA_LINUX_NVIDIA;
        if (drm) a.vendor = platform_media_drm_vendor(128 + node);
    }
#else
    (void)index; /* Windows callers supply DXGI observations through ops. */
#endif
    return a;
}

/* Return a local candidate bitset, never serialized. Device presence cannot
 * establish driver availability or codec support. NULL ops reports only
 * candidates. Only an explicit provider can confirm codec support. */
static inline unsigned platform_media_probe(const struct platform_media_probe_ops *ops,
                                            struct platform_media_caps *out)
{
    const struct platform_media_probe_ops defaults = {
        .adapter = platform_media_local_adapter
    };
    if (!out) return 0;
    if (!ops) ops = &defaults;
    *out = (struct platform_media_caps){0};
    if (platform_media_profile_valid(ops->software))
        out->backend[PLATFORM_MEDIA_SOFTWARE] = ops->software;
    unsigned candidates = 0;
    for (unsigned i = 0; ops->adapter && i < PLATFORM_MEDIA_MAX_ADAPTERS; ++i) {
        struct platform_media_adapter a = ops->adapter(ops->ctx, i);
        enum platform_media_backend b = platform_media_backend_for(a);
        if (b == PLATFORM_MEDIA_COUNT) continue;
        candidates |= 1u << b;
        /* Keep the first confirmed adapter intact. Unioning two devices
         * could fabricate a duplex mode supported by neither. */
        struct platform_media_profile *p = &out->backend[b];
        if (!(p->encode | p->decode) && platform_media_profile_valid(a.confirmed))
            *p = a.confirmed;
    }
    return candidates;
}

enum platform_media_policy { PLATFORM_MEDIA_INTERACTIVE, PLATFORM_MEDIA_BULK };
enum platform_media_reason {
    PLATFORM_MEDIA_OK, PLATFORM_MEDIA_INVALID, PLATFORM_MEDIA_NO_OPUS,
    PLATFORM_MEDIA_NO_VIDEO
};

struct platform_media_choice {
    enum platform_media_reason reason;
    enum platform_media_backend local, remote;
    uint8_t video, audio, depths;
    uint16_t width, height, fps;
};

static inline bool platform_media_has_opus(const struct platform_media_caps *caps)
{
    unsigned encode = 0, decode = 0;
    for (unsigned i = 0; i < PLATFORM_MEDIA_COUNT; ++i) {
        encode |= caps->backend[i].encode;
        decode |= caps->backend[i].decode;
    }
    return (encode & decode & PLATFORM_MEDIA_OPUS) != 0;
}

/* Duplex video on one backend per endpoint. Prefer local hardware, then
 * interactive low latency at both ends, AV1, then remote hardware. */
static inline unsigned platform_media_rank(struct platform_media_profile a,
                                           struct platform_media_profile b,
                                           enum platform_media_policy policy,
                                           unsigned i, unsigned j, uint8_t codec)
{
    return 1u + 8u * (i != PLATFORM_MEDIA_SOFTWARE) +
           4u * (policy == PLATFORM_MEDIA_INTERACTIVE &&
                 (a.flags & b.flags & PLATFORM_MEDIA_LOW_LATENCY)) +
           2u * (codec == PLATFORM_MEDIA_AV1) + (j != PLATFORM_MEDIA_SOFTWARE);
}

static inline uint16_t platform_media_min(uint16_t a, uint16_t b)
{
    return a < b ? a : b;
}

static inline struct platform_media_choice
platform_media_negotiate(const struct platform_media_caps *local,
                         const struct platform_media_caps *remote,
                         enum platform_media_policy policy)
{
    struct platform_media_choice best = {.reason = PLATFORM_MEDIA_INVALID,
        .local = PLATFORM_MEDIA_COUNT, .remote = PLATFORM_MEDIA_COUNT};
    if (!platform_media_valid(local) || !platform_media_valid(remote) ||
        (policy != PLATFORM_MEDIA_INTERACTIVE && policy != PLATFORM_MEDIA_BULK))
        return best;
    best.reason = PLATFORM_MEDIA_NO_OPUS;
    if (!platform_media_has_opus(local) || !platform_media_has_opus(remote))
        return best;
    best.reason = PLATFORM_MEDIA_NO_VIDEO;
    unsigned score = 0;
    for (unsigned i = 0; i < PLATFORM_MEDIA_COUNT; ++i) {
        struct platform_media_profile a = local->backend[i];
        for (unsigned j = 0; j < PLATFORM_MEDIA_COUNT; ++j) {
            struct platform_media_profile b = remote->backend[j];
            unsigned common = a.encode & a.decode & b.encode & b.decode;
            if (!(common & 3u) || !(a.depths & b.depths)) continue;
            uint8_t codec = common & PLATFORM_MEDIA_AV1 ? PLATFORM_MEDIA_AV1 : PLATFORM_MEDIA_H264;
            unsigned rank = platform_media_rank(a, b, policy, i, j, codec);
            if (rank <= score) continue;
            score = rank;
            best = (struct platform_media_choice){
                PLATFORM_MEDIA_OK, i, j, codec, PLATFORM_MEDIA_OPUS, a.depths & b.depths,
                platform_media_min(a.max_width, b.max_width),
                platform_media_min(a.max_height, b.max_height),
                platform_media_min(a.max_fps, b.max_fps)
            };
        }
    }
    return best;
}

/* v1: version, three reserved zeros, six 10-byte profiles in slot order.
 * Outer transport supplies integrity. Decode commits only a valid snapshot. */
static_assert(4 + 10 * PLATFORM_MEDIA_COUNT == PLATFORM_MEDIA_WIRE_SIZE);

static inline bool platform_media_encode(const struct platform_media_caps *caps,
                                        uint8_t *wire, size_t size)
{
    if (!wire || size != PLATFORM_MEDIA_WIRE_SIZE || !platform_media_valid(caps))
        return false;
    wire[0] = 1;
    wire[1] = wire[2] = wire[3] = 0;
    for (unsigned i = 0; i < PLATFORM_MEDIA_COUNT; ++i) {
        struct platform_media_profile p = caps->backend[i];
        uint8_t *w = wire + 4 + 10 * i;
        w[0] = p.encode;
        w[1] = p.decode;
        w[2] = p.depths;
        w[3] = p.flags;
        w[4] = p.max_width >> 8;
        w[5] = (uint8_t)p.max_width;
        w[6] = p.max_height >> 8;
        w[7] = (uint8_t)p.max_height;
        w[8] = p.max_fps >> 8;
        w[9] = (uint8_t)p.max_fps;
    }
    return true;
}

static inline bool platform_media_decode(const uint8_t *wire, size_t size,
                                        struct platform_media_caps *out)
{
    if (!out || !wire || size != PLATFORM_MEDIA_WIRE_SIZE ||
        wire[0] != 1 || wire[1] || wire[2] || wire[3])
        return false;
    struct platform_media_caps caps = {0};
    for (unsigned i = 0; i < PLATFORM_MEDIA_COUNT; ++i) {
        const uint8_t *w = wire + 4 + 10 * i;
        caps.backend[i] = (struct platform_media_profile){
            w[0], w[1], w[2], w[3], (w[4] << 8) | w[5],
            (w[6] << 8) | w[7], (w[8] << 8) | w[9]
        };
    }
    if (!platform_media_valid(&caps)) return false;
    *out = caps;
    return true;
}
#endif
