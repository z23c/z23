/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: Define the portable contract for probing local codec capabilities.
 */
#ifndef ZCL_PORTS_MEDIA_HW_PORT_H
#define ZCL_PORTS_MEDIA_HW_PORT_H

#include <stddef.h>
#include <stdint.h>

enum media_hw_status {
    MEDIA_HW_OK, MEDIA_HW_PARTIAL, MEDIA_HW_UNAVAILABLE,
    MEDIA_HW_PERMISSION_DENIED, MEDIA_HW_BUSY, MEDIA_HW_UNSUPPORTED,
    MEDIA_HW_INVALID_ARG, MEDIA_HW_ERR
};

enum media_codec { MEDIA_CODEC_AV1, MEDIA_CODEC_H264, MEDIA_CODEC_OPUS };
enum media_direction { MEDIA_DIR_ENCODE, MEDIA_DIR_DECODE };
enum media_backend {
    MEDIA_BACKEND_NVENC, MEDIA_BACKEND_NVDEC, MEDIA_BACKEND_QSV,
    MEDIA_BACKEND_AMF, MEDIA_BACKEND_VAAPI, MEDIA_BACKEND_VIDEOTOOLBOX,
    MEDIA_BACKEND_MEDIACODEC, MEDIA_BACKEND_MEDIA_FOUNDATION,
    MEDIA_BACKEND_SOFTWARE, MEDIA_BACKEND_COUNT
};
enum media_impl_kind {
    MEDIA_IMPL_UNKNOWN, MEDIA_IMPL_HARDWARE, MEDIA_IMPL_SOFTWARE
};
enum media_evidence {
    MEDIA_EVIDENCE_ENUMERATED, MEDIA_EVIDENCE_CONFIGURED, MEDIA_EVIDENCE_VERIFIED
};
enum media_tri_state { MEDIA_UNKNOWN, MEDIA_NO, MEDIA_YES };

enum media_profile_flags {
    MEDIA_PROFILE_AV1_MAIN = 1u << 0,
    MEDIA_PROFILE_AV1_HIGH = 1u << 1,
    MEDIA_PROFILE_AV1_PROFESSIONAL = 1u << 2,
    MEDIA_PROFILE_H264_BASELINE = 1u << 3,
    MEDIA_PROFILE_H264_CONSTRAINED_BASELINE = 1u << 4,
    MEDIA_PROFILE_H264_MAIN = 1u << 5,
    MEDIA_PROFILE_H264_HIGH = 1u << 6,
    MEDIA_PROFILE_H264_HIGH10 = 1u << 7,
    MEDIA_PROFILE_H264_HIGH422 = 1u << 8,
    MEDIA_PROFILE_H264_HIGH444_PREDICTIVE = 1u << 9,
    MEDIA_PROFILE_H264_MULTIVIEW_HIGH = 1u << 10,
    MEDIA_PROFILE_H264_STEREO_HIGH = 1u << 11
};
enum media_pixel_format_flags { MEDIA_PIXEL_YUV420 = 1u << 0 };
enum media_bit_depth_mask {
    MEDIA_BIT_DEPTH_8 = 1u << 0, MEDIA_BIT_DEPTH_10 = 1u << 1,
    MEDIA_BIT_DEPTH_12 = 1u << 2
};
enum media_surface_flags {
    MEDIA_SURF_DMABUF = 1u << 0, MEDIA_SURF_IOSURFACE = 1u << 1,
    MEDIA_SURF_D3D11 = 1u << 2, MEDIA_SURF_AHARDWAREBUFFER = 1u << 3
};

#define MEDIA_DEVICE_UNKNOWN UINT32_MAX

struct media_hw_capability_row {
    enum media_codec codec;
    enum media_direction direction;
    enum media_backend backend;
    enum media_impl_kind impl_kind;
    enum media_evidence evidence;
    uint32_t device_ordinal;
    uint32_t profile_flags;
    uint32_t pixel_format_flags;
    uint32_t bit_depth_mask;
    uint32_t max_width;
    uint32_t max_height;
    uint32_t max_fps_num;
    uint32_t max_fps_den;
    uint32_t sample_rate_hz;
    uint32_t max_channels;
    enum media_tri_state low_delay;
    enum media_tri_state cbr;
    enum media_tri_state vbr;
    uint32_t surface_import_flags;
    uint32_t surface_export_flags;
    int64_t native_error;
    enum media_hw_status diagnostic_status;
};

struct media_hw_diagnostic {
    enum media_hw_status status;
    int64_t native_error;
    const char *operation; /* Static string. NULL means the backend was not probed. */
};

struct media_hw_probe_result {
    size_t written;
    size_t total;
    bool truncated;
    struct media_hw_diagnostic backends[MEDIA_BACKEND_COUNT];
};

/*
 * Call synchronously on a worker thread. Each call is a fresh snapshot.
 * result is required. rows may be NULL when capacity is zero. The adapter
 * fills up to capacity rows, in stable ascending codec, direction, backend,
 * device and profile order. total counts all discovered rows. truncated is
 * true when written < total. PARTIAL denotes truncation or incomplete probing.
 * No native handles escape. One owner calls destroy after all probes return.
 * destroy clears self and accepts an already cleared self.
 *
 * Numeric capability fields use zero for unknown or inapplicable. Individual
 * maxima are queried bounds and do not imply a jointly usable operating point.
 * A configured row has a native configuration or session. A verified row has
 * processed media. Surface bits require an observed import/export operation.
 */
struct media_hw_port {
    void *self;
    enum media_hw_status (*probe)(void *self,
        struct media_hw_capability_row *rows, size_t capacity,
        struct media_hw_probe_result *result);
    void (*destroy)(void **self);
};

#endif
