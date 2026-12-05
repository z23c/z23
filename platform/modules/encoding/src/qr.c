/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: bounded QR matrix encoding and dependency-free RGB rendering. */

#include "encoding/qr.h"
#include "base/safe_alloc.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "../../../vendor/qrcodegen/qrcodegen.h"

static void qr_error(char *error, size_t cap, const char *format, ...)
{
    if (!error || cap == 0) return;
    va_list args;
    va_start(args, format);
    int n = vsnprintf(error, cap, format, args);
    va_end(args);
    if (n < 0) error[0] = '\0';
    else if ((size_t)n >= cap) error[cap - 1] = '\0';
}

bool qr_matrix_backend_available(void)
{
    return true;
}

static bool qr_encoded_width_valid(uint32_t width)
{
    return width != 0 && width <= 177u &&
           (size_t)width <= SIZE_MAX / (size_t)width;
}

static bool qr_payload_size(const char *payload, size_t *len,
                            char *error, size_t error_cap)
{
    if (!payload || !payload[0]) {
        qr_error(error, error_cap, "QR payload must not be empty");
        return false;
    }
    size_t payload_len = 0;
    while (payload_len <= ZCL_QR_MAX_PAYLOAD && payload[payload_len] != '\0')
        ++payload_len;
    if (payload_len > ZCL_QR_MAX_PAYLOAD) {
        qr_error(error, error_cap, "QR payload exceeds %u bytes",
                 ZCL_QR_MAX_PAYLOAD);
        return false;
    }
    *len = payload_len;
    return true;
}

bool qr_matrix_encode(const char *payload, struct qr_matrix *out,
                      char *error, size_t error_cap)
{
    if (!out) {
        qr_error(error, error_cap, "missing QR output matrix");
        return false;
    }
    out->modules = NULL;
    out->width = 0;
    size_t payload_len;
    if (!qr_payload_size(payload, &payload_len, error, error_cap)) return false;

    uint8_t work[qrcodegen_BUFFER_LEN_MAX];
    uint8_t encoded[qrcodegen_BUFFER_LEN_MAX];
    memcpy(work, payload, payload_len);
    if (!qrcodegen_encodeBinary(work, payload_len, encoded,
                                qrcodegen_Ecc_MEDIUM,
                                qrcodegen_VERSION_MIN,
                                qrcodegen_VERSION_MAX,
                                qrcodegen_Mask_AUTO, false)) {
        qr_error(error, error_cap, "QR encoder rejected the payload");
        return false;
    }
    int encoded_width = qrcodegen_getSize(encoded);
    uint32_t width = encoded_width > 0 ? (uint32_t)encoded_width : 0;
    if (!qr_encoded_width_valid(width)) {
        qr_error(error, error_cap, "QR encoder returned an invalid matrix");
        return false;
    }
    size_t count = (size_t)width * (size_t)width;
    uint8_t *modules = zcl_malloc(count, "qr.matrix.modules");
    if (!modules) {
        qr_error(error, error_cap,
                 "QR matrix allocation failed during encode (%zu bytes); "
                 "retry after freeing memory", count);
        return false;
    }
    for (uint32_t y = 0; y < width; y++) {
        for (uint32_t x = 0; x < width; x++) {
            modules[(size_t)y * width + x] =
                qrcodegen_getModule(encoded, (int)x, (int)y) ? 1u : 0u;
        }
    }
    out->modules = modules;
    out->width = width;
    if (error && error_cap > 0) error[0] = '\0';
    return true;
}

void qr_matrix_free(struct qr_matrix *matrix)
{
    if (!matrix) return;
    free(matrix->modules);
    matrix->modules = NULL;
    matrix->width = 0;
}

static unsigned qr_terminal_dark(const struct qr_matrix *matrix, size_t x, size_t y)
{
    if (x < ZCL_QR_QUIET_MODULES || y < ZCL_QR_QUIET_MODULES)
        return 0;
    x -= ZCL_QR_QUIET_MODULES;
    y -= ZCL_QR_QUIET_MODULES;
    return x < matrix->width && y < matrix->width &&
           (matrix->modules[y * matrix->width + x] & 1u);
}

size_t qr_matrix_terminal_capacity(const struct qr_matrix *matrix)
{
    if (!matrix || !matrix->modules || !qr_encoded_width_valid(matrix->width))
        return 0;
    size_t side = matrix->width + 2u * ZCL_QR_QUIET_MODULES;
    size_t rows = (side + 1u) / 2u;
    return rows * (side * 3u + 1u) + 1u;
}

bool qr_matrix_render_terminal(const struct qr_matrix *matrix,
                               char *out, size_t out_cap)
{
    size_t needed = qr_matrix_terminal_capacity(matrix);
    if (!out || !needed || out_cap < needed)
        return false;

    /* Space, upper half, lower half, and full block in UTF-8. */
    static const char *const blocks[] = { " ", "\xe2\x96\x80", "\xe2\x96\x84", "\xe2\x96\x88" };
    size_t side = matrix->width + 2u * ZCL_QR_QUIET_MODULES;
    for (size_t y = 0; y < side; y += 2u) {
        for (size_t x = 0; x < side; x++) {
            unsigned top = qr_terminal_dark(matrix, x, y);
            unsigned bottom = qr_terminal_dark(matrix, x, y + 1u);
            const char *block = blocks[top + 2u * bottom];
            size_t len = strlen(block);
            memcpy(out, block, len);
            out += len;
        }
        *out++ = '\n';
    }
    *out = '\0';
    return true;
}

/* Argument gate + out-param hygiene for qr_matrix_render_rgb. */
static const char *qr_render_args_error(const struct qr_matrix *matrix,
                                 uint32_t scale, uint32_t quiet_modules,
                                 uint8_t **pixels, uint32_t *side)
{
    if (pixels) *pixels = NULL;
    if (side) *side = 0;
    if (!matrix) return "QR matrix: supply a matrix";
    if (!matrix->modules) return "QR matrix.modules: supply module data";
    if (!matrix->width) return "QR matrix.width: use a nonzero width";
    if (!pixels) return "QR pixels: supply an output pointer";
    if (!side) return "QR side: supply an output pointer";
    if (!scale || scale > 64u) return "QR scale: use 1..64";
    if (quiet_modules > 32u) return "QR quiet_modules: use 0..32";
    return NULL;
}

/* Arguments have passed qr_render_args_error. The widened sum and scale
 * product fit uint64_t; bound the side before squaring and RGB expansion. */
static bool qr_render_size(uint32_t width, uint32_t scale,
                           uint32_t quiet_modules, uint32_t *out_side,
                           size_t *out_bytes)
{
    *out_side = 0;
    *out_bytes = 0;
    uint64_t module_side = (uint64_t)width + 2u * quiet_modules;
    uint64_t image_side = module_side * scale;
    if (image_side == 0 || image_side > UINT32_MAX) return false;
    uint64_t area = image_side * image_side;
    if (area > SIZE_MAX / 3u) return false;
    *out_side = (uint32_t)image_side;
    *out_bytes = (size_t)area * 3u;
    return true;
}

bool qr_matrix_render_rgb(const struct qr_matrix *matrix, uint32_t scale,
                          uint32_t quiet_modules, uint8_t **pixels,
                          uint32_t *side, char *error, size_t error_cap)
{
    const char *args_error = qr_render_args_error(matrix, scale, quiet_modules,
                                                 pixels, side);
    if (args_error) {
        qr_error(error, error_cap, "%s", args_error);
        return false;
    }
    uint32_t out_side;
    size_t bytes;
    if (!qr_render_size(matrix->width, scale, quiet_modules,
                        &out_side, &bytes)) {
        qr_error(error, error_cap,
                     "QR render dimensions overflow: width=%" PRIu32
                     " scale=%" PRIu32 " quiet=%" PRIu32
                     "; reduce width or scale",
                     matrix->width, scale, quiet_modules);
        return false;
    }
    uint8_t *rgb = zcl_malloc((size_t)bytes, "qr.render.rgb");
    if (!rgb) {
        qr_error(error, error_cap,
                 "QR render allocation failed: %zu bytes, side=%u; "
                 "retry after freeing memory", bytes, (unsigned)out_side);
        return false;
    }
    memset(rgb, 0xff, (size_t)bytes);
    for (uint32_t my = 0; my < matrix->width; my++) {
        for (uint32_t mx = 0; mx < matrix->width; mx++) {
            if (!(matrix->modules[(size_t)my * matrix->width + mx] & 1u))
                continue;
            uint32_t y0 = (my + quiet_modules) * scale;
            uint32_t x0 = (mx + quiet_modules) * scale;
            for (uint32_t py = 0; py < scale; py++) {
                size_t offset = ((size_t)(y0 + py) * out_side + x0) * 3u;
                memset(rgb + offset, 0, (size_t)scale * 3u);
            }
        }
    }
    *pixels = rgb;
    *side = out_side;
    if (error && error_cap > 0) error[0] = '\0';
    return true;
}
