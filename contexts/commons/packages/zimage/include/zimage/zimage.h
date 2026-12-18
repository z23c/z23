/* zimage — lossless QOI, TGA, and BMP codecs and pixel checks (C23).
 * Caller-owned buffers only. Apache-2.0.
 */
#ifndef ZIMAGE_H
#define ZIMAGE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum zimg_err {
    ZIMG_OK = 0,
    ZIMG_ERR_NULL = 1,
    ZIMG_ERR_RANGE = 2,
    ZIMG_ERR_FORMAT = 3,
    ZIMG_ERR_TRUNC = 4,
    ZIMG_ERR_OVERFLOW = 5,
    ZIMG_ERR_SMALL = 6
};

enum zimg_orient {
    ZIMG_BOTTOM_UP = 0,
    ZIMG_TOP_DOWN = 1
};

struct zimg_info {
    uint32_t width;
    uint32_t height;
    uint8_t channels;
    uint8_t colorspace;
    uint8_t depth;
    uint8_t orient;
};

struct zimg_diff {
    double mse;
    double psnr;
};

const char *zimg_err_str(int err);

int zimg_qoi_encode(const uint8_t *pix, uint32_t w, uint32_t h,
                    uint8_t channels, uint8_t colorspace,
                    uint8_t *out, size_t cap, size_t *out_len);

int zimg_qoi_decode(const uint8_t *in, size_t in_len,
                    uint8_t *out, size_t cap, struct zimg_info *info);

int zimg_tga_encode(const uint8_t *rgba, uint32_t w, uint32_t h,
                    int depth, int rle, int orient,
                    uint8_t *out, size_t cap, size_t *out_len);

int zimg_tga_decode(const uint8_t *in, size_t in_len,
                    uint8_t *rgba, size_t cap, struct zimg_info *info);

int zimg_bmp_encode(const uint8_t *rgba, uint32_t w, uint32_t h, int depth,
                    uint8_t *out, size_t cap, size_t *out_len);

int zimg_bmp_decode(const uint8_t *in, size_t in_len,
                    uint8_t *rgba, size_t cap, struct zimg_info *info);

int zimg_premultiply(const uint8_t *src, uint8_t *dst, size_t n_pixels);
int zimg_unpremultiply(const uint8_t *src, uint8_t *dst, size_t n_pixels);
int zimg_rgba8_to_linear(const uint8_t *src, float *dst, size_t n_pixels);
int zimg_linear_to_rgba8(const float *src, uint8_t *dst, size_t n_pixels);
int zimg_compare(const uint8_t *a, const uint8_t *b, size_t n_pixels,
                 int channels, struct zimg_diff *out);
uint64_t zimg_digest(const uint8_t *data, size_t n);

#ifdef __cplusplus
}
#endif

#endif
