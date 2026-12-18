/* zimage demo: round-trip a small image through QOI, TGA, and BMP. */
#include "zimage/zimage.h"

#include <stdio.h>
#include <string.h>

enum { W = 16, H = 16, N = W * H };

static void fill(uint8_t *px)
{
    size_t i;
    for (i = 0; i < N; i++) {
        px[i * 4u] = (uint8_t)(i * 3u);
        px[i * 4u + 1u] = (uint8_t)(200u - (i & 31u));
        px[i * 4u + 2u] = 40u;
        px[i * 4u + 3u] = 255u;
    }
}

static int round_qoi(const uint8_t *px)
{
    uint8_t enc[N * 5u + 64u];
    uint8_t dec[N * 4u];
    struct zimg_info info;
    struct zimg_diff diff;
    size_t n = 0;
    if (zimg_qoi_encode(px, W, H, 4u, 0u, enc, sizeof enc, &n) != ZIMG_OK) return 1;
    if (zimg_qoi_decode(enc, n, dec, sizeof dec, &info) != ZIMG_OK) return 1;
    if (memcmp(px, dec, N * 4u) != 0) return 1;
    if (zimg_compare(px, dec, N, 4, &diff) != ZIMG_OK) return 1;
    if (diff.mse > 0.0 || diff.mse < 0.0) return 1;
    printf("qoi %zu\n", n);
    return 0;
}

static int round_tga(const uint8_t *px)
{
    uint8_t enc[N * 5u + 64u];
    uint8_t dec[N * 4u];
    struct zimg_info info;
    size_t n = 0;
    if (zimg_tga_encode(px, W, H, 32, 1, ZIMG_TOP_DOWN, enc, sizeof enc, &n) != ZIMG_OK)
        return 1;
    if (zimg_tga_decode(enc, n, dec, sizeof dec, &info) != ZIMG_OK) return 1;
    if (memcmp(px, dec, N * 4u) != 0) return 1;
    return 0;
}

static int round_bmp(const uint8_t *px)
{
    uint8_t enc[N * 4u + 128u];
    uint8_t dec[N * 4u];
    struct zimg_info info;
    size_t n = 0;
    if (zimg_bmp_encode(px, W, H, 24, enc, sizeof enc, &n) != ZIMG_OK) return 1;
    if (zimg_bmp_decode(enc, n, dec, sizeof dec, &info) != ZIMG_OK) return 1;
    if (memcmp(px, dec, N * 4u) != 0) return 1;
    printf("digest %llu\n", (unsigned long long)zimg_digest(px, N * 4u));
    return 0;
}

int main(void)
{
    uint8_t px[N * 4u];
    fill(px);
    if (round_qoi(px) || round_tga(px) || round_bmp(px)) {
        fprintf(stderr, "zimage failed\n");
        return 1;
    }
    puts("zimage ok");
    return 0;
}
