/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Minimal PNG encoder in pure C23, with optional zlib compression.
 * Implements CRC32, Adler32, and DEFLATE (stored blocks) natively.
 * Produces valid PNG files per ISO/IEC 15948 / RFC 2083. */

#include "util/png_writer.h"

#include "base/serialize_le.h"
#ifdef ZCL_PNG_USE_ZLIB
#include <limits.h>
#include <zlib.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "util/safe_alloc.h"

static void png_release_buffer(void *buffer)
{
    free(buffer);
}

/* ── CRC32 (PNG uses ISO 3309 / ITU-T V.42 polynomial) ─────── */

/* CRC-32/ISO-HDLC, reflected polynomial 0xedb88320. Immutable at startup. */
static const uint32_t crc32_table[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau,
    0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
    0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u,
    0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
    0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu,
    0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu,
    0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
    0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u,
    0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
    0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u,
    0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u,
    0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
    0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u,
    0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
    0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au,
    0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u,
    0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
    0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu,
    0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
    0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu,
    0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u,
    0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
    0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u,
    0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
    0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u,
    0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u,
    0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
    0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au,
    0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
    0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u,
    0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu,
    0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
    0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu,
    0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
    0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u,
    0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u,
    0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
    0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u,
    0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
    0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u,
    0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au,
    0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
    0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u,
    0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
    0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu,
    0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu,
    0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
    0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u,
    0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
    0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u,
    0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u,
    0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
    0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u,
    0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du,
};

static uint32_t crc32_update(uint32_t crc, const uint8_t *data, size_t len)
{
    crc ^= 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++)
        crc = crc32_table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFU;
}

/* ── Adler32 (used inside zlib wrapper for DEFLATE stream) ──── */

static uint32_t png_adler32(const uint8_t *data, size_t len)
{
    uint32_t a = 1, b = 0;
    /* Starting below 65521, 4096 bytes of 0xff keep both sums in uint32_t.
     * Reduce once per chunk so each pixel byte needs only two additions. */
    while (len > 0) {
        size_t count = len < 4096u ? len : 4096u;
        for (size_t i = 0; i < count; i++) {
            a += data[i];
            b += a;
        }
        a %= 65521u;
        b %= 65521u;
        data += count;
        len -= count;
    }
    return (b << 16) | a;
}

/* ── PNG chunk writer ───────────────────────────────────────── */

static bool write_chunk(FILE *f, const char type[4],
                        const uint8_t *data, uint32_t len)
{
    uint8_t hdr[4];
    zcl_write_u32_be(hdr, len);
    if (fwrite(hdr, 1, 4, f) != 4) return false;
    if (fwrite(type, 1, 4, f) != 4) return false;

    uint32_t crc = crc32_update(0, (const uint8_t *)type, 4);
    if (len > 0) {
        if (fwrite(data, 1, len, f) != len) return false;
        crc = crc32_update(crc, data, len);
    }

    uint8_t crc_buf[4];
    zcl_write_u32_be(crc_buf, crc);
    if (fwrite(crc_buf, 1, 4, f) != 4) return false;
    return true;
}

static void encode_chunk(uint8_t **cursor, const char type[4],
                         const uint8_t *data, uint32_t len)
{
    zcl_write_u32_be(*cursor, len);
    *cursor += 4;
    memcpy(*cursor, type, 4u);
    uint32_t crc = crc32_update(0, (const uint8_t *)type, 4u);
    *cursor += 4;
    if (len > 0) {
        memcpy(*cursor, data, len);
        crc = crc32_update(crc, data, len);
        *cursor += len;
    }
    zcl_write_u32_be(*cursor, crc);
    *cursor += 4;
}

/* ── DEFLATE stored blocks inside zlib wrapper ──────────────── */

/* Pre-flight the encoded size before any pixel byte is touched. This is
 * the single overflow authority for both the buffer-encode path
 * (png_encode_channels, which has a caller cap to protect) and the
 * FILE* path (png_write_channels): row_bytes = w * channels,
 * filtered_len = h * (1 + row_bytes), and the stored-block count all
 * grow without bound from caller-supplied dimensions, and on 64-bit the
 * unguarded product wraps size_t. */
static bool png_layout_sizes(uint32_t width, uint32_t height,
                               size_t channels, size_t *idat_len,
                               size_t *png_len)
{
    if (width == 0 || height == 0 ||
        channels == 0 || width > SIZE_MAX / channels)
        return false;
    size_t row_bytes = (size_t)width * channels;
    if (row_bytes == SIZE_MAX || height > SIZE_MAX / (row_bytes + 1u))
        return false;
    size_t filtered_len = (size_t)height * (row_bytes + 1u);
    size_t blocks = filtered_len / 65535u +
                    (filtered_len % 65535u != 0 ? 1u : 0u);
    if (filtered_len > SIZE_MAX - 6u) return false;
    if (blocks > (SIZE_MAX - filtered_len - 6u) / 5u)
        return false;
    size_t idat = 2u + blocks * 5u + filtered_len + 4u;
    if (idat > INT32_MAX || idat > SIZE_MAX - 57u)
        return false;
    *idat_len = idat;
    *png_len = 57u + idat;
    return true;
}

static bool png_encoded_layout(uint32_t width, uint32_t height,
                               size_t channels, size_t *idat_len,
                               size_t *png_len)
{
    if (idat_len) *idat_len = 0;
    if (png_len) *png_len = 0;
    if (!idat_len || !png_len) return false;
    /* PNG dimensions and chunk lengths are limited to 2^31 - 1. */
    if (width > INT32_MAX || height > INT32_MAX) return false;
    return png_layout_sizes(width, height, channels, idat_len, png_len);
}

/* Build the raw filtered scanline data (filter byte 0 = None per row),
 * then wrap in zlib format with stored DEFLATE blocks (type 00).
 *
 * zlib format: [CMF][FLG] [DEFLATE blocks...] [Adler32]
 * Stored block: [BFINAL|BTYPE=00] [LEN_LE16] [NLEN_LE16] [data...]
 * Max stored block payload: 65535 bytes. */

/* Copy pixel rows into the filtered buffer, one filter byte (None) per
 * row. Only called after the size authority accepted the dimensions. */
static void png_fill_filtered_rows(uint8_t *filtered,
                                   const uint8_t *pixels, uint32_t h,
                                   size_t row_bytes)
{
    for (uint32_t y = 0; y < h; y++) {
        filtered[y * (1 + row_bytes)] = 0x00; /* filter: None */
        memcpy(&filtered[y * (1 + row_bytes) + 1],
               &pixels[y * row_bytes], row_bytes);
    }
}

/* Emit the zlib header, the stored-DEFLATE blocks over the filtered
 * data, and the Adler32 trailer. Returns false if the emitted length
 * would exceed idat_cap. */
static bool png_emit_stored_idat(uint8_t *idat, size_t idat_cap,
                                 const uint8_t *filtered, size_t filtered_len,
                                 uint32_t adler)
{
    size_t max_block = 65535;
    size_t num_blocks = filtered_len / max_block + (filtered_len % max_block != 0);
    if (num_blocks == 0) num_blocks = 1;
    size_t idat_len = 2 + num_blocks * 5 + filtered_len + 4;
    if (idat_len > idat_cap)
        return false;

    size_t pos = 0;

    /* zlib header: CMF=0x78 (deflate, window=32768), FLG=0x01 (no dict, level 0)
     * CMF*256+FLG must be divisible by 31: 0x78*256+0x01 = 30721, 30721%31=0 */
    idat[pos++] = 0x78;
    idat[pos++] = 0x01;

    /* Stored DEFLATE blocks */
    size_t remaining = filtered_len;
    size_t src_pos = 0;
    for (size_t blk = 0; blk < num_blocks; blk++) {
        size_t payload = remaining;
        if (payload > max_block) payload = max_block;
        bool is_final = (blk == num_blocks - 1);

        idat[pos++] = is_final ? 0x01 : 0x00; /* BFINAL | BTYPE=00 */
        zcl_write_u16_le(&idat[pos], (uint16_t)payload); pos += 2;
        zcl_write_u16_le(&idat[pos], (uint16_t)(~payload & 0xFFFF)); pos += 2;

        memcpy(&idat[pos], &filtered[src_pos], payload);
        pos += payload;
        src_pos += payload;
        remaining -= payload;
    }

    /* Adler32 checksum (big-endian) */
    zcl_write_u32_be(&idat[pos], adler);
    pos += 4;
    return pos == idat_len;
}

#ifdef ZCL_PNG_USE_ZLIB
static uint8_t *png_compress_idat(const uint8_t *filtered, size_t filtered_len,
                                  size_t *out_len)
{
    if (filtered_len > ULONG_MAX) return NULL;
    uLongf cap = compressBound((uLong)filtered_len);
    if (cap > INT32_MAX || cap > SIZE_MAX) return NULL;
    uint8_t *idat = zcl_malloc((size_t)cap, "png_idat");
    if (!idat) return NULL;
    uLongf len = cap;
    if (compress2(idat, &len, filtered, (uLong)filtered_len, Z_BEST_SPEED) != Z_OK ||
        len > INT32_MAX) {
        png_release_buffer(idat);
        return NULL;
    }
    *out_len = (size_t)len;
    return idat;
}
#endif

static uint8_t *stored_idat(uint8_t *filtered, size_t filtered_len,
                            bool empty_image, size_t layout_idat, size_t *out_len)
{
    uint32_t adler = png_adler32(filtered, filtered_len);
    size_t max_block = 65535;
    size_t num_blocks = filtered_len / max_block + (filtered_len % max_block != 0);
    if (num_blocks == 0) num_blocks = 1;
    size_t idat_len = 2 + num_blocks * 5 + filtered_len + 4;
    uint8_t *idat = zcl_malloc(idat_len, "png_idat");
    if (!idat) { png_release_buffer(filtered); return NULL; }
    bool emitted = png_emit_stored_idat(idat, idat_len, filtered, filtered_len, adler);
    png_release_buffer(filtered);
    if (!emitted || (!empty_image && idat_len != layout_idat)) {
        png_release_buffer(idat);
        return NULL;
    }
    *out_len = idat_len;
    return idat;
}

static uint8_t *build_idat_channels(const uint8_t *pixels, uint32_t w,
                                    uint32_t h, size_t channels,
                                    size_t *out_len)
{
    if (out_len) *out_len = 0;
    if (!pixels || !out_len || channels == 0)
        return NULL;

    /* Preserve the white-box 0x0 empty-stored-block IDAT. Public entry
     * points reject zero dimensions; every nonempty IDAT uses the shared
     * checked layout before allocation or pixel access. */
    const bool empty_image = (w == 0 && h == 0);
    size_t layout_idat = 0, layout_png = 0;
    if (!empty_image &&
        !png_encoded_layout(w, h, channels, &layout_idat, &layout_png))
        return NULL;

    size_t row_bytes = (size_t)w * channels;
    size_t filtered_len = (size_t)h * (1 + row_bytes);
    uint8_t *filtered = zcl_malloc(filtered_len, "png_filtered");
    if (!filtered) return NULL;
    png_fill_filtered_rows(filtered, pixels, h, row_bytes);

#ifdef ZCL_PNG_USE_ZLIB
    /* A compression failure is not a stored-block success: the caller sees
     * refusal and its buffer is left untouched. */
    if (!empty_image) {
        uint8_t *compressed = png_compress_idat(filtered, filtered_len, out_len);
        png_release_buffer(filtered);
        return compressed;
    }
#endif
    return stored_idat(filtered, filtered_len, empty_image, layout_idat, out_len);
}

static bool png_encode_layout(const uint8_t *pixels, uint32_t width,
                              uint32_t height, size_t channels, size_t *written,
                              size_t *idat_len, size_t *required)
{
    if (written) *written = 0;
    return pixels && written &&
        png_encoded_layout(width, height, channels, idat_len, required);
}

static bool png_encode_channels(
    const uint8_t *pixels, uint32_t width, uint32_t height,
    size_t channels, uint8_t color_type,
    uint8_t *output, size_t output_cap, size_t *written)
{
    size_t expected_idat = 0, required = 0;
    if (!png_encode_layout(pixels, width, height, channels, written,
                            &expected_idat, &required))
        return false;
    *written = required;
#ifndef ZCL_PNG_USE_ZLIB
    if (!output) return true;
    if (output_cap < required) return false;
#endif
    size_t idat_len = 0;
    uint8_t *idat = build_idat_channels(
        pixels, width, height, channels, &idat_len);
    if (!idat) {
        *written = 0;
        return false;
    }
#ifdef ZCL_PNG_USE_ZLIB
    if (idat_len > SIZE_MAX - 57u) {
        png_release_buffer(idat);
        *written = 0;
        return false;
    }
    required = 57u + idat_len;
    *written = required;
    if (!output || output_cap < required) {
        png_release_buffer(idat);
        return !output;
    }
#else
    if (idat_len != expected_idat) {
        png_release_buffer(idat);
        *written = 0;
        return false;
    }
#endif
    static const uint8_t signature[8] = {137,80,78,71,13,10,26,10};
    uint8_t *cursor = output;
    memcpy(cursor, signature, sizeof(signature));
    cursor += sizeof(signature);
    uint8_t ihdr[13] = {0};
    zcl_write_u32_be(ihdr, width);
    zcl_write_u32_be(ihdr + 4u, height);
    ihdr[8] = 8u;
    ihdr[9] = color_type;
    encode_chunk(&cursor, "IHDR", ihdr, sizeof(ihdr));
    encode_chunk(&cursor, "IDAT", idat, (uint32_t)idat_len);
    encode_chunk(&cursor, "IEND", NULL, 0u);
    png_release_buffer(idat);
    bool ok = (size_t)(cursor - output) == required;
    if (!ok) *written = 0;
    return ok;
}

/* ── Public API ─────────────────────────────────────────────── */

static bool png_write_arguments(const char *path, const uint8_t *pixels,
                                 uint32_t width, uint32_t height)
{
    return path && path[0] && pixels && width != 0 && height != 0;
}

static bool png_write_channels(const char *path, const uint8_t *pixels,
                               uint32_t width, uint32_t height,
                               size_t channels, uint8_t color_type)
{
    if (!png_write_arguments(path, pixels, width, height))
        return false;

    /* Refuse absurd dimensions (and size overflow) before creating the
     * file, so a refusal never leaves a truncated PNG behind. */
    size_t idat_len = 0;
    uint8_t *idat = build_idat_channels(pixels, width, height, channels,
                                        &idat_len);
    if (!idat) return false;

    FILE *f = fopen(path, "wb");
    if (!f) goto cleanup;

    /* PNG signature */
    static const uint8_t sig[8] = {137,80,78,71,13,10,26,10};
    if (fwrite(sig, 1, 8, f) != 8) goto cleanup;

    /* IHDR: 8-bit packed RGB/RGBA, no interlace. */
    uint8_t ihdr[13];
    zcl_write_u32_be(&ihdr[0], width);
    zcl_write_u32_be(&ihdr[4], height);
    ihdr[8] = 8;   /* bit depth */
    ihdr[9] = color_type;
    ihdr[10] = 0;  /* compression */
    ihdr[11] = 0;  /* filter */
    ihdr[12] = 0;  /* interlace */
    if (!write_chunk(f, "IHDR", ihdr, 13)) goto cleanup;

    /* IDAT: compressed image data */
    bool ok = write_chunk(f, "IDAT", idat, (uint32_t)idat_len);
    if (!ok) goto cleanup;

    /* IEND */
    if (!write_chunk(f, "IEND", NULL, 0)) goto cleanup;

    ok = true;
    goto finish;

cleanup:
    ok = false;
finish:
    png_release_buffer(idat);
    if (f && fclose(f) != 0) ok = false;
    return ok;
}

bool png_write_rgb(const char *path, const uint8_t *pixels,
                   uint32_t width, uint32_t height)
{
    return png_write_channels(path, pixels, width, height, 3u, 2u);
}

bool png_write_rgba(const char *path, const uint8_t *pixels,
                    uint32_t width, uint32_t height)
{
    return png_write_channels(path, pixels, width, height, 4u, 6u);
}

bool png_encode_rgb(const uint8_t *pixels, uint32_t width, uint32_t height,
                    uint8_t *output, size_t output_cap, size_t *written)
{
    return png_encode_channels(
        pixels, width, height, 3u, 2u, output, output_cap, written);
}

bool png_encode_rgba(const uint8_t *pixels, uint32_t width, uint32_t height,
                     uint8_t *output, size_t output_cap, size_t *written)
{
    return png_encode_channels(
        pixels, width, height, 4u, 6u, output, output_cap, written);
}
