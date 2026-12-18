/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Hermetic engine tests for the pure PNG encoder helpers in
 * platform/modules/util/src/png_writer.c: CRC32 (crc32_init / crc32_update), Adler32,
 * the big-endian/little-endian byte writers it now calls from the one
 * codec in platform/modules/base (zcl_write_u32_be / zcl_write_u16_le), the
 * PNG chunk framer (write_chunk), the stored-DEFLATE-in-zlib IDAT builder
 * (build_idat), and the public entry point png_write_rgb.
 *
 * Most helpers under test are `static` inside png_writer.c, so this file
 * gets white-box access the same way test_chaos_harness.c and
 * test_postmortem_to_scenario.c do: by #include-ing the .c file directly
 * instead of linking against it.
 *
 * Deterministic only:
 *   - CRC32/Adler32 known-answer vectors were cross-checked against a
 *     from-scratch reference implementation (not png_writer.c's own
 *     tables) computed offline; the constants below are the result.
 *   - build_idat_channels / png_write_rgb / png_write_rgba round trips are verified
 *     with a
 *     from-scratch stored-DEFLATE-in-zlib decoder written in this file
 *     (pngw_inflate_stored) rather than by re-deriving expectations from
 *     the same production code path.
 *   - The two OOM branches inside build_idat are driven with the real
 *     checked-allocation fault-injection hook (zcl_alloc_fault_fail_next),
 *     the same mechanism test_coins.c / test_wallet.c / test_fees_oom.c
 *     already use — not a synthetic stub.
 * No node.db, no live node, no clock, no network. */

#include "test/test_core.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "util/png_writer.h"

/* png_write_rgb has external linkage and platform/modules/util/src/png_writer.c is
 * already compiled + linked into test_zcl as part of the production
 * library (it's the source hodl_controller.c calls to render charts).
 * #include-ing the .c file verbatim to reach its `static` helpers would
 * therefore redefine that externally-linked symbol and fail the link
 * with a duplicate-definition error. Rename it around the include so
 * this translation unit gets its own privately-linked (internal to this
 * TU only, still externally-linked by name but never referenced outside
 * it) copy under a name that can't collide, then call that copy below —
 * it is line-for-line the same production code, just textually renamed
 * by the preprocessor before either the declaration (in png_writer.h) or
 * the definition (in png_writer.c) is compiled. */
#define png_write_rgb pngw_under_test_write_rgb
#define png_write_rgba pngw_under_test_write_rgba
#define png_encode_rgb pngw_under_test_encode_rgb
#define png_encode_rgba pngw_under_test_encode_rgba
#include "../../util/src/png_writer.c"
#undef png_write_rgb
#undef png_write_rgba
#undef png_encode_rgb
#undef png_encode_rgba

#define PNGW_CHECK(name, expr) do {                                  \
    printf("test_png_writer: %s... ", (name));                      \
    if (expr) printf("OK\n");                                        \
    else { printf("FAIL\n"); failures++; }                           \
} while (0)

/* ── Independent (non-production) byte readers ─────────────────────
 * Deliberately NOT calling zcl_write_u32_be/zcl_write_u16_le in reverse,
 * so the chunk/IDAT structural checks below aren't tautological with the
 * writers under test. */
static uint32_t pngw_rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t pngw_rd_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | (uint16_t)(p[1] << 8));
}

/* From-scratch stored-DEFLATE-in-zlib decoder matching the wire format
 * build_idat produces: 2-byte zlib header, one-or-more BTYPE=00 stored
 * blocks, big-endian Adler32 trailer. Returns the decoded length, or
 * SIZE_MAX on any structural violation (including an Adler32 mismatch,
 * checked via the SAME png_adler32() helper under test — legitimate here
 * because png_adler32() already has its own known-answer coverage below;
 * this decoder is testing build_idat's *framing*, not re-deriving
 * Adler32 itself). */
static size_t pngw_inflate_stored(const uint8_t *idat, size_t idat_len,
                                   uint8_t *out, size_t out_cap)
{
    if (idat_len < 2 + 4) return SIZE_MAX;
    if (idat[0] != 0x78 || idat[1] != 0x01) return SIZE_MAX;
    size_t pos = 2;
    size_t out_len = 0;
    bool final_seen = false;
    while (!final_seen) {
        if (pos + 5 > idat_len - 4) return SIZE_MAX;
        uint8_t bfinal_btype = idat[pos++];
        if ((bfinal_btype & 0x06) != 0) return SIZE_MAX; /* only BTYPE=00 */
        bool is_final = (bfinal_btype & 0x01) != 0;
        uint16_t len = pngw_rd_le16(&idat[pos]);
        uint16_t nlen = pngw_rd_le16(&idat[pos + 2]);
        pos += 4;
        if ((uint16_t)(~len & 0xFFFFu) != nlen) return SIZE_MAX;
        if (pos + len > idat_len - 4) return SIZE_MAX;
        if (out_len + len > out_cap) return SIZE_MAX;
        memcpy(out + out_len, idat + pos, len);
        out_len += len;
        pos += len;
        final_seen = is_final;
    }
    if (pos != idat_len - 4) return SIZE_MAX; /* must land exactly on trailer */
    uint32_t stored_adler = pngw_rd_be32(&idat[pos]);
    if (stored_adler != png_adler32(out, out_len)) return SIZE_MAX;
    return out_len;
}

/* Build the PNG-spec-mandated filtered scanline layout (1 filter byte
 * "None" + row bytes, per row) independently of build_idat's own
 * internal loop, as the expected value for content comparisons. */
static void pngw_build_expected_filtered(const uint8_t *pixels, uint32_t w,
                                          uint32_t h, uint8_t *out)
{
    size_t row_bytes = (size_t)w * 3;
    for (uint32_t y = 0; y < h; y++) {
        out[y * (1 + row_bytes)] = 0x00;
        memcpy(&out[y * (1 + row_bytes) + 1], &pixels[y * row_bytes], row_bytes);
    }
}

/* Read one PNG chunk (length/type/data/crc), verifying the CRC via the
 * production crc32_update as an integration check of write_chunk's
 * wiring. Caller frees *data_out (zcl_malloc'd) when len>0. */
static bool pngw_read_chunk(FILE *f, char type_out[5], uint8_t **data_out,
                             uint32_t *len_out)
{
    uint8_t hdr[4];
    if (fread(hdr, 1, 4, f) != 4) return false;
    uint32_t len = pngw_rd_be32(hdr);
    char type[4];
    if (fread(type, 1, 4, f) != 4) return false;
    uint8_t *data = NULL;
    if (len > 0) {
        data = zcl_malloc(len, "pngw_test_chunk");
        if (!data) return false;
        if (fread(data, 1, len, f) != len) { free(data); return false; }
    }
    uint8_t crcbuf[4];
    if (fread(crcbuf, 1, 4, f) != 4) { free(data); return false; }
    uint32_t stored_crc = pngw_rd_be32(crcbuf);
    uint32_t computed = crc32_update(0, (const uint8_t *)type, 4);
    if (len > 0) computed = crc32_update(computed, data, len);
    if (computed != stored_crc) { free(data); return false; }
    memcpy(type_out, type, 4);
    type_out[4] = 0;
    *data_out = data;
    *len_out = len;
    return true;
}

/* s405 focused cases begin */
static int pngw_bounds_s405(void)
{
    int failures = 0;
    const uint8_t pixel[4] = {1, 2, 3, 4};
    uint8_t out[73];
    memset(out, 0xa5, sizeof(out));
    size_t written = 99;
    PNGW_CHECK("NULL pixels clear size",
               !png_encode_rgb(NULL, 1, 1, out, sizeof(out), &written) && written == 0);
    PNGW_CHECK("NULL size rejected",
               !png_encode_rgba(pixel, 1, 1, out, sizeof(out), NULL));
    PNGW_CHECK("zero dimensions rejected",
               !png_encode_rgb(pixel, 0, 1, out, sizeof(out), &written) && written == 0);
    PNGW_CHECK("wide product rejected",
               !png_encode_rgba(pixel, UINT32_MAX, UINT32_MAX, out, sizeof(out), &written) && written == 0);
    PNGW_CHECK("31-bit height limit rejected before pixel access",
               !png_encode_rgb(pixel, 1, UINT32_C(0x80000000), NULL, 0, &written) && written == 0);
    PNGW_CHECK("31-bit IDAT limit rejected before pixel access",
               !png_encode_rgba(pixel, UINT32_C(0x20000000), 1, NULL, 0, &written) && written == 0);
    PNGW_CHECK("short output unchanged",
               !png_encode_rgba(pixel, 1, 1, out, 72, &written) && written == 73);
    uint8_t sentinel[73];
    memset(sentinel, 0xa5, sizeof(sentinel));
    PNGW_CHECK("all sentinel bytes preserved", memcmp(out, sentinel, sizeof(out)) == 0);
    PNGW_CHECK("zero output capacity rejected",
               !png_encode_rgba(pixel, 1, 1, out, 0, &written) && written == 73);
    PNGW_CHECK("exact output capacity accepted",
               png_encode_rgba(pixel, 1, 1, out, sizeof(out), &written) && written == sizeof(out));
    PNGW_CHECK("empty file path rejected", !png_write_rgb("", pixel, 1, 1));
    PNGW_CHECK("public writer rejects empty image before creating file",
               !png_write_rgb("s405-must-not-create.png", pixel, 0, 0));
    return failures;
}
/* s405 focused cases end */

static int pngw_test_overflow_refusal(void)
{
    int failures = 0;
    static const uint8_t one_px[4] = {1, 2, 3, 4};
    size_t scratch_len = 77;
    PNGW_CHECK("build_idat_channels: UINT32_MAX x UINT32_MAX RGBA refuses",
               build_idat_channels(one_px, UINT32_MAX, UINT32_MAX, 4u,
                                   &scratch_len) == NULL && scratch_len == 0);
    scratch_len = 77;
    PNGW_CHECK("build_idat_channels: 2^31-1 x 2^31+1 RGBA refuses",
               build_idat_channels(one_px, 0x7FFFFFFFu, 0x80000001u,
                                   4u, &scratch_len) == NULL && scratch_len == 0);
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "png_writer_overflow");
    if (fd < 0) return failures + 1;
    static const char sentinel[] = "keep";
    bool seeded = write(fd, sentinel, sizeof(sentinel)) == sizeof(sentinel);
    close(fd);
    bool refused = !pngw_under_test_write_rgba(
        path, one_px, 0x7FFFFFFFu, 0x80000001u);
    char actual[sizeof(sentinel) + 1] = {0};
    FILE *file = fopen(path, "rb");
    size_t count = file ? fread(actual, 1, sizeof(actual), file) : 0;
    if (file) fclose(file);
    unlink(path);
    PNGW_CHECK("png_write_rgba: overflow refuses and preserves existing file",
               seeded && refused && count == sizeof(sentinel) &&
               memcmp(actual, sentinel, sizeof(sentinel)) == 0);
    return failures;
}

static int pngw_check_multiple_blocks(const uint8_t *bidat, size_t bidat_len,
                                       const uint8_t *bexpected, size_t bfiltered_len)
{
    int failures = 0;
    bool blocks_ok = true;
    size_t pos = 2, consumed = 0;
    for (int blk = 0; blk < 5 && blocks_ok; blk++) {
        if (pos + 5 > bidat_len) { blocks_ok = false; break; }
        uint8_t bt = bidat[pos++];
        bool is_final = (bt & 0x01) != 0;
        bool expect_final = (blk == 4);
        uint16_t len = pngw_rd_le16(&bidat[pos]);
        uint16_t nlen = pngw_rd_le16(&bidat[pos + 2]);
        pos += 4;
        uint16_t expect_len = expect_final ? 8160 : 65535;
        if (is_final != expect_final) blocks_ok = false;
        if (len != expect_len) blocks_ok = false;
        if (nlen != (uint16_t)(~len & 0xFFFFu)) blocks_ok = false;
        if (pos + len > bidat_len) { blocks_ok = false; break; }
        if (memcmp(&bidat[pos], bexpected + consumed, len) != 0)
            blocks_ok = false;
        pos += len;
        consumed += len;
    }
    PNGW_CHECK("build_idat: multi-block framing (BFINAL only on block 5, "
               "65535-byte cap, NLEN, payload) all correct",
               blocks_ok);
    PNGW_CHECK("build_idat: multi-block consumed all filtered bytes",
               consumed == bfiltered_len);
    PNGW_CHECK("build_idat: multi-block trailer position == idat_len-4",
               pos == bidat_len - 4);
    PNGW_CHECK("build_idat: multi-block trailing Adler32 matches png_adler32(expected)",
               pos + 4 == bidat_len &&
                   pngw_rd_be32(&bidat[pos]) == png_adler32(bexpected, bfiltered_len));

    return failures;
}

static int pngw_check_rgb_ihdr(FILE *f, uint32_t w, uint32_t h)
{
    int failures = 0;
    char ihdr_type[5];
    uint8_t *ihdr_data = NULL;
    uint32_t ihdr_len = 0;
    bool ihdr_ok = pngw_read_chunk(f, ihdr_type, &ihdr_data, &ihdr_len);
    PNGW_CHECK("png_write_rgb small round-trip: IHDR parses + CRC verifies",
               ihdr_ok);
    PNGW_CHECK("png_write_rgb small round-trip: IHDR type/len correct",
               ihdr_ok && memcmp(ihdr_type, "IHDR", 4) == 0 &&
                   ihdr_len == 13);
    PNGW_CHECK("png_write_rgb small round-trip: IHDR width/height/depth/"
               "colortype/compression/filter/interlace all correct",
               ihdr_ok && ihdr_len == 13 &&
                   pngw_rd_be32(&ihdr_data[0]) == w &&
                   pngw_rd_be32(&ihdr_data[4]) == h &&
                   memcmp(ihdr_data + 8, (const uint8_t[]){8,2,0,0,0}, 5) == 0);
    if (ihdr_data) png_release_buffer(ihdr_data);

    return failures;
}

static int pngw_check_rgb_data(FILE *f, const uint8_t *expected, size_t filtered_len)
{
    int failures = 0;
    char idat_type[5];
    uint8_t *idat_data = NULL;
    uint32_t idat_len = 0;
    bool idat_ok = pngw_read_chunk(f, idat_type, &idat_data, &idat_len);
    PNGW_CHECK("png_write_rgb small round-trip: IDAT parses + CRC verifies",
               idat_ok && memcmp(idat_type, "IDAT", 4) == 0);
    if (idat_ok && idat_data) {
        uint8_t decoded[64];
        size_t dec_len = pngw_inflate_stored(idat_data, idat_len,
                                              decoded, sizeof(decoded));
        PNGW_CHECK("png_write_rgb small round-trip: IDAT decodes back to "
                   "the exact original pixel bytes",
                   dec_len == filtered_len &&
                       memcmp(decoded, expected, filtered_len) == 0);
    }
    if (idat_data) png_release_buffer(idat_data);

    char iend_type[5];
    uint8_t *iend_data = NULL;
    uint32_t iend_len = 0;
    bool iend_ok = pngw_read_chunk(f, iend_type, &iend_data, &iend_len);
    PNGW_CHECK("png_write_rgb small round-trip: IEND parses (len 0) + CRC verifies",
               iend_ok && iend_len == 0 &&
                   memcmp(iend_type, "IEND", 4) == 0);
    if (iend_data) png_release_buffer(iend_data);

    uint8_t trailing;
    PNGW_CHECK("png_write_rgb small round-trip: nothing follows IEND",
               fread(&trailing, 1, 1, f) == 0 && feof(f));

    return failures;
}

static int pngw_test_crc(void)
{
    int failures = 0;
    {
        PNGW_CHECK("crc32: empty input is the XOR identity (0)",
                   crc32_update(0, (const uint8_t *)"", 0) == 0);

        PNGW_CHECK("crc32: known-answer \"123456789\" == 0xCBF43926",
                   crc32_update(0, (const uint8_t *)"123456789", 9) ==
                       0xCBF43926u);

        /* PNG chunks chain the CRC of their type and payload. */
        const char *whole = "1234567890abcdef";
        uint32_t whole_crc =
            crc32_update(0, (const uint8_t *)whole, strlen(whole));
        uint32_t part_crc = crc32_update(0, (const uint8_t *)whole, 7);
        part_crc = crc32_update(part_crc, (const uint8_t *)whole + 7,
                                 strlen(whole) - 7);
        PNGW_CHECK("crc32: incremental chaining matches single-call CRC",
                   part_crc == whole_crc);
        PNGW_CHECK("crc32: known-answer 16-byte chained result == 0x5CA32739",
                   whole_crc == 0x5CA32739u);

        /* The immutable table requires no first-use initialization. */
        PNGW_CHECK("crc32: table[0] == 0 (n=0 stays 0 through 8 shift rounds)",
                   crc32_table[0] == 0);
        PNGW_CHECK("crc32: table[1] == 0x77073096 (CRC-32/ISO-HDLC entry)",
                   crc32_table[1] == 0x77073096u);
    }

    return failures;
}

static int pngw_test_adler(void)
{
    int failures = 0;
    /* ───────────────────────────────── adler32 ───────────────────────────────── */
    {
        PNGW_CHECK("adler32: empty input == 1 (a=1,b=0)",
                   png_adler32((const uint8_t *)"", 0) == 1);
        PNGW_CHECK("adler32: known-answer \"a\" == 0x00620062",
                   png_adler32((const uint8_t *)"a", 1) == 0x00620062u);
        PNGW_CHECK("adler32: known-answer \"Wikipedia\" == 0x11E60398",
                   png_adler32((const uint8_t *)"Wikipedia", 9) == 0x11E60398u);

        /* Modulo-65521 wraparound: 6000 bytes of 0xFF pushes both running
         * sums well past 65521 many times over. */
        uint8_t big[6000];
        memset(big, 0xFF, sizeof(big));
        PNGW_CHECK("adler32: known-answer 6000x0xFF wraparound == 0xA49759EA",
                   png_adler32(big, sizeof(big)) == 0xA49759EAu);
    }

    return failures;
}

static int pngw_test_byte_writers(void)
{
    int failures = 0;
    /* ─────────────────── zcl_write_u32_be / zcl_write_u16_le ─────────────────── */
    {
        uint8_t b4[4];
        zcl_write_u32_be(b4, 0x11223344u);
        PNGW_CHECK("put_be32: 0x11223344 -> {11,22,33,44}",
                   memcmp(b4, (const uint8_t[]){0x11,0x22,0x33,0x44}, 4) == 0);

        zcl_write_u32_be(b4, 0);
        PNGW_CHECK("put_be32: 0 -> all-zero bytes",
                   memcmp(b4, (const uint8_t[4]){0}, 4) == 0);

        zcl_write_u32_be(b4, 0xFFFFFFFFu);
        PNGW_CHECK("put_be32: UINT32_MAX -> all-0xFF bytes",
                   memcmp(b4, (const uint8_t[]){0xFF,0xFF,0xFF,0xFF}, 4) == 0);

        uint8_t b2[2];
        zcl_write_u16_le(b2, 0x1234u);
        PNGW_CHECK("put_le16: 0x1234 -> {34,12} (low byte first)",
                   b2[0] == 0x34 && b2[1] == 0x12);

        zcl_write_u16_le(b2, 0);
        PNGW_CHECK("put_le16: 0 -> all-zero bytes", b2[0] == 0 && b2[1] == 0);

        zcl_write_u16_le(b2, 0xFFFFu);
        PNGW_CHECK("put_le16: UINT16_MAX -> all-0xFF bytes",
                   b2[0] == 0xFF && b2[1] == 0xFF);
    }

    return failures;
}

static int pngw_test_chunk(void)
{
    int failures = 0;
    /* ───────────────────────────────── write_chunk ───────────────────────────────── */
    {
        char path[PATH_MAX];
        int fd = test_mkstemp(path, sizeof(path), "png_writer_chunk");
        PNGW_CHECK("write_chunk: fixture mkstemp ok", fd >= 0);
        static const uint8_t data[4] = {0xDE, 0xAD, 0xBE, 0xEF};
        if (fd >= 0) {
            FILE *f = fdopen(fd, "wb");
            PNGW_CHECK("write_chunk: fixture fdopen ok", f != NULL);
            if (f) {
                PNGW_CHECK("write_chunk: data chunk write returns true",
                           write_chunk(f, "TEST", data, 4));
                PNGW_CHECK("write_chunk: zero-length chunk write returns true",
                           write_chunk(f, "IEND", NULL, 0));
                fclose(f);
            } else {
                close(fd);
            }

            FILE *rf = fopen(path, "rb");
            PNGW_CHECK("write_chunk: readback fopen ok", rf != NULL);
            if (rf) {
                char type[5];
                uint8_t *cdata = NULL;
                uint32_t clen = 0;
                bool ok1 = pngw_read_chunk(rf, type, &cdata, &clen);
                PNGW_CHECK("write_chunk: readback of data chunk parses + CRC verifies",
                           ok1);
                PNGW_CHECK("write_chunk: readback length == 4",
                           ok1 && clen == 4);
                PNGW_CHECK("write_chunk: readback type == \"TEST\"",
                           ok1 && memcmp(type, "TEST", 4) == 0);
                PNGW_CHECK("write_chunk: readback data bytes match",
                           ok1 && clen == 4 && memcmp(cdata, data, 4) == 0);
                if (cdata) png_release_buffer(cdata);

                char type2[5];
                uint8_t *cdata2 = NULL;
                uint32_t clen2 = 0;
                bool ok2 = pngw_read_chunk(rf, type2, &cdata2, &clen2);
                PNGW_CHECK("write_chunk: readback of zero-length chunk parses + CRC verifies",
                           ok2);
                PNGW_CHECK("write_chunk: readback zero-length chunk has len 0",
                           ok2 && clen2 == 0);
                PNGW_CHECK("write_chunk: readback zero-length chunk type == \"IEND\"",
                           ok2 && memcmp(type2, "IEND", 4) == 0);
                if (cdata2) png_release_buffer(cdata2);

                fclose(rf);
            }
            unlink(path);
        }

    }

    return failures;
}

static int pngw_test_chunk_readonly(void)
{
    int failures = 0;
    {
        /* Failure path: fwrite onto a read-only stream must make
         * write_chunk report false (no silent partial-write success). */
        char rpath[PATH_MAX];
        int rfd = test_mkstemp(rpath, sizeof(rpath), "png_writer_ro");
        PNGW_CHECK("write_chunk failure fixture: mkstemp ok", rfd >= 0);
        if (rfd >= 0) {
            close(rfd);
            FILE *rof = fopen(rpath, "rb");
            PNGW_CHECK("write_chunk failure fixture: read-only fopen ok",
                       rof != NULL);
            if (rof) {
                static const uint8_t data[4] = {1, 2, 3, 4};
                PNGW_CHECK("write_chunk: write onto a read-only stream returns false",
                           !write_chunk(rof, "FAIL", data, 4));
                fclose(rof);
            }
            unlink(rpath);
        }
    }

    return failures;
}

static int pngw_test_idat_single(void)
{
    int failures = 0;
    /* ───────────────────────────────── build_idat ───────────────────────────────── */
    {
        /* (A) Single-block image: filtered_len (39) well under the
         * 65535-byte stored-block cap -> exactly one final block. */
        const uint32_t w = 4, h = 3;
        size_t row_bytes = (size_t)w * 3;
        size_t filtered_len = (size_t)h * (1 + row_bytes);
        uint8_t pixels[36];
        for (size_t i = 0; i < sizeof(pixels); i++)
            pixels[i] = (uint8_t)(i * 7 + 3);
        uint8_t expected[39];
        pngw_build_expected_filtered(pixels, w, h, expected);

        size_t idat_len = 0;
        uint8_t *idat = build_idat_channels(pixels, w, h, 3u, &idat_len);
        PNGW_CHECK("build_idat: single-block returns non-NULL", idat != NULL);
        if (idat) {
            PNGW_CHECK("build_idat: single-block idat_len == 2+5+39+4 == 50",
                       idat_len == 50);
            PNGW_CHECK("build_idat: zlib header == {0x78,0x01}",
                       idat[0] == 0x78 && idat[1] == 0x01);
            PNGW_CHECK("build_idat: single block is BFINAL|BTYPE=00 (0x01)",
                       idat_len >= 3 && idat[2] == 0x01);
            PNGW_CHECK("build_idat: single block LEN == filtered_len (39)",
                       idat_len >= 5 && pngw_rd_le16(&idat[3]) == 39);
            PNGW_CHECK("build_idat: single block NLEN == ~LEN",
                       idat_len >= 7 &&
                           pngw_rd_le16(&idat[5]) == (uint16_t)(~39u & 0xFFFFu));
            PNGW_CHECK("build_idat: single block payload matches expected filtered bytes",
                       idat_len >= 46 && memcmp(&idat[7], expected, filtered_len) == 0);
            PNGW_CHECK("build_idat: trailing Adler32 matches png_adler32(expected)",
                       idat_len == 50 &&
                           pngw_rd_be32(&idat[46]) == png_adler32(expected, filtered_len));

            uint8_t decoded[64];
            size_t dec_len = pngw_inflate_stored(idat, idat_len, decoded, sizeof(decoded));
            PNGW_CHECK("build_idat: from-scratch decoder round-trips single-block content",
                       dec_len == filtered_len &&
                           memcmp(decoded, expected, filtered_len) == 0);
            png_release_buffer(idat);
        }

    }

    return failures;
}

static int pngw_test_idat_multi(void)
{
    int failures = 0;
    {
        /* (B) Multi-block image: filtered_len (270300) forces 5 stored
         * blocks (4 x 65535 + 1 x 8160), exercising the 65535-byte cap,
         * per-block NLEN, and BFINAL placement only on the LAST block. */
        const uint32_t bw = 300, bh = 300;
        size_t brow_bytes = (size_t)bw * 3;
        size_t bfiltered_len = (size_t)bh * (1 + brow_bytes);
        PNGW_CHECK("build_idat: multi-block fixture filtered_len == 270300",
                   bfiltered_len == 270300);

        uint8_t *bpixels = zcl_malloc((size_t)bw * bh * 3, "pngw_test_bpixels");
        uint8_t *bexpected = zcl_malloc(bfiltered_len, "pngw_test_bexpected");
        PNGW_CHECK("build_idat: multi-block fixture allocations ok",
                   bpixels != NULL && bexpected != NULL);
        if (bpixels && bexpected) {
            for (size_t i = 0; i < (size_t)bw * bh * 3; i++)
                bpixels[i] = (uint8_t)(i * 131 + 17);
            pngw_build_expected_filtered(bpixels, bw, bh, bexpected);

            size_t bidat_len = 0;
            uint8_t *bidat = build_idat_channels(bpixels, bw, bh, 3u,
                                                 &bidat_len);
            PNGW_CHECK("build_idat: multi-block returns non-NULL", bidat != NULL);
            if (bidat) {
                size_t expect_idat_len = 2 + 5 * 5 + bfiltered_len + 4;
                PNGW_CHECK("build_idat: multi-block idat_len == 2+5*5+270300+4",
                           bidat_len == expect_idat_len);

                failures += pngw_check_multiple_blocks(bidat, bidat_len, bexpected, bfiltered_len);

                uint8_t *bdecoded = zcl_malloc(bfiltered_len, "pngw_test_bdecoded");
                PNGW_CHECK("build_idat: multi-block decode-buffer alloc ok",
                           bdecoded != NULL);
                if (bdecoded) {
                    size_t bdec_len = pngw_inflate_stored(bidat, bidat_len, bdecoded,
                                                           bfiltered_len);
                    PNGW_CHECK("build_idat: from-scratch decoder round-trips multi-block content",
                               bdec_len == bfiltered_len &&
                                   memcmp(bdecoded, bexpected, bfiltered_len) == 0);
                    png_release_buffer(bdecoded);
                }
                png_release_buffer(bidat);
            }
        }
        if (bpixels) png_release_buffer(bpixels);
        if (bexpected) png_release_buffer(bexpected);

    }

    return failures;
}

static int pngw_test_idat_empty(void)
{
    int failures = 0;
    {
        /* (C) Degenerate 0x0 image: filtered_len == 0 forces the
         * "num_blocks == 0 -> forced to 1" fallback in build_idat. A real
         * (non-NULL) pixel pointer keeps the row loop's zero-length
         * memcpys clear of the C standard's invalid-argument corner. */
        size_t zlen = 0;
        static const uint8_t zpx[1] = {0};
        uint8_t *zidat = build_idat_channels(zpx, 0, 0, 3u, &zlen);
        PNGW_CHECK("build_idat: 0x0 image still returns non-NULL", zidat != NULL);
        if (zidat) {
            PNGW_CHECK("build_idat: 0x0 image idat_len == 2+5+0+4 == 11", zlen == 11);
            PNGW_CHECK("build_idat: 0x0 image zlib header == {0x78,0x01}",
                       zidat[0] == 0x78 && zidat[1] == 0x01);
            PNGW_CHECK("build_idat: 0x0 image single forced-final empty block",
                       zlen >= 7 && zidat[2] == 0x01 &&
                           pngw_rd_le16(&zidat[3]) == 0 &&
                           pngw_rd_le16(&zidat[5]) == 0xFFFF);
            PNGW_CHECK("build_idat: 0x0 image trailer == adler32 of empty input (1)",
                       zlen == 11 && pngw_rd_be32(&zidat[7]) == 1);
            png_release_buffer(zidat);
        }

    }

    return failures;
}

static int pngw_test_idat_oom(void)
{
    int failures = 0;
    {
        const uint32_t w = 4, h = 3;
        const uint8_t pixels[36] = {0};
        /* (D) OOM path 1: the filtered-scanline allocation fails. */
        zcl_alloc_fault_fail_next("png_filtered");
        size_t oom1_len = 0xdeadbeef; /* poisoned: must be cleared on NULL */
        uint8_t *oom1 = build_idat_channels(pixels, w, h, 3u, &oom1_len);
        PNGW_CHECK("build_idat: png_filtered alloc failure returns NULL",
                   oom1 == NULL);
        PNGW_CHECK("build_idat: png_filtered alloc failure clears *out_len",
                   oom1_len == 0);
        zcl_alloc_fault_clear();
        if (oom1) png_release_buffer(oom1);

        /* (E) OOM path 2: the filtered allocation succeeds but the IDAT
         * buffer allocation fails (must not leak `filtered` — covered
         * functionally by returning NULL cleanly under the injected
         * fault rather than crashing/asserting). */
        zcl_alloc_fault_fail_next("png_idat");
        size_t oom2_len = 0xdeadbeef; /* poisoned: must be cleared on NULL */
        uint8_t *oom2 = build_idat_channels(pixels, w, h, 3u, &oom2_len);
        PNGW_CHECK("build_idat: png_idat alloc failure returns NULL", oom2 == NULL);
        PNGW_CHECK("build_idat: png_idat alloc failure clears *out_len",
                   oom2_len == 0);
        zcl_alloc_fault_clear();
        if (oom2) png_release_buffer(oom2);
    }

    return failures;
}

static int pngw_test_rgb_arguments(void)
{
    int failures = 0;
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "png_writer_arguments");
    if (fd < 0) return failures + 1;
    close(fd);
    /* ───────────────────────────────── png_write_rgb ───────────────────────────────── */
    {
        /* Edge / defensive-argument cases. */
        PNGW_CHECK("png_write_rgb: NULL path returns false",
                   !pngw_under_test_write_rgb(NULL, (const uint8_t *)"", 1, 1));
        static const uint8_t one_px[3] = {1, 2, 3};
        PNGW_CHECK("png_write_rgb: NULL pixels returns false",
                   !pngw_under_test_write_rgb(path, NULL, 1, 1));
        PNGW_CHECK("png_write_rgb: width==0 returns false",
                   !pngw_under_test_write_rgb(path, one_px, 0, 1));
        PNGW_CHECK("png_write_rgb: height==0 returns false",
                   !pngw_under_test_write_rgb(path, one_px, 1, 0));
        char child[PATH_MAX + 16];
        snprintf(child, sizeof(child), "%s/out.png", path);
        PNGW_CHECK("png_write_rgb: path beneath a regular file returns false",
                   !pngw_under_test_write_rgb(child, one_px, 1, 1));

    }

    unlink(path);
    return failures;
}

static int pngw_test_encode(void)
{
    int failures = 0;
    {
        static const uint8_t one_px[3] = {1,2,3};
        size_t encoded_len = 0;
        uint8_t encoded[72] = {0};
        PNGW_CHECK("png_encode_rgb: query reports exact one-pixel size",
                   pngw_under_test_encode_rgb(
                       one_px, 1u, 1u, NULL, 0u, &encoded_len) &&
                   encoded_len == sizeof(encoded));
        PNGW_CHECK("png_encode_rgb: caller buffer receives complete PNG",
                   pngw_under_test_encode_rgb(
                       one_px, 1u, 1u, encoded, sizeof(encoded),
                       &encoded_len) &&
                   memcmp(encoded, "\x89PNG\r\n\x1a\n", 8u) == 0 &&
                   memcmp(encoded + 12u, "IHDR", 4u) == 0 &&
                   pngw_rd_be32(encoded + 16u) == 1u &&
                   pngw_rd_be32(encoded + 20u) == 1u &&
                   encoded[24] == 8u && encoded[25] == 2u &&
                   memcmp(encoded + 64u, "IEND", 4u) == 0);
        PNGW_CHECK("png_encode_rgb: short caller buffer fails closed",
                   !pngw_under_test_encode_rgb(
                       one_px, 1u, 1u, encoded, sizeof(encoded) - 1u,
                       &encoded_len) && encoded_len == sizeof(encoded));

    }

    return failures;
}

static int pngw_test_rgb_roundtrip(void)
{
    int failures = 0;
    /* Full round trip: small (single-block IDAT) image. */
    {
        const uint32_t w = 4, h = 3;
        size_t row_bytes = (size_t)w * 3;
        size_t filtered_len = (size_t)h * (1 + row_bytes);
        uint8_t pixels[36];
        for (size_t i = 0; i < sizeof(pixels); i++)
            pixels[i] = (uint8_t)(i * 5 + 11);
        uint8_t expected[39];
        pngw_build_expected_filtered(pixels, w, h, expected);

        char path[PATH_MAX];
        int fd = test_mkstemp(path, sizeof(path), "png_writer_rt");
        PNGW_CHECK("png_write_rgb small round-trip: fixture mkstemp ok", fd >= 0);
        if (fd >= 0) {
            close(fd);
            PNGW_CHECK("png_write_rgb small round-trip: write succeeds",
                       pngw_under_test_write_rgb(path, pixels, w, h));

            FILE *f = fopen(path, "rb");
            PNGW_CHECK("png_write_rgb small round-trip: file reopens for readback",
                       f != NULL);
            if (f) {
                static const uint8_t want_sig[8] = {137, 80, 78, 71,
                                                     13, 10, 26, 10};
                uint8_t sig[8];
                bool sig_ok = fread(sig, 1, 8, f) == 8 &&
                              memcmp(sig, want_sig, 8) == 0;
                PNGW_CHECK("png_write_rgb small round-trip: PNG signature matches",
                           sig_ok);

                failures += pngw_check_rgb_ihdr(f, w, h);

                failures += pngw_check_rgb_data(f, expected, filtered_len);

                fclose(f);
            }
            unlink(path);
        }
    }
    return failures;
}

static int pngw_test_rgba(void)
{
    int failures = 0;
    /* RGBA is the headless GUI screenshot path. Prove that alpha survives
     * byte-for-byte and that the IHDR advertises PNG color type 6. */
    {
        static const uint8_t pixels[8] = {
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0
        };
        static const uint8_t expected[9] = {
            0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0
        };
        char path[PATH_MAX];
        int fd = test_mkstemp(path, sizeof(path), "png_writer_rgba");
        PNGW_CHECK("png_write_rgba round-trip: fixture mkstemp ok", fd >= 0);
        if (fd >= 0) {
            close(fd);
            PNGW_CHECK("png_write_rgba round-trip: write succeeds",
                       pngw_under_test_write_rgba(path, pixels, 2, 1));
            FILE *f = fopen(path, "rb");
            PNGW_CHECK("png_write_rgba round-trip: file reopens", f != NULL);
            if (f) {
                uint8_t sig[8];
                char type[5];
                uint8_t *data = NULL;
                uint32_t len = 0;
                bool signature_ok = fread(sig, 1, sizeof(sig), f) ==
                                    sizeof(sig);
                bool ihdr_ok = signature_ok &&
                    pngw_read_chunk(f, type, &data, &len);
                PNGW_CHECK("png_write_rgba round-trip: IHDR uses color type 6",
                           ihdr_ok && len == 13 && data[8] == 8 &&
                               data[9] == 6);
                png_release_buffer(data);
                data = NULL;
                bool idat_ok = pngw_read_chunk(f, type, &data, &len);
                uint8_t decoded[16];
                size_t decoded_len = idat_ok ?
                    pngw_inflate_stored(data, len, decoded,
                                        sizeof(decoded)) : SIZE_MAX;
                PNGW_CHECK("png_write_rgba round-trip: alpha bytes survive",
                           decoded_len == sizeof(expected) &&
                               memcmp(decoded, expected,
                                      sizeof(expected)) == 0);
                png_release_buffer(data);
                fclose(f);
            }
            unlink(path);
        }
    }

    return failures;
}

int test_test_png_writer(void);
int test_test_png_writer(void)
{
    int failures = 0;
    failures += pngw_test_crc();
    failures += pngw_bounds_s405();
    failures += pngw_test_adler();
    failures += pngw_test_byte_writers();
    failures += pngw_test_chunk();
    failures += pngw_test_chunk_readonly();
    failures += pngw_test_idat_single();
    failures += pngw_test_idat_multi();
    failures += pngw_test_idat_empty();
    failures += pngw_test_idat_oom();
    failures += pngw_test_rgb_arguments();
    failures += pngw_test_encode();
    failures += pngw_test_rgb_roundtrip();
    failures += pngw_test_rgba();
    failures += pngw_test_overflow_refusal();
    printf("\n=== test_png_writer: %d failure(s) ===\n", failures);
    return failures;
}
