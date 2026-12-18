/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Codec cases for test_zprefab.c: round trips, strict floats, truncation,
 * bounds and record integrity. Included by the driver, not compiled alone.
 */

static void test_codec_roundtrip(void)
{
    /* u8 0x12 | u16 0x1234 | u32 0x12345678 | u64 0x0123456789abcdef | f32 -0.0 | f64 1.5 | bytes */
    static const uint8_t expect[30] = {
        0x12, 0x34, 0x12, 0x78, 0x56, 0x34, 0x12, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01,
        0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf8, 0x3f, 0x07, 0x08, 0x09};
    static const double dvals[] = {0.0, -0.0, 1.0, -1.0, 0.5, 3.141592653589793, 1e-30, 1e30,
                                   DBL_MAX, -DBL_MAX, DBL_MIN, 5e-324};
    static const float fvals[] = {0.0f, -0.0f, 1.0f, -1.0f, 0.5f, 3.14159265f, 1e-40f, FLT_MAX, -FLT_MAX};
    uint8_t buf[64], bytes[3] = {7, 8, 9}, back[3] = {0};
    zpfb_writer w;
    zpfb_decoder r;
    uint8_t u8 = 9; uint16_t u16 = 9; uint32_t u32 = 9; uint64_t u64 = 9; float f = 9; double d = 9;
    CHECK_EQ(zpfb_writer_init(&w, buf, sizeof buf), ZPFB_OK);
    CHECK_EQ(zpfb_put_u8(&w, 0x12), ZPFB_OK); CHECK_EQ(zpfb_put_u16(&w, 0x1234), ZPFB_OK);
    CHECK_EQ(zpfb_put_u32(&w, 0x12345678u), ZPFB_OK); CHECK_EQ(zpfb_put_u64(&w, 0x0123456789abcdefULL), ZPFB_OK);
    CHECK_EQ(zpfb_put_f32(&w, -0.0f), ZPFB_OK); CHECK_EQ(zpfb_put_f64(&w, 1.5), ZPFB_OK);
    CHECK_EQ(zpfb_put_bytes(&w, bytes, 3), ZPFB_OK); CHECK_EQ(w.status, ZPFB_OK); CHECK_EQ(w.len, 30);
    CHECK(memcmp(buf, expect, 30) == 0); /* canonical little-endian wire bytes */
    CHECK_EQ(zpfb_decoder_init(&r, buf, 30), ZPFB_OK);
    CHECK_EQ(zpfb_get_u8(&r, &u8), ZPFB_OK); CHECK_EQ(u8, 0x12);
    CHECK_EQ(zpfb_get_u16(&r, &u16), ZPFB_OK); CHECK_EQ(u16, 0x1234);
    CHECK_EQ(zpfb_get_u32(&r, &u32), ZPFB_OK); CHECK_EQ(u32, 0x12345678u);
    CHECK_EQ(zpfb_get_u64(&r, &u64), ZPFB_OK); CHECK_EQ(u64, 0x0123456789abcdefULL);
    CHECK_EQ(zpfb_get_f32(&r, &f), ZPFB_OK); CHECK_EQ(bits32(f), 0x80000000u);
    CHECK_EQ(zpfb_get_f64(&r, &d), ZPFB_OK); CHECK_EQ(bits64(d), 0x3ff8000000000000ULL);
    CHECK_EQ(zpfb_get_bytes(&r, back, 3), ZPFB_OK); CHECK(memcmp(back, bytes, 3) == 0); CHECK_EQ(r.pos, 30);
    CHECK_EQ(zpfb_get_u8(&r, &u8), ZPFB_ERR_TRUNC); CHECK_EQ(zpfb_get_u8(&r, &u8), ZPFB_ERR_TRUNC); /* sticky */
    CHECK_EQ(zpfb_put_bytes(&w, NULL, 0), ZPFB_OK); CHECK_EQ(w.len, 30);
    for (size_t i = 0; i < 12; i++) { /* bit-exact IEEE-754 round trips across every float class */
        zpfb_writer_init(&w, buf, 8); CHECK_EQ(zpfb_put_f64(&w, dvals[i]), ZPFB_OK);
        zpfb_decoder_init(&r, buf, 8); CHECK_EQ(zpfb_get_f64(&r, &d), ZPFB_OK); CHECK_EQ(bits64(d), bits64(dvals[i]));
    }
    for (size_t i = 0; i < 9; i++) {
        zpfb_writer_init(&w, buf, 8); CHECK_EQ(zpfb_put_f32(&w, fvals[i]), ZPFB_OK);
        zpfb_decoder_init(&r, buf, 4); CHECK_EQ(zpfb_get_f32(&r, &f), ZPFB_OK); CHECK_EQ(bits32(f), bits32(fvals[i]));
    }
}

static void test_float_strict(void)
{
    uint8_t buf[16];
    zpfb_writer w;
    zpfb_decoder r;
    uint32_t nan32 = 0x7fc00001u, inf32 = 0xff800000u;
    uint64_t nan64 = 0x7ff0000000000001ULL;
    float f;
    double d;
    memcpy(&f, &nan32, 4);
    memcpy(&d, &nan64, 8);
    CHECK_EQ(zpfb_writer_init(&w, buf, sizeof buf), ZPFB_OK);
    CHECK_EQ(zpfb_put_f32(&w, NAN), ZPFB_ERR_FLOAT); CHECK_EQ(zpfb_put_f32(&w, f), ZPFB_ERR_FLOAT);
    CHECK_EQ(zpfb_put_f32(&w, INFINITY), ZPFB_ERR_FLOAT); CHECK_EQ(zpfb_put_f32(&w, -INFINITY), ZPFB_ERR_FLOAT);
    CHECK_EQ(w.len, 0); /* nothing written */
    zpfb_writer_init(&w, buf, sizeof buf);
    CHECK_EQ(zpfb_put_f64(&w, NAN), ZPFB_ERR_FLOAT); CHECK_EQ(zpfb_put_f64(&w, d), ZPFB_ERR_FLOAT);
    CHECK_EQ(zpfb_put_f64(&w, INFINITY), ZPFB_ERR_FLOAT); CHECK_EQ(zpfb_put_f64(&w, -INFINITY), ZPFB_ERR_FLOAT);
    CHECK_EQ(zpfb_put_f64(&w, 1.0), ZPFB_ERR_FLOAT); /* sticky */
    CHECK_EQ(w.len, 0);
    memcpy(buf, &nan32, 4); /* the reader stays bit-exact on non-canonical payloads */
    memcpy(buf + 4, &inf32, 4);
    zpfb_decoder_init(&r, buf, 8);
    CHECK_EQ(zpfb_get_f32(&r, &f), ZPFB_OK); CHECK_EQ(bits32(f), nan32);
    CHECK_EQ(zpfb_get_f32(&r, &f), ZPFB_OK); CHECK_EQ(bits32(f), inf32);
}

static void test_truncation_and_bounds(void)
{
    static const uint8_t buf[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t bytes[8] = {0}, small[3] = {0};
    zpfb_decoder r;
    zpfb_writer w;
    uint8_t u8 = 9; uint16_t u16 = 9; uint32_t u32 = 9; uint64_t u64 = 9; float f = 9; double d = 9;
    for (size_t cut = 0; cut < 8; cut++) { /* every short prefix of an 8-byte read */
        zpfb_decoder_init(&r, buf, cut);
        CHECK_EQ(zpfb_get_bytes(&r, bytes, 8), ZPFB_ERR_TRUNC); CHECK_EQ(r.pos, 0);
    }
    zpfb_decoder_init(&r, buf, 0); CHECK_EQ(zpfb_get_u8(&r, &u8), ZPFB_ERR_TRUNC);  CHECK_EQ(u8, 9);
    zpfb_decoder_init(&r, buf, 1); CHECK_EQ(zpfb_get_u16(&r, &u16), ZPFB_ERR_TRUNC); CHECK_EQ(u16, 9);
    zpfb_decoder_init(&r, buf, 3); CHECK_EQ(zpfb_get_u32(&r, &u32), ZPFB_ERR_TRUNC); CHECK_EQ(u32, 9);
    zpfb_decoder_init(&r, buf, 3); CHECK_EQ(zpfb_get_f32(&r, &f), ZPFB_ERR_TRUNC);   CHECK_EQ(f, 9);
    zpfb_decoder_init(&r, buf, 7); CHECK_EQ(zpfb_get_u64(&r, &u64), ZPFB_ERR_TRUNC); CHECK_EQ(u64, 9);
    zpfb_decoder_init(&r, buf, 7); CHECK_EQ(zpfb_get_f64(&r, &d), ZPFB_ERR_TRUNC);   CHECK_EQ(d, 9);
    zpfb_decoder_init(&r, buf, 6); /* consumed partway, then short and sticky */
    CHECK_EQ(zpfb_get_u32(&r, &u32), ZPFB_OK); CHECK_EQ(u32, 0x44332211u);
    CHECK_EQ(zpfb_get_u32(&r, &u32), ZPFB_ERR_TRUNC); CHECK_EQ(r.pos, 4);
    CHECK_EQ(zpfb_get_bytes(&r, bytes, 1), ZPFB_ERR_TRUNC);
    CHECK_EQ(zpfb_decoder_init(&r, NULL, 8), ZPFB_ERR_ARGS);
    zpfb_decoder_init(&r, buf, 8); CHECK_EQ(zpfb_get_u8(&r, NULL), ZPFB_ERR_ARGS); CHECK_EQ(r.pos, 0);
    CHECK_EQ(zpfb_writer_init(&w, NULL, 8), ZPFB_ERR_ARGS);
    CHECK_EQ(zpfb_writer_init(&w, small, 3), ZPFB_OK);
    CHECK_EQ(zpfb_put_u16(&w, 0xffff), ZPFB_OK);
    CHECK_EQ(zpfb_put_u16(&w, 1), ZPFB_ERR_BOUNDS);
    CHECK_EQ(zpfb_put_u8(&w, 1), ZPFB_ERR_BOUNDS); /* sticky */
    CHECK_EQ(w.len, 2); CHECK_EQ(small[0], 0xff); CHECK_EQ(small[2], 0);
    zpfb_writer_init(&w, small, 3);
    CHECK_EQ(zpfb_put_bytes(&w, NULL, 1), ZPFB_ERR_ARGS);
    CHECK_EQ(zpfb_put_bytes(&w, small, 1), ZPFB_ERR_ARGS); /* sticky */
    CHECK_EQ(w.len, 0);
}

static void test_record_roundtrip(void)
{
    static const char *payload = "seat";
    uint8_t buf[64];
    zpfb_writer w;
    zpfb_decoder r;
    zpfb_record rec;
    size_t n = make_record(buf, sizeof buf, 7u, payload, 4), first = n;
    CHECK_EQ(n, ZPFB_RECORD_OVERHEAD + 4); CHECK(memcmp(buf, "ZPFB", 4) == 0);
    CHECK_EQ(buf[4], ZPFB_SCHEMA_VERSION); CHECK_EQ(buf[5], 0); /* schema_ver */
    CHECK_EQ(buf[6], 7);                                          /* type_id */
    CHECK_EQ(buf[10], 4);                                         /* payload_len */
    CHECK(memcmp(buf + 14, payload, 4) == 0);
    zpfb_decoder_init(&r, buf + 18, 8);
    CHECK_EQ(zpfb_get_u64(&r, &rec.checksum), ZPFB_OK); CHECK_EQ(rec.checksum, zpfb_fnv1a64(buf, 18));
    n = make_record(buf + first, sizeof buf - first, 0xffffffffu, NULL, 0); /* empty payload */
    CHECK_EQ(n, ZPFB_RECORD_OVERHEAD);
    CHECK_EQ(zpfb_decoder_init(&r, buf, first + n), ZPFB_OK);
    CHECK_EQ(zpfb_read_record(&r, &rec), ZPFB_OK);
    CHECK_EQ(rec.schema_ver, ZPFB_SCHEMA_VERSION); CHECK_EQ(rec.type_id, 7u); CHECK_EQ(rec.payload_len, 4u);
    CHECK(rec.payload == buf + 14); CHECK(memcmp(rec.payload, payload, 4) == 0); CHECK_EQ(r.pos, first);
    CHECK_EQ(zpfb_read_record(&r, &rec), ZPFB_OK); /* the next record follows in place */
    CHECK_EQ(rec.type_id, 0xffffffffu); CHECK_EQ(rec.payload_len, 0u); CHECK_EQ(r.pos, first + n);
    CHECK_EQ(zpfb_read_record(&r, &rec), ZPFB_ERR_TRUNC);
    zpfb_writer_init(&w, buf, ZPFB_RECORD_OVERHEAD - 1);
    CHECK_EQ(zpfb_write_record(&w, 1, NULL, 0), ZPFB_ERR_BOUNDS);
    CHECK_EQ(zpfb_write_record(&w, 1, NULL, 0), ZPFB_ERR_BOUNDS); /* sticky */
    zpfb_writer_init(&w, buf, sizeof buf);
    CHECK_EQ(zpfb_write_record(&w, 1, NULL, 1), ZPFB_ERR_ARGS);
    CHECK_EQ(zpfb_write_record(&w, 1, "ok", 2), ZPFB_ERR_ARGS); /* sticky */
    CHECK_EQ(zpfb_write_record(NULL, 1, NULL, 0), ZPFB_ERR_ARGS); CHECK_EQ(zpfb_read_record(NULL, &rec), ZPFB_ERR_ARGS);
    zpfb_decoder_init(&r, buf, 1); CHECK_EQ(zpfb_read_record(&r, NULL), ZPFB_ERR_ARGS);
}

static void test_record_integrity(void)
{
    uint8_t buf[64], copy[64];
    size_t n = make_record(buf, sizeof buf, 9u, "abcabcabc", 9), i;
    zpfb_decoder r;
    zpfb_record rec;
    zpfb_writer w;
    CHECK_EQ(n, ZPFB_RECORD_OVERHEAD + 9);
    for (i = 0; i < n; i++) { /* every proper prefix of the record */
        rec.payload = NULL;
        zpfb_decoder_init(&r, buf, i);
        CHECK_EQ(zpfb_read_record(&r, &rec), ZPFB_ERR_TRUNC); CHECK(rec.payload == NULL);
    }
    zpfb_decoder_init(&r, buf, n); /* the exact length decodes */
    CHECK_EQ(zpfb_read_record(&r, &rec), ZPFB_OK);
    CHECK_EQ(rec.payload_len, 9u); CHECK(memcmp(rec.payload, "abcabcabc", 9) == 0);
    for (i = 0; i < n; i++) { /* every single-bit flip is rejected */
        memcpy(copy, buf, n);
        for (int bit = 0; bit < 8; bit++) {
            int s, want = i < 4 ? ZPFB_ERR_MAGIC : i < 6 ? ZPFB_ERR_SCHEMA : 0;
            copy[i] ^= (uint8_t)(1u << bit);
            zpfb_decoder_init(&r, copy, n);
            s = zpfb_read_record(&r, &rec);
            CHECK(s != ZPFB_OK);
            if (i >= 14 || (i >= 6 && i < 10)) want = ZPFB_ERR_CHECKSUM; /* type, payload, sum */
            if (want) CHECK_EQ(s, want);
        }
    }
    /* a foreign magic or schema with a valid checksum still fails closed */
    zpfb_writer_init(&w, copy, sizeof copy);
    zpfb_put_bytes(&w, "XPFB", 4); zpfb_put_u16(&w, ZPFB_SCHEMA_VERSION); zpfb_put_u32(&w, 1); zpfb_put_u32(&w, 0);
    zpfb_put_u64(&w, zpfb_fnv1a64(copy, 14));
    zpfb_decoder_init(&r, copy, w.len);
    CHECK_EQ(zpfb_read_record(&r, &rec), ZPFB_ERR_MAGIC);
    zpfb_writer_init(&w, copy, sizeof copy);
    zpfb_put_bytes(&w, "ZPFB", 4); zpfb_put_u16(&w, 2); zpfb_put_u32(&w, 1); zpfb_put_u32(&w, 0);
    zpfb_put_u64(&w, zpfb_fnv1a64(copy, 14));
    zpfb_decoder_init(&r, copy, w.len);
    CHECK_EQ(zpfb_read_record(&r, &rec), ZPFB_ERR_SCHEMA);
}
