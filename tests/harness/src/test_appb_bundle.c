/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: pin canonical Z23AB bytes and manifest refusal boundaries. */
#include "vcs/app_bundle_pq.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>

#define APPB_EXPECT(expr) do { if (!(expr)) { \
    fprintf(stderr, "appb_bundle line %d: %s\n", __LINE__, #expr); return 1; \
} } while (0)

static void appb_fixture(struct appb_manifest *m, const uint8_t *pk)
{
    *m = (struct appb_manifest){
        .name = "A", .version = "1", .target_count = 3,
        .targets = {{.triple = "aarch64-apple-darwin"},
                    {.triple = "x86_64-pc-windows-msvc"},
                    {.triple = "x86_64-unknown-linux-gnu"}},
        .entry_path = "a.zui", .preview_path = "p.png",
        .blobmerkle_version = 1, .recipelock_version = 1,
        .profile = {.width = 320, .height = 180, .scale_milli = 1250,
                    .locale = "C", .theme = "d",
                    .unix_seconds = UINT64_C(0x0102030405060708)}
    };
    uint8_t *fields[] = {
        m->targets[0].artifact, m->targets[1].artifact, m->targets[2].artifact,
        m->entry, m->package_root, m->blobmerkle_root, m->recipelock,
        m->preview, m->profile.renderer, m->profile.font
    };
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i)
        memset(fields[i], (int)i + 1, 32);
    memcpy(m->publisher, pk, appb_key_size);
}

static bool appb_hash_matches(const uint8_t *b, size_t n, const char *hex)
{
    uint8_t actual[32], expected[32];
    zcl_sha3_256(b, n, actual);
    return zcl_hex_decode_lower(hex, expected, sizeof expected) &&
           !memcmp(actual, expected, sizeof actual);
}

static int appb_bad_manifest(const struct appb_manifest *good, uint8_t *w)
{
    static const char *const paths[] = {
        "../a.zui", "/a.zui", "c:/a.zui", "\\\\host\\a.zui", "a:b.zui",
        "UP/a.zui", "nul.zui", "com1/a.zui", "bad./a.zui",
        "a//b.zui", "p.png/a.zui"
    };
    struct appb_manifest m = *good;
    for (size_t i = 0; i < sizeof paths / sizeof paths[0]; ++i) {
        strcpy(m.entry_path, paths[i]);
        APPB_EXPECT(appb_encode(&m, w, 515).status == appb_path);
    }

    m = *good;
    m.targets[1] = m.targets[0];
    APPB_EXPECT(appb_encode(&m, w, 515).status == appb_targets);
    m.targets[0] = good->targets[2];
    APPB_EXPECT(appb_encode(&m, w, 515).status == appb_targets);

    m = *good;
    m.profile.width = 4096;
    m.profile.height = 4096;
    m.profile.scale_milli = 1000;
    APPB_EXPECT(appb_encode(&m, w, 515).status == appb_profile);
    m.profile.height = 1024;
    APPB_EXPECT(appb_encode(&m, w, 515).status == appb_ok);
    m.profile.scale_milli = 1001;
    APPB_EXPECT(appb_encode(&m, w, 515).status == appb_profile);

    memset(m.name, 'a', sizeof m.name);
    APPB_EXPECT(appb_encode(&m, w, 515).status == appb_text);
    return 0;
}

static int appb_wire_refusals(uint8_t *w, size_t n, const uint8_t *pin)
{
    struct appb_manifest out = {.name = "sentinel"};
    static const struct {
        size_t at;
        uint8_t mask;
        enum appb_status status;
    } cases[] = {
        {0, 1, appb_frame},       /* magic */
        {5, 1, appb_version},     /* envelope version */
        {7, 1, appb_frame},       /* declared body length */
        {13, 'A', appb_frame},    /* embedded NUL in name */
        {17, 32, appb_targets},   /* count exceeds target array */
        {514, 1, appb_algorithm}, /* final algorithm byte */
        {41, 1, appb_signature},  /* first artifact digest */
        {449, 1, appb_pin},       /* publisher */
        {515, 1, appb_signature}  /* first signature byte */
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i) {
        w[cases[i].at] ^= cases[i].mask;
        APPB_EXPECT(appb_authenticate_manifest(w, n, pin, 32, &out)
                    == cases[i].status);
        w[cases[i].at] ^= cases[i].mask;
        APPB_EXPECT(!strcmp(out.name, "sentinel"));
    }
    APPB_EXPECT(appb_decode(w, n - 1, &out) == appb_frame);
    APPB_EXPECT(appb_decode(w, n + 1, &out) == appb_frame);
    APPB_EXPECT(appb_decode(w, 515, &out) == appb_frame);
    APPB_EXPECT(appb_authenticate_manifest(w, n, NULL, 0, &out) == appb_argument);
    APPB_EXPECT(appb_decode((const uint8_t *)&out, sizeof out, &out) == appb_alias);
    APPB_EXPECT(appb_authenticate_manifest(w, n, (const uint8_t *)&out, 32,
                                           &out) == appb_alias);
    return 0;
}

static int appb_kat(uint8_t *sk)
{
    struct appb_manifest m, out;
    uint8_t w[16740] = {0}, pin[32], prefix[515];
    appb_fixture(&m, sk + 48);
    APPB_EXPECT(zcl_hex_decode_lower(
        "947d10d411500ed9833f85b73da9a00252607d7a018ebb3e72037afc9eddecf7",
        pin, sizeof pin));

    struct appb_result r = appb_encode(&m, prefix, sizeof prefix);
    APPB_EXPECT(r.status == appb_ok && r.bytes == sizeof prefix);
    APPB_EXPECT(appb_hash_matches(prefix, sizeof prefix,
        "03b07a9b134b4f22152c970855ef8b61be0f823fd2160ba2d473718f666541a4"));

    r = appb_sign(&m, sk, 96, w, 16739);
    APPB_EXPECT(r.status == appb_ok && r.bytes == 16739 && !memcmp(w, prefix, 515));
    APPB_EXPECT(appb_hash_matches(w + 515, 16224,
        "b498134079ca374464cec1877772e351aae3027c0c1f9a93ac2b69506949e842"));
    APPB_EXPECT(appb_hash_matches(w, r.bytes,
        "73812bbfdb174c9a123ecd1e3cfe4978c026e2ab2759fc4e944732c31c16fa54"));

    APPB_EXPECT(appb_authenticate_manifest(w, r.bytes, pin, 32, &out) == appb_ok);
    APPB_EXPECT(appb_encode(&out, prefix, 515).bytes == 515 &&
                !memcmp(w, prefix, 515));
    APPB_EXPECT(zcl_slhdsa_verify(
        ZCL_SLHDSA_SHAKE_192S, m.publisher, 48, w, 515,
        (const uint8_t *)"Z23AB.v1", 9, w + 515, 16224) == ZCL_SLHDSA_ERR_VERIFY);

    APPB_EXPECT(!appb_wire_refusals(w, r.bytes, pin));
    pin[0] ^= 1;
    APPB_EXPECT(appb_authenticate_manifest(w, r.bytes, pin, 32, &out) == appb_pin);
    return appb_bad_manifest(&m, w);
}

static int appb_sign_bounds(uint8_t *sk)
{
    struct appb_manifest m;
    uint8_t wire[16739];
    appb_fixture(&m, sk + 48);
    APPB_EXPECT(appb_encode(&m, wire, 514).status == appb_capacity);
    APPB_EXPECT(appb_sign(&m, sk, 96, wire, sizeof wire - 1).status == appb_capacity);
    APPB_EXPECT(appb_sign(&m, sk, 96, sk, 96).status == appb_alias);
    APPB_EXPECT(appb_encode(&m, (uint8_t *)&m, sizeof m).status == appb_alias);
    uint8_t *signature = wire + sizeof wire - appb_sig_size;
    memset(signature, 0xa5, appb_sig_size);
    sk[0] ^= 1;
    struct appb_result rejected = appb_sign(&m, sk, appb_secret_size, wire, sizeof wire);
    sk[0] ^= 1;
    APPB_EXPECT(rejected.status == appb_signature && rejected.bytes == 0);
    for (size_t i = 0; i < appb_sig_size; ++i)
        APPB_EXPECT(signature[i] == 0);

    m.publisher[0] ^= 1;
    APPB_EXPECT(appb_sign(&m, sk, 96, wire, sizeof wire).status == appb_key);
    return 0;
}

int test_appb_bundle(void)
{
    /* Public test material from ACVP keyGen SHAKE-192s tcId 51. */
    uint8_t sk[96];
    APPB_EXPECT(zcl_hex_decode_lower(
        "8732621860e9a6e1887be55f7af692b98eb4c10b2599f94a"
        "d5cc9d6470d8b21136158e8b1710f1fbe03eced37ed4ac68"
        "53fc64d46d7e1653ebbb36ed5fbc12c6e7cef3cb756482c8"
        "c620452e864e8497e1b38a7b04449219acd9e4393f9c88ef",
        sk, sizeof sk));
    int failed = appb_kat(sk) || appb_sign_bounds(sk);
    memory_cleanse(sk, sizeof sk);
    return failed;
}
