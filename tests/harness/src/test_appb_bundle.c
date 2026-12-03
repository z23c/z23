/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: pin canonical Z23AB bytes and manifest refusal boundaries. */
#include "vcs/app_bundle_pq.h"
#include "base/cleanse.h"
#include "base/hex.h"
#include "slhdsa/slhdsa_kat.h"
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

static int appb_repro_tests(uint8_t *sk);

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
    int failed = appb_kat(sk) || appb_sign_bounds(sk) || appb_repro_tests(sk);
    memory_cleanse(sk, sizeof sk);
    return failed;
}

static int repro_wire_cases(uint8_t *w)
{
    struct app_repro_attestation out = {.issued = 999};
    const size_t offsets[] = {0, 5, 6, 38, 70, 102, 103, 151, 159, 167,
                              app_repro_wire_size - 1};
    for (size_t i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
        w[offsets[i]] ^= 1;
        APPB_EXPECT(app_repro_verify(w, app_repro_wire_size, 150, &out) != appb_ok);
        APPB_EXPECT(out.issued == 999);
        w[offsets[i]] ^= 1;
    }
    APPB_EXPECT(app_repro_verify(w, app_repro_wire_size, 99, &out) != appb_ok);
    APPB_EXPECT(app_repro_verify(w, app_repro_wire_size, 201, &out) != appb_ok);
    APPB_EXPECT(app_repro_verify(w, app_repro_wire_size, 100, &out) == appb_ok);
    APPB_EXPECT(app_repro_verify(w, app_repro_wire_size, 200, &out) == appb_ok);
    APPB_EXPECT(app_repro_decode(w, app_repro_wire_size - 1, &out) == appb_frame);
    APPB_EXPECT(app_repro_decode(w, app_repro_wire_size + 1, &out) == appb_frame);
    APPB_EXPECT(app_repro_decode(w, app_repro_wire_size,
                                 (struct app_repro_attestation *)w) == appb_alias);
    w[102] = 2;
    APPB_EXPECT(app_repro_verify(w, app_repro_wire_size, 150, &out) == appb_signature);
    w[102] = 0;
    APPB_EXPECT(app_repro_decode(w, app_repro_wire_size, &out) == appb_targets);
    w[102] = 1;
    return 0;
}

static int repro_json_cases(const uint8_t *w)
{
    char json[app_repro_json_size];
    uint8_t decoded[app_repro_wire_size];
    struct appb_result r = app_repro_json_format(w, app_repro_wire_size,
                                               json, sizeof json);
    APPB_EXPECT(r.status == appb_ok);
    size_t n = r.bytes;
    APPB_EXPECT(app_repro_json_parse(json, n, decoded, sizeof decoded).status == appb_ok);
    APPB_EXPECT(!memcmp(w, decoded, sizeof decoded));
    APPB_EXPECT(app_repro_json_parse(json, n - 1, decoded, sizeof decoded).status != appb_ok);
    APPB_EXPECT(app_repro_json_parse(json, n + 1, decoded, sizeof decoded).status != appb_ok);
    json[1] = ' ';
    APPB_EXPECT(app_repro_json_parse(json, n, decoded, sizeof decoded).status != appb_ok);
    json[1] = '"';
    json[38] = 'A';
    APPB_EXPECT(app_repro_json_parse(json, n, decoded, sizeof decoded).status != appb_ok);
    json[38] = 0;
    APPB_EXPECT(app_repro_json_parse(json, n, decoded, sizeof decoded).status != appb_ok);
    APPB_EXPECT(app_repro_json_format(w, app_repro_wire_size, json, 1).status == appb_capacity);
    return 0;
}

static int repro_quorum_cases(struct app_repro_attestation *a, uint8_t *sk,
                               uint8_t wires[3][app_repro_wire_size])
{
    uint8_t pins[2][appb_key_size];
    memcpy(pins[0], wires[0] + 103, appb_key_size);
    memcpy(pins[1], wires[1] + 103, appb_key_size);
    struct app_repro_policy p = {.expected = a->tuple, .minimum = 2,
                                  .allowlist = pins, .allowlist_count = 2};
    struct app_repro_wire items[3] = {{wires[0], app_repro_wire_size},
                                     {wires[1], app_repro_wire_size},
                                     {wires[0], app_repro_wire_size}};
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_ok);
    APPB_EXPECT(app_repro_quorum(&p, items, 1, 150) != appb_ok);
    APPB_EXPECT(app_repro_quorum(&p, items, 3, 150) == appb_repro_duplicate);
    items[1].data = wires[0];
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_repro_duplicate);
    items[1].data = wires[1];
    p.minimum = 1;
    p.allowlist_count = 1;
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_pin);
    p.allowlist_count = 0;
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_ok);
    a->tuple.artifact_sha3[0] ^= 1;
    APPB_EXPECT(app_repro_sign(a, sk, 96, wires[2], app_repro_wire_size).status == appb_ok);
    items[2].data = wires[2];
    APPB_EXPECT(app_repro_quorum(&p, items, 3, 150) == appb_repro_divergence);
    p.minimum = 2;
    items[1].data = wires[2];
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_repro_divergence);
    items[1].data = wires[1];
    a->tuple.artifact_sha3[0] ^= 1;
    a->issued = 101;
    APPB_EXPECT(app_repro_sign(a, sk, 96, wires[2], app_repro_wire_size).status == appb_ok);
    APPB_EXPECT(app_repro_quorum(&p, items, 3, 150) == appb_repro_duplicate);
    a->issued = 100;
    p.expected.build_recipe_hash[0] ^= 1;
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_repro_binding);
    p.expected = a->tuple;
    memcpy(p.expected.target, "darwin-arm64", sizeof "darwin-arm64");
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_repro_binding);
    p.expected = a->tuple;
    APPB_EXPECT(app_repro_quorum(NULL, items, 2, 150) == appb_argument);
    APPB_EXPECT(app_repro_quorum(&p, NULL, 2, 150) == appb_argument);
    APPB_EXPECT(app_repro_quorum(&p, items, 65, 150) == appb_argument);
    p.minimum = 0;
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_argument);
    p.minimum = 1;
    p.expected.source_root[0] ^= 1;
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_repro_binding);
    p.expected = a->tuple;
    wires[1][167] ^= 1;
    APPB_EXPECT(app_repro_quorum(&p, items, 2, 150) == appb_signature);
    wires[1][167] ^= 1;
    return 0;
}

static int appb_repro_tests(uint8_t *sk)
{
    struct appb_manifest m;
    appb_fixture(&m, sk + 48);
    struct app_repro_attestation a = {.issued = 100, .expires = 200}, out;
    APPB_EXPECT(appb_repro_tuple(&m, "linux-x86_64", &a.tuple) == appb_ok);
    APPB_EXPECT(!memcmp(a.tuple.source_root, m.package_root, 32));
    APPB_EXPECT(!memcmp(a.tuple.build_recipe_hash, m.recipelock, 32));
    APPB_EXPECT(!memcmp(a.tuple.artifact_sha3, m.targets[2].artifact, 32));
    struct app_repro_tuple t;
    APPB_EXPECT(appb_repro_tuple(&m, "darwin-arm64", &t) == appb_ok);
    APPB_EXPECT(!memcmp(t.artifact_sha3, m.targets[0].artifact, 32));
    APPB_EXPECT(appb_repro_tuple(&m, "windows-x86_64", &t) == appb_ok);
    APPB_EXPECT(!memcmp(t.artifact_sha3, m.targets[1].artifact, 32));
    APPB_EXPECT(appb_repro_tuple(&m, "linux-arm64", &t) == appb_targets);
    memcpy(a.signer, sk + 48, appb_key_size);
    uint8_t wires[3][app_repro_wire_size], seed[72] = {1}, sk2[96], pk2[48];
    APPB_EXPECT(app_repro_sign(&a, sk, 96, wires[0], sizeof wires[0]).status == appb_ok);
    APPB_EXPECT(app_repro_verify(wires[0], sizeof wires[0], 150, &out) == appb_ok);
    APPB_EXPECT(out.issued == 100 && out.expires == 200);
    APPB_EXPECT(!repro_wire_cases(wires[0]));
    APPB_EXPECT(!repro_json_cases(wires[0]));
    APPB_EXPECT(zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S,
        seed, sizeof seed, pk2, sizeof pk2, sk2, sizeof sk2) == ZCL_SLHDSA_OK);
    memcpy(a.signer, pk2, sizeof pk2);
    APPB_EXPECT(app_repro_sign(&a, sk2, 96, wires[1], sizeof wires[1]).status == appb_ok);
    APPB_EXPECT(!repro_quorum_cases(&a, sk2, wires));
    APPB_EXPECT(app_repro_sign(&a, sk, 96, wires[2], sizeof wires[2]).status == appb_key);
    APPB_EXPECT(app_repro_sign(&a, sk2, 95, wires[2], sizeof wires[2]).status == appb_argument);
    APPB_EXPECT(app_repro_sign(&a, sk2, 96, wires[2], sizeof wires[2] - 1).status == appb_capacity);
    a.issued = 201;
    APPB_EXPECT(app_repro_encode(&a, wires[2], sizeof wires[2]).status == appb_frame);
    memory_cleanse(sk2, sizeof sk2);
    return 0;
}
