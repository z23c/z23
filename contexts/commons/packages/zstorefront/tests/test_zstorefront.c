/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include "zstorefront/zstorefront.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void put_u32_le(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v & 0xFFu);
    dst[1] = (uint8_t)((v >> 8) & 0xFFu);
    dst[2] = (uint8_t)((v >> 16) & 0xFFu);
    dst[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static size_t pack_glb(const char *json, size_t bin_len, uint8_t *buf, size_t cap)
{
    size_t jlen = strlen(json);
    size_t jpad = (jlen + 3u) & ~3u;
    size_t bpad = (bin_len + 3u) & ~3u;
    size_t total = 20u + jpad + ((bpad > 0u) ? (8u + bpad) : 0u);
    assert(total <= cap);
    memset(buf, 0, total);
    put_u32_le(buf + 0, ZSTF_GLB_MAGIC);
    put_u32_le(buf + 4, ZSTF_GLB_VERSION);
    put_u32_le(buf + 8, (uint32_t)total);
    put_u32_le(buf + 12, (uint32_t)jpad);
    put_u32_le(buf + 16, ZSTF_GLB_CHUNK_JSON);
    memcpy(buf + 20u, json, jlen);
    for (size_t i = jlen; i < jpad; ++i) buf[20u + i] = ' ';
    if (bpad > 0u) {
        size_t boff = 20u + jpad;
        put_u32_le(buf + boff, (uint32_t)bpad);
        put_u32_le(buf + boff + 4u, ZSTF_GLB_CHUNK_BIN);
    }
    return total;
}

static size_t build_truck_glb(uint32_t omit_mask, uint8_t *buf, size_t cap)
{
    char json[2048];
    size_t pos = (size_t)snprintf(json, sizeof(json),
        "{\"asset\":{\"version\":\"2.0\"},\"meshes\":[{\"name\":\"TruckBody\"}],\"nodes\":[");
    uint32_t emitted = 0;
    for (uint32_t i = 0; i < ZSTF_TRUCK_NODE_COUNT; ++i) {
        if ((omit_mask & (1u << i)) != 0u) continue;
        pos += (size_t)snprintf(json + pos, sizeof(json) - pos,
            "%s{\"mesh\":0,\"name\":\"%s\",\"translation\":[0,0,0]}",
            (emitted > 0u) ? "," : "", zstf_truck_node_name(i));
        emitted++;
    }
    pos += (size_t)snprintf(json + pos, sizeof(json) - pos, "]}");
    return pack_glb(json, 16u, buf, cap);
}

static void test_storefronts_and_materials(void)
{
    const float origin[3] = { 0.0f, 0.0f, 0.0f };
    for (uint32_t t = 0; t < ZSTF_SHOP_COUNT; ++t) {
        struct zstf_storefront sf;
        assert(zstf_storefront_build((enum zstf_shop_type)t, t + 1u, origin, 0.0f, 8.0f, 0.20f, &sf) == ZCONTRACT_OK);
        assert(zmat_pbr_validate(&sf.materials.glass));
        assert(zmat_pbr_validate(&sf.materials.brick));
        assert(zmat_pbr_validate(&sf.materials.emissive_sign));
        assert(zmat_pbr_validate(&sf.materials.awning));
        assert(zmat_pbr_validate(&sf.materials.snow_cap));
        assert(zmat_pbr_validate(&sf.materials.interior_wall));
        assert(sf.window.interior_depth_m >= 3.0f);
        assert(sf.sign.emissive_nits >= 100.0f);
        if (t != ZSTF_SHOP_CIVIC_LOBBY) {
            assert(sf.awning.present && sf.awning.snow_depth_m > 0.05f);
        }
    }

    struct zstf_block_row row;
    assert(zstf_block_row_generate(&row, origin, 0.0f, 56.0f, 0.18f, 42u) == ZCONTRACT_OK);
    assert(row.count >= 5u && row.count <= ZSTF_MAX_STOREFRONTS);
    uint64_t digest = 0;
    assert(zstf_block_row_digest(&row, &digest) == ZCONTRACT_OK);
    printf("zstorefront golden digest: %016" PRIx64 "\n", digest);
    assert(digest == 0x237a3bb5d037d21bULL);
}

static void test_glb_contract_validator(void)
{
    /* Verify all 6 Snowplow asset filenames and lookup. */
    for (uint32_t i = 0; i < ZSTF_ASSET_COUNT; ++i) {
        enum zstf_asset_id id = ZSTF_ASSET_TRUCK;
        assert(zstf_asset_id_from_name(zstf_asset_filename((enum zstf_asset_id)i), &id) == ZCONTRACT_OK);
        assert((uint32_t)id == i);
    }
    enum zstf_asset_id path_id = ZSTF_ASSET_CABIN;
    assert(zstf_asset_id_from_name("assets/models/Z23_Snowplow_Truck.glb", &path_id) == ZCONTRACT_OK);
    assert(path_id == ZSTF_ASSET_TRUCK);

    uint8_t truck_ok[4096];
    size_t truck_ok_sz = build_truck_glb(0u, truck_ok, sizeof(truck_ok));
    struct zstf_glb_report rep;
    assert(zstf_validate_glb_memory(ZSTF_ASSET_TRUCK, truck_ok, truck_ok_sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_OK);
    assert(rep.nodes_found == ZSTF_TRUCK_NODE_COUNT);
    assert(rep.required_nodes_mask == ZSTF_TRUCK_ALL_NODES_MASK);
    assert(rep.missing_count == 0u);
    assert(rep.bin_chunk_bytes == 16u);

    /* Omit Salt_Spreader (14) and Camera_Cabin (23) -> must report missing nodes. */
    uint8_t truck_bad[4096];
    size_t truck_bad_sz = build_truck_glb((1u << 14) | (1u << 23), truck_bad, sizeof(truck_bad));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_TRUCK, truck_bad, truck_bad_sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_MISSING_NODES);
    assert(rep.missing_count == 2u);
    const char *missing[4] = { NULL };
    uint32_t mcount = 0;
    assert(zstf_glb_missing_node_names(&rep, missing, 4u, &mcount) == ZCONTRACT_OK);
    assert(mcount == 2u);
    assert(strcmp(missing[0], "Salt_Spreader") == 0);
    assert(strcmp(missing[1], "Camera_Cabin") == 0);

    /* Corrupt magic must fail header validation. */
    truck_ok[0] = 'X';
    assert(zstf_validate_glb_memory(ZSTF_ASSET_TRUCK, truck_ok, truck_ok_sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_HEADER);
}

static void test_six_asset_bundle(void)
{
    uint8_t truck_buf[4096];
    uint8_t simple_buf[256];
    size_t truck_sz = build_truck_glb(0u, truck_buf, sizeof(truck_buf));
    size_t simple_sz = pack_glb("{\"asset\":{\"version\":\"2.0\"},\"nodes\":[{\"name\":\"Root\"}]}",
                                8u, simple_buf, sizeof(simple_buf));

    const char *names[ZSTF_ASSET_COUNT] = {
        "Z23_Snowplow_Truck.glb",
        "Z23_Snowplow_Cabin.glb",
        "Z23_Winter_Downtown.glb",
        "Z23_Winter_Traffic.glb",
        "Z23_Winter_StreetFurniture.glb",
        "Z23_Winter_Vegetation.glb"
    };
    const uint8_t *bufs[ZSTF_ASSET_COUNT] = {
        truck_buf, simple_buf, simple_buf, simple_buf, simple_buf, simple_buf
    };
    const size_t sizes[ZSTF_ASSET_COUNT] = {
        truck_sz, simple_sz, simple_sz, simple_sz, simple_sz, simple_sz
    };

    struct zstf_asset_bundle_report bundle;
    assert(zstf_validate_asset_bundle(names, bufs, sizes, &bundle) == ZCONTRACT_OK);
    assert(bundle.all_valid);
    assert(bundle.present_mask == ZSTF_ALL_ASSETS_MASK);
    assert(bundle.valid_mask == ZSTF_ALL_ASSETS_MASK);
}

static size_t pack_glb_raw(const uint8_t *json, size_t jlen, size_t bin_len,
                           uint8_t *buf, size_t cap)
{
    size_t jpad = (jlen + 3u) & ~3u;
    size_t bpad = (bin_len + 3u) & ~3u;
    size_t total = 20u + jpad + ((bpad > 0u) ? (8u + bpad) : 0u);
    assert(total <= cap);
    memset(buf, 0, total);
    put_u32_le(buf + 0, ZSTF_GLB_MAGIC);
    put_u32_le(buf + 4, ZSTF_GLB_VERSION);
    put_u32_le(buf + 8, (uint32_t)total);
    put_u32_le(buf + 12, (uint32_t)jpad);
    put_u32_le(buf + 16, ZSTF_GLB_CHUNK_JSON);
    memcpy(buf + 20u, json, jlen);
    for (size_t i = jlen; i < jpad; ++i) buf[20u + i] = ' ';
    if (bpad > 0u) {
        size_t boff = 20u + jpad;
        put_u32_le(buf + boff, (uint32_t)bpad);
        put_u32_le(buf + boff + 4u, ZSTF_GLB_CHUNK_BIN);
    }
    return total;
}

static void test_adversarial_glb_json(void)
{
    uint8_t buf[512];
    struct zstf_glb_report rep;

    /* Embedded NUL in node name spoofing must fail JSON validation. */
    const uint8_t nul_node[] = "{\"nodes\":[{\"name\":\"Chassis\0spoof\"}]}";
    size_t sz = pack_glb_raw(nul_node, sizeof(nul_node) - 1u, 0u, buf, sizeof(buf));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_JSON);

    /* Embedded NUL in object key spoofing must fail JSON validation. */
    const uint8_t nul_key[] = "{\"nodes\0x\":[{\"name\":\"Root\"}]}";
    sz = pack_glb_raw(nul_key, sizeof(nul_key) - 1u, 0u, buf, sizeof(buf));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_JSON);

    /* Trailing garbage after root '}' must fail. */
    sz = pack_glb("{\"asset\":{\"version\":\"2.0\"}}garbage", 0u, buf, sizeof(buf));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_JSON);

    /* Mismatched brackets [}] and invalid primitives must fail. */
    sz = pack_glb("{\"extra\":[}]}", 0u, buf, sizeof(buf));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_JSON);

    sz = pack_glb("{\"extra\":bogus}", 0u, buf, sizeof(buf));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_JSON);

    /* Valid primitives (true, false, null, negative float exp) must succeed. */
    sz = pack_glb("{\"a\":true,\"b\":false,\"c\":null,\"d\":-1.25e+2,\"e\":[0,1]}", 0u, buf, sizeof(buf));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_OK);
}

static void test_adversarial_glb_container(void)
{
    uint8_t buf[512];
    struct zstf_glb_report rep;

    /* Truncated header (< 20 bytes). */
    size_t sz = pack_glb("{}", 8u, buf, sizeof(buf));
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, 12u, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_HEADER);

    /* Truncated chunk (size smaller than declared total_len). */
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz - 4u, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_LENGTH);

    /* Overflowing json_len (0xFFFFFFFC). */
    put_u32_le(buf + 12u, 0xFFFFFFFCu);
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_LENGTH);

    /* Overflowing bin_len (0xFFFFFFFC) and bad BIN type. */
    sz = pack_glb("{}", 8u, buf, sizeof(buf));
    size_t boff = 20u + 4u;
    put_u32_le(buf + boff, 0xFFFFFFFCu);
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_CHUNK);

    sz = pack_glb("{}", 8u, buf, sizeof(buf));
    put_u32_le(buf + boff + 4u, 0xDEADBEEFu);
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_CHUNK);

    /* Short trailing BIN header (only 4 bytes after JSON chunk). */
    sz = pack_glb("{}", 0u, buf, sizeof(buf));
    put_u32_le(buf + 8u, (uint32_t)(sz + 4u));
    memset(buf + sz, 0, 4u);
    assert(zstf_validate_glb_memory(ZSTF_ASSET_CABIN, buf, sz + 4u, &rep) == ZCONTRACT_OK);
    assert(rep.status == ZSTF_GLB_ERR_CHUNK);
}

int main(void)
{
    test_storefronts_and_materials();
    test_glb_contract_validator();
    test_six_asset_bundle();
    test_adversarial_glb_json();
    test_adversarial_glb_container();
    puts("test_zstorefront: PASS");
    return 0;
}
