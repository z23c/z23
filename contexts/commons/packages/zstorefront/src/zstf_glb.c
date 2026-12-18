/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zstf_internal.h"

static const char *const k_asset_filenames[ZSTF_ASSET_COUNT] = {
    "Z23_Snowplow_Truck.glb",
    "Z23_Snowplow_Cabin.glb",
    "Z23_Winter_Downtown.glb",
    "Z23_Winter_Traffic.glb",
    "Z23_Winter_StreetFurniture.glb",
    "Z23_Winter_Vegetation.glb"
};

static const char *const k_truck_nodes[ZSTF_TRUCK_NODE_COUNT] = {
    "Chassis",
    "Cab",
    "Wheel_FL",
    "Wheel_FR",
    "Wheel_ML",
    "Wheel_MR",
    "Wheel_RL",
    "Wheel_RR",
    "Blade_Pivot",
    "Blade_Lift",
    "Blade_Angle",
    "Hydraulic_L",
    "Hydraulic_R",
    "Salt_Hopper",
    "Salt_Spreader",
    "Steering_Wheel",
    "Wiper_L",
    "Wiper_R",
    "Beacon_L",
    "Beacon_R",
    "Headlight_L",
    "Headlight_R",
    "Driver_Seat",
    "Camera_Cabin"
};

struct zstf_json_scan {
    const char *src;
    size_t len;
    size_t pos;
};

static uint32_t zstf_get_u32_le(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void zstf_skip_ws(struct zstf_json_scan *cur)
{
    while (cur->pos < cur->len) {
        char ch = cur->src[cur->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') cur->pos++;
        else break;
    }
}

static bool zstf_parse_string(struct zstf_json_scan *cur,
                              char *out, size_t cap, size_t *out_len)
{
    zstf_skip_ws(cur);
    if (cur->pos >= cur->len || cur->src[cur->pos] != '"') return false;
    cur->pos++;
    size_t n = 0;
    while (cur->pos < cur->len) {
        char ch = cur->src[cur->pos++];
        if (ch == '"') {
            if (out && cap > 0) out[(n < cap) ? n : (cap - 1u)] = '\0';
            if (out_len) *out_len = n;
            return true;
        }
        if ((unsigned char)ch < 0x20u) return false;
        if (ch == '\\') {
            if (cur->pos >= cur->len) return false;
            ch = cur->src[cur->pos++];
            if ((unsigned char)ch < 0x20u) return false;
        }
        if (out && n + 1u < cap) out[n] = ch;
        n++;
    }
    return false;
}

static bool zstf_consume_char(struct zstf_json_scan *cur, char expected)
{
    zstf_skip_ws(cur);
    if (cur->pos >= cur->len || cur->src[cur->pos] != expected) return false;
    cur->pos++;
    return true;
}

/* Advance past ',' (returns 1 = more items), close_ch (returns 0 = done), or -1 error. */
static int zstf_consume_sep(struct zstf_json_scan *cur, char close_ch)
{
    zstf_skip_ws(cur);
    if (cur->pos >= cur->len) return -1;
    char ch = cur->src[cur->pos];
    if (ch == ',') {
        cur->pos++;
        return 1;
    }
    if (ch == close_ch) {
        cur->pos++;
        return 0;
    }
    return -1;
}

static bool zstf_skip_value(struct zstf_json_scan *cur, int depth);

static bool zstf_is_digit(char ch)
{
    return ch >= '0' && ch <= '9';
}

static bool zstf_is_delim(char ch)
{
    return ch == ',' || ch == '}' || ch == ']' ||
           ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

static bool zstf_match_lit(struct zstf_json_scan *cur, const char *lit, size_t n)
{
    if (cur->len - cur->pos < n) return false;
    if (memcmp(cur->src + cur->pos, lit, n) != 0) return false;
    cur->pos += n;
    return cur->pos == cur->len || zstf_is_delim(cur->src[cur->pos]);
}

static bool zstf_skip_digits(struct zstf_json_scan *cur)
{
    size_t start = cur->pos;
    while (cur->pos < cur->len && zstf_is_digit(cur->src[cur->pos])) {
        cur->pos++;
    }
    return cur->pos > start;
}

static bool zstf_skip_exp(struct zstf_json_scan *cur)
{
    if (cur->pos >= cur->len) return true;
    char ch = cur->src[cur->pos];
    if (ch != 'e' && ch != 'E') return true;
    cur->pos++;
    if (cur->pos < cur->len && (cur->src[cur->pos] == '+' || cur->src[cur->pos] == '-')) {
        cur->pos++;
    }
    return zstf_skip_digits(cur);
}

static bool zstf_skip_number(struct zstf_json_scan *cur)
{
    if (cur->pos < cur->len && cur->src[cur->pos] == '-') cur->pos++;
    if (cur->pos >= cur->len) return false;
    if (cur->src[cur->pos] == '0') {
        cur->pos++;
    } else if (!zstf_skip_digits(cur)) {
        return false;
    }
    if (cur->pos < cur->len && cur->src[cur->pos] == '.') {
        cur->pos++;
        if (!zstf_skip_digits(cur)) return false;
    }
    if (!zstf_skip_exp(cur)) return false;
    return cur->pos == cur->len || zstf_is_delim(cur->src[cur->pos]);
}

static bool zstf_skip_primitive(struct zstf_json_scan *cur)
{
    if (cur->pos >= cur->len) return false;
    char ch = cur->src[cur->pos];
    if (ch == 't') return zstf_match_lit(cur, "true", 4u);
    if (ch == 'f') return zstf_match_lit(cur, "false", 5u);
    if (ch == 'n') return zstf_match_lit(cur, "null", 4u);
    if (ch == '-' || zstf_is_digit(ch)) return zstf_skip_number(cur);
    return false;
}

static bool zstf_skip_array(struct zstf_json_scan *cur, int depth)
{
    if (depth > 32 || !zstf_consume_char(cur, '[')) return false;
    if (zstf_consume_char(cur, ']')) return true;
    while (cur->pos < cur->len) {
        if (!zstf_skip_value(cur, depth + 1)) return false;
        int sep = zstf_consume_sep(cur, ']');
        if (sep == 0) return true;
        if (sep < 0) return false;
    }
    return false;
}

static bool zstf_skip_object(struct zstf_json_scan *cur, int depth)
{
    if (depth > 32 || !zstf_consume_char(cur, '{')) return false;
    if (zstf_consume_char(cur, '}')) return true;
    while (cur->pos < cur->len) {
        if (!zstf_parse_string(cur, NULL, 0, NULL)) return false;
        if (!zstf_consume_char(cur, ':')) return false;
        if (!zstf_skip_value(cur, depth + 1)) return false;
        int sep = zstf_consume_sep(cur, '}');
        if (sep == 0) return true;
        if (sep < 0) return false;
    }
    return false;
}

static bool zstf_skip_value(struct zstf_json_scan *cur, int depth)
{
    zstf_skip_ws(cur);
    if (cur->pos >= cur->len) return false;
    char ch = cur->src[cur->pos];
    if (ch == '"') return zstf_parse_string(cur, NULL, 0, NULL);
    if (ch == '{') return zstf_skip_object(cur, depth + 1);
    if (ch == '[') return zstf_skip_array(cur, depth + 1);
    return zstf_skip_primitive(cur);
}

static void zstf_match_truck_node(const char *name, struct zstf_glb_report *rep)
{
    for (uint32_t i = 0; i < ZSTF_TRUCK_NODE_COUNT; ++i) {
        if (strcmp(name, k_truck_nodes[i]) == 0) {
            rep->required_nodes_mask |= (1u << i);
            return;
        }
    }
}

static bool zstf_parse_node_object(struct zstf_json_scan *cur,
                                   struct zstf_glb_report *rep)
{
    if (!zstf_consume_char(cur, '{')) return false;
    if (zstf_consume_char(cur, '}')) return true;

    while (cur->pos < cur->len) {
        char key[64];
        if (!zstf_parse_string(cur, key, sizeof(key), NULL)) return false;
        if (!zstf_consume_char(cur, ':')) return false;
        if (strcmp(key, "name") == 0) {
            char node_name[128];
            if (!zstf_parse_string(cur, node_name, sizeof(node_name), NULL)) return false;
            zstf_match_truck_node(node_name, rep);
        } else if (!zstf_skip_value(cur, 1)) {
            return false;
        }
        int sep = zstf_consume_sep(cur, '}');
        if (sep == 0) return true;
        if (sep < 0) return false;
    }
    return false;
}

static bool zstf_parse_nodes_array(struct zstf_json_scan *cur,
                                   struct zstf_glb_report *rep)
{
    if (!zstf_consume_char(cur, '[')) return false;
    if (zstf_consume_char(cur, ']')) return true;

    while (cur->pos < cur->len) {
        if (!zstf_parse_node_object(cur, rep)) return false;
        rep->nodes_found++;
        int sep = zstf_consume_sep(cur, ']');
        if (sep == 0) return true;
        if (sep < 0) return false;
    }
    return false;
}

static bool zstf_scan_root_json(const uint8_t *json, size_t len,
                                struct zstf_glb_report *rep)
{
    struct zstf_json_scan cur = { (const char *)json, len, 0u };
    if (!zstf_consume_char(&cur, '{')) return false;
    if (zstf_consume_char(&cur, '}')) {
        zstf_skip_ws(&cur);
        return cur.pos == cur.len;
    }

    while (cur.pos < cur.len) {
        char key[64];
        if (!zstf_parse_string(&cur, key, sizeof(key), NULL)) return false;
        if (!zstf_consume_char(&cur, ':')) return false;
        if (strcmp(key, "nodes") == 0) {
            if (!zstf_parse_nodes_array(&cur, rep)) return false;
        } else if (!zstf_skip_value(&cur, 0)) {
            return false;
        }
        int sep = zstf_consume_sep(&cur, '}');
        if (sep == 0) {
            zstf_skip_ws(&cur);
            return cur.pos == cur.len;
        }
        if (sep < 0) return false;
    }
    return false;
}

static uint32_t zstf_count_missing_bits(uint32_t mask)
{
    uint32_t missing = 0;
    for (uint32_t i = 0; i < ZSTF_TRUCK_NODE_COUNT; ++i) {
        if ((mask & (1u << i)) == 0u) missing++;
    }
    return missing;
}

static enum zstf_glb_status zstf_check_container(const uint8_t *bytes, size_t size,
                                                 struct zstf_glb_report *rep)
{
    if (size < 20u) return ZSTF_GLB_ERR_HEADER;
    if (zstf_get_u32_le(bytes + 0) != ZSTF_GLB_MAGIC) return ZSTF_GLB_ERR_HEADER;
    if (zstf_get_u32_le(bytes + 4) != ZSTF_GLB_VERSION) return ZSTF_GLB_ERR_VERSION;
    uint32_t total_len = zstf_get_u32_le(bytes + 8);
    if ((size_t)total_len != size || (total_len & 3u) != 0u) return ZSTF_GLB_ERR_LENGTH;

    uint32_t json_len = zstf_get_u32_le(bytes + 12);
    uint32_t json_type = zstf_get_u32_le(bytes + 16);
    if (json_type != ZSTF_GLB_CHUNK_JSON || json_len == 0u || (json_len & 3u) != 0u) {
        return ZSTF_GLB_ERR_CHUNK;
    }
    if ((size_t)json_len > size - 20u) return ZSTF_GLB_ERR_LENGTH;
    size_t bin_offset = 20u + (size_t)json_len;

    uint32_t bin_len = 0;
    if (bin_offset < size) {
        if (size - bin_offset < 8u) return ZSTF_GLB_ERR_CHUNK;
        bin_len = zstf_get_u32_le(bytes + bin_offset);
        uint32_t bin_type = zstf_get_u32_le(bytes + bin_offset + 4u);
        if (bin_type != ZSTF_GLB_CHUNK_BIN || (bin_len & 3u) != 0u ||
            (size_t)bin_len != size - bin_offset - 8u) {
            return ZSTF_GLB_ERR_CHUNK;
        }
    }
    rep->total_bytes = total_len;
    rep->json_chunk_bytes = json_len;
    rep->bin_chunk_bytes = bin_len;
    return ZSTF_GLB_OK;
}

const char *zstf_asset_filename(enum zstf_asset_id id)
{
    if ((uint32_t)id >= ZSTF_ASSET_COUNT) return "unknown";
    return k_asset_filenames[id];
}

const char *zstf_truck_node_name(uint32_t index)
{
    if (index >= ZSTF_TRUCK_NODE_COUNT) return "unknown";
    return k_truck_nodes[index];
}

enum zcontract_err zstf_asset_id_from_name(const char *filename,
                                           enum zstf_asset_id *out_id)
{
    if (!filename || !out_id) return ZCONTRACT_INVALID_ARG;
    const char *base = filename;
    for (const char *p = filename; *p; ++p) {
        if (*p == '/' || *p == '\\') base = p + 1;
    }
    for (uint32_t i = 0; i < ZSTF_ASSET_COUNT; ++i) {
        if (strcmp(base, k_asset_filenames[i]) == 0) {
            *out_id = (enum zstf_asset_id)i;
            return ZCONTRACT_OK;
        }
    }
    return ZCONTRACT_NOT_FOUND;
}

enum zcontract_err zstf_validate_glb_memory(enum zstf_asset_id expected_asset,
                                            const uint8_t *bytes,
                                            size_t size,
                                            struct zstf_glb_report *out)
{
    if ((uint32_t)expected_asset >= ZSTF_ASSET_COUNT || !bytes || !out) {
        return ZCONTRACT_INVALID_ARG;
    }
    struct zstf_glb_report rep;
    memset(&rep, 0, sizeof(rep));
    rep.asset_id = expected_asset;

    rep.status = zstf_check_container(bytes, size, &rep);
    if (rep.status != ZSTF_GLB_OK) {
        *out = rep;
        return ZCONTRACT_OK;
    }

    if (!zstf_scan_root_json(bytes + 20u, (size_t)rep.json_chunk_bytes, &rep)) {
        rep.status = ZSTF_GLB_ERR_JSON;
        *out = rep;
        return ZCONTRACT_OK;
    }

    if (expected_asset == ZSTF_ASSET_TRUCK) {
        rep.missing_count = zstf_count_missing_bits(rep.required_nodes_mask);
        if (rep.missing_count > 0u) {
            rep.status = ZSTF_GLB_ERR_MISSING_NODES;
        }
    }
    *out = rep;
    return ZCONTRACT_OK;
}

enum zcontract_err zstf_validate_asset_bundle(const char *const filenames[ZSTF_ASSET_COUNT],
                                              const uint8_t *const buffers[ZSTF_ASSET_COUNT],
                                              const size_t sizes[ZSTF_ASSET_COUNT],
                                              struct zstf_asset_bundle_report *out)
{
    if (!filenames || !buffers || !sizes || !out) return ZCONTRACT_INVALID_ARG;
    struct zstf_asset_bundle_report b;
    memset(&b, 0, sizeof(b));

    for (uint32_t i = 0; i < ZSTF_ASSET_COUNT; ++i) {
        enum zstf_asset_id id = (enum zstf_asset_id)i;
        b.assets[i].asset_id = id;
        enum zstf_asset_id parsed_id = ZSTF_ASSET_TRUCK;
        if (!filenames[i] ||
            zstf_asset_id_from_name(filenames[i], &parsed_id) != ZCONTRACT_OK ||
            parsed_id != id) {
            b.assets[i].status = ZSTF_GLB_ERR_WRONG_ASSET_NAME;
            continue;
        }
        if (!buffers[i] || sizes[i] == 0u) {
            b.assets[i].status = ZSTF_GLB_ERR_HEADER;
            continue;
        }
        b.present_mask |= (1u << i);
        (void)zstf_validate_glb_memory(id, buffers[i], sizes[i], &b.assets[i]);
        if (b.assets[i].status == ZSTF_GLB_OK) {
            b.valid_mask |= (1u << i);
        }
    }
    b.all_valid = (b.present_mask == ZSTF_ALL_ASSETS_MASK &&
                   b.valid_mask == ZSTF_ALL_ASSETS_MASK);
    *out = b;
    return ZCONTRACT_OK;
}

enum zcontract_err zstf_glb_missing_node_names(const struct zstf_glb_report *report,
                                               const char **out_names,
                                               uint32_t cap,
                                               uint32_t *out_count)
{
    if (!report || !out_count || (cap > 0u && !out_names)) {
        return ZCONTRACT_INVALID_ARG;
    }
    uint32_t n = 0;
    for (uint32_t i = 0; i < ZSTF_TRUCK_NODE_COUNT; ++i) {
        if ((report->required_nodes_mask & (1u << i)) == 0u) {
            if (n < cap) out_names[n] = k_truck_nodes[i];
            n++;
        }
    }
    *out_count = n;
    return ZCONTRACT_OK;
}
