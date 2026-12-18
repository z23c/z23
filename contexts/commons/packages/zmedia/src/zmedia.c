/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmedia/zmedia.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

/* Little-endian width copy. Callers pass 2, 4 or 8. The unrolled form is
 * intentionally not the shared indexed shift loop used by other packages. */
static void put(uint8_t *dst, uint64_t value, unsigned width)
{
    uint8_t bytes[8];
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    bytes[2] = (uint8_t)(value >> 16);
    bytes[3] = (uint8_t)(value >> 24);
    bytes[4] = (uint8_t)(value >> 32);
    bytes[5] = (uint8_t)(value >> 40);
    bytes[6] = (uint8_t)(value >> 48);
    bytes[7] = (uint8_t)(value >> 56);
    memcpy(dst, bytes, width);
}
static uint64_t get(const uint8_t *src, unsigned width)
{
    uint8_t bytes[8] = {0};
    memcpy(bytes, src, width);
    return (uint64_t)bytes[0] | ((uint64_t)bytes[1] << 8) | ((uint64_t)bytes[2] << 16) |
           ((uint64_t)bytes[3] << 24) | ((uint64_t)bytes[4] << 32) |
           ((uint64_t)bytes[5] << 40) | ((uint64_t)bytes[6] << 48) |
           ((uint64_t)bytes[7] << 56);
}

static bool dimensions(unsigned w, unsigned h)
{
    return w && h && w <= 65535 && h <= 65535 && w <= SIZE_MAX / 4 / h;
}
static unsigned extent(unsigned n)
{
    return n < 16 ? n : 16;
}

static size_t pack(const uint8_t *tile, size_t bytes, uint8_t *runs)
{
    size_t used = 0;
    for (size_t pos = 0; pos < bytes;) {
        size_t n = 1;
        while (n < 255 && pos + 4 * n < bytes && !memcmp(tile + pos, tile + pos + 4 * n, 4))
            n++;
        if (used + 5 >= bytes)
            return 0;
        runs[used++] = (uint8_t)n;
        memcpy(runs + used, tile + pos, 4);
        used += 4;
        pos += 4 * n;
    }
    return used;
}

size_t zmedia_encode(const uint8_t *frame, const uint8_t *previous, unsigned w, unsigned h,
                     uint8_t *out, size_t cap)
{
    if (!frame || !out || !dimensions(w, h) || cap < 8)
        return 0;
    put(out, w, 2);
    put(out + 2, h, 2);
    size_t pos = 8;
    uint32_t count = 0;
    for (size_t y = 0; y < h; y += 16)
        for (size_t x = 0; x < w; x += 16) {
            size_t row = 4 * extent(w - x), rows = extent(h - y);
            size_t offset = (y * w + x) * 4;
            bool dirty = !previous;
            for (size_t i = 0; !dirty && i < rows; i++) {
                size_t at = offset + i * w * 4;
                dirty = memcmp(frame + at, previous + at, row) != 0;
            }
            if (!dirty)
                continue;
            uint8_t tile[1024], runs[1024];
            for (size_t i = 0; i < rows; i++)
                memcpy(tile + i * row, frame + offset + i * w * 4, row);
            size_t compressed = pack(tile, row * rows, runs);
            size_t len = compressed ? compressed : row * rows;
            if (cap - pos < 6 + len)
                return 0;
            put(out + pos, x, 2);
            put(out + pos + 2, y, 2);
            put(out + pos + 4, compressed, 2);
            memcpy(out + pos + 6, compressed ? runs : tile, len);
            pos += 6 + len;
            count++;
        }
    put(out + 4, count, 4);
    return pos;
}

static bool unpack_tile(uint8_t *tile, size_t bytes, const uint8_t *src, size_t len)
{
    if (len >= bytes || len % 5)
        return false;
    size_t used = 0;
    for (size_t j = 0; j < len; j += 5) {
        unsigned n = src[j];
        if (!n || 4 * n > bytes - used)
            return false;
        for (unsigned k = 0; k < n; k++) {
            memcpy(tile + used, src + j + 1, 4);
            used += 4;
        }
    }
    return used == bytes;
}

static bool decode_tiles(uint8_t *frame, unsigned w, unsigned h, const uint8_t *data, size_t size)
{
    size_t pos = 8, last = 0;
    for (uint32_t left = get(data + 4, 4); left; left--) {
        if (size - pos < 6)
            return false;
        size_t x = get(data + pos, 2), y = get(data + pos + 2, 2), len = get(data + pos + 4, 2);
        pos += 6;
        if (x >= w || y >= h || x % 16 || y % 16 || y * w + x < last)
            return false;
        last = y * w + x + 1;
        size_t row = 4 * extent(w - x), rows = extent(h - y), bytes = row * rows;
        uint8_t tile[1024];
        const uint8_t *src = data + pos;
        if (len) {
            if (len > size - pos || !unpack_tile(tile, bytes, src, len))
                return false;
            src = tile;
        } else {
            len = bytes;
            if (len > size - pos)
                return false;
        }
        if (frame)
            for (size_t i = 0; i < rows; i++)
                memcpy(frame + ((y + i) * w + x) * 4, src + i * row, row);
        pos += len;
    }
    return pos == size;
}
bool zmedia_decode(uint8_t *frame, unsigned w, unsigned h, const uint8_t *data, size_t size)
{
    return frame && data && dimensions(w, h) && size >= 8 && get(data, 2) == w &&
           get(data + 2, 2) == h && decode_tiles(NULL, w, h, data, size) &&
           decode_tiles(frame, w, h, data, size);
}

size_t zmedia_packets(size_t size, size_t mtu)
{
    if (!size || size > UINT32_MAX || mtu <= ZMEDIA_HEADER || mtu > UINT16_MAX)
        return 0;
    size_t count = 1 + (size - 1) / (mtu - ZMEDIA_HEADER);
    return count <= ZMEDIA_FRAGMENTS ? count : 0;
}
size_t zmedia_packet(const uint8_t *data, size_t size, zmedia_time t, size_t index, uint8_t *out,
                     size_t mtu)
{
    if (!data || !out || index >= zmedia_packets(size, mtu))
        return 0;
    size_t stride = mtu - ZMEDIA_HEADER, offset = index * stride, len = size - offset;
    if (len > stride)
        len = stride;
    memcpy(out, "ZMP1", 4);
    put(out + 4, size, 4);
    put(out + 8, index, 2);
    put(out + 10, stride, 2);
    put(out + 12, t.pts, 8);
    put(out + 20, t.dts, 8);
    put(out + 28, offset, 4);
    memcpy(out + ZMEDIA_HEADER, data + offset, len);
    return ZMEDIA_HEADER + len;
}

static bool match_frame(zmedia_rx *r, zmedia_time t, uint32_t size, size_t stride)
{
    if (!r->size || t.pts > r->time.pts) {
        if (r->size && t.dts <= r->time.dts)
            return false;
        *r = (zmedia_rx){.time = t, .size = size, .stride = stride};
    }
    return t.pts == r->time.pts && t.dts == r->time.dts && size == r->size && stride == r->stride;
}

zmedia_result zmedia_receive(zmedia_rx *r, const uint8_t *p, size_t n, uint8_t *out, size_t cap)
{
    if (!r || !p || !out || n < ZMEDIA_HEADER || memcmp(p, "ZMP1", 4))
        return ZMEDIA_INVALID;
    uint32_t size = get(p + 4, 4);
    size_t i = get(p + 8, 2), stride = get(p + 10, 2);
    zmedia_time t = {get(p + 12, 8), get(p + 20, 8)};
    size_t count = zmedia_packets(size, stride + ZMEDIA_HEADER);
    if (size > cap || i >= count || get(p + 28, 4) != i * stride)
        return ZMEDIA_INVALID;
    size_t offset = i * stride, len = size - offset;
    if (n - ZMEDIA_HEADER != (len < stride ? len : stride))
        return ZMEDIA_INVALID;
    uint8_t bit = 1u << (i % 8);
    if (!match_frame(r, t, size, stride) || (r->seen[i / 8] & bit))
        return ZMEDIA_INVALID;
    memcpy(out + offset, p + ZMEDIA_HEADER, n - ZMEDIA_HEADER);
    r->seen[i / 8] |= bit;
    return ++r->received == count ? ZMEDIA_COMPLETE : ZMEDIA_MORE;
}
bool zmedia_supports(zmedia_caps c, unsigned codec, bool encode, unsigned w, unsigned h)
{
    if (!codec || codec > ZMEDIA_OPUS || (codec & (codec - 1)) ||
        !((encode ? c.hw_encode : c.hw_decode) & codec))
        return false;
    return codec == ZMEDIA_OPUS ? (!w && !h) : (w && h && w <= c.max_width && h <= c.max_height);
}

static uint64_t rotate(uint64_t v, unsigned n)
{
    return (v << n) | (v >> (64 - n));
}
static void sip_round(uint64_t v[4])
{
    v[0] += v[1];
    v[1] = rotate(v[1], 13) ^ v[0];
    v[0] = rotate(v[0], 32);
    v[2] += v[3];
    v[3] = rotate(v[3], 16) ^ v[2];
    v[0] += v[3];
    v[3] = rotate(v[3], 21) ^ v[0];
    v[2] += v[1];
    v[1] = rotate(v[1], 17) ^ v[2];
    v[2] = rotate(v[2], 32);
}
static bool profile_ok(const zidentity_profile *u)
{
    return u && u->id && u->name[0] && memchr(u->name, 0, sizeof u->name);
}
/* SipHash-2-4 over complete words, including the FNV-1a profile fingerprint. */
static uint64_t grant_tag(const zidentity_grant *g, const zidentity_profile *u,
                          const uint8_t key[16])
{
    uint64_t a = get(key, 8), b = get(key + 8, 8);
    uint64_t v[] = {a ^ 0x736f6d6570736575ULL, b ^ 0x646f72616e646f6dULL, a ^ 0x6c7967656e657261ULL,
                    b ^ 0x7465646279746573ULL};
    uint8_t name[48] = {0};
    memcpy(name, u->name, strlen(u->name));
    uint64_t fnv = 14695981039346656037ULL;
    for (size_t i = 0; name[i]; i++)
        fnv = (fnv ^ name[i]) * 1099511628211ULL;
    uint64_t words[] = {g->subject,        g->scope,          g->issued,
                        g->expires,        g->permissions,    fnv,
                        get(name, 8),      get(name + 8, 8),  get(name + 16, 8),
                        get(name + 24, 8), get(name + 32, 8), get(name + 40, 8),
                        96ULL << 56};
    for (size_t i = 0; i < sizeof words / sizeof words[0]; i++) {
        v[3] ^= words[i];
        sip_round(v);
        sip_round(v);
        v[0] ^= words[i];
    }
    v[2] ^= 255;
    for (int i = 0; i < 4; i++)
        sip_round(v);
    return v[0] ^ v[1] ^ v[2] ^ v[3];
}
bool zidentity_issue(zidentity_grant *g, const zidentity_profile *u, uint64_t scope, unsigned mask,
                     uint64_t now, uint64_t ttl, const uint8_t key[16])
{
    if (!g || !profile_ok(u) || !scope || !mask || mask > ZIDENTITY_ALL || !ttl ||
        ttl > UINT64_MAX - now || !key)
        return false;
    *g = (zidentity_grant){u->id, scope, now, now + ttl, mask, 0};
    g->tag = grant_tag(g, u, key);
    return true;
}
bool zidentity_verify(const zidentity_grant *g, const zidentity_profile *u, uint64_t scope,
                      unsigned required, uint64_t now, const uint8_t key[16])
{
    if (!g || !profile_ok(u) || !key || !scope || g->scope != scope || u->id != g->subject ||
        !required || g->permissions > ZIDENTITY_ALL || (g->permissions & required) != required ||
        now < g->issued || now >= g->expires)
        return false;
    uint64_t diff = g->tag ^ grant_tag(g, u, key);
    return ((diff | (0 - diff)) >> 63) == 0;
}
bool zidentity_display(const zidentity_profile *u, char *out, size_t cap)
{
    if (!profile_ok(u) || !out || !cap)
        return false;
    int n = snprintf(out, cap, "%s (#%" PRIu64 ")", u->name, u->id);
    return n > 0 && (size_t)n < cap;
}

/* Bounded inputs limit scores so even the product of two cumulative weights fits uint64_t. */
static uint64_t weight(zcompute_node n)
{
    if (!n.trusted || n.load >= 90 || (!n.cpu && !n.gpu))
        return 0;
    uint64_t power = 2ULL * n.cpu + 4ULL * n.gpu + n.vram + n.bandwidth;
    uint64_t score = power * (100 - n.load) * (n.local ? 2 : 1) / (1ULL + n.cost);
    return score ? score : 1;
}
size_t zcompute_plan(uint64_t items, const zcompute_node *nodes, size_t count,
                     zcompute_shard out[ZCOMPUTE_MAX])
{
    if (!nodes || !items || !count || count > ZCOMPUTE_MAX || !out)
        return 0;
    uint64_t total = 0, weights[ZCOMPUTE_MAX];
    for (size_t i = 0; i < count; i++) {
        weights[i] = weight(nodes[i]);
        total += weights[i];
    }
    if (!total)
        return 0;
    size_t used = 0;
    uint64_t share[ZCOMPUTE_MAX], rem[ZCOMPUTE_MAX], left = items;
    for (size_t i = 0; i < count; i++) {
        uint64_t product = (items % total) * weights[i];
        share[i] = items / total * weights[i] + product / total;
        rem[i] = product % total;
        left -= share[i];
    }
    while (left) {
        size_t best = 0;
        for (size_t i = 1; i < count; i++)
            if (rem[i] > rem[best])
                best = i;
        share[best]++;
        rem[best] = 0;
        left--;
    }
    uint64_t begin = 0;
    for (size_t i = 0; i < count; i++)
        if (share[i]) {
            out[used++] = (zcompute_shard){i, begin, begin + share[i]};
            begin += share[i];
        }
    return used;
}

/* FIPS 180-4 SHA-256, split so the schedule and the round mix are separate
 * helpers. The leaf test pins the SHA-256 digest of a domain byte plus "abc". */
static const uint32_t zmedia_sha_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static uint32_t zmedia_rotr(uint32_t x, unsigned n)
{
    return (x >> n) | (x << (32u - n));
}

static uint32_t zmedia_sha_word(const uint8_t block[64], unsigned i)
{
    return ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
           ((uint32_t)block[4 * i + 2] << 8) | (uint32_t)block[4 * i + 3];
}

/* Message schedule W[0..63]. Expansion is its own function so the body is not
 * the zsha256 portable compressor. */
static void zmedia_sha_schedule(uint32_t w[64], const uint8_t block[64])
{
    unsigned i = 0;
    while (i < 16) {
        w[i] = zmedia_sha_word(block, i);
        i++;
    }
    while (i < 64) {
        uint32_t x15 = w[i - 15];
        uint32_t x2 = w[i - 2];
        uint32_t s0 = zmedia_rotr(x15, 7) ^ zmedia_rotr(x15, 18) ^ (x15 >> 3);
        uint32_t s1 = zmedia_rotr(x2, 17) ^ zmedia_rotr(x2, 19) ^ (x2 >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        i++;
    }
}

static void zmedia_sha_mix(uint32_t state[8], const uint32_t w[64])
{
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    unsigned i = 0;
    while (i < 64) {
        uint32_t s1 = zmedia_rotr(e, 6) ^ zmedia_rotr(e, 11) ^ zmedia_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + s1 + ch + zmedia_sha_k[i] + w[i];
        uint32_t s0 = zmedia_rotr(a, 2) ^ zmedia_rotr(a, 13) ^ zmedia_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + s0 + maj;
        i++;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
}

static void zmedia_sha_block(uint32_t state[8], const uint8_t block[64])
{
    uint32_t w[64];
    zmedia_sha_schedule(w, block);
    zmedia_sha_mix(state, w);
}

/* All inputs are at most one chunk plus a domain byte. */
static zdelivery_hash digest(uint8_t domain, const uint8_t *bytes, size_t n)
{
    uint8_t padded[320] = {0};
    padded[0] = domain;
    if (n)
        memcpy(padded + 1, bytes, n);
    padded[n + 1] = 128;
    size_t total = (n + 1 + 9 + 63) / 64 * 64;
    padded[total - 2] = (uint8_t)((n + 1) >> 5);
    padded[total - 1] = (uint8_t)((n + 1) << 3);
    uint32_t state[] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    for (size_t i = 0; i < total; i += 64)
        zmedia_sha_block(state, padded + i);
    zdelivery_hash out;
    for (unsigned i = 0; i < 32; i++)
        out.bytes[i] = (uint8_t)(state[i / 4] >> (24 - 8 * (i % 4)));
    return out;
}
static zdelivery_hash parent(zdelivery_hash a, zdelivery_hash b)
{
    uint8_t pair[64];
    memcpy(pair, a.bytes, 32);
    memcpy(pair + 32, b.bytes, 32);
    return digest(1, pair, 64);
}
static zdelivery_hash bind_size(zdelivery_hash hash, size_t size)
{
    uint8_t data[36];
    put(data, size, 4);
    memcpy(data + 4, hash.bytes, 32);
    return digest(3, data, 36);
}
static size_t chunks(size_t size)
{
    return size && size <= ZDELIVERY_MAX * ZDELIVERY_CHUNK ? 1 + (size - 1) / ZDELIVERY_CHUNK : 0;
}
static size_t chunk_len(size_t size, size_t i)
{
    size_t left = size - i * ZDELIVERY_CHUNK;
    return left < ZDELIVERY_CHUNK ? left : ZDELIVERY_CHUNK;
}
bool zdelivery_build(zdelivery_tree *tree, const uint8_t *data, size_t size)
{
    size_t count = chunks(size);
    if (!tree || !data || !count)
        return false;
    tree->size = size;
    zdelivery_hash pad = digest(2, NULL, 0);
    for (size_t i = 0; i < 64; i++)
        tree->nodes[64 + i] = i < count ? digest(0, data + 256 * i, chunk_len(size, i)) : pad;
    for (unsigned i = 63; i; i--)
        tree->nodes[i] = parent(tree->nodes[2 * i], tree->nodes[2 * i + 1]);
    tree->nodes[1] = bind_size(tree->nodes[1], size);
    return true;
}
bool zdelivery_prove(const zdelivery_tree *tree, size_t index, zdelivery_proof *proof)
{
    if (!tree || !proof || index >= chunks(tree->size))
        return false;
    size_t node = index + 64;
    for (int i = 0; i < 6; i++) {
        proof->siblings[i] = tree->nodes[node ^ 1];
        node /= 2;
    }
    return true;
}
static bool equal(zdelivery_hash a, zdelivery_hash b)
{
    return !memcmp(a.bytes, b.bytes, 32);
}
bool zdelivery_verify(const zdelivery_hash *root, size_t size, size_t index, const uint8_t *chunk,
                      size_t length, const zdelivery_proof *proof)
{
    if (!root || !chunk || !proof || index >= chunks(size) || length != chunk_len(size, index))
        return false;
    zdelivery_hash hash = digest(0, chunk, length);
    for (int i = 0; i < 6; i++) {
        zdelivery_hash sibling = proof->siblings[i];
        hash = index & 1 ? parent(sibling, hash) : parent(hash, sibling);
        index /= 2;
    }
    return equal(bind_size(hash, size), *root);
}
bool zdelivery_start(zdelivery_resume *resume, const zdelivery_hash *root, size_t size)
{
    size_t n = chunks(size);
    if (!resume || !root || !n)
        return false;
    *resume = (zdelivery_resume){*root, size, UINT64_MAX >> (64 - n)};
    return true;
}
static size_t lookup(const zdelivery_cache *cache, zdelivery_hash root, size_t index)
{
    for (size_t i = 0; i < ZDELIVERY_CACHE; i++) {
        const zdelivery_entry *e = &cache->entries[i];
        if (e->length && e->index == index && equal(e->root, root))
            return i;
    }
    return ZDELIVERY_CACHE;
}
static void promote(zdelivery_cache *cache, size_t pos, zdelivery_entry entry)
{
    memmove(cache->entries + 1, cache->entries, pos * sizeof entry);
    cache->entries[0] = entry;
}
bool zdelivery_accept(zdelivery_resume *r, size_t index, const uint8_t *chunk, size_t length,
                      const zdelivery_proof *proof, zdelivery_cache *cache)
{
    if (!r || !zdelivery_verify(&r->root, r->size, index, chunk, length, proof))
        return false;
    if (cache) {
        size_t pos = lookup(cache, r->root, index);
        zdelivery_entry e = {.root = r->root, .index = index, .length = length};
        memcpy(e.data, chunk, length);
        promote(cache, pos == ZDELIVERY_CACHE ? pos - 1 : pos, e);
    }
    r->missing &= ~(UINT64_C(1) << index);
    return true;
}
size_t zdelivery_get(zdelivery_cache *cache, const zdelivery_hash *root, size_t index, uint8_t *out,
                     size_t cap)
{
    if (!cache || !root || !out)
        return 0;
    size_t pos = lookup(cache, *root, index);
    if (pos == ZDELIVERY_CACHE)
        return 0;
    zdelivery_entry e = cache->entries[pos];
    if (e.length > cap || e.length > ZDELIVERY_CHUNK)
        return 0;
    memcpy(out, e.data, e.length);
    promote(cache, pos, e);
    return e.length;
}
