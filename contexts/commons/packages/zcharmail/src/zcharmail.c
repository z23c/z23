/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcharmail/zcharmail.h"
#include <string.h>

#define ZCM_RATE 136u /* SHAKE256 / KMAC256 sponge rate in bytes */

struct zcm_sponge {
    uint64_t a[25];
    size_t pos;
};

static void zcm_wipe(void *p, size_t n) {
    volatile uint8_t *b = p;
    while (n--) *b++ = 0;
}
static uint64_t zcm_rol(uint64_t x, unsigned n) {
    return (x << (n & 63u)) | (x >> ((64u - n) & 63u));
}
static void zcm_theta(uint64_t a[25]) {
    uint64_t c[5];
    for (unsigned x = 0; x < 5; ++x)
        c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (unsigned x = 0; x < 5; ++x) {
        uint64_t d = c[(x + 4) % 5] ^ zcm_rol(c[(x + 1) % 5], 1);
        for (unsigned y = 0; y < 25; y += 5) a[x + y] ^= d;
    }
}
static void zcm_rho_pi(uint64_t a[25]) {
    static const uint8_t lane[24] = { 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
                                      15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };
    static const uint8_t rot[24] = { 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
                                     27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
    uint64_t cur = a[1];
    for (unsigned i = 0; i < 24; ++i) {
        uint64_t next = a[lane[i]];
        a[lane[i]] = zcm_rol(cur, rot[i]);
        cur = next;
    }
}
static void zcm_chi(uint64_t a[25]) {
    for (unsigned y = 0; y < 25; y += 5) {
        uint64_t c[5];
        memcpy(c, a + y, sizeof c);
        for (unsigned x = 0; x < 5; ++x)
            a[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
    }
}
static void zcm_permute(uint64_t a[25]) {
    uint8_t lfsr = 1;
    for (unsigned round = 0; round < 24; ++round) {
        zcm_theta(a);
        zcm_rho_pi(a);
        zcm_chi(a);
        for (unsigned j = 0; j < 7; ++j) { /* iota round constant */
            if (lfsr & 1u) a[0] ^= UINT64_C(1) << ((1u << j) - 1u);
            lfsr = (uint8_t)((lfsr << 1) ^ ((lfsr & 0x80u) ? 0x71u : 0u));
        }
    }
}
static void zcm_xor_byte(struct zcm_sponge *s, size_t i, uint8_t v) {
    s->a[i / 8] ^= (uint64_t)v << (8 * (i % 8));
}
static void zcm_absorb(struct zcm_sponge *s, const void *data, size_t n) {
    const uint8_t *p = data;
    for (size_t i = 0; i < n; ++i) {
        zcm_xor_byte(s, s->pos++, p[i]);
        if (s->pos == ZCM_RATE) {
            zcm_permute(s->a);
            s->pos = 0;
        }
    }
}
/* SP 800-185 integer and string encodings; bytepad is zcm_pad. */
static void zcm_encode(struct zcm_sponge *s, uint64_t v, bool right) {
    uint8_t buf[10];
    unsigned n = 1;
    while (n < 8 && (v >> (8 * n)) != 0) ++n;
    for (unsigned i = 0; i < n; ++i) buf[1 + i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    buf[0] = (uint8_t)n;
    buf[n + 1] = (uint8_t)n;
    zcm_absorb(s, right ? buf + 1 : buf, n + 1);
}
static void zcm_string(struct zcm_sponge *s, const void *p, size_t n) {
    zcm_encode(s, (uint64_t)n * 8, false);
    zcm_absorb(s, p, n);
}
static void zcm_pad(struct zcm_sponge *s) {
    static const uint8_t zero = 0;
    while (s->pos != 0) zcm_absorb(s, &zero, 1);
}
static void zcm_kmac_init(struct zcm_sponge *s, const uint8_t *key,
                          size_t key_len, const char *custom) {
    *s = (struct zcm_sponge){ 0 };
    zcm_encode(s, ZCM_RATE, false);
    zcm_string(s, "KMAC", 4);
    zcm_string(s, custom, strlen(custom));
    zcm_pad(s);
    zcm_encode(s, ZCM_RATE, false);
    zcm_string(s, key, key_len);
    zcm_pad(s);
}
static void zcm_kmac_final(struct zcm_sponge *s, bool xof, uint8_t *out, size_t n) {
    zcm_encode(s, xof ? 0 : (uint64_t)n * 8, true);
    zcm_xor_byte(s, s->pos, 0x04); /* cSHAKE domain bits */
    zcm_xor_byte(s, ZCM_RATE - 1, 0x80);
    zcm_permute(s->a);
    for (size_t i = 0, j = 0; i < n; ++i, ++j) {
        if (j == ZCM_RATE) {
            zcm_permute(s->a);
            j = 0;
        }
        out[i] = (uint8_t)(s->a[j / 8] >> (8 * (j % 8)));
    }
    zcm_wipe(s, sizeof *s);
}

bool zcm_kmac256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len,
                 const char *custom, bool xof, uint8_t *out, size_t out_len) {
    struct zcm_sponge s;
    if (!out) return false;
    memset(out, 0, out_len);
    if ((!key && key_len) || (!data && data_len) || !custom) return false;
    zcm_kmac_init(&s, key, key_len, custom);
    zcm_absorb(&s, data, data_len);
    zcm_kmac_final(&s, xof, out, out_len);
    return true;
}

static void zcm_hex_uri(const char *prefix, const uint8_t id[ZCM_ID_LEN], char *out) {
    static const char digits[] = "0123456789abcdef";
    size_t n = strlen(prefix);
    memcpy(out, prefix, n);
    for (unsigned i = 0; i < ZCM_ID_LEN; ++i) {
        out[n++] = digits[id[i] >> 4];
        out[n++] = digits[id[i] & 15u];
    }
    out[n] = '\0';
}

bool zcm_addr_format(const uint8_t id[ZCM_ID_LEN], char out[ZCM_ADDR_CAP]) {
    if (!out) return false;
    memset(out, 0, ZCM_ADDR_CAP);
    if (!id) return false;
    zcm_hex_uri("z23char://", id, out);
    return true;
}

bool zcm_asset_uri(const uint8_t root[ZCM_ID_LEN], char out[ZCM_ASSET_URI_CAP + 1]) {
    if (!out) return false;
    memset(out, 0, ZCM_ASSET_URI_CAP + 1);
    if (!root) return false;
    zcm_hex_uri("z23://asset/", root, out);
    return true;
}

static int zcm_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

bool zcm_addr_parse(const char *addr, uint8_t id[ZCM_ID_LEN]) {
    if (!id) return false;
    memset(id, 0, ZCM_ID_LEN);
    if (!addr || strncmp(addr, "z23char://", 10) != 0) return false;
    const char *hex = addr + 10;
    uint8_t tmp[ZCM_ID_LEN];
    for (unsigned i = 0; i < ZCM_ID_LEN; ++i) {
        int hi = zcm_nibble(hex[2 * i]);
        if (hi < 0) return false; /* also stops at an early NUL */
        int lo = zcm_nibble(hex[2 * i + 1]);
        if (lo < 0) return false;
        tmp[i] = (uint8_t)((hi << 4) | lo);
    }
    if (hex[2 * ZCM_ID_LEN] != '\0') return false;
    memcpy(id, tmp, ZCM_ID_LEN);
    return true;
}

/* A NUL-terminated string within cap whose remaining bytes are all zero. */
static bool zcm_text_ok(const char *s, size_t cap) {
    const char *end = memchr(s, 0, cap);
    if (!end) return false;
    for (const char *p = end; p < s + cap; ++p)
        if (*p) return false;
    return true;
}

static bool zcm_game_ok(const char g[ZCM_GAME_CAP], bool wildcard) {
    if (!zcm_text_ok(g, ZCM_GAME_CAP) || !g[0]) return false;
    if (wildcard && strcmp(g, "*") == 0) return true;
    return strspn(g, "abcdefghijklmnopqrstuvwxyz0123456789_-") == strlen(g);
}

static bool zcm_header_ok(const struct zcm_envelope *e) {
    return e->privacy_mode <= ZCM_MODE_PUBLIC_BOARD &&
           zcm_game_ok(e->from_game, false) && zcm_game_ok(e->to_game, true);
}

static bool zcm_asset_ok(const struct zcm_asset *a) {
    static const uint8_t zero[ZCM_ID_LEN];
    if (!a->has_asset)
        return a->asset_kind == ZCM_ASSET_NONE && memcmp(a->asset_root, zero, ZCM_ID_LEN) == 0;
    return a->asset_kind > ZCM_ASSET_NONE && a->asset_kind <= ZCM_ASSET_QUEST_INVITE;
}

static bool zcm_pack(const struct zcm_message *m, uint8_t p[ZCM_PAYLOAD_LEN]) {
    if (!memchr(m->subject, 0, ZCM_SUBJECT_CAP) || !memchr(m->body, 0, ZCM_BODY_CAP)) return false;
    memset(p, 0, ZCM_PAYLOAD_LEN);
    memcpy(p, m->subject, strlen(m->subject));
    memcpy(p + ZCM_SUBJECT_CAP, m->body, strlen(m->body));
    uint8_t *w = p + ZCM_SUBJECT_CAP + ZCM_BODY_CAP;
    for (unsigned i = 0; i < ZCM_MAX_ASSETS; ++i, w += ZCM_ASSET_WIRE) {
        if (!zcm_asset_ok(&m->assets[i])) return false;
        w[0] = m->assets[i].has_asset;
        w[1] = m->assets[i].asset_kind;
        memcpy(w + 2, m->assets[i].asset_root, ZCM_ID_LEN);
    }
    return true;
}

static bool zcm_unpack(const uint8_t p[ZCM_PAYLOAD_LEN], struct zcm_message *m) {
    memcpy(m->subject, p, ZCM_SUBJECT_CAP);
    memcpy(m->body, p + ZCM_SUBJECT_CAP, ZCM_BODY_CAP);
    if (!zcm_text_ok(m->subject, ZCM_SUBJECT_CAP) ||
        !zcm_text_ok(m->body, ZCM_BODY_CAP)) return false;
    const uint8_t *r = p + ZCM_SUBJECT_CAP + ZCM_BODY_CAP;
    for (unsigned i = 0; i < ZCM_MAX_ASSETS; ++i, r += ZCM_ASSET_WIRE) {
        if (r[0] > 1) return false;
        m->assets[i].has_asset = r[0] != 0;
        m->assets[i].asset_kind = r[1];
        memcpy(m->assets[i].asset_root, r + 2, ZCM_ID_LEN);
        if (!zcm_asset_ok(&m->assets[i])) return false;
    }
    return true;
}

/* Keyed digest over the fixed-width header, then up to two fixed parts. */
static void zcm_bind(const uint8_t *key, const char *domain,
                     const struct zcm_envelope *e, const uint8_t *nonce,
                     const uint8_t *payload, bool xof, uint8_t *out, size_t n) {
    struct zcm_sponge s;
    uint8_t num[17];
    for (unsigned i = 0; i < 8; ++i) {
        num[i] = (uint8_t)(e->sent_unix_s >> (8 * i));
        num[8 + i] = (uint8_t)(e->msg_seq >> (8 * i));
    }
    num[16] = e->privacy_mode;
    zcm_kmac_init(&s, key, ZCM_KEY_LEN, domain);
    zcm_absorb(&s, e->from_id, ZCM_ID_LEN);
    zcm_absorb(&s, e->to_id, ZCM_ID_LEN);
    zcm_absorb(&s, e->from_game, ZCM_GAME_CAP);
    zcm_absorb(&s, e->to_game, ZCM_GAME_CAP);
    zcm_absorb(&s, num, sizeof num);
    if (nonce) zcm_absorb(&s, nonce, ZCM_TAG_LEN);
    if (payload) zcm_absorb(&s, payload, ZCM_PAYLOAD_LEN);
    zcm_kmac_final(&s, xof, out, n);
}

/* XOR the private-mode keystream in place; public board mail is left clear. */
static void zcm_crypt(const uint8_t *key, const struct zcm_envelope *e, uint8_t p[ZCM_PAYLOAD_LEN]) {
    if (e->privacy_mode != ZCM_MODE_PRIVATE) return;
    uint8_t stream[ZCM_PAYLOAD_LEN];
    zcm_bind(key, "z23.charmail.enc.v1", e, e->nonce, NULL, true, stream, sizeof stream);
    for (size_t i = 0; i < sizeof stream; ++i) p[i] ^= stream[i];
    zcm_wipe(stream, sizeof stream);
}

bool zcm_seal(const uint8_t key[ZCM_KEY_LEN], const struct zcm_message *msg,
              struct zcm_envelope *out) {
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!key || !msg) return false;
    memcpy(out->from_id, msg->from_id, ZCM_ID_LEN);
    memcpy(out->to_id, msg->to_id, ZCM_ID_LEN);
    memcpy(out->from_game, msg->from_game, ZCM_GAME_CAP);
    memcpy(out->to_game, msg->to_game, ZCM_GAME_CAP);
    out->sent_unix_s = msg->sent_unix_s;
    out->msg_seq = msg->msg_seq;
    out->privacy_mode = msg->privacy_mode;
    if (!zcm_header_ok(out) || !zcm_pack(msg, out->payload)) {
        zcm_wipe(out, sizeof *out);
        return false;
    }
    /* Synthetic nonce: a reused msg_seq cannot reuse a keystream. */
    zcm_bind(key, "z23.charmail.siv.v1", out, NULL, out->payload, false, out->nonce, ZCM_TAG_LEN);
    zcm_crypt(key, out, out->payload);
    zcm_bind(key, "z23.charmail.mac.v1", out, out->nonce, out->payload, false,
             out->tag, ZCM_TAG_LEN);
    return true;
}

static bool zcm_tag_ok(const uint8_t *key, const struct zcm_envelope *e) {
    uint8_t want[ZCM_TAG_LEN];
    zcm_bind(key, "z23.charmail.mac.v1", e, e->nonce, e->payload, false, want, sizeof want);
    unsigned diff = 0;
    for (unsigned i = 0; i < ZCM_TAG_LEN; ++i) diff |= want[i] ^ e->tag[i];
    zcm_wipe(want, sizeof want);
    return diff == 0;
}

bool zcm_open(const uint8_t key[ZCM_KEY_LEN], const struct zcm_envelope *env,
              struct zcm_message *out) {
    if (!out) return false;
    memset(out, 0, sizeof *out);
    if (!key || !env || !zcm_header_ok(env) || !zcm_tag_ok(key, env))
        return false;
    uint8_t plain[ZCM_PAYLOAD_LEN];
    memcpy(plain, env->payload, sizeof plain);
    zcm_crypt(key, env, plain);
    memcpy(out->from_id, env->from_id, ZCM_ID_LEN);
    memcpy(out->to_id, env->to_id, ZCM_ID_LEN);
    memcpy(out->from_game, env->from_game, ZCM_GAME_CAP);
    memcpy(out->to_game, env->to_game, ZCM_GAME_CAP);
    out->sent_unix_s = env->sent_unix_s;
    out->msg_seq = env->msg_seq;
    out->privacy_mode = env->privacy_mode;
    bool ok = zcm_unpack(plain, out);
    zcm_wipe(plain, sizeof plain);
    if (!ok) zcm_wipe(out, sizeof *out);
    return ok;
}

bool zcm_box_init(struct zcm_box *box, const uint8_t owner_id[ZCM_ID_LEN],
                  const uint8_t (*allow)[ZCM_ID_LEN], size_t allow_count) {
    if (!box) return false;
    memset(box, 0, sizeof *box);
    if (!owner_id || (!allow && allow_count)) return false;
    memcpy(box->owner_id, owner_id, ZCM_ID_LEN);
    box->allow = allow;
    box->allow_count = allow_count;
    return true;
}

static bool zcm_box_admits(const struct zcm_box *box, const struct zcm_message *m) {
    static const uint8_t anyone[ZCM_ID_LEN];
    bool mine = memcmp(m->to_id, box->owner_id, ZCM_ID_LEN) == 0;
    bool board = m->privacy_mode == ZCM_MODE_PUBLIC_BOARD &&
                 memcmp(m->to_id, anyone, ZCM_ID_LEN) == 0;
    if (!mine && !board) return false;
    for (size_t i = 0; i < box->count; ++i)
        if (box->msg[i].msg_seq == m->msg_seq &&
            memcmp(box->msg[i].from_id, m->from_id, ZCM_ID_LEN) == 0)
            return false;
    if (!box->allow) return true;
    for (size_t i = 0; i < box->allow_count; ++i)
        if (memcmp(box->allow[i], m->from_id, ZCM_ID_LEN) == 0) return true;
    return false;
}

bool zcm_box_deliver(struct zcm_box *box, const uint8_t key[ZCM_KEY_LEN],
                     const struct zcm_envelope *env) {
    struct zcm_message m;
    if (!box || box->count >= ZCM_BOX_CAP || !zcm_open(key, env, &m))
        return false;
    bool ok = zcm_box_admits(box, &m);
    if (ok) box->msg[box->count++] = m;
    zcm_wipe(&m, sizeof m);
    return ok;
}

size_t zcm_box_filter_game(const struct zcm_box *box, const char *game, size_t *indices, size_t cap) {
    if (!indices) return 0;
    memset(indices, 0, cap * sizeof *indices);
    if (!box || !game || !*game) return 0;
    size_t n = 0;
    for (size_t i = 0; i < box->count && i < ZCM_BOX_CAP && n < cap; ++i) {
        const char *to = box->msg[i].to_game;
        if (!box->read[i] && (strcmp(to, "*") == 0 || strcmp(to, game) == 0))
            indices[n++] = i;
    }
    return n;
}

bool zcm_box_mark_read(struct zcm_box *box, size_t index) {
    if (!box || index >= box->count || index >= ZCM_BOX_CAP) return false;
    box->read[index] = true;
    return true;
}
