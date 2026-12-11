/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Differential tests for the Noise-encrypted P2P transport (net/noise_transport).
 * The load-bearing claim is that the transport transforms bytes ONLY: the
 * plaintext handed up after decrypt is byte-identical to what a v1 peer sent
 * raw. These drive the transport object directly over in-memory buffers (no
 * socket / p2p_node needed):
 *
 *   (1) full hybrid XXhfs handshake completes; the empty-payload message
 *       lengths are the fixed 1216/1200/64 the design pins.
 *   (2) Noise<->Noise message round-trip is byte-identical, including a message
 *       larger than one record (spanning multiple SESSION_MAX_PAYLOAD chunks)
 *       and the reverse direction.
 *   (3) application messages written DURING the handshake are buffered and
 *       flushed sealed on completion, delivered byte-identically.
 *   (4) interop fallback: a responder fed the v1 network magic (even split
 *       across two feeds) falls back to plaintext and surfaces the raw bytes.
 *   (5) hostile input (garbage handshake, tamper, oversize frame) fails closed
 *       with no crash.
 *   (6) the handshake completes from 1-byte and odd-sized feeds, refuses a
 *       corrupted KEM ciphertext and a peer bound to the classical suite
 *       prologue, and runs on a 64 KiB thread stack.
 *
 * All sub-checks live under one TEST_CASE: TEST_END defines a single fixed
 * `_test_next` label, so only one TEST_CASE/TEST_END pair is allowed per test
 * function (see test_connect_node_locked.c for the same convention). */

#include "test/test_core.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include "core/hash.h"
#include "net/version.h"
#include "net/v2_identity.h"
#include "net/noise_transport.h"
#include "net/msg_internal.h"
#include "../../../core/modules/net/src/connman_internal.h"
#include "../../../core/modules/net/src/net_internal.h"
#include "chain/chainparams.h"
#include "util/safe_alloc.h"

#include <sys/stat.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <pthread.h>
#include "noise/noise_handshake.h"
#include "crypto/chacha20poly1305.h"
#include "crypto/simd_dispatch.h"
#include "support/cleanse.h"

/* The portable implementation is the byte oracle, including the RFC AEAD
 * padding boundaries and the final short Poly1305 fold. */
struct aead_parity_fixture {
    uint8_t key[32], nonce[12], aad[33];
    size_t aad_len;
    uint8_t *plain, *oracle, *sealed, *opened;
};

static bool aead_parity_disjoint(struct aead_parity_fixture *f, size_t len)
{
    return chacha20poly1305_encrypt(f->plain, len, f->aad, f->aad_len,
                                    f->nonce, f->key, f->sealed) &&
           memcmp(f->oracle, f->sealed, len + 16) == 0 &&
           chacha20poly1305_decrypt(f->oracle, len + 16, f->aad, f->aad_len,
                                    f->nonce, f->key, f->opened) &&
           memcmp(f->plain, f->opened, len) == 0;
}

static bool aead_parity_in_place(struct aead_parity_fixture *f, size_t len)
{
    /* Exact in-place operation must retain the same wire bytes. */
    memcpy(f->sealed, f->plain, len);
    return chacha20poly1305_encrypt(f->sealed, len, f->aad, f->aad_len,
                                    f->nonce, f->key, f->sealed) &&
           memcmp(f->oracle, f->sealed, len + 16) == 0 &&
           chacha20poly1305_decrypt(f->sealed, len + 16, f->aad, f->aad_len,
                                    f->nonce, f->key, f->sealed) &&
           memcmp(f->plain, f->sealed, len) == 0;
}

static bool aead_parity_tampered(struct aead_parity_fixture *f, size_t len)
{
    memcpy(f->sealed, f->oracle, len + 16);
    f->sealed[len + 15] ^= 0x80;
    memset(f->opened, 0xa5, len);
    if (chacha20poly1305_decrypt(f->sealed, len + 16, f->aad, f->aad_len,
                                f->nonce, f->key, f->opened)) return false;
    for (size_t i = 0; i < len; i++)
        if (f->opened[i] != 0xa5) return false;
    return true;
}

static bool aead_parity_length(struct aead_parity_fixture *f, size_t len)
{
    chacha20_select_impl(CHACHA20_IMPL_PORTABLE);
    if (!chacha20poly1305_encrypt(f->plain, len, f->aad, f->aad_len,
                                 f->nonce, f->key, f->oracle)) return false;
    for (int tier = CHACHA20_IMPL_PORTABLE; tier <= CHACHA20_IMPL_AVX512; tier++) {
        if (!chacha20_tier_available((enum chacha20_impl)tier)) continue;
#ifdef ZCL_TESTING
        if (tier >= CHACHA20_IMPL_AVX2 && simd_host_has_avx2() &&
            !poly1305_test_avx2_available()) return false;
#endif
        if (chacha20_select_impl((enum chacha20_impl)tier) != tier) return false;
        if (!aead_parity_disjoint(f, len)) return false;
        if (!aead_parity_in_place(f, len)) return false;
        if (!aead_parity_tampered(f, len)) return false;
    }
    return true;
}

static bool aead_backend_parity(void)
{
    static const size_t lengths[] = {
        0, 1, 63, 64, 65, 255, 256, 257, 512, 1024, 1535, 4096, 16383, 65280
    };
    static const size_t empty_aad_lengths[] = {0, 16, 256, 257, 1024};
    struct aead_parity_fixture f = {
        .plain = malloc(65280), .oracle = malloc(65296),
        .sealed = malloc(65296), .opened = malloc(65280)
    };
    bool ok = f.plain && f.oracle && f.sealed && f.opened;
    f.aad_len = sizeof f.aad;
    for (size_t i = 0; i < sizeof f.key; i++) f.key[i] = (uint8_t)(i * 3 + 1);
    for (size_t i = 0; i < sizeof f.nonce; i++) f.nonce[i] = (uint8_t)(i * 5 + 2);
    for (size_t i = 0; i < sizeof f.aad; i++) f.aad[i] = (uint8_t)(i * 7 + 3);
    if (ok)
        for (size_t i = 0; i < 65280; i++) f.plain[i] = (uint8_t)(i * 11 + 4);
    for (size_t n = 0; ok && n < sizeof lengths / sizeof lengths[0]; n++)
        ok = aead_parity_length(&f, lengths[n]);
    f.aad_len = 0;
    for (size_t n = 0; ok && n < sizeof empty_aad_lengths / sizeof empty_aad_lengths[0]; n++)
        ok = aead_parity_length(&f, empty_aad_lengths[n]);
    chacha20_select_impl(CHACHA20_IMPL_AUTO);
    free(f.plain); free(f.oracle); free(f.sealed); free(f.opened);
    return ok;
}

/* Empty-payload message lengths of Noise XXhfs. */
#define HS_MSG1_LEN 1216
#define HS_MSG2_LEN 1200
#define HS_MSG3_LEN 64

/* A representative 4-byte network magic, the same on both sides and chosen
 * not to collide with a random ephemeral prefix. */
static const unsigned char TEST_MAGIC[4] = { 0x24, 0xe9, 0x27, 0x64 };

static void mk_id(uint8_t out[32], uint8_t seed)
{
    for (int i = 0; i < 32; i++)
        out[i] = (uint8_t)(seed + i * 7 + 1);
}

/* Feed `msg1` to responder `r`: true iff the wire reply is exactly msg2-sized
 * and no plaintext surfaced. */
static bool exchange_msg1_for_msg2(struct noise_transport *r, const uint8_t *msg1,
                                   size_t msg1_len, uint8_t **w2, size_t *w2l)
{
    uint8_t *p = NULL;
    size_t pl = 0;
    bool ok = noise_transport_feed(r, msg1, msg1_len, w2, w2l, &p, &pl) &&
              *w2l == HS_MSG2_LEN && pl == 0;
    free(p);
    return ok;
}

/* Feed `w2` to initiator `i`: true iff the wire reply is exactly msg3-sized,
 * no plaintext surfaced and `i` is ESTABLISHED. */
static bool exchange_msg2_for_msg3(struct noise_transport *i, const uint8_t *w2,
                                   size_t w2l, uint8_t **w3, size_t *w3l)
{
    uint8_t *p = NULL;
    size_t pl = 0;
    bool ok = noise_transport_feed(i, w2, w2l, w3, w3l, &p, &pl) &&
              *w3l == HS_MSG3_LEN && pl == 0 && i->state == NOISE_ESTABLISHED;
    free(p);
    return ok;
}

/* Feed `w3` to responder `r`: true iff no wire reply or plaintext surfaces and
 * `r` is ESTABLISHED. */
static bool consume_msg3(struct noise_transport *r, const uint8_t *w3, size_t w3l,
                         uint8_t **w1, size_t *w1l)
{
    uint8_t *p = NULL;
    size_t pl = 0;
    bool ok = noise_transport_feed(r, w3, w3l, w1, w1l, &p, &pl) &&
              *w1l == 0 && pl == 0 && r->state == NOISE_ESTABLISHED;
    free(p);
    return ok;
}

/* Run the full XX handshake, leaving both transports ESTABLISHED. Returns true
 * on success; sets *ini and *res (caller frees). */
static bool run_handshake(struct noise_transport **ini, struct noise_transport **res)
{
    uint8_t ipriv[32], rpriv[32];
    mk_id(ipriv, 0x11);
    mk_id(rpriv, 0x77);

    uint8_t *msg1 = NULL;
    size_t msg1_len = 0;
    struct noise_transport *i =
        noise_transport_begin(true, ipriv, TEST_MAGIC, &msg1, &msg1_len);
    struct noise_transport *r =
        noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
    bool ok = false;
    uint8_t *w1 = NULL, *w2 = NULL, *w3 = NULL;
    size_t w1l = 0, w2l = 0, w3l = 0;

    if (!i || !r || !msg1 || msg1_len != HS_MSG1_LEN)
        goto done;

    /* responder consumes msg1 -> emits msg2 */
    if (!exchange_msg1_for_msg2(r, msg1, msg1_len, &w2, &w2l))
        goto done;

    /* initiator consumes msg2 -> emits msg3, becomes ESTABLISHED */
    if (!exchange_msg2_for_msg3(i, w2, w2l, &w3, &w3l))
        goto done;

    /* responder consumes msg3, becomes ESTABLISHED */
    if (!consume_msg3(r, w3, w3l, &w1, &w1l))
        goto done;

    ok = true;
done:
    free(msg1); free(w1); free(w2); free(w3);
    if (ok) { *ini = i; *res = r; }
    else { noise_transport_free(i); noise_transport_free(r); }
    return ok;
}

/* Seal `msg` on `from`, feed the ciphertext to `to`, return true iff the
 * decrypted plaintext equals `msg` byte-for-byte and produced no wire reply. */
static bool roundtrip(struct noise_transport *from, struct noise_transport *to,
                      const uint8_t *msg, size_t len)
{
    uint8_t *ct = NULL, *pt = NULL, *wire = NULL;
    size_t ct_len = 0, pt_len = 0, wire_len = 0;
    bool ok = false;

    if (!noise_transport_write(from, msg, len, &ct, &ct_len))
        goto done;
    if (ct_len == 0)
        goto done;
    if (!noise_transport_feed(to, ct, ct_len, &wire, &wire_len, &pt, &pt_len))
        goto done;
    if (wire_len != 0 || pt_len != len)
        goto done;
    if (len && memcmp(pt, msg, len) != 0)
        goto done;
    ok = true;
done:
    free(ct); free(pt); free(wire);
    return ok;
}

/* Feed `in` to `t` in pieces of at most `chunk` bytes, appending every wire
 * reply to (*wire,*wlen). Fails if any feed fails or yields plaintext. */
static bool feed_chunks(struct noise_transport *t, const uint8_t *in, size_t n,
                        size_t chunk, uint8_t **wire, size_t *wlen)
{
    for (size_t off = 0; off < n; off += chunk) {
        size_t take = n - off < chunk ? n - off : chunk;
        uint8_t *w = NULL, *p = NULL;
        size_t wl = 0, pl = 0;
        bool ok = noise_transport_feed(t, in + off, take, &w, &wl, &p, &pl) &&
                  pl == 0;
        uint8_t *grown = ok ? realloc(*wire, *wlen + wl + 1) : NULL;
        if (grown) {
            /* A feed that produced no reply leaves w NULL; memcpy's source
             * must not be NULL even for zero bytes. */
            if (wl)
                memcpy(grown + *wlen, w, wl);
            *wire = grown;
            *wlen += wl;
        }
        free(w);
        free(p);
        if (!grown)
            return false;
    }
    return true;
}

/* Feed one handshake message in `chunk`-byte pieces, the last byte on its
 * own: the transport must still be in `mid` before it and in `end` after it,
 * having produced `want` reply bytes. */
static bool feed_message(struct noise_transport *t, const uint8_t *in, size_t n,
                         size_t chunk, enum noise_hs_state mid,
                         enum noise_hs_state end, size_t want,
                         uint8_t **wire, size_t *wlen)
{
    return feed_chunks(t, in, n - 1, chunk, wire, wlen) && t->state == mid &&
           *wlen == 0 && feed_chunks(t, in + n - 1, 1, 1, wire, wlen) &&
           t->state == end && *wlen == want;
}

/* Complete the handshake feeding every message in `chunk`-byte pieces. */
static bool chunked_handshake(size_t chunk)
{
    uint8_t ipriv[32], rpriv[32];
    mk_id(ipriv, 0x11);
    mk_id(rpriv, 0x77);
    uint8_t *msg1 = NULL, *w2 = NULL, *w3 = NULL, *w4 = NULL;
    size_t msg1_len = 0, w2l = 0, w3l = 0, w4l = 0;
    struct noise_transport *i =
        noise_transport_begin(true, ipriv, TEST_MAGIC, &msg1, &msg1_len);
    struct noise_transport *r =
        noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
    bool ok = i && r && msg1 && msg1_len == HS_MSG1_LEN &&
              feed_message(r, msg1, msg1_len, chunk, NOISE_DETECT,
                           NOISE_KEY_RECV, HS_MSG2_LEN, &w2, &w2l) &&
              feed_message(i, w2, w2l, chunk, NOISE_KEY_SENT,
                           NOISE_ESTABLISHED, HS_MSG3_LEN, &w3, &w3l) &&
              feed_chunks(r, w3, w3l, chunk, &w4, &w4l) &&
              r->state == NOISE_ESTABLISHED && w4l == 0 &&
              roundtrip(i, r, msg1, 100);
    free(msg1); free(w2); free(w3); free(w4);
    noise_transport_free(i);
    noise_transport_free(r);
    return ok;
}

/* A peer bound to the classical suite prologue (0x02/0x01) running `pattern`
 * sends its first message to a fresh driver responder. */
static bool old_prologue_first_message(const struct noise_pattern *pattern,
                                       uint8_t *msg, size_t *len,
                                       struct noise_handshake *hs)
{
    uint8_t ipriv[32], pro[6];
    mk_id(ipriv, 0x11);
    memcpy(pro, TEST_MAGIC, 4);
    pro[4] = 0x02;
    pro[5] = 0x01;
    return noise_hs_init(hs, pattern, true, pro, sizeof(pro), ipriv, NULL) &&
           noise_hs_write_message(hs, NULL, 0, msg, len);
}

/* The hybrid driver reaches a failed state against a hybrid peer that binds
 * the classical prologue: the peer's read of msg2 fails. */
static bool refuses_old_prologue_peer(void)
{
    uint8_t rpriv[32], msg[NOISE_MAX_MESSAGE], pt[NOISE_MAX_MESSAGE];
    size_t len = 0, ptl = 0;
    struct noise_handshake hs;
    mk_id(rpriv, 0x77);
    if (!old_prologue_first_message(noise_pattern_xxhfs(), msg, &len, &hs))
        return false;
    struct noise_transport *r =
        noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
    uint8_t *w = NULL, *p = NULL;
    size_t wl = 0, pl = 0;
    bool ok = r && len == HS_MSG1_LEN &&
              noise_transport_feed(r, msg, len, &w, &wl, &p, &pl) &&
              wl == HS_MSG2_LEN &&
              !noise_hs_read_message(&hs, w, wl, pt, &ptl) &&
              r->state != NOISE_ESTABLISHED;
    free(w); free(p);
    noise_hs_cleanse(&hs);
    noise_transport_free(r);
    return ok;
}

/* A classical XX first message (32 bytes) never completes a hybrid responder. */
static bool stalls_on_classical_xx_peer(void)
{
    uint8_t rpriv[32], msg[NOISE_MAX_MESSAGE];
    size_t len = 0;
    struct noise_handshake hs;
    mk_id(rpriv, 0x77);
    if (!old_prologue_first_message(noise_pattern_xx(), msg, &len, &hs))
        return false;
    struct noise_transport *r =
        noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
    uint8_t *w = NULL, *p = NULL;
    size_t wl = 0, pl = 0;
    bool ok = r && len == 32 &&
              noise_transport_feed(r, msg, len, &w, &wl, &p, &pl) &&
              wl == 0 && pl == 0 && r->state == NOISE_DETECT &&
              !noise_transport_handshake_expired(
                  r, r->hs_started_us + NOISE_HANDSHAKE_TIMEOUT_US - 1) &&
              noise_transport_handshake_expired(
                  r, r->hs_started_us + NOISE_HANDSHAKE_TIMEOUT_US);
    free(w); free(p);
    noise_hs_cleanse(&hs);
    noise_transport_free(r);
    return ok;
}

/* Thread stack region: the static TLS block of the test binary sits at the top
 * of a thread stack, so the region is generous and the depth of the handshake
 * below the thread entry is measured against a canary instead. */
#define PROBE_REGION_BYTES (1024 * 1024)
#define PROBE_BUDGET_BYTES (64 * 1024)
#define PROBE_CANARY 0xA5

/* GCC names an AddressSanitizer build with __SANITIZE_ADDRESS__; Clang
 * reports it through __has_feature(address_sanitizer). */
#if defined(__SANITIZE_ADDRESS__)
#define NTP_UNDER_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define NTP_UNDER_ASAN 1
#endif
#endif

struct stack_probe {
    bool ok;
    uintptr_t entry;
};

static void *handshake_thread(void *arg)
{
    struct stack_probe *probe = arg;
    volatile char marker = 0;
    probe->entry = (uintptr_t)&marker;
    struct noise_transport *i = NULL, *r = NULL;
    uint8_t msg[100] = { 1, 2, 3 };
    probe->ok = run_handshake(&i, &r) && roundtrip(i, r, msg, sizeof(msg)) &&
                roundtrip(r, i, msg, sizeof(msg));
    noise_transport_free(i);
    noise_transport_free(r);
    return NULL;
}

/* The whole handshake and a round trip use less than 64 KiB of thread stack. */
[[maybe_unused]] static bool handshake_fits_small_stack(void)
{
    uint8_t *base = aligned_alloc(4096, PROBE_REGION_BYTES);
    if (!base)
        return false;
    memset(base, PROBE_CANARY, PROBE_REGION_BYTES);
    struct stack_probe probe = { false, 0 };
    pthread_attr_t attr;
    pthread_t th;
    bool ran = pthread_attr_init(&attr) == 0;
    if (ran) {
        ran = pthread_attr_setstack(&attr, base, PROBE_REGION_BYTES) == 0 &&
              pthread_create(&th, &attr, handshake_thread, &probe) == 0;
        if (ran)
            pthread_join(th, NULL);
        pthread_attr_destroy(&attr);
    }
    size_t clean = 0;
    while (clean < PROBE_REGION_BYTES && base[clean] == PROBE_CANARY)
        clean++;
    uintptr_t lowest = (uintptr_t)base + clean;
    bool fits = ran && probe.ok && clean > 0 && probe.entry > lowest &&
                probe.entry - lowest <= PROBE_BUDGET_BYTES;
    free(base);
    return fits;
}

static bool record_fragment_matches(struct noise_transport *receiver,
                                    const uint8_t *fragment, size_t length,
                                    const uint8_t *expected, size_t expected_len)
{
    uint8_t *wire = NULL, *plain = NULL;
    size_t wire_len = 0, plain_len = 0;
    bool ok = noise_transport_feed(receiver, fragment, length, &wire, &wire_len,
                                   &plain, &plain_len) &&
              wire_len == 0 && plain_len == expected_len &&
              (expected_len == 0 || memcmp(plain, expected, expected_len) == 0);
    free(wire);
    free(plain);
    return ok;
}

static bool record_boundary_fragments(struct noise_transport *sender,
                                      struct noise_transport *receiver)
{
    uint8_t message[SESSION_MAX_PAYLOAD + 1];
    for (size_t i = 0; i < sizeof(message); i++)
        message[i] = (uint8_t)(i * 109u + 3u);
    sender->rec.send_n = SESSION_REKEY_FRAME_LIMIT - 1;
    receiver->rec.recv_n = SESSION_REKEY_FRAME_LIMIT - 1;
    uint8_t *ciphertext = NULL;
    size_t ciphertext_len = 0;
    const size_t split = SESSION_FRAME_MAX_WIRE + 1;
    bool ok = noise_transport_write(sender, message, sizeof(message), &ciphertext,
                                    &ciphertext_len) &&
              ciphertext_len == SESSION_FRAME_MAX_WIRE + SESSION_FRAME_LEN_BYTES + SESSION_TAG_LEN + 2 &&
              record_fragment_matches(receiver, ciphertext, 2, NULL, 0) &&
              record_fragment_matches(receiver, ciphertext + 2, split - 2,
                                      message, SESSION_MAX_PAYLOAD) &&
              record_fragment_matches(receiver, ciphertext + split,
                                      ciphertext_len - split,
                                      message + SESSION_MAX_PAYLOAD, 1) &&
              sender->rec.send_epoch == 1 && receiver->rec.recv_epoch == 1;
    free(ciphertext);
    return ok;
}

static bool record_batch_rejects_bad_tag(void)
{
    struct noise_transport *sender = NULL, *receiver = NULL;
    if (!run_handshake(&sender, &receiver))
        return false;

    const uint8_t msg[SESSION_MAX_PAYLOAD + 1] = {0x5a};
    uint8_t *ciphertext = NULL, *wire = NULL, *plain = NULL;
    size_t ciphertext_len = 0, wire_len = 0, plain_len = 0;
    bool ok = record_boundary_fragments(sender, receiver) &&
              noise_transport_write(sender, msg, sizeof(msg), &ciphertext,
                                    &ciphertext_len) &&
              ciphertext_len > SESSION_FRAME_MAX_WIRE;
    if (ok) {
        ciphertext[ciphertext_len - 1] ^= 0xff;
        ok = !noise_transport_feed(receiver, ciphertext, ciphertext_len,
                                   &wire, &wire_len, &plain, &plain_len) &&
             plain == NULL && plain_len == 0 && wire_len == 0 &&
             receiver->state == NOISE_FAILED;
    }
    free(ciphertext);
    free(wire);
    free(plain);
    noise_transport_free(sender);
    noise_transport_free(receiver);
    return ok;
}

struct noise_version_pair {
    struct net_manager *manager;
    struct p2p_node *node[2];
    struct msg_processor mp[2];
};

static void noise_version_pair_free(struct noise_version_pair *pair)
{
    for (size_t i = 0; i < 2; i++) {
        if (pair->node[i])
            p2p_node_free(pair->node[i]);
        if (pair->mp[i].net_mgr)
            net_manager_free(pair->mp[i].net_mgr);
    }
    free(pair->manager);
}

static bool noise_version_pair_init(struct noise_version_pair *pair)
{
    struct net_address addr;
    net_address_init(&addr);
    pair->manager = calloc(2, sizeof(*pair->manager));
    if (!pair->manager)
        return false;
    for (size_t i = 0; i < 2; i++) {
        net_manager_init(&pair->manager[i]);
        pair->manager[i].local_host_nonce = i + 1;
        pair->mp[i].params = chain_params_get();
        pair->mp[i].net_mgr = &pair->manager[i];
        pair->node[i] = p2p_node_create(&pair->manager[i], ZCL_INVALID_SOCKET,
                                        &addr, i ? "noise-inbound" : "noise-outbound", i != 0);
        if (!pair->node[i])
            return false;
        /* This fixture exercises version dispatch without a mempool. */
        pair->node[i]->mempool_requested = true;
    }
    pair->node[0]->state = PEER_VERSION_SENT;
    return run_handshake(&pair->node[0]->transport, &pair->node[1]->transport);
}

static bool feed_version_wire(struct p2p_node *to, const uint8_t *data, size_t length)
{
    uint8_t *wire = NULL, *plain = NULL;
    size_t wire_len = 0, plain_len = 0;
    bool ok = noise_transport_feed(to->transport, data, length, &wire, &wire_len,
                                   &plain, &plain_len) &&
              wire_len == 0 &&
              (!plain_len || p2p_node_receive_bytes(to, (const char *)plain,
                                                     (unsigned)plain_len,
                                                     chain_params_get()->pchMessageStart));
    free(wire);
    free(plain);
    return ok;
}

/* Isolated nodes with no sockets. Coalesce segments, then split the first
 * length prefix across reads to exercise both accumulator paths. */
static bool transfer_version_wire(struct p2p_node *from, struct p2p_node *to)
{
    struct byte_stream wire;
    stream_init(&wire, from->send_size);
    while (from->send_head) {
        struct send_segment *seg = from->send_head;
        stream_write(&wire, seg->data, seg->size);
        from->send_head = seg->next;
        from->send_size -= seg->size;
        send_segment_free(seg);
    }
    from->send_tail = NULL;
    bool ok = wire.size > 2 && feed_version_wire(to, wire.data, 2) &&
              feed_version_wire(to, wire.data + 2, wire.size - 2);
    stream_free(&wire);
    return ok;
}

static bool push_record_test_data(struct p2p_node *node, const uint8_t *data,
                                  size_t len, size_t count)
{
    uint64_t frames = node->transport->send_frames;
    for (size_t i = 0; i < count; i++) {
        if (!p2p_node_begin_message(node, "recordtest", chain_params_get()->pchMessageStart))
            return false;
        p2p_node_write_message_data(node, data, len);
        if (!p2p_node_end_message(node))
            return false;
    }
    return node->transport->send_frames - frames == count * 4;
}

static bool check_record_test_data(const struct p2p_node *node, const uint8_t *data,
                                   size_t length, size_t count)
{
    size_t matched = 0;
    for (size_t i = 0; i < node->recv_msg_count; i++) {
        size_t slot = (node->recv_msg_head + i) % node->recv_msg_cap;
        const struct net_message *msg = &node->recv_msgs[slot];
        char cmd[COMMAND_SIZE + 1];
        msg_header_get_command(&msg->hdr, cmd, sizeof(cmd));
        if (strcmp(cmd, "recordtest") == 0) {
            matched++;
            if (msg->data_pos != length || memcmp(msg->recv_data, data, length) != 0)
                return false;
        }
    }
    return matched == count;
}

static bool version_exchange_offers(struct noise_version_pair *pair)
{
    struct p2p_node *a = pair->node[0], *b = pair->node[1];
    push_version(&pair->mp[0], a);
    if (!transfer_version_wire(a, b) || !msg_process_messages(&pair->mp[1], b) ||
        !transfer_version_wire(b, a) || !msg_process_messages(&pair->mp[0], a))
        return false;
    return a->transport->rec.tx_max_payload == SESSION_MAX_PAYLOAD &&
           a->transport->rec.rx_max_payload == SESSION_LARGE_MAX_PAYLOAD &&
           b->transport->rec.rx_max_payload == SESSION_MAX_PAYLOAD &&
           b->transport->acc_cap == SESSION_FRAME_MAX_WIRE &&
           transfer_version_wire(a, b) && msg_process_messages(&pair->mp[1], b) &&
           b->transport->rec.tx_max_payload == SESSION_LARGE_MAX_PAYLOAD &&
           b->transport->rec.rx_max_payload == SESSION_LARGE_MAX_PAYLOAD;
}

static bool version_negotiates_large_records(struct noise_version_pair *pair)
{
    uint8_t data[65280];
    for (size_t i = 0; i < sizeof(data); i++)
        data[i] = (uint8_t)(i * 29 + i / 127);
    struct p2p_node *a = pair->node[0], *b = pair->node[1];
    if (!version_exchange_offers(pair) || !push_record_test_data(b, data, sizeof(data), 3) ||
        !transfer_version_wire(b, a))
        return false;
    /* The ACK and three large messages were delivered in the same read. */
    return a->transport->rec.tx_max_payload == SESSION_MAX_PAYLOAD &&
           check_record_test_data(a, data, sizeof(data), 3) &&
           msg_process_messages(&pair->mp[0], a) &&
           a->transport->rec.tx_max_payload == SESSION_LARGE_MAX_PAYLOAD &&
           push_record_test_data(a, data, sizeof(data), 3) &&
           transfer_version_wire(a, b) &&
           check_record_test_data(b, data, sizeof(data), 3) &&
           !a->disconnect && !b->disconnect;
}

static bool legacy_received_version(const struct p2p_node *node)
{
    bool advertised = false, unexpected = false;
    for (size_t i = 0; i < node->recv_msg_count; i++) {
        size_t slot = (node->recv_msg_head + i) % node->recv_msg_cap;
        const struct net_message *msg = &node->recv_msgs[slot];
        char cmd[COMMAND_SIZE + 1];
        msg_header_get_command(&msg->hdr, cmd, sizeof(cmd));
        if (strcmp(cmd, "version") == 0) {
            struct version_message version;
            struct byte_stream body;
            version_message_init(&version);
            stream_init_from_data(&body, msg->recv_data, msg->data_pos);
            advertised = version_message_deserialize(&version, &body) &&
                         (version.services & NODE_NOISE_LARGE_RECORDS);
            stream_free(&body);
        }
        unexpected |= strcmp(cmd, "noiserec") == 0;
    }
    return advertised && !unexpected;
}

static bool push_legacy_version(struct msg_processor *mp, struct p2p_node *node)
{
    struct version_message version;
    msg_version_build(&version, mp, node, 0);
    version.services &= ~(uint64_t)NODE_NOISE_LARGE_RECORDS;
    struct byte_stream body;
    stream_init(&body, 256);
    version_message_serialize(&version, &body);
    bool queued = p2p_node_begin_message(node, "version", mp->params->pchMessageStart);
    if (queued) {
        p2p_node_write_message_data(node, body.data, body.size);
        queued = p2p_node_end_message(node);
    }
    stream_free(&body);
    if (queued)
        push_verack(mp, node);
    return queued;
}

static bool uses_legacy_records(const struct noise_transport *t)
{
    return !t->record_offer && t->rec.tx_max_payload == SESSION_MAX_PAYLOAD &&
           t->rec.rx_max_payload == SESSION_MAX_PAYLOAD;
}

static bool transfer_record_control(struct noise_version_pair *pair,
                                    uint8_t opcode, uint16_t payload, size_t len)
{
    uint8_t body[3] = {opcode};
    zcl_write_u16_le(body + 1, payload);
    struct p2p_node *sender = pair->node[1];
    if (!p2p_node_begin_message(sender, "noiserec", pair->mp[1].params->pchMessageStart))
        return false;
    p2p_node_write_message_data(sender, body, len);
    return p2p_node_end_message(sender) &&
           transfer_version_wire(sender, pair->node[0]);
}

static bool record_control_disconnected(const struct p2p_node *node,
                                        uint16_t rx_before, uint16_t tx_before)
{
    return node->disconnect &&
           node->disconnect_reason == P2P_DISCONNECT_PROTOCOL_VIOLATION &&
           node->transport->rec.rx_max_payload == rx_before &&
           node->transport->rec.tx_max_payload == tx_before;
}

enum record_control_setup {
    RECORD_BEFORE_VERSION,
    RECORD_LOCAL_CAPABILITY,
    RECORD_REMOTE_CAPABILITY,
    RECORD_MUTUAL_CAPABILITY,
    RECORD_PENDING_OFFER,
    RECORD_ACCEPTED_OFFER,
    RECORD_ACCEPTED_ACK,
};

static bool setup_record_control(struct p2p_node *node, enum record_control_setup setup)
{
    if (setup == RECORD_BEFORE_VERSION)
        return true;
    node->version = PROTOCOL_VERSION;
    node->noise_large_records_advertised = setup != RECORD_REMOTE_CAPABILITY;
    if (setup != RECORD_LOCAL_CAPABILITY) {
        node->services |= NODE_NOISE_LARGE_RECORDS;
        node->noise_large_records_peer = true;
    }

    struct noise_transport *t = node->transport;
    switch (setup) {
    case RECORD_PENDING_OFFER:
        return noise_transport_offer_records(t) == SESSION_LARGE_MAX_PAYLOAD;
    case RECORD_ACCEPTED_OFFER:
        return noise_transport_accept_record_control(t, false, SESSION_LARGE_MAX_PAYLOAD);
    case RECORD_ACCEPTED_ACK:
        return noise_transport_offer_records(t) == SESSION_LARGE_MAX_PAYLOAD &&
               noise_transport_accept_record_control(t, true, SESSION_LARGE_MAX_PAYLOAD);
    default:
        return true;
    }
}

static bool rejects_record_control(enum record_control_setup setup, uint8_t opcode,
                                    uint16_t payload, size_t len)
{
    struct noise_version_pair pair = {0};
    bool ok = false;
    if (noise_version_pair_init(&pair) && setup_record_control(pair.node[0], setup)) {
        struct p2p_node *node = pair.node[0];
        uint16_t rx_before = node->transport->rec.rx_max_payload;
        uint16_t tx_before = node->transport->rec.tx_max_payload;
        ok = transfer_record_control(&pair, opcode, payload, len) &&
             transfer_record_control(&pair, opcode, payload, len) &&
             msg_process_messages(&pair.mp[0], node) &&
             record_control_disconnected(node, rx_before, tx_before) &&
             node->recv_msg_count == 1;
    }
    noise_version_pair_free(&pair);
    return ok;
}

static bool failed_record_offer_rejects_ack(struct noise_version_pair *pair)
{
    struct p2p_node *a = pair->node[0], *b = pair->node[1];
    push_version(&pair->mp[0], a);
    push_version(&pair->mp[1], b);
    if (!transfer_version_wire(b, a))
        return false;

    /* The outbound VERSION handler builds VERACK first, then the OFFER.
     * Fail the latter's message buffer allocation before any sealing. */
    zcl_alloc_fault_fail_nth("stream_data", 2);
    bool processed = msg_process_messages(&pair->mp[0], a);
    bool fault_hit = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    if (!processed || !fault_hit || a->disconnect || !uses_legacy_records(a->transport))
        return false;

    return transfer_record_control(pair, 1, SESSION_LARGE_MAX_PAYLOAD, 3) &&
           msg_process_messages(&pair->mp[0], a) &&
           record_control_disconnected(a, SESSION_MAX_PAYLOAD, SESSION_MAX_PAYLOAD);
}

static int test_noiserec_rejection(void)
{
    int failures = 0;
    TEST_CASE("noiserec: control violations disconnect without changing record limits") {
        const uint16_t limit = SESSION_LARGE_MAX_PAYLOAD;
        ASSERT(rejects_record_control(RECORD_BEFORE_VERSION, 0, limit, 3));
        ASSERT(rejects_record_control(RECORD_LOCAL_CAPABILITY, 0, limit, 3));
        ASSERT(rejects_record_control(RECORD_REMOTE_CAPABILITY, 1, limit, 3));
        ASSERT(rejects_record_control(RECORD_MUTUAL_CAPABILITY, 0, limit, 2));
        ASSERT(rejects_record_control(RECORD_MUTUAL_CAPABILITY, 2, limit, 3));
        ASSERT(rejects_record_control(RECORD_MUTUAL_CAPABILITY, 0, limit + 1, 3));
        ASSERT(rejects_record_control(RECORD_MUTUAL_CAPABILITY, 1, limit, 3));
        ASSERT(rejects_record_control(RECORD_PENDING_OFFER, 1, limit - 1, 3));
        ASSERT(rejects_record_control(RECORD_ACCEPTED_OFFER, 0, limit, 3));
        ASSERT(rejects_record_control(RECORD_ACCEPTED_ACK, 1, limit, 3));
    } TEST_END
    return failures;
}

static int test_noiserec_offer_failure(void)
{
    int failures = 0;
    TEST_CASE("noiserec: failed offer enqueue invalidates the matching ACK") {
        struct noise_version_pair pair = {0};
        bool ok = noise_version_pair_init(&pair) && failed_record_offer_rejects_ack(&pair);
        noise_version_pair_free(&pair);
        ASSERT(ok);
    } TEST_END
    return failures;
}

static bool transfer_bad_record_checksum(struct noise_version_pair *pair)
{
    uint8_t frame[MSG_HEADER_SIZE + 3] = {0};
    uint8_t *body = frame + MSG_HEADER_SIZE;
    zcl_write_u16_le(body + 1, SESSION_LARGE_MAX_PAYLOAD);

    struct msg_header header;
    msg_header_init_full(&header, pair->mp[1].params->pchMessageStart, "noiserec", 3);
    uint8_t hash[32];
    hash256(body, 3, hash);
    memcpy(&header.nChecksum, hash, sizeof(header.nChecksum));
    header.nChecksum ^= 1u;
    memcpy(frame, &header, MSG_HEADER_SIZE);

    uint8_t *wire = NULL;
    size_t wire_len = 0;
    bool ok = noise_transport_write(pair->node[1]->transport, frame, sizeof(frame),
                                    &wire, &wire_len) &&
              feed_version_wire(pair->node[0], wire, wire_len);
    free(wire);
    return ok;
}

static bool bad_record_checksum_stops_dispatch(struct noise_version_pair *pair)
{
    struct p2p_node *node = pair->node[0];
    return setup_record_control(node, RECORD_MUTUAL_CAPABILITY) &&
           transfer_bad_record_checksum(pair) &&
           transfer_record_control(pair, 0, SESSION_LARGE_MAX_PAYLOAD, 3) &&
           node->recv_msg_count == 2 &&
           msg_process_messages(&pair->mp[0], node) &&
           record_control_disconnected(node, SESSION_MAX_PAYLOAD, SESSION_MAX_PAYLOAD) &&
           node->recv_msg_count == 1;
}

static int test_noiserec_bad_checksum(void)
{
    int failures = 0;
    TEST_CASE("noiserec: bad checksum disconnects before the next queued offer") {
        struct noise_version_pair pair = {0};
        bool ok = noise_version_pair_init(&pair) && bad_record_checksum_stops_dispatch(&pair);
        noise_version_pair_free(&pair);
        ASSERT(ok);
    } TEST_END
    return failures;
}

static bool complete_legacy_record_handshake(struct noise_version_pair *pair)
{
    struct p2p_node *node = pair->node[0], *sender = pair->node[1];
    push_version(&pair->mp[0], node);
    return push_legacy_version(&pair->mp[1], sender) &&
           transfer_version_wire(sender, node) &&
           msg_process_messages(&pair->mp[0], node) && !node->disconnect &&
           node->state == PEER_HANDSHAKE_COMPLETE && node->noise_large_records_advertised &&
           !(node->services & NODE_NOISE_LARGE_RECORDS) && uses_legacy_records(node->transport);
}

static bool late_version_offer_is_rejected(struct noise_version_pair *pair,
                                           bool verack_first)
{
    struct p2p_node *node = pair->node[0], *sender = pair->node[1];
    uint64_t initial_services = node->services;

    push_version(&pair->mp[1], sender);
    return transfer_version_wire(sender, node) &&
           transfer_record_control(pair, 0, SESSION_LARGE_MAX_PAYLOAD, 3) &&
           node->recv_msg_count == 2 &&
           msg_process_messages(&pair->mp[0], node) && node->recv_msg_count == 0 &&
           (verack_first || node->services == initial_services) &&
           !node->noise_large_records_peer &&
           record_control_disconnected(node, SESSION_MAX_PAYLOAD, SESSION_MAX_PAYLOAD);
}

static bool record_offer_after_late_version(bool verack_first)
{
    struct noise_version_pair pair = {0};
    bool ready = noise_version_pair_init(&pair);
    if (ready && verack_first) {
        /* Exercise the handshake-state guard with no accepted version yet. */
        push_version(&pair.mp[0], pair.node[0]);
        push_verack(&pair.mp[1], pair.node[1]);
        ready = transfer_version_wire(pair.node[1], pair.node[0]) &&
                msg_process_messages(&pair.mp[0], pair.node[0]) &&
                pair.node[0]->state == PEER_HANDSHAKE_COMPLETE &&
                pair.node[0]->version == 0 && pair.node[0]->noise_large_records_advertised;
    } else if (ready) {
        ready = complete_legacy_record_handshake(&pair);
        /* Keep the duplicate's score from disconnecting before the offer runs. */
        pair.node[0]->whitelisted = true;
    }
    bool ok = ready && late_version_offer_is_rejected(&pair, verack_first);
    noise_version_pair_free(&pair);
    return ok;
}

static int test_noiserec_duplicate_version(void)
{
    int failures = 0;
    TEST_CASE("noiserec: duplicate version cannot authorize a subsequent offer") {
        ASSERT(record_offer_after_late_version(false));
        ASSERT(record_offer_after_late_version(true));
    } TEST_END
    return failures;
}

static bool version_legacy_records(struct noise_version_pair *pair, size_t modern)
{
    size_t legacy = 1 - modern;
    struct p2p_node *a = pair->node[modern], *b = pair->node[legacy];
    if (!a->inbound)
        push_version(&pair->mp[modern], a);
    if (!push_legacy_version(&pair->mp[legacy], b))
        return false;
    if (!transfer_version_wire(b, a) || !msg_process_messages(&pair->mp[modern], a) ||
        !transfer_version_wire(a, b) || !legacy_received_version(b))
        return false;
    static const uint8_t data[65280] = {0x81};
    return a->noise_large_records_advertised &&
           !(a->services & NODE_NOISE_LARGE_RECORDS) &&
           uses_legacy_records(a->transport) && uses_legacy_records(b->transport) &&
           roundtrip(a->transport, b->transport, data, sizeof(data)) &&
           roundtrip(b->transport, a->transport, data, sizeof(data)) &&
           !a->disconnect && !b->disconnect;
}

static const uint8_t large_record_test_data[SESSION_LARGE_MAX_PAYLOAD] = {0x81, 0x29};

static bool large_record_rekey_pair(struct noise_transport *a, struct noise_transport *b,
                                    uint32_t epoch)
{
    return roundtrip(a, b, large_record_test_data, sizeof(large_record_test_data)) &&
           a->rec.send_epoch == epoch && b->rec.recv_epoch == epoch &&
           roundtrip(a, b, large_record_test_data, sizeof(large_record_test_data)) &&
           a->rec.send_epoch == epoch + 1 && b->rec.recv_epoch == epoch + 1;
}

static bool rejects_large_record(struct noise_transport *a, struct noise_transport *b,
                                  bool oversize)
{
    uint8_t *ct = NULL, *reply = NULL, *plain = NULL;
    size_t ct_len = 0, reply_len = 0, plain_len = 0;
    bool ok = noise_transport_write(a, large_record_test_data, sizeof(large_record_test_data),
                                    &ct, &ct_len) && ct_len == SESSION_LARGE_MAX_WIRE;
    if (ok) {
        if (!oversize)
            ct[ct_len - 1] ^= 1;
        /* A length over the receive limit is rejected from the header alone. */
        ok = !noise_transport_feed(b, ct, oversize ? SESSION_FRAME_LEN_BYTES : ct_len,
                                   &reply, &reply_len, &plain, &plain_len) &&
             b->state == NOISE_FAILED && !plain && !plain_len && !reply_len;
    }
    free(ct);
    free(reply);
    free(plain);
    return ok;
}

static bool large_record_rekey_and_reject(bool oversize)
{
    struct noise_transport *a = NULL, *b = NULL;
    if (!run_handshake(&a, &b))
        return false;
    const uint16_t limit = SESSION_LARGE_MAX_PAYLOAD;
    bool ok = uses_legacy_records(a) && uses_legacy_records(b) &&
              !noise_transport_accept_record_control(a, true, limit) &&
              noise_transport_offer_records(a) == limit &&
              !noise_transport_accept_record_control(a, true, limit - 1) &&
              !noise_transport_accept_record_control(b, false, limit + 1) &&
              noise_transport_accept_record_control(b, false, limit - oversize) &&
              noise_transport_accept_record_control(a, true, limit);
    if (ok && !oversize) {
        a->rec.send_bytes_epoch = b->rec.recv_bytes_epoch = SESSION_REKEY_BYTE_LIMIT - 16384;
        ok = large_record_rekey_pair(a, b, 0);
        a->rec.send_n = b->rec.recv_n = SESSION_REKEY_FRAME_LIMIT - 1;
        ok = ok && large_record_rekey_pair(a, b, 1);
    }
    ok = ok && rejects_large_record(a, b, oversize);
    noise_transport_free(a);
    noise_transport_free(b);
    return ok;
}

static bool record_version_case(int modern)
{
    struct noise_version_pair pair = {0};
    bool ok = noise_version_pair_init(&pair) &&
              (modern < 0 ? version_negotiates_large_records(&pair)
                          : version_legacy_records(&pair, (size_t)modern));
    noise_version_pair_free(&pair);
    return ok;
}

enum {
    STAGED_RECORD_BYTES = MSG_HEADER_SIZE + 1 + SESSION_RECORD_OVERHEAD,
    STAGED_SHORT_BYTES = SESSION_FRAME_LEN_BYTES + 1,
};

struct staged_noise_pair {
    struct connman cm;
    unsigned writes;
};

static const uint8_t *staged_vector_bytes(const platform_socket_send_buffer *buffer)
{
#ifdef _WIN32
    return (const uint8_t *)buffer->buf;
#else
    return buffer->iov_base;
#endif
}

static size_t staged_vector_length(const platform_socket_send_buffer *buffer)
{
#ifdef _WIN32
    return buffer->len;
#else
    return buffer->iov_len;
#endif
}

static int staged_noise_send(struct connman *cm, zcl_socket_t fd,
                             const struct connman_test_send_vectors *vectors)
{
    struct staged_noise_pair *pair = (struct staged_noise_pair *)cm;
    platform_socket_send_buffer *buffers = vectors->buffers;
    size_t count = vectors->count;
    switch (++pair->writes) {
    case 1:
        if (count && staged_vector_length(buffers) > STAGED_SHORT_BYTES)
            return platform_socket_send(fd, staged_vector_bytes(buffers), STAGED_SHORT_BYTES);
        return 0;
    case 2:
#ifdef _WIN32
        WSASetLastError(WSAEWOULDBLOCK);
#else
        errno = EAGAIN;
#endif
        return -1;
    case 4: {
        uint8_t corrupted[STAGED_RECORD_BYTES];
        if (count != 1 || staged_vector_length(buffers) != sizeof(corrupted))
            return 0;
        memcpy(corrupted, staged_vector_bytes(buffers), sizeof(corrupted));
        corrupted[sizeof(corrupted) - 1] ^= 1;
        return platform_socket_send(fd, corrupted, sizeof(corrupted));
    }
    default:
        return platform_socket_send_vector(fd, buffers, count);
    }
}

static bool staged_noise_connect(struct staged_noise_pair *pair)
{
    struct net_manager *nm = &pair->cm.manager;
    struct net_address addr;
    net_address_init(&addr);
    zcl_socket_t sockets[2];
    nm->nodes = zcl_calloc(2, sizeof(*nm->nodes), "staged_noise_nodes");
    if (!nm->nodes || !platform_socket_pair(sockets))
        return false;
    for (size_t i = 0; i < 2; i++) {
        struct p2p_node *node = p2p_node_create(nm, sockets[i], &addr, "staged-noise", true);
        if (node) {
            nm->nodes[nm->num_nodes++] = node;
            p2p_node_add_ref(node);
        } else {
            close_socket(&sockets[i]);
        }
    }
    nm->nodes_cap = 2;
    if (nm->num_nodes != 2 || !platform_socket_set_nonblocking(sockets[0], true) ||
        !platform_socket_set_nonblocking(sockets[1], true))
        return false;
    atomic_store(&pair->cm.reactor_owns_send, true);
    pair->cm.socket_send_vector_for_test = staged_noise_send;
    memcpy(nm->message_start, pair->cm.params->pchMessageStart, MESSAGE_START_SIZE);
    return run_handshake(&nm->nodes[0]->transport, &nm->nodes[1]->transport);
}

/* Drive the real reactor turn with explicit readiness and no worker clock. */
static void staged_noise_turn(struct staged_noise_pair *pair, size_t index, short events)
{
    const struct p2p_node *node = pair->cm.manager.nodes[index];
    platform_socket_pollfd ready = {.fd = node->socket, .revents = events};
    struct connman_reactor_node_fd peer = {
        .fd = node->socket, .node_id = node->id, .node_idx = index,
    };
    connman_reactor_dispatch_ready(&pair->cm, &ready, 1, &peer, 1, 0);
}

static bool staged_noise_queue(struct staged_noise_pair *pair, uint8_t marker)
{
    struct p2p_node *node = pair->cm.manager.nodes[0];
    if (!p2p_node_begin_message_sized(node, "ping", pair->cm.manager.message_start, 1))
        return false;
    p2p_node_write_message_data(node, &marker, 1);
    return p2p_node_end_message(node);
}

static int staged_noise_refuse_send(struct connman *cm, zcl_socket_t fd,
                                    const struct connman_test_send_vectors *vectors)
{
    (void)fd;
    struct staged_noise_pair *pair = (struct staged_noise_pair *)cm;
    struct p2p_node *sender = cm->manager.nodes[0];
    if (!zcl_mutex_trylock(&sender->cs_send))
        return 0;
    bool reserved = !sender->send_head && !sender->prio_plain.head &&
                    sender->send_size == 2 * STAGED_RECORD_BYTES &&
                    vectors->count == 2;
    zcl_mutex_unlock(&sender->cs_send);
    if (reserved && !staged_noise_queue(pair, 3))
        pair->writes++;
    return 0;
}

static bool staged_noise_cap_refusal(struct staged_noise_pair *pair, size_t baseline)
{
    if (!staged_noise_queue(pair, 1) || !staged_noise_queue(pair, 2))
        return false;
    pair->cm.socket_send_vector_for_test = staged_noise_refuse_send;
    staged_noise_turn(pair, 0, PLATFORM_SOCKET_POLL_WRITE);
    const struct p2p_node *sender = pair->cm.manager.nodes[0];
    return pair->writes == 1 && sender->disconnect &&
           sender->disconnect_reason == P2P_DISCONNECT_RESOURCE_LIMIT &&
           sender->transport->send_frames == 2 && !sender->send_bytes &&
           !sender->send_head && !sender->send_tail && !sender->send_offset &&
           !sender->send_size && net_send_total_bytes() == baseline;
}

static int test_staged_noise_send_cap_cleanup(void)
{
    struct node_signals signals = {0};
    struct staged_noise_pair *pair = zcl_calloc(1, sizeof(*pair), "staged_noise_cap");
    if (!pair)
        return 1;
    size_t baseline = net_send_total_bytes();
    bool initialized = connman_init(&pair->cm, chain_params_get(), &signals);
    bool ok = initialized && staged_noise_connect(pair);
    char cap[32];
    snprintf(cap, sizeof(cap), "%u", (unsigned)STAGED_RECORD_BYTES);
    bool capped = ok && setenv("ZCL_MAX_SENDBUFFER_PEER_BYTES", cap, 1) == 0;
    ok = capped && staged_noise_cap_refusal(pair, baseline);
    if (capped)
        unsetenv("ZCL_MAX_SENDBUFFER_PEER_BYTES");
    if (initialized)
        connman_free(&pair->cm);
    free(pair);
    printf("noise reactor: staged bytes count toward send cap and disconnect frees them %s\n",
           ok ? "PASS" : "FAIL");
    return !ok;
}

static bool staged_noise_sealed(const struct send_segment *segment,
                               const uint8_t expected[STAGED_RECORD_BYTES])
{
    return segment && segment->size == STAGED_RECORD_BYTES &&
           memcmp(segment->data, expected, STAGED_RECORD_BYTES) == 0;
}

/* The serial record API is an oracle for the exact two sealed vectors. */
static bool staged_noise_oracle(const struct p2p_node *sender,
                                uint8_t expected[2][STAGED_RECORD_BYTES])
{
    struct session_transport oracle = sender->transport->rec;
    const struct send_segment *plain = sender->prio_plain.head;
    bool ok = true;
    for (size_t i = 0; i < 2; i++, plain = plain->next) {
        size_t length = 0;
        if (!plain || !session_transport_encrypt(&oracle, SESSION_CH_DATA,
                                                plain->data, plain->plain_size,
                                                expected[i], &length) ||
            length != sizeof(expected[i])) {
            ok = false;
            break;
        }
    }
    session_transport_cleanse(&oracle);
    return ok;
}

static bool staged_noise_retry(struct staged_noise_pair *pair)
{
    struct p2p_node *sender = pair->cm.manager.nodes[0], *receiver = pair->cm.manager.nodes[1];
    struct noise_transport *tx = sender->transport, *rx = receiver->transport;
    uint8_t expected[2][STAGED_RECORD_BYTES];
    tx->rec.send_n = rx->rec.recv_n = SESSION_REKEY_FRAME_LIMIT - 1;
    if (!staged_noise_queue(pair, 1) || !staged_noise_queue(pair, 2) ||
        tx->send_frames || !staged_noise_oracle(sender, expected))
        return false;

    staged_noise_turn(pair, 0, PLATFORM_SOCKET_POLL_WRITE);
    staged_noise_turn(pair, 1, PLATFORM_SOCKET_POLL_READ);
    struct send_segment *sealed = sender->send_head;
    return pair->writes == 1 && tx->send_frames == 2 &&
           tx->rec.send_epoch == 1 && tx->rec.send_n == 1 &&
           sender->send_offset == STAGED_SHORT_BYTES &&
           staged_noise_sealed(sealed, expected[0]) &&
           staged_noise_sealed(sealed->next, expected[1]) &&
           rx->recv_frames == 0 && rx->rec.recv_n == SESSION_REKEY_FRAME_LIMIT - 1;
}

static bool staged_noise_fifo(struct staged_noise_pair *pair)
{
    struct p2p_node *sender = pair->cm.manager.nodes[0], *receiver = pair->cm.manager.nodes[1];
    if (!staged_noise_retry(pair) || !staged_noise_queue(pair, 3))
        return false;
    struct send_segment *first = sender->send_head;
    struct send_segment *second = first->next;
    staged_noise_turn(pair, 0, PLATFORM_SOCKET_POLL_WRITE);
    if (pair->writes != 2 || sender->send_head != first || first->next != second ||
        sender->send_offset != STAGED_SHORT_BYTES || sender->transport->send_frames != 3)
        return false;
    staged_noise_turn(pair, 0, PLATFORM_SOCKET_POLL_WRITE);
    staged_noise_turn(pair, 1, PLATFORM_SOCKET_POLL_READ);
    return pair->writes == 3 && !sender->send_head && !sender->send_size &&
           sender->transport->send_frames == 3 && sender->transport->rec.send_n == 2 &&
           receiver->transport->recv_frames == 3 && receiver->transport->rec.recv_n == 2 &&
           receiver->transport->rec.recv_epoch == 1;
}

static bool staged_noise_received_markers(struct p2p_node *node, uint8_t count)
{
    for (unsigned expected = 1; expected <= count; expected++) {
        struct net_message msg;
        if (!p2p_node_pop_complete_message(node, &msg))
            return false;
        bool ok = msg.data_pos == 1 && msg.recv_data[0] == expected;
        net_message_free(&msg);
        if (!ok)
            return false;
    }
    return p2p_node_recv_queue_count(node) == 0;
}

static bool staged_noise_join_handback(struct staged_noise_pair *pair)
{
    if (!staged_noise_retry(pair) || !staged_noise_queue(pair, 3))
        return false;
    struct p2p_node *sender = pair->cm.manager.nodes[0];
    struct p2p_node *receiver = pair->cm.manager.nodes[1];
    connman_join(&pair->cm);
    bool flushed = !atomic_load(&pair->cm.reactor_owns_send) && pair->writes == 1 &&
                   !sender->send_head && !sender->prio_plain.head && !sender->send_size &&
                   sender->transport->send_frames == 3;
    if (!flushed || !staged_noise_queue(pair, 4))
        return false;
    staged_noise_turn(pair, 1, PLATFORM_SOCKET_POLL_READ);
    return !receiver->disconnect && sender->transport->send_frames == 4 &&
           receiver->transport->recv_frames == 4 &&
           staged_noise_received_markers(receiver, 4);
}

static int test_staged_noise_join_handback(void)
{
    struct node_signals signals = {0};
    struct staged_noise_pair *pair = zcl_calloc(1, sizeof(*pair), "staged_noise_handback");
    if (!pair)
        return 1;
    bool initialized = connman_init(&pair->cm, chain_params_get(), &signals);
    bool ok = initialized && staged_noise_connect(pair) && staged_noise_join_handback(pair);
    if (initialized)
        connman_free(&pair->cm);
    free(pair);
    printf("noise reactor: connman_join flushes staged ciphertext before inline sends %s\n",
           ok ? "PASS" : "FAIL");
    return !ok;
}

static bool staged_noise_bad_tag(struct staged_noise_pair *pair, bool rekey)
{
    struct p2p_node *sender = pair->cm.manager.nodes[0], *receiver = pair->cm.manager.nodes[1];
    struct noise_transport *rx = receiver->transport;
    if (rekey)
        sender->transport->rec.send_n = rx->rec.recv_n = SESSION_REKEY_FRAME_LIMIT;
    uint64_t nonce = rx->rec.recv_n, bytes = rx->rec.recv_bytes_epoch;
    uint32_t epoch = rx->rec.recv_epoch;
    uint8_t key[sizeof(rx->rec.recv_key)];
    if (!staged_noise_queue(pair, 4))
        return false;
    memcpy(key, rx->rec.recv_key, sizeof(key));
    staged_noise_turn(pair, 0, PLATFORM_SOCKET_POLL_WRITE);
    staged_noise_turn(pair, 1, PLATFORM_SOCKET_POLL_READ);
    bool unchanged = rx->rec.recv_n == nonce && rx->rec.recv_epoch == epoch &&
                     rx->rec.recv_bytes_epoch == bytes &&
                     memcmp(rx->rec.recv_key, key, sizeof(key)) == 0;
    memory_cleanse(key, sizeof(key));
    return unchanged && pair->writes == 4 && receiver->disconnect &&
           receiver->disconnect_reason == P2P_DISCONNECT_TRANSPORT_ERROR &&
           rx->state == NOISE_FAILED && rx->recv_frames == 3 &&
           p2p_node_recv_queue_count(receiver) == 0;
}

static bool staged_noise_case(bool rekey)
{
    struct node_signals signals = {0};
    struct staged_noise_pair *pair = zcl_calloc(1, sizeof(*pair), "staged_noise_pair");
    if (!pair)
        return false;
    bool initialized = connman_init(&pair->cm, chain_params_get(), &signals);
    bool ok = initialized && staged_noise_connect(pair) && staged_noise_fifo(pair) &&
              staged_noise_received_markers(pair->cm.manager.nodes[1], 3) &&
              staged_noise_bad_tag(pair, rekey);
    if (initialized)
        connman_free(&pair->cm);
    free(pair);
    return ok;
}

static int test_staged_noise_records(void)
{
    int failures = 0;
    TEST_CASE("noise reactor: short write and EAGAIN preserve FIFO across rekey") {
        ASSERT(staged_noise_case(false));
        ASSERT(staged_noise_case(true));
    } TEST_END
    return failures;
}

int test_noise_transport_parity(void)
{
    chain_params_select(CHAIN_MAIN);
    int failures = test_noiserec_rejection() + test_noiserec_offer_failure();
    failures += test_noiserec_bad_checksum();
    failures += test_noiserec_duplicate_version();
    failures += test_staged_noise_records();
    failures += test_staged_noise_send_cap_cleanup();
    failures += test_staged_noise_join_handback();

    TEST_CASE("noise_transport: differential plaintext/noise + hostile-input parity") {
        ASSERT(aead_backend_parity());
        ASSERT(record_version_case(-1));
        ASSERT(record_version_case(0));
        ASSERT(record_version_case(1));
        ASSERT(large_record_rekey_and_reject(false));
        ASSERT(large_record_rekey_and_reject(true));

        /* (1) XXhfs handshake completes with the design-pinned message sizes;
         * the exported pattern-derived lengths match them. */
        {
            ASSERT(noise_transport_handshake_msg_len(0) == HS_MSG1_LEN);
            ASSERT(noise_transport_handshake_msg_len(1) == HS_MSG2_LEN);
            ASSERT(noise_transport_handshake_msg_len(2) == HS_MSG3_LEN);
            ASSERT(noise_transport_handshake_msg_len(3) == 0);
            ASSERT(noise_transport_handshake_msg_len(-1) == 0);
            struct noise_transport *i = NULL, *r = NULL;
            ASSERT(run_handshake(&i, &r));
            ASSERT(i && r);
            ASSERT(i->state == NOISE_ESTABLISHED);
            ASSERT(r->state == NOISE_ESTABLISHED);
            /* XX authenticates both statics — each side learned the peer's. */
            ASSERT(i->have_peer_static);
            ASSERT(r->have_peer_static);
            struct noise_transport_snapshot isnap, rsnap;
            ASSERT(noise_transport_snapshot(i, &isnap));
            ASSERT(noise_transport_snapshot(r, &rsnap));
            ASSERT(isnap.established && rsnap.established);
            ASSERT(isnap.connection_generation != 0);
            ASSERT(rsnap.connection_generation != 0);
            ASSERT(isnap.connection_generation == rsnap.connection_generation);
            ASSERT(isnap.connection_serial != 0);
            ASSERT(rsnap.connection_serial != 0);
            ASSERT(isnap.connection_serial != rsnap.connection_serial);
            ASSERT(memcmp(isnap.transcript_hash, rsnap.transcript_hash, 32) == 0);
            ASSERT(memcmp(isnap.remote_static, r->hs.s_pub, 32) == 0);
            ASSERT(memcmp(rsnap.remote_static, i->hs.s_pub, 32) == 0);
            noise_transport_free(i);
            noise_transport_free(r);
        }

        /* (2a) Noise<->Noise round-trip byte-identical, both directions. */
        {
            struct noise_transport *i = NULL, *r = NULL;
            ASSERT(run_handshake(&i, &r));

            uint8_t small[100];
            for (int k = 0; k < 100; k++) small[k] = (uint8_t)(k * 3 + 7);
            ASSERT(roundtrip(i, r, small, sizeof(small)));

            uint8_t reply[40];
            for (int k = 0; k < 40; k++) reply[k] = (uint8_t)(0xA0 ^ k);
            ASSERT(roundtrip(r, i, reply, sizeof(reply)));

            noise_transport_free(i);
            noise_transport_free(r);
        }

        /* (2b) a message larger than one record spans chunks and reassembles.
         * 4000 bytes -> 3 DATA records (1535 + 1535 + 930); the receiver's
         * accumulator concatenates decrypted plaintext transparently. */
        {
            struct noise_transport *i = NULL, *r = NULL;
            ASSERT(run_handshake(&i, &r));

            size_t big_len = 4000;
            uint8_t *big = malloc(big_len);
            ASSERT(big != NULL);
            for (size_t k = 0; k < big_len; k++)
                big[k] = (uint8_t)(k * 131 + 17);
            bool ok = roundtrip(i, r, big, big_len);
            free(big);
            ASSERT(ok);

            noise_transport_free(i);
            noise_transport_free(r);
        }

        /* (3) writes during the handshake buffer, then flush sealed on
         * completion, delivered byte-identically. */
        {
            uint8_t ipriv[32], rpriv[32];
            mk_id(ipriv, 0x11);
            mk_id(rpriv, 0x77);

            uint8_t *msg1 = NULL;
            size_t msg1_len = 0;
            struct noise_transport *i =
                noise_transport_begin(true, ipriv, TEST_MAGIC, &msg1, &msg1_len);
            struct noise_transport *r =
                noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
            ASSERT(i && r && msg1 && msg1_len == HS_MSG1_LEN);

            /* Application message assembled while the initiator is still in
             * NOISE_KEY_SENT: it must buffer (ct_len == 0), not go on the wire. */
            uint8_t app[64];
            for (int k = 0; k < 64; k++) app[k] = (uint8_t)(k + 1);
            uint8_t *ct = NULL; size_t ct_len = 0;
            ASSERT(noise_transport_write(i, app, sizeof(app), &ct, &ct_len));
            ASSERT(ct_len == 0);
            free(ct); ct = NULL;

            uint8_t *w2 = NULL, *w3 = NULL, *p = NULL;
            size_t w2l = 0, w3l = 0, pl = 0;
            ASSERT(noise_transport_feed(r, msg1, msg1_len, &w2, &w2l, &p, &pl));
            free(p); p = NULL; pl = 0;
            /* initiator consumes msg2 -> wire is msg3 FOLLOWED BY the sealed
             * buffered app message. */
            ASSERT(noise_transport_feed(i, w2, w2l, &w3, &w3l, &p, &pl));
            ASSERT(w3l > HS_MSG3_LEN);   /* msg3 + at least one sealed record */
            ASSERT(pl == 0);
            free(p); p = NULL; pl = 0;

            /* responder consumes msg3 + sealed record -> delivers app text. */
            uint8_t *wout = NULL, *pt = NULL;
            size_t woutl = 0, ptl = 0;
            ASSERT(noise_transport_feed(r, w3, w3l, &wout, &woutl, &pt, &ptl));
            ASSERT(ptl == sizeof(app));
            ASSERT(memcmp(pt, app, sizeof(app)) == 0);

            free(msg1); free(w2); free(w3); free(wout); free(pt);
            noise_transport_free(i);
            noise_transport_free(r);
        }

        /* (4a) responder falls back to plaintext on the v1 network magic. */
        {
            uint8_t rpriv[32];
            mk_id(rpriv, 0x77);
            struct noise_transport *r =
                noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
            ASSERT(r != NULL);

            uint8_t v1[24];
            memcpy(v1, TEST_MAGIC, 4);
            for (int k = 4; k < 24; k++) v1[k] = (uint8_t)(k * 5 + 2);

            uint8_t *wire = NULL, *pt = NULL;
            size_t wire_len = 0, pt_len = 0;
            ASSERT(noise_transport_feed(r, v1, sizeof(v1), &wire, &wire_len,
                                     &pt, &pt_len));
            ASSERT(r->state == NOISE_PLAINTEXT_FALLBACK);
            ASSERT(wire_len == 0);
            ASSERT(pt_len == sizeof(v1));
            ASSERT(memcmp(pt, v1, sizeof(v1)) == 0);
            free(wire); free(pt);
            noise_transport_free(r);
        }

        /* (4b) magic split across two feeds still falls back cleanly. */
        {
            uint8_t rpriv[32];
            mk_id(rpriv, 0x77);
            struct noise_transport *r =
                noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
            ASSERT(r != NULL);

            uint8_t *wire = NULL, *pt = NULL;
            size_t wire_len = 0, pt_len = 0;
            /* First 2 magic bytes: too few to classify -> buffered, no out. */
            ASSERT(noise_transport_feed(r, TEST_MAGIC, 2, &wire, &wire_len,
                                     &pt, &pt_len));
            ASSERT(r->state == NOISE_DETECT);
            ASSERT(pt_len == 0);
            free(wire); free(pt); wire = NULL; pt = NULL;
            wire_len = pt_len = 0;

            /* Remaining 2 magic bytes complete the classifier -> fallback, and
             * the full 4 buffered bytes surface as plaintext. */
            ASSERT(noise_transport_feed(r, TEST_MAGIC + 2, 2, &wire, &wire_len,
                                     &pt, &pt_len));
            ASSERT(r->state == NOISE_PLAINTEXT_FALLBACK);
            ASSERT(pt_len == 4);
            ASSERT(memcmp(pt, TEST_MAGIC, 4) == 0);
            free(wire); free(pt);
            noise_transport_free(r);
        }

        /* (5a) garbage handshake fails closed: a full-length msg1 whose
         * ephemeral is the low-order point u=1 makes the ee DH yield the
         * all-zero shared secret x25519_safe rejects. */
        {
            uint8_t rpriv[32];
            mk_id(rpriv, 0x77);
            struct noise_transport *r =
                noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
            ASSERT(r != NULL);

            uint8_t junk[HS_MSG1_LEN];
            memset(junk, 0, sizeof(junk));
            junk[0] = 0x01;      /* u=1: blacklisted low-order point, not magic */
            uint8_t *wire = NULL, *pt = NULL;
            size_t wire_len = 0, pt_len = 0;
            bool res = noise_transport_feed(r, junk, sizeof(junk), &wire, &wire_len,
                                         &pt, &pt_len);
            free(wire); free(pt);
            ASSERT(!res);
            ASSERT(r->state == NOISE_FAILED);
            noise_transport_free(r);
        }

        ASSERT(record_batch_rejects_bad_tag());

        /* (5c) an oversize frame-length prefix fails closed before decrypt. */
        {
            struct noise_transport *i = NULL, *r = NULL;
            ASSERT(run_handshake(&i, &r));

            uint8_t hdr[3];
            size_t huge = SESSION_FRAME_MAX_WIRE;   /* 3 + huge > MAX_WIRE */
            hdr[0] = (uint8_t)(huge & 0xff);
            hdr[1] = (uint8_t)((huge >> 8) & 0xff);
            hdr[2] = (uint8_t)((huge >> 16) & 0xff);
            uint8_t *wire = NULL, *pt = NULL;
            size_t wire_len = 0, pt_len = 0;
            bool res = noise_transport_feed(r, hdr, sizeof(hdr), &wire, &wire_len,
                                         &pt, &pt_len);
            free(wire); free(pt);
            ASSERT(!res);
            ASSERT(r->state == NOISE_FAILED);
            noise_transport_free(i);
            noise_transport_free(r);
        }

        /* (6) plaintext-magic classifier predicate. */
        {
            ASSERT(noise_transport_is_plaintext_magic(TEST_MAGIC, 4, TEST_MAGIC));
            uint8_t other[4] = { 0, 1, 2, 3 };
            ASSERT(!noise_transport_is_plaintext_magic(other, 4, TEST_MAGIC));
            ASSERT(!noise_transport_is_plaintext_magic(TEST_MAGIC, 3, TEST_MAGIC));
        }

        /* (7) the shared persistent key loader creates atomically, reloads
         * exactly, and refuses an over-permissive existing key. */
        {
            char dir[512];
            ASSERT(test_mkdtemp(dir, sizeof(dir), "zcl_v2_identity") != NULL);
            uint8_t priv1[32], pub1[32], priv2[32], pub2[32];
            char err[160];
            ASSERT(v2_identity_load_or_create(dir, priv1, pub1, err,
                                               sizeof(err)));
            ASSERT(v2_identity_load_or_create(dir, priv2, pub2, err,
                                               sizeof(err)));
            ASSERT(memcmp(priv1, priv2, 32) == 0);
            ASSERT(memcmp(pub1, pub2, 32) == 0);
            uint8_t fingerprint1[32], fingerprint2[32], zero[32] = {0};
            ASSERT(v2_identity_public_fingerprint(pub1, fingerprint1));
            ASSERT(v2_identity_public_fingerprint(pub2, fingerprint2));
            ASSERT(memcmp(fingerprint1, fingerprint2, 32) == 0);
            pub2[0] ^= 1;
            ASSERT(v2_identity_public_fingerprint(pub2, fingerprint2));
            ASSERT(memcmp(fingerprint1, fingerprint2, 32) != 0);
            ASSERT(!v2_identity_public_fingerprint(zero, fingerprint2));
            ASSERT(!v2_identity_public_fingerprint(NULL, fingerprint2));
            uint8_t kat_public[32];
            for (size_t i = 0; i < sizeof(kat_public); i++)
                kat_public[i] = (uint8_t)i;
            ASSERT(v2_identity_public_fingerprint(kat_public, fingerprint2));
            char fingerprint_hex[65];
            zcl_hex_encode(fingerprint2, sizeof(fingerprint2),
                           fingerprint_hex);
            ASSERT(strcmp(fingerprint_hex,
                          "69fb527161c541eeceeb9809b9ce40d7"
                          "610cba4a65655bbd3c56bebb5786f34e") == 0);
            char path[256];
            snprintf(path, sizeof(path), "%s/v2_identity.key", dir);
            struct stat st;
            ASSERT(stat(path, &st) == 0);
            ASSERT((st.st_mode & 0777) == 0600);
            ASSERT(chmod(path, 0644) == 0);
            ASSERT(!v2_identity_load_or_create(dir, priv2, pub2, err,
                                                sizeof(err)));
            ASSERT(unlink(path) == 0);
            ASSERT(rmdir(dir) == 0);
        }

        /* (6) chunked feeds, corrupted KEM ciphertext, classical-suite peers,
         * small thread stack. */
        ASSERT(chunked_handshake(1));
        ASSERT(chunked_handshake(7));
        ASSERT(chunked_handshake(500));
        {
            uint8_t ipriv[32], rpriv[32];
            mk_id(ipriv, 0x11);
            mk_id(rpriv, 0x77);
            uint8_t *msg1 = NULL, *w2 = NULL, *w3 = NULL, *p = NULL;
            size_t msg1_len = 0, w2l = 0, w3l = 0, pl = 0;
            struct noise_transport *i =
                noise_transport_begin(true, ipriv, TEST_MAGIC, &msg1, &msg1_len);
            struct noise_transport *r =
                noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
            ASSERT(i && r && msg1);
            ASSERT(noise_transport_feed(r, msg1, msg1_len, &w2, &w2l, &p, &pl));
            ASSERT(w2l == HS_MSG2_LEN);
            w2[32 + 100] ^= 0x01;        /* inside the sealed KEM ciphertext */
            ASSERT(!noise_transport_feed(i, w2, w2l, &w3, &w3l, &p, &pl));
            ASSERT(i->state == NOISE_FAILED);
            ASSERT(!i->have_peer_static);
            free(msg1); free(w2); free(w3); free(p);
            noise_transport_free(i);
            noise_transport_free(r);
        }
        ASSERT(refuses_old_prologue_peer());
        ASSERT(stalls_on_classical_xx_peer());
#if !defined(NTP_UNDER_ASAN)
        /* AddressSanitizer pads every frame with redzones and may move locals
         * to its fake stack, so a stack-depth budget measures the
         * instrumentation, not the handshake. The fast and release runs of
         * this group enforce the same 64 KiB budget, unchanged (the same
         * convention as test_rss_trim.c:90 and test_rpc_safety.c:2047). */
        ASSERT(handshake_fits_small_stack());
#endif

        /* Handshake deadline. */
        uint8_t ipriv[32], rpriv[32];
        mk_id(ipriv, 0x11);
        mk_id(rpriv, 0x77);

        /* (a) responder: nothing received, then a partial first message. */
        {
            struct noise_transport *r =
                noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
            ASSERT(r != NULL);
            const int64_t deadline = r->hs_started_us + NOISE_HANDSHAKE_TIMEOUT_US;
            ASSERT(!noise_transport_handshake_expired(r, deadline - 1));
            ASSERT(noise_transport_handshake_expired(r, deadline));
            uint8_t part[8] = { 0x99, 1, 2, 3, 4, 5, 6, 7 };
            uint8_t *wire = NULL, *pt = NULL;
            size_t wire_len = 0, pt_len = 0;
            ASSERT(noise_transport_feed(r, part, sizeof(part), &wire, &wire_len,
                                        &pt, &pt_len));
            free(wire); free(pt);
            ASSERT(!noise_transport_handshake_expired(r, deadline - 1));
            ASSERT(noise_transport_handshake_expired(r, deadline));
            noise_transport_free(r);
        }

        /* (b) initiator: msg1 sent, no reply. */
        {
            uint8_t *msg1 = NULL;
            size_t msg1_len = 0;
            struct noise_transport *i =
                noise_transport_begin(true, ipriv, TEST_MAGIC, &msg1, &msg1_len);
            ASSERT(i != NULL);
            free(msg1);
            const int64_t deadline = i->hs_started_us + NOISE_HANDSHAKE_TIMEOUT_US;
            ASSERT(!noise_transport_handshake_expired(i, deadline - 1));
            ASSERT(noise_transport_handshake_expired(i, deadline));
            noise_transport_free(i);
        }

        /* (c) established transports never expire. */
        {
            struct noise_transport *i = NULL, *r = NULL;
            ASSERT(run_handshake(&i, &r));
            ASSERT(!noise_transport_handshake_expired(i, INT64_MAX));
            ASSERT(!noise_transport_handshake_expired(r, INT64_MAX));
            noise_transport_free(i);
            noise_transport_free(r);
        }

        /* (d) NULL transport. */
        ASSERT(!noise_transport_handshake_expired(NULL, INT64_MAX));

        /* (e) clock earlier than the handshake start. */
        {
            struct noise_transport *r =
                noise_transport_begin(false, rpriv, TEST_MAGIC, NULL, NULL);
            ASSERT(r != NULL);
            ASSERT(!noise_transport_handshake_expired(r, r->hs_started_us - 1));
            ASSERT(!noise_transport_handshake_expired(r, INT64_MIN));
            noise_transport_free(r);
        }
    } TEST_END

    return failures;
}
