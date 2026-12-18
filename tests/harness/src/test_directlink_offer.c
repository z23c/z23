/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * directlink punch-coordination message: known-answer encoding, strict
 * decode, policy and scope filtering, the required peer identity, and the
 * replay cache. */

#include "test/test_core.h"

#include "gamelink/directlink_offer.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t k_kat[] = {
    0x01, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
    0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x08, 0x07, 0x06, 0x05, 0x04, 0x03,
    0x02, 0x01, 0x88, 0x13, 0x00, 0x00, 0xC8, 0x00, 0x00, 0x00, 0x02, 0x01,
    0x04, 0x88, 0x13, 0xC0, 0xA8, 0x01, 0x05, 0x02, 0x04, 0x92, 0x10, 0x2D,
    0x14, 0x71, 0x07};

static struct directlink_addr v4(uint8_t a, uint8_t b, uint8_t c, uint8_t d,
                                 uint16_t port)
{
    struct directlink_addr addr;
    memset(&addr, 0, sizeof addr);
    addr.family = DIRECTLINK_V4;
    addr.ip[0] = a;
    addr.ip[1] = b;
    addr.ip[2] = c;
    addr.ip[3] = d;
    addr.port = port;
    return addr;
}

static struct directlink_offer sample_offer(void)
{
    struct directlink_offer o;
    memset(&o, 0, sizeof o);
    for (uint8_t i = 0; i < DIRECTLINK_OFFER_SESSION_BYTES; i++)
        o.session_id[i] = i;
    o.nonce = UINT64_C(0x0102030405060708);
    o.ttl_ms = 5000;
    o.start_delay_ms = 200;
    o.candidate_count = 2;
    o.candidate[0].kind = DIRECTLINK_CANDIDATE_HOST;
    o.candidate[0].addr = v4(192, 168, 1, 5, 5000);
    o.candidate[1].kind = DIRECTLINK_CANDIDATE_REFLEXIVE;
    o.candidate[1].addr = v4(45, 20, 113, 7, 4242);
    return o;
}

static struct directlink_peer make_peer(enum directlink_scope scope)
{
    struct directlink_peer p;
    memset(&p, 0, sizeof p);
    memset(p.identity, 0x42, sizeof p.identity);
    p.scope = scope;
    p.paired = true;
    return p;
}

static struct directlink_policy allow_all(void)
{
    struct directlink_policy pol;
    directlink_policy_default(&pol);
    pol.scope_setting[DIRECTLINK_SCOPE_INTRA_FLEET] =
        DIRECTLINK_SETTING_DIRECT_ALLOWED;
    pol.scope_setting[DIRECTLINK_SCOPE_INTER_FLEET] =
        DIRECTLINK_SETTING_DIRECT_ALLOWED;
    return pol;
}

static enum directlink_status decode(const struct directlink_peer *peer,
                                     const uint8_t *b, size_t n)
{
    struct directlink_policy pol = allow_all();
    struct directlink_offer sink;
    return directlink_offer_decode(&pol, peer, b, n, &sink, NULL);
}

/* Decode the first `n` bytes of `b` from an exact-size heap buffer, so a read
 * past the end is visible to the sanitizers. */
static enum directlink_status decode_prefix(const struct directlink_peer *peer,
                                            const uint8_t *b, size_t n)
{
    uint8_t *copy = malloc(n ? n : 1u);
    if (!copy)
        return DIRECTLINK_ERR_ARGUMENT;
    if (n)
        memcpy(copy, b, n);
    enum directlink_status st = decode(peer, copy, n);
    free(copy);
    return st;
}

static int dlo_case_known_answer(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: known-answer encoding round-trips") {
        struct directlink_policy pol = allow_all();
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        struct directlink_offer o = sample_offer();
        uint8_t out[DIRECTLINK_OFFER_MAX_BYTES];
        size_t len = 0;
        ASSERT_EQ((int)directlink_offer_encode(&pol, &peer, &o, out, sizeof out,
                                               &len, NULL),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ(len, sizeof k_kat);
        ASSERT(memcmp(out, k_kat, sizeof k_kat) == 0);
        struct directlink_offer back;
        enum directlink_refusal why = DIRECTLINK_REFUSE_INVALID;
        ASSERT_EQ((int)directlink_offer_decode(&pol, &peer, k_kat, sizeof k_kat,
                                               &back, &why),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ((int)why, (int)DIRECTLINK_ALLOW);
        ASSERT_EQ(back.nonce, o.nonce);
        ASSERT_EQ(back.ttl_ms, (uint32_t)5000);
        ASSERT_EQ(back.start_delay_ms, (uint32_t)200);
        ASSERT_EQ((int)back.candidate_count, 2);
        ASSERT(memcmp(back.session_id, o.session_id, 16) == 0);
        ASSERT_EQ((int)back.candidate[1].kind, (int)DIRECTLINK_CANDIDATE_REFLEXIVE);
        ASSERT(directlink_addr_equal(&back.candidate[0].addr, &o.candidate[0].addr));
        ASSERT(directlink_addr_equal(&back.candidate[1].addr, &o.candidate[1].addr));
        /* Eight candidates fit the documented maximum. */
        for (uint8_t i = 0; i < DIRECTLINK_OFFER_CANDIDATES_MAX; i++) {
            o.candidate[i].kind = DIRECTLINK_CANDIDATE_MAPPED;
            o.candidate[i].addr = v4(45, 20, 113, (uint8_t)(10 + i), 4242);
        }
        o.candidate_count = DIRECTLINK_OFFER_CANDIDATES_MAX;
        ASSERT_EQ((int)directlink_offer_encode(&pol, &peer, &o, out, sizeof out,
                                               &len, NULL),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ(len, (size_t)(35u + 8u * 8u));
        ASSERT_EQ((int)decode(&peer, out, len), (int)DIRECTLINK_OK);
        o.candidate_count = DIRECTLINK_OFFER_CANDIDATES_MAX + 1;
        ASSERT_EQ((int)directlink_offer_encode(&pol, &peer, &o, out, sizeof out,
                                               &len, NULL),
                  (int)DIRECTLINK_ERR_FIELD);
    } TEST_END;
    return failures;
}

static int dlo_case_policy_refusal(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: a refusing policy produces zero bytes") {
        struct directlink_policy off;
        directlink_policy_default(&off);
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        struct directlink_offer o = sample_offer();
        uint8_t out[DIRECTLINK_OFFER_MAX_BYTES];
        memset(out, 0x5A, sizeof out);
        size_t len = 77;
        enum directlink_refusal why = DIRECTLINK_ALLOW;
        ASSERT_EQ((int)directlink_offer_encode(&off, &peer, &o, out, sizeof out,
                                               &len, &why),
                  (int)DIRECTLINK_ERR_POLICY);
        ASSERT_EQ((int)why, (int)DIRECTLINK_REFUSE_SCOPE_OFF);
        ASSERT_EQ(len, (size_t)0);
        for (size_t i = 0; i < sizeof out; i++)
            ASSERT_EQ((int)out[i], 0x5A);
        struct directlink_policy pol = allow_all();
        peer.paired = false;
        ASSERT_EQ((int)directlink_offer_encode(&pol, &peer, &o, out, sizeof out,
                                               &len, &why),
                  (int)DIRECTLINK_ERR_POLICY);
        ASSERT_EQ((int)why, (int)DIRECTLINK_REFUSE_NOT_PAIRED);
        ASSERT_EQ(len, (size_t)0);
        peer.paired = true;
        peer.join_in_progress = true;
        ASSERT_EQ((int)directlink_offer_encode(&pol, &peer, &o, out, sizeof out,
                                               &len, &why),
                  (int)DIRECTLINK_ERR_POLICY);
        ASSERT_EQ((int)why, (int)DIRECTLINK_REFUSE_JOIN_IN_PROGRESS);
        ASSERT_EQ((int)out[0], 0x5A);
        /* The decoder refuses a sender the policy refuses, before parsing. */
        peer.join_in_progress = false;
        struct directlink_offer sink;
        ASSERT_EQ((int)directlink_offer_decode(&off, &peer, k_kat, sizeof k_kat,
                                               &sink, &why),
                  (int)DIRECTLINK_ERR_POLICY);
        ASSERT_EQ((int)why, (int)DIRECTLINK_REFUSE_SCOPE_OFF);
    } TEST_END;
    return failures;
}

static int dlo_case_peer_required(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: an authenticated peer identity is required") {
        struct directlink_policy pol = allow_all();
        struct directlink_offer o = sample_offer();
        struct directlink_offer sink;
        uint8_t out[DIRECTLINK_OFFER_MAX_BYTES];
        size_t len = 0;
        ASSERT_EQ((int)directlink_offer_decode(&pol, NULL, k_kat, sizeof k_kat,
                                               &sink, NULL),
                  (int)DIRECTLINK_ERR_ARGUMENT);
        ASSERT_EQ((int)directlink_offer_encode(&pol, NULL, &o, out, sizeof out,
                                               &len, NULL),
                  (int)DIRECTLINK_ERR_ARGUMENT);
        struct directlink_peer anonymous;
        memset(&anonymous, 0, sizeof anonymous);
        anonymous.paired = true;
        ASSERT_EQ((int)directlink_offer_decode(&pol, &anonymous, k_kat,
                                               sizeof k_kat, &sink, NULL),
                  (int)DIRECTLINK_ERR_ARGUMENT);
        ASSERT_EQ((int)directlink_offer_encode(&pol, &anonymous, &o, out,
                                               sizeof out, &len, NULL),
                  (int)DIRECTLINK_ERR_ARGUMENT);
        ASSERT_EQ(len, (size_t)0);
        ASSERT_EQ((int)directlink_offer_decode(NULL, &anonymous, k_kat,
                                               sizeof k_kat, &sink, NULL),
                  (int)DIRECTLINK_ERR_ARGUMENT);
    } TEST_END;
    return failures;
}

static int dlo_case_scope_filtering(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: internal candidates only for intra_fleet") {
        struct directlink_policy pol = allow_all();
        struct directlink_peer inter = make_peer(DIRECTLINK_SCOPE_INTER_FLEET);
        struct directlink_offer o = sample_offer();
        uint8_t out[DIRECTLINK_OFFER_MAX_BYTES];
        size_t len = 0;
        /* The private host candidate is dropped, the public one stays. */
        ASSERT_EQ((int)directlink_offer_encode(&pol, &inter, &o, out, sizeof out,
                                               &len, NULL),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ(len, (size_t)(35u + 8u));
        ASSERT_EQ((int)out[1], 1);
        struct directlink_offer back;
        ASSERT_EQ((int)directlink_offer_decode(&pol, &inter, out, len, &back, NULL),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ((int)back.candidate_count, 1);
        ASSERT_EQ((int)back.candidate[0].addr.port, 4242);
        /* Loopback and private only: nothing left to offer. */
        o.candidate_count = 2;
        o.candidate[1].addr = v4(127, 0, 0, 1, 4242);
        memset(out, 0x5A, sizeof out);
        ASSERT_EQ((int)directlink_offer_encode(&pol, &inter, &o, out, sizeof out,
                                               &len, NULL),
                  (int)DIRECTLINK_ERR_ADDRESS);
        ASSERT_EQ(len, (size_t)0);
        ASSERT_EQ((int)out[0], 0x5A);
        /* Intra-fleet keeps loopback and private. */
        struct directlink_peer intra = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        ASSERT_EQ((int)directlink_offer_encode(&pol, &intra, &o, out, sizeof out,
                                               &len, NULL),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ((int)decode(&intra, out, len), (int)DIRECTLINK_OK);
        /* An inter-fleet sender that includes a private candidate is rejected. */
        uint8_t hostile[sizeof k_kat];
        memcpy(hostile, k_kat, sizeof hostile);
        hostile[1] = 1;
        ASSERT_EQ((int)decode(&inter, hostile, sizeof hostile),
                  (int)DIRECTLINK_ERR_ADDRESS);
        /* The scope in the message must match the authenticated peer. */
        ASSERT_EQ((int)decode(&inter, k_kat, sizeof k_kat),
                  (int)DIRECTLINK_ERR_SCOPE);
        hostile[1] = 2;
        ASSERT_EQ((int)decode(&intra, hostile, sizeof hostile),
                  (int)DIRECTLINK_ERR_FIELD);
    } TEST_END;
    return failures;
}

static int dlo_case_malformed(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: malformed input is rejected") {
        struct directlink_peer intra = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        for (size_t n = 0; n < sizeof k_kat; n++)
            ASSERT(decode_prefix(&intra, k_kat, n) != DIRECTLINK_OK);
        uint8_t m[sizeof k_kat + 1];
        memcpy(m, k_kat, sizeof k_kat);
        m[sizeof k_kat] = 0;
        ASSERT_EQ((int)decode(&intra, m, sizeof m), (int)DIRECTLINK_ERR_TRAILING);
        memcpy(m, k_kat, sizeof k_kat);
        m[0] = 2;
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_VERSION);
        memcpy(m, k_kat, sizeof k_kat);
        m[26] = m[27] = m[28] = m[29] = 0; /* ttl 0 */
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_FIELD);
        memcpy(m, k_kat, sizeof k_kat);
        m[26] = 0x31; /* ttl 30001 */
        m[27] = 0x75;
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_FIELD);
        memcpy(m, k_kat, sizeof k_kat);
        m[30] = 0x88; /* delay equals ttl */
        m[31] = 0x13;
        m[32] = m[33] = 0;
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_FIELD);
        memcpy(m, k_kat, sizeof k_kat);
        m[34] = 0; /* no candidates */
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_FIELD);
        m[34] = 9;
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_FIELD);
        memcpy(m, k_kat, sizeof k_kat);
        m[35] = 9; /* unknown candidate kind */
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_FIELD);
        memcpy(m, k_kat, sizeof k_kat);
        m[37] = m[38] = 0; /* port 0 */
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_PORT);
        memcpy(m, k_kat, sizeof k_kat);
        memset(m + 39, 0, 4); /* 0.0.0.0 */
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_ADDRESS);
        memcpy(m, k_kat, sizeof k_kat);
        memcpy(m + 43, m + 35, 8); /* duplicate candidate */
        ASSERT_EQ((int)decode(&intra, m, sizeof k_kat), (int)DIRECTLINK_ERR_FIELD);
    } TEST_END;
    return failures;
}

static struct directlink_offer with_nonce(uint64_t nonce)
{
    struct directlink_offer o = sample_offer();
    o.nonce = nonce;
    return o;
}

static int dlo_case_replay(void)
{
    int failures = 0;
    struct directlink_replay *cache = malloc(sizeof *cache);
    TEST_CASE("directlink offer: replay cache refuses repeats and stays bounded") {
        ASSERT(cache != NULL);
        directlink_replay_init(cache);
        struct directlink_peer a = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        struct directlink_peer b = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        b.identity[0] = 0x43;
        struct directlink_offer o = with_nonce(1);
        ASSERT_EQ((int)directlink_replay_admit(cache, &a, &o, 0), (int)DIRECTLINK_OK);
        ASSERT_EQ((int)directlink_replay_admit(cache, &a, &o, 1000),
                  (int)DIRECTLINK_ERR_REPLAY);
        /* A different nonce, session or peer is a different offer. */
        struct directlink_offer n2 = with_nonce(2);
        ASSERT_EQ((int)directlink_replay_admit(cache, &a, &n2, 0), (int)DIRECTLINK_OK);
        struct directlink_offer s2 = with_nonce(1);
        s2.session_id[0] ^= 0xFF;
        ASSERT_EQ((int)directlink_replay_admit(cache, &a, &s2, 0), (int)DIRECTLINK_OK);
        ASSERT_EQ((int)directlink_replay_admit(cache, &b, &o, 0), (int)DIRECTLINK_OK);
        /* After the retention window the entry is reclaimed. */
        ASSERT_EQ((int)directlink_replay_admit(cache, &a, &o,
                                               DIRECTLINK_REPLAY_RETENTION_MS),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ((int)directlink_replay_admit(NULL, &a, &o, 0),
                  (int)DIRECTLINK_ERR_ARGUMENT);
        struct directlink_peer anonymous;
        memset(&anonymous, 0, sizeof anonymous);
        ASSERT_EQ((int)directlink_replay_admit(cache, &anonymous, &o, 0),
                  (int)DIRECTLINK_ERR_ARGUMENT);
        /* One peer holds at most DIRECTLINK_REPLAY_PER_PEER entries, so it
         * cannot block another peer. */
        directlink_replay_init(cache);
        for (uint64_t i = 0; i < DIRECTLINK_REPLAY_PER_PEER; i++) {
            struct directlink_offer x = with_nonce(100 + i);
            ASSERT_EQ((int)directlink_replay_admit(cache, &a, &x, 10),
                      (int)DIRECTLINK_OK);
        }
        struct directlink_offer extra = with_nonce(9999);
        ASSERT_EQ((int)directlink_replay_admit(cache, &a, &extra, 11),
                  (int)DIRECTLINK_ERR_CACHE_FULL);
        struct directlink_offer first = with_nonce(100);
        ASSERT_EQ((int)directlink_replay_admit(cache, &a, &first, 11),
                  (int)DIRECTLINK_ERR_REPLAY);
        ASSERT_EQ((int)directlink_replay_admit(cache, &b, &extra, 11),
                  (int)DIRECTLINK_OK);
        ASSERT_EQ((int)directlink_replay_admit(
                      cache, &a, &extra, 10 + DIRECTLINK_REPLAY_RETENTION_MS),
                  (int)DIRECTLINK_OK);
        /* Enough peers at quota fill the cache: it refuses, never evicts. */
        directlink_replay_init(cache);
        for (uint8_t p = 0; p < DIRECTLINK_REPLAY_SLOTS / DIRECTLINK_REPLAY_PER_PEER;
             p++) {
            struct directlink_peer who = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
            who.identity[1] = p;
            for (uint64_t i = 0; i < DIRECTLINK_REPLAY_PER_PEER; i++) {
                struct directlink_offer x = with_nonce(i);
                ASSERT_EQ((int)directlink_replay_admit(cache, &who, &x, 10),
                          (int)DIRECTLINK_OK);
            }
        }
        struct directlink_peer late = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        late.identity[2] = 0x77;
        ASSERT_EQ((int)directlink_replay_admit(cache, &late, &extra, 11),
                  (int)DIRECTLINK_ERR_CACHE_FULL);
        ASSERT_EQ((int)directlink_replay_admit(
                      cache, &late, &extra, 10 + DIRECTLINK_REPLAY_RETENTION_MS),
                  (int)DIRECTLINK_OK);
    } TEST_END;
    free(cache);
    return failures;
}

static int dlo_case_replay_capacity(void)
{
    int failures = 0;
    struct directlink_replay *cache = malloc(sizeof *cache);
    TEST_CASE("directlink offer: 512 distinct peers fit in one retention window") {
        ASSERT(cache != NULL);
        directlink_replay_init(cache);
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        struct directlink_offer offer = with_nonce(0);
        for (unsigned i = 0; i < 512u; i++) {
            peer.identity[1] = (uint8_t)i;
            peer.identity[2] = (uint8_t)(i >> 8);
            offer.nonce = i;
            ASSERT_EQ(directlink_replay_admit(cache, &peer, &offer, 10),
                      DIRECTLINK_OK);
            if (i == 299u)
                ASSERT_EQ(directlink_replay_admit(cache, &peer, &offer, 10),
                          DIRECTLINK_ERR_REPLAY);
        }
        peer.identity[1] = 0;
        peer.identity[2] = 2;
        offer.nonce = 512u;
        ASSERT_EQ(directlink_replay_admit(cache, &peer, &offer, 11),
                  DIRECTLINK_ERR_CACHE_FULL);
        for (unsigned i = 0; i < 512u; i++) {
            peer.identity[1] = (uint8_t)i;
            peer.identity[2] = (uint8_t)(i >> 8);
            offer.nonce = i;
            ASSERT_EQ(directlink_replay_admit(cache, &peer, &offer, 11),
                      DIRECTLINK_ERR_REPLAY);
        }
    } TEST_END;
    free(cache);
    return failures;
}

static int dlo_case_tor(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: remote onion requirement gates both directions") {
        struct directlink_policy local = allow_all();
        local.allow_tor = true;
        struct directlink_policy remote = local;
        remote.onion_only = true;
        for (unsigned i = 0; i < DIRECTLINK_SCOPE_COUNT; i++) {
            struct directlink_peer peer = make_peer((enum directlink_scope)i);
            unsigned paths = DIRECTLINK_PATH_WAN | DIRECTLINK_PATH_TOR;
            struct directlink_offer o = sample_offer();
            struct directlink_offer sink = {0};
            uint8_t out[DIRECTLINK_OFFER_MAX_BYTES] = {0};
            const uint8_t empty[sizeof out] = {0};
            size_t n = 99;
            enum directlink_refusal why = DIRECTLINK_ALLOW;
            ASSERT_EQ(directlink_offer_encode_bilateral(
                          &local, &remote, &peer, paths, &o, out, sizeof out, &n, &why),
                      DIRECTLINK_ERR_POLICY);
            ASSERT_EQ(why, DIRECTLINK_REFUSE_ONION_ONLY);
            ASSERT_EQ(n, (size_t)0);
            ASSERT(memcmp(out, empty, sizeof out) == 0);
            why = DIRECTLINK_ALLOW;
            ASSERT_EQ(directlink_offer_decode_bilateral(
                          &local, &remote, &peer, paths, k_kat, sizeof k_kat, &sink, &why),
                      DIRECTLINK_ERR_POLICY);
            ASSERT_EQ(why, DIRECTLINK_REFUSE_ONION_ONLY);
            ASSERT_EQ(sink.candidate_count, 0);
        }
    } TEST_END;
    return failures;
}

static int dlo_case_bilateral(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: both policies and path availability constrain the codec") {
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        struct directlink_policy local = allow_all();
        struct directlink_policy remote = local;
        remote.network = DIRECTLINK_NETWORK_WAN;
        unsigned paths = DIRECTLINK_PATH_LAN | DIRECTLINK_PATH_WAN;
        struct directlink_offer o = sample_offer();
        struct directlink_offer sink = {0};
        uint8_t wire[DIRECTLINK_OFFER_MAX_BYTES];
        size_t n = 0;
        ASSERT_EQ(directlink_offer_encode_bilateral(
                      &local, &remote, &peer, paths, &o, wire, sizeof wire, &n, NULL),
                  DIRECTLINK_ERR_ADDRESS);
        ASSERT_EQ(directlink_offer_decode_bilateral(
                      &local, &remote, &peer, paths, k_kat, sizeof k_kat, &sink, NULL),
                  DIRECTLINK_ERR_ADDRESS);
        o.candidate[0] = o.candidate[1];
        o.candidate_count = 1;
        ASSERT_EQ(directlink_offer_encode_bilateral(
                      &local, &remote, &peer, paths, &o, wire, sizeof wire, &n, NULL),
                  DIRECTLINK_OK);
        ASSERT_EQ(directlink_offer_decode_bilateral(
                      &remote, &local, &peer, paths, wire, n, &sink, NULL), DIRECTLINK_OK);
        ASSERT_EQ(sink.candidate_count, 1);
        local.allow_relay = remote.allow_relay = true;
        const unsigned blocked[] = {0, DIRECTLINK_PATH_RELAY, DIRECTLINK_PATH_LAN};
        for (size_t i = 0; i < sizeof blocked / sizeof blocked[0]; i++) {
            size_t len = n;
            ASSERT_EQ(directlink_offer_encode_bilateral(
                          &local, &remote, &peer, blocked[i], &o, wire, sizeof wire, &len, NULL),
                      DIRECTLINK_ERR_POLICY);
            ASSERT_EQ(len, (size_t)0);
            ASSERT_EQ(directlink_offer_decode_bilateral(
                          &local, &remote, &peer, blocked[i], wire, 1, &sink, NULL),
                      DIRECTLINK_ERR_POLICY);
            ASSERT_EQ(sink.candidate_count, 1);
        }
    } TEST_END;
    return failures;
}

static bool network_pair(struct directlink_addr addr, enum directlink_network network,
                         enum directlink_status expected)
{
    struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
    struct directlink_policy pol = allow_all();
    struct directlink_offer o = sample_offer();
    o.candidate_count = 1;
    o.candidate[0].addr = addr;
    uint8_t wire[DIRECTLINK_OFFER_MAX_BYTES];
    size_t n = 0;
    if (directlink_offer_encode(&pol, &peer, &o, wire, sizeof wire, &n, NULL) != DIRECTLINK_OK)
        return false;
    pol.network = network;
    struct directlink_offer sink = {0};
    if (directlink_offer_decode(&pol, &peer, wire, n, &sink, NULL) != expected)
        return false;
    return directlink_offer_encode(&pol, &peer, &o, wire, sizeof wire, &n, NULL) == expected &&
           (expected == DIRECTLINK_OK || (n == 0 && sink.candidate_count == 0));
}

static int dlo_case_network(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: strict LAN and WAN check every address") {
        const struct directlink_addr rows[] = {
            v4(10, 0, 0, 1, 42),
            {.family = DIRECTLINK_V6, .ip = {0xfd, 1}, .port = 42},
            v4(45, 20, 113, 7, 42),
            {.family = DIRECTLINK_V6, .ip = {0x26, 1}, .port = 42},
            v4(127, 0, 0, 1, 42), v4(169, 254, 1, 1, 42), v4(100, 64, 1, 1, 42),
            {.family = DIRECTLINK_V6, .ip = {0xfe, 0x80, 1}, .port = 42},
            {.family = DIRECTLINK_V6, .ip = {0x3f, 0xff, 0}, .port = 42},
            {.family = DIRECTLINK_V6, .ip = {1, 0}, .port = 42},
        };
        for (size_t i = 0; i < sizeof rows / sizeof rows[0]; i++) {
            ASSERT(network_pair(rows[i], DIRECTLINK_NETWORK_LAN,
                                i < 2 ? DIRECTLINK_OK : DIRECTLINK_ERR_ADDRESS));
            ASSERT(network_pair(rows[i], DIRECTLINK_NETWORK_WAN,
                                i == 2 || i == 3 ? DIRECTLINK_OK : DIRECTLINK_ERR_ADDRESS));
        }
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        struct directlink_policy pol = allow_all();
        pol.network = DIRECTLINK_NETWORK_LAN;
        struct directlink_offer o = sample_offer();
        uint8_t wire[DIRECTLINK_OFFER_MAX_BYTES] = {0};
        size_t n = 1;
        ASSERT_EQ(directlink_offer_encode(&pol, &peer, &o, wire, sizeof wire, &n, NULL),
                  DIRECTLINK_ERR_ADDRESS);
        ASSERT_EQ(n, (size_t)0);
        ASSERT_EQ(directlink_offer_decode(&pol, &peer, k_kat, sizeof k_kat, &o, NULL),
                  DIRECTLINK_ERR_ADDRESS);
    } TEST_END;
    return failures;
}

static int dlo_case_wan_v6(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: strict WAN excludes special IPv6 on send and receive") {
        static const uint8_t denied[][16] = {
            {0x3f, 0xfe, 0xff, 0xff}, /* 6bone */
            {0x3f, 0xff, 0x0f, 0xff}, /* RFC 9637 */
            {0x20, 1, 0x0d, 0xb8},    /* RFC 3849 */
            {0x20, 1, 0, 2, 0, 0},    /* benchmarking */
            {0x20, 1, 0, 0x10},       /* ORCHID */
            {0x20, 1, 0, 0x20},       /* ORCHIDv2 */
            {0x20, 1, 0, 0},          /* Teredo */
            {0x20, 2, 0xab, 0xcd},    /* 6to4 */
        };
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        struct directlink_policy pol = allow_all();
        pol.network = DIRECTLINK_NETWORK_WAN;
        struct directlink_offer o = sample_offer();
        o.candidate_count = 1;
        struct directlink_addr *addr = &o.candidate[0].addr;
        addr->family = DIRECTLINK_V6;
        /* Build a valid single-candidate frame independently of sender filtering. */
        uint8_t wire[39 + 16];
        memcpy(wire, k_kat, 39);
        wire[34] = 1;
        wire[36] = DIRECTLINK_V6;
        for (size_t i = 0; i < sizeof denied / sizeof denied[0]; i++) {
            memcpy(addr->ip, denied[i], 16);
            addr->ip[15] = 1;
            memcpy(wire + 39, addr->ip, 16);
            struct directlink_offer sink = {0};
            ASSERT_EQ(directlink_offer_decode(&pol, &peer, wire, sizeof wire, &sink, NULL),
                      DIRECTLINK_ERR_ADDRESS);
            ASSERT_EQ(sink.candidate_count, 0);
            size_t n = 1;
            ASSERT_EQ(directlink_offer_encode(&pol, &peer, &o, wire, sizeof wire, &n, NULL),
                      DIRECTLINK_ERR_ADDRESS);
            ASSERT_EQ(n, (size_t)0);
        }
        struct directlink_addr adjacent = {
            .family = DIRECTLINK_V6, .ip = {0x3f, 0xff, 0x10}, .port = 42};
        ASSERT(network_pair(adjacent, DIRECTLINK_NETWORK_WAN, DIRECTLINK_OK));
    } TEST_END;
    return failures;
}

static int dlo_case_bounds(void)
{
    int failures = 0;
    TEST_CASE("directlink offer: exact wire, session and endpoint bounds") {
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        uint8_t wire[DIRECTLINK_OFFER_MAX_BYTES + 1] = {0};
        memcpy(wire, k_kat, sizeof k_kat);
        ASSERT_EQ(decode(&peer, wire, sizeof wire), DIRECTLINK_ERR_TRAILING);
        memset(wire + 2, 0, DIRECTLINK_OFFER_SESSION_BYTES);
        ASSERT_EQ(decode(&peer, wire, sizeof k_kat), DIRECTLINK_ERR_FIELD);
        memcpy(wire, k_kat, sizeof k_kat);
        memcpy(wire + 44, wire + 36, 7); /* Same endpoint, distinct kinds. */
        ASSERT_EQ(decode(&peer, wire, sizeof k_kat), DIRECTLINK_ERR_FIELD);
        struct directlink_offer o = sample_offer();
        o.candidate[1].addr = o.candidate[0].addr;
        struct directlink_policy pol = allow_all();
        size_t n = 99;
        ASSERT_EQ(directlink_offer_encode(&pol, &peer, &o, wire, sizeof wire, &n, NULL),
                  DIRECTLINK_ERR_FIELD);
        ASSERT_EQ(n, (size_t)0);
    } TEST_END;
    return failures;
}

static int dlo_case_clock(void)
{
    int failures = 0;
    struct directlink_replay *cache = calloc(1, sizeof *cache);
    TEST_CASE("directlink offer: monotonic delay, expiry and replay boundaries") {
        struct directlink_offer o = sample_offer();
        ASSERT_EQ(directlink_offer_window(&o, 10, 9), DIRECTLINK_WINDOW_CLOCK);
        ASSERT_EQ(directlink_offer_window(&o, 10, 209), DIRECTLINK_WINDOW_WAIT);
        ASSERT_EQ(directlink_offer_window(&o, 10, 210), DIRECTLINK_WINDOW_OPEN);
        ASSERT_EQ(directlink_offer_window(&o, 10, 5009), DIRECTLINK_WINDOW_OPEN);
        ASSERT_EQ(directlink_offer_window(&o, 10, 5010), DIRECTLINK_WINDOW_EXPIRED);
        ASSERT_EQ(directlink_offer_window(&o, 0, INT64_MAX), DIRECTLINK_WINDOW_EXPIRED);
        struct directlink_peer peer = make_peer(DIRECTLINK_SCOPE_INTRA_FLEET);
        ASSERT(cache != NULL);
        ASSERT_EQ(directlink_replay_admit(cache, &peer, &o, -1), DIRECTLINK_ERR_ARGUMENT);
        ASSERT_EQ(directlink_replay_admit(cache, &peer, &o, 10), DIRECTLINK_OK);
        o.nonce++;
        ASSERT_EQ(directlink_replay_admit(cache, &peer, &o, 9), DIRECTLINK_ERR_ARGUMENT);
        ASSERT_EQ(directlink_replay_admit(cache, &peer, &o, INT64_MAX),
                  DIRECTLINK_ERR_ARGUMENT);
        o.nonce--;
        ASSERT_EQ(directlink_replay_admit(cache, &peer, &o, 11), DIRECTLINK_ERR_REPLAY);
    } TEST_END;
    free(cache);
    return failures;
}

int test_directlink_offer(void)
{
    int failures = 0;
    failures += dlo_case_tor();
    failures += dlo_case_bilateral();
    failures += dlo_case_wan_v6();
    failures += dlo_case_network();
    failures += dlo_case_bounds();
    failures += dlo_case_clock();
    failures += dlo_case_known_answer();
    failures += dlo_case_policy_refusal();
    failures += dlo_case_peer_required();
    failures += dlo_case_scope_filtering();
    failures += dlo_case_malformed();
    failures += dlo_case_replay();
    failures += dlo_case_replay_capacity();
    return failures;
}
