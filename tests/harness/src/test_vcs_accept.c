/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_vcs_accept — the node-bound acceptance layer gate
 * (contexts/commons/modules/vcs/package_accept.*).
 *
 * Coverage:
 *   1. Canonical chain id helper ("zclassic-" + active strNetworkID).
 *   2. Accept + publisher cursor lookup.
 *   3. Sequence classification: DUPLICATE (idempotent no-op),
 *      EQUIVOCATION (same sequence, different release id), STALE (below
 *      the cursor), and a higher sequence advancing the cursor.
 *   4. Node-bound checks: wrong chain id, non-transparent reward address,
 *      empty reward allowed.
 *   5. Namespace first-come binding: another key cannot claim a bound
 *      publisher namespace; the binding key may publish more under it.
 *   6. Envelope failures map to ACCEPT_INVALID; null arguments map to
 *      ACCEPT_ERR_NULL; every result has a stable string.
 *
 * Node-bound but not node-mutating: the acceptance state is in-memory and
 * per-context; the test pins CHAIN_MAIN so the chain-id and reward rules
 * are deterministic regardless of runner order. */

#include "test/test_core.h"

#include "vcs/package_accept.h"
#include "vcs/package_store.h"
#include "platform/private_file.h"
#include "base/hex.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "slhdsa/slhdsa_kat.h"
#include "slhdsa/slhdsa_envelope.h"

#include "chain/chainparams.h"
#include "core/uint256.h"
#include "keys/key.h"
#include "keys/key_io.h"
#include "keys/pubkey.h"

#include <stdio.h>
#include <string.h>

#define VA_CHECK(name, expr) do {                                     \
    if (expr) { printf("  vcs_accept: %s... OK\n", (name)); }         \
    else { printf("  vcs_accept: %s... FAIL\n", (name)); failures++; } \
} while (0)

static bool va_keypair(uint8_t seed, struct privkey *sk, struct pubkey *pk)
{
    memset(sk->vch, seed, 32);
    sk->fValid = true;
    sk->fCompressed = true;
    return privkey_get_pubkey(sk, pk) &&
           pk->size == COMPRESSED_PUBLIC_KEY_SIZE;
}

static bool va_sign(struct vcs_package_release *r, struct privkey *sk)
{
    uint8_t id[VCS_PACKAGE_RELEASE_ID_BYTES];
    if (vcs_package_release_id(r, id) != VCS_PACKAGE_RELEASE_OK)
        return false;
    struct uint256 hash;
    memcpy(hash.data, id, 32);
    unsigned char compact[COMPACT_SIGNATURE_SIZE];
    if (!privkey_sign_compact(sk, &hash, compact))
        return false;
    memcpy(r->signature, compact + 1, VCS_PACKAGE_RELEASE_SIGNATURE_BYTES);
    return true;
}

/* A real t1 (P2PKH) address of the active chain from a fixed 20-byte
 * payload — the acceptance reward rule needs a genuinely decodable
 * transparent address, not a charset-plausible string. */
static bool va_t1_reward(char *out, size_t out_size)
{
    const struct chain_params *params = chain_params_get();
    if (!params)
        return false;
    size_t pubkey_len = 0;
    size_t script_len = 0;
    const unsigned char *pubkey_prefix =
        chain_params_base58_prefix(params, B58_PUBKEY_ADDRESS, &pubkey_len);
    const unsigned char *script_prefix =
        chain_params_base58_prefix(params, B58_SCRIPT_ADDRESS, &script_len);
    if (!pubkey_prefix || !script_prefix)
        return false;
    struct tx_destination dest;
    dest.type = DEST_KEY_ID;
    memset(dest.id.key.id.data, 0x33, 20);
    return encode_destination(&dest, pubkey_prefix, pubkey_len,
                              script_prefix, script_len, out, out_size);
}

/* A valid, signed release under the seed'd key: active chain id, real t1
 * reward, no parent, no znam. */
static bool va_fixture(struct vcs_package_release *r, uint8_t key_seed,
                       uint64_t sequence, const char *name)
{
    memset(r, 0, sizeof(*r));
    struct privkey sk;
    struct pubkey pk;
    if (!va_keypair(key_seed, &sk, &pk))
        return false;

    r->schema_version = VCS_PACKAGE_RELEASE_VERSION;
    snprintf(r->name, sizeof(r->name), "%s", name);
    snprintf(r->semver, sizeof(r->semver), "1.4.2");
    for (int i = 0; i < 32; i++) {
        r->package_root[i] = (uint8_t)i;
        r->recipe_root[i]  = (uint8_t)(0x40 + i);
    }
    r->has_parent = false;
    memcpy(r->publisher_pubkey, pk.vch, COMPRESSED_PUBLIC_KEY_SIZE);
    r->publisher_sequence = sequence;
    if (!va_t1_reward(r->reward_address, sizeof(r->reward_address)))
        return false;
    snprintf(r->license, sizeof(r->license), "Apache-2.0");
    r->has_znam = false;
    if (!vcs_package_accept_chain_id(r->chain_id, sizeof(r->chain_id)))
        return false;
    return va_sign(r, &sk);
}

/* ── 1/2: chain id helper, accept, cursor lookup ──────────────────── */
static int t_accept_happy_path(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);

    char chain_id[VCS_PACKAGE_RELEASE_CHAIN_ID_MAX + 1u];
    VA_CHECK("chain: canonical id computes",
             vcs_package_accept_chain_id(chain_id, sizeof(chain_id)));
    VA_CHECK("chain: main id is zclassic-main",
             strcmp(chain_id, "zclassic-main") == 0);
    VA_CHECK("chain: tiny buffer refused",
             !vcs_package_accept_chain_id(chain_id, 4u));
    VA_CHECK("chain: null out refused",
             !vcs_package_accept_chain_id(NULL, sizeof(chain_id)));

    struct vcs_package_accept *accept = vcs_package_accept_new();
    VA_CHECK("accept: context allocates", accept != NULL);
    if (!accept)
        return failures;

    struct vcs_package_release r;
    VA_CHECK("accept: fixture builds + signs", va_fixture(&r, 0x11, 7u,
                                                          "rhett/ring-buffer"));
    VA_CHECK("accept: valid release accepted",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_OK);

    uint8_t want_id[VCS_PACKAGE_RELEASE_ID_BYTES];
    VA_CHECK("accept: release id computes",
             vcs_package_release_id(&r, want_id) == VCS_PACKAGE_RELEASE_OK);
    uint64_t seq = 0;
    uint8_t got_id[VCS_PACKAGE_RELEASE_ID_BYTES];
    VA_CHECK("accept: cursor recorded",
             vcs_package_accept_lookup(accept, r.publisher_pubkey, &seq,
                                       got_id));
    VA_CHECK("accept: cursor matches the accepted release",
             seq == 7u && memcmp(got_id, want_id, 32) == 0);

    struct privkey sk2;
    struct pubkey pk2;
    VA_CHECK("accept: second key", va_keypair(0x22, &sk2, &pk2));
    VA_CHECK("accept: unknown publisher has no cursor",
             !vcs_package_accept_lookup(accept, pk2.vch, &seq, got_id));
    VA_CHECK("accept: lookup tolerates null outs",
             vcs_package_accept_lookup(accept, r.publisher_pubkey, NULL,
                                       NULL));
    VA_CHECK("accept: lookup rejects null args",
             !vcs_package_accept_lookup(NULL, r.publisher_pubkey, &seq,
                                        got_id) &&
             !vcs_package_accept_lookup(accept, NULL, &seq, got_id));

    vcs_package_accept_free(accept);
    vcs_package_accept_free(NULL); /* free(NULL) is a no-op */
    return failures;
}

/* ── 3: sequence classification ───────────────────────────────────── */
static int t_accept_sequence_rules(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    struct vcs_package_accept *accept = vcs_package_accept_new();
    VA_CHECK("seq: context allocates", accept != NULL);
    if (!accept)
        return failures;

    struct vcs_package_release r;
    VA_CHECK("seq: fixture", va_fixture(&r, 0x11, 7u, "rhett/ring-buffer"));
    uint8_t first_id[VCS_PACKAGE_RELEASE_ID_BYTES];
    VA_CHECK("seq: first id computes",
             vcs_package_release_id(&r, first_id) == VCS_PACKAGE_RELEASE_OK);
    VA_CHECK("seq: first release accepted",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_OK);

    /* Redelivery of the exact same release is an idempotent no-op. */
    VA_CHECK("seq: redelivery is DUPLICATE",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_DUPLICATE);
    uint64_t seq = 0;
    uint8_t got_id[VCS_PACKAGE_RELEASE_ID_BYTES];
    VA_CHECK("seq: duplicate left the cursor untouched",
             vcs_package_accept_lookup(accept, r.publisher_pubkey, &seq,
                                       got_id) &&
             seq == 7u && memcmp(got_id, first_id, 32) == 0);

    /* Same sequence, different content: the publisher signed two different
     * releases with one sequence number. Rejected, never recorded. */
    struct vcs_package_release forked;
    VA_CHECK("seq: equivocation fixture",
             va_fixture(&forked, 0x11, 7u, "rhett/ring-buffer-fork"));
    uint8_t forked_id[VCS_PACKAGE_RELEASE_ID_BYTES];
    VA_CHECK("seq: equivocation id computes",
             vcs_package_release_id(&forked, forked_id) ==
                 VCS_PACKAGE_RELEASE_OK);
    VA_CHECK("seq: equivocation differs from the accepted release",
             memcmp(forked_id, first_id, 32) != 0);
    VA_CHECK("seq: equivocation rejected",
             vcs_package_accept(accept, &forked) ==
                 VCS_PACKAGE_ACCEPT_EQUIVOCATION);
    VA_CHECK("seq: equivocation left the cursor untouched",
             vcs_package_accept_lookup(accept, r.publisher_pubkey, &seq,
                                       got_id) &&
             seq == 7u && memcmp(got_id, first_id, 32) == 0);

    /* A higher sequence advances the cursor. */
    struct vcs_package_release newer;
    VA_CHECK("seq: newer fixture",
             va_fixture(&newer, 0x11, 8u, "rhett/ring-buffer"));
    uint8_t newer_id[VCS_PACKAGE_RELEASE_ID_BYTES];
    VA_CHECK("seq: newer id computes",
             vcs_package_release_id(&newer, newer_id) ==
                 VCS_PACKAGE_RELEASE_OK);
    VA_CHECK("seq: higher sequence accepted",
             vcs_package_accept(accept, &newer) == VCS_PACKAGE_ACCEPT_OK);
    VA_CHECK("seq: cursor advanced",
             vcs_package_accept_lookup(accept, r.publisher_pubkey, &seq,
                                       got_id) &&
             seq == 8u && memcmp(got_id, newer_id, 32) == 0);

    /* Anything below the cursor is stale — even a well-formed, correctly
     * signed release. */
    struct vcs_package_release stale;
    VA_CHECK("seq: stale fixture",
             va_fixture(&stale, 0x11, 6u, "rhett/ring-buffer"));
    VA_CHECK("seq: lower sequence is STALE",
             vcs_package_accept(accept, &stale) == VCS_PACKAGE_ACCEPT_STALE);
    /* ... including redelivery of the now-superseded sequence 7. */
    VA_CHECK("seq: superseded sequence is STALE, not DUPLICATE",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_STALE);
    VA_CHECK("seq: stale left the cursor untouched",
             vcs_package_accept_lookup(accept, r.publisher_pubkey, &seq,
                                       got_id) &&
             seq == 8u && memcmp(got_id, newer_id, 32) == 0);

    vcs_package_accept_free(accept);
    return failures;
}

/* ── 4: node-bound checks (chain id, reward) ──────────────────────── */
static int t_accept_node_bound_rules(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    struct vcs_package_accept *accept = vcs_package_accept_new();
    VA_CHECK("node: context allocates", accept != NULL);
    if (!accept)
        return failures;

    struct privkey sk;
    struct pubkey pk;
    VA_CHECK("node: key", va_keypair(0x11, &sk, &pk));

    /* Wrong chain id: a correctly signed release naming another chain. */
    struct vcs_package_release r;
    VA_CHECK("node: fixture", va_fixture(&r, 0x11, 1u, "rhett/ring-buffer"));
    snprintf(r.chain_id, sizeof(r.chain_id), "zclassic-test");
    VA_CHECK("node: wrong-chain release re-signs", va_sign(&r, &sk));
    VA_CHECK("node: wrong chain id rejected",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_CHAIN_ID);
    VA_CHECK("node: wrong-chain rejection recorded nothing",
             !vcs_package_accept_lookup(accept, r.publisher_pubkey, NULL,
                                        NULL));

    /* Reward must be a transparent address: a charset-valid but
     * undecodable string is rejected, and so is a valid address of
     * another chain (a t1 minted under the testnet version bytes). */
    VA_CHECK("node: fixture 2", va_fixture(&r, 0x11, 1u,
                                           "rhett/ring-buffer"));
    snprintf(r.reward_address, sizeof(r.reward_address), "%s",
             "t1ThisIsNotDecodable");
    VA_CHECK("node: bad-reward release re-signs", va_sign(&r, &sk));
    VA_CHECK("node: undecodable reward rejected",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_REWARD);

    chain_params_select(CHAIN_TESTNET);
    char foreign_t1[64];
    VA_CHECK("node: foreign-chain t1 mints",
             va_t1_reward(foreign_t1, sizeof(foreign_t1)));
    chain_params_select(CHAIN_MAIN);
    VA_CHECK("node: fixture 3", va_fixture(&r, 0x11, 1u,
                                           "rhett/ring-buffer"));
    snprintf(r.reward_address, sizeof(r.reward_address), "%s", foreign_t1);
    VA_CHECK("node: foreign-reward release re-signs", va_sign(&r, &sk));
    VA_CHECK("node: other-chain reward rejected",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_REWARD);
    VA_CHECK("node: reward rejection recorded nothing",
             !vcs_package_accept_lookup(accept, r.publisher_pubkey, NULL,
                                        NULL));

    /* Empty reward ("no reward address") is allowed. */
    VA_CHECK("node: fixture 4", va_fixture(&r, 0x11, 1u,
                                           "rhett/ring-buffer"));
    r.reward_address[0] = '\0';
    VA_CHECK("node: empty-reward release re-signs", va_sign(&r, &sk));
    VA_CHECK("node: empty reward accepted",
             vcs_package_accept(accept, &r) == VCS_PACKAGE_ACCEPT_OK);

    vcs_package_accept_free(accept);
    return failures;
}

/* ── 5: namespace first-come binding ──────────────────────────────── */
static int t_accept_namespace_binding(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    struct vcs_package_accept *accept = vcs_package_accept_new();
    VA_CHECK("ns: context allocates", accept != NULL);
    if (!accept)
        return failures;

    /* Key A binds "rhett" with its first accepted release. */
    struct vcs_package_release a1;
    VA_CHECK("ns: key A fixture", va_fixture(&a1, 0x11, 1u,
                                             "rhett/ring-buffer"));
    VA_CHECK("ns: first release binds the namespace",
             vcs_package_accept(accept, &a1) == VCS_PACKAGE_ACCEPT_OK);

    /* A different key cannot publish into "rhett", even with a fresh
     * sequence cursor and a valid signature. */
    struct vcs_package_release b1;
    VA_CHECK("ns: key B fixture", va_fixture(&b1, 0x22, 1u,
                                             "rhett/ring-buffer"));
    VA_CHECK("ns: foreign key in a bound namespace rejected",
             vcs_package_accept(accept, &b1) == VCS_PACKAGE_ACCEPT_NAMESPACE);
    VA_CHECK("ns: namespace rejection recorded no cursor",
             !vcs_package_accept_lookup(accept, b1.publisher_pubkey, NULL,
                                        NULL));

    /* The binding key may publish more packages under its namespace. */
    struct vcs_package_release a2;
    VA_CHECK("ns: key A second package fixture",
             va_fixture(&a2, 0x11, 2u, "rhett/other-tool"));
    VA_CHECK("ns: bound key reuses its namespace",
             vcs_package_accept(accept, &a2) == VCS_PACKAGE_ACCEPT_OK);

    /* And the other key is fine in its own namespace. */
    struct vcs_package_release b2;
    VA_CHECK("ns: key B own-namespace fixture",
             va_fixture(&b2, 0x22, 1u, "bob/ring-buffer"));
    VA_CHECK("ns: other key in a free namespace accepted",
             vcs_package_accept(accept, &b2) == VCS_PACKAGE_ACCEPT_OK);

    vcs_package_accept_free(accept);
    return failures;
}

/* ── 6: envelope failures, nulls, result strings ──────────────────── */
static int t_accept_invalid_and_strings(void)
{
    int failures = 0;
    chain_params_select(CHAIN_MAIN);
    struct vcs_package_accept *accept = vcs_package_accept_new();
    VA_CHECK("misc: context allocates", accept != NULL);
    if (!accept)
        return failures;

    struct vcs_package_release r;
    VA_CHECK("misc: fixture", va_fixture(&r, 0x11, 1u, "rhett/ring-buffer"));

    VA_CHECK("misc: null context rejected",
             vcs_package_accept(NULL, &r) == VCS_PACKAGE_ACCEPT_ERR_NULL);
    VA_CHECK("misc: null release rejected",
             vcs_package_accept(accept, NULL) == VCS_PACKAGE_ACCEPT_ERR_NULL);

    /* A corrupted signature fails the envelope check before any
     * node-bound or state rule runs. */
    struct vcs_package_release bad = r;
    bad.signature[0] ^= 0x01u;
    VA_CHECK("misc: bad signature maps to INVALID",
             vcs_package_accept(accept, &bad) == VCS_PACKAGE_ACCEPT_INVALID);

    /* A codec-level grammar failure (zero sequence) is INVALID too. */
    bad = r;
    bad.publisher_sequence = 0;
    VA_CHECK("misc: codec-invalid release maps to INVALID",
             vcs_package_accept(accept, &bad) == VCS_PACKAGE_ACCEPT_INVALID);
    VA_CHECK("misc: INVALID recorded nothing",
             !vcs_package_accept_lookup(accept, r.publisher_pubkey, NULL,
                                        NULL));

    for (int e = 0; e <= VCS_PACKAGE_ACCEPT_ERR_LIMIT; e++)
        VA_CHECK("misc: result string defined",
                 vcs_package_accept_result_string(
                     (enum vcs_package_accept_result)e) != NULL);

    vcs_package_accept_free(accept);
    return failures;
}

struct va_observer_fixture {
    char dir[512];
    struct vcs_package_release first, latest;
    uint8_t expected[32];
};

static int t_observe_empty(struct va_observer_fixture *f)
{
    int failures = 0;
    uint8_t id[32] = {0};
    uint64_t sequence = 0;
    bool found = false;
    VA_CHECK("observer: missing store unavailable",
        vcs_package_store_observe_publisher(f->dir, f->first.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_UNAVAILABLE);
    struct vcs_package_store *store = vcs_package_store_open(f->dir, 1000000);
    bool opened = store != NULL;
    if (store) vcs_package_store_close(store);
    VA_CHECK("observer: existing empty store is unseen",
        opened && vcs_package_store_observe_publisher(f->dir, f->first.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_OBSERVED && !found);
    chain_params_select(CHAIN_REGTEST);
    VA_CHECK("observer: foreign chain binding refused",
        opened && vcs_package_store_observe_publisher(f->dir, f->first.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_UNAVAILABLE);
    chain_params_select(CHAIN_MAIN);
    return failures;
}

static bool va_observer_seed(struct va_observer_fixture *f)
{
    struct vcs_package_store *store = vcs_package_store_open(f->dir, 1000000);
    enum vcs_package_accept_result accepted;
    bool wrote = store &&
        vcs_package_store_put_release(store, &f->first, &accepted) == VCS_PACKAGE_STORE_OK &&
        vcs_package_store_put_release(store, &f->latest, &accepted) == VCS_PACKAGE_STORE_OK &&
        vcs_package_release_id(&f->latest, f->expected) == VCS_PACKAGE_RELEASE_OK;
    if (store) vcs_package_store_close(store);
    return wrote;
}

static int t_observe_head(struct va_observer_fixture *f)
{
    int failures = 0;
    uint8_t id[32] = {0};
    uint64_t sequence = 0;
    bool found = false;
    VA_CHECK("observer: cross-package latest accepted head",
        vcs_package_store_observe_publisher(f->dir, f->first.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_OBSERVED &&
        found && sequence == 1005 && memcmp(id, f->expected, sizeof(id)) == 0);
    struct vcs_package_release other = {0};
    bool other_ok = va_fixture(&other, 0x22, 1, "other/example");
    VA_CHECK("observer: absent publisher is unseen",
        other_ok && vcs_package_store_observe_publisher(f->dir, other.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_OBSERVED && !found);
    char path[700];
    (void)snprintf(path, sizeof(path), "%s/zcode/store-process.lock", f->dir);
    struct platform_private_file lock;
    platform_private_file_init(&lock);
    bool locked = platform_private_file_open_locked(path, &lock);
    VA_CHECK("observer: lock contention is busy",
        locked && vcs_package_store_observe_publisher(f->dir, f->first.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_BUSY);
    platform_private_file_close(&lock);
    return failures;
}

static int t_observe_legacy(struct va_observer_fixture *f)
{
    int failures = 0;
    char path[700];
    uint8_t id[32] = {0};
    uint64_t sequence = 0;
    bool found = false;
    (void)snprintf(path, sizeof(path), "%s/zcode/chain-binding.v1", f->dir);
    bool unbound = remove(path) == 0;
    VA_CHECK("observer: legacy missing binding verified without repair",
        unbound && vcs_package_store_observe_publisher(f->dir, f->first.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_OBSERVED &&
        found && sequence == 1005);
    FILE *marker = unbound ? fopen(path, "rb") : NULL;
    VA_CHECK("observer: legacy marker remains absent", unbound && !marker);
    if (marker) fclose(marker);
    return failures;
}

static int t_observe_damage(struct va_observer_fixture *f)
{
    int failures = 0;
    char path[700], hex[65], bad[4] = {0};
    uint8_t id[32] = {0};
    uint64_t sequence = 0;
    bool found = false;
    zcl_hex_encode(f->expected, sizeof(f->expected), hex);
    (void)snprintf(path, sizeof(path), "%s/zcode/releases/%s", f->dir, hex);
    FILE *file = fopen(path, "wb");
    bool corrupted = file && fwrite("bad", 1, 3, file) == 3;
    if (file && fclose(file) != 0) corrupted = false;
    VA_CHECK("observer: corrupt history unavailable",
        corrupted && vcs_package_store_observe_publisher(f->dir, f->first.publisher_pubkey,
            &found, &sequence, id) == VCS_PACKAGE_PUBLISHER_UNAVAILABLE);
    file = corrupted ? fopen(path, "rb") : NULL;
    bool retained = file && fread(bad, 1, 3, file) == 3 && memcmp(bad, "bad", 3) == 0;
    if (file) fclose(file);
    VA_CHECK("observer: damaged bytes remain untouched", retained);
    return failures;
}

static int t_observe_store_cursor(void)
{
    int failures = 0;
    struct va_observer_fixture f = {0};
    chain_params_select(CHAIN_MAIN);
    bool made = test_mkdtemp(f.dir, sizeof(f.dir), "publisher_observe") != NULL;
    bool fixtures = va_fixture(&f.first, 0x11, 1, "fixture/first") &&
                    va_fixture(&f.latest, 0x11, 1005, "fixture/second");
    VA_CHECK("observer: fixtures", made && fixtures);
    if (made && fixtures) {
        failures += t_observe_empty(&f);
        bool wrote = va_observer_seed(&f);
        VA_CHECK("observer: signed releases persisted", wrote);
        if (wrote) {
            failures += t_observe_head(&f);
            failures += t_observe_legacy(&f);
            failures += t_observe_damage(&f);
        }
    }
    if (made) test_rm_rf_recursive(f.dir);
    return failures;
}

/* Real deterministic fixture keys are test-only and wiped before return. */
static bool va_pq_fixture(struct vcs_package_accept_pq *a, uint8_t sk[96])
{
    uint8_t seed[72];
    for (size_t i = 0; i < sizeof(seed); ++i) seed[i] = (uint8_t)(i + 1u);
    memset(a, 0, sizeof(*a));
    bool ok = zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S,
        seed, sizeof(seed), a->operator_pk, sizeof(a->operator_pk), sk, 96) == ZCL_SLHDSA_OK;
    memory_cleanse(seed, sizeof(seed));
    memset(a->package_root, 1, 32);
    memset(a->release_root, 2, 32);
    memset(a->policy_root, 3, 32);
    a->accepted_at_unix = 1730000000;
    a->repro_count = 2;
    a->accept_flags = 5;
    memcpy(a->package_name, "fixture/receipt", sizeof("fixture/receipt"));
    return ok;
}

static int va_pq_mutations(struct vcs_package_accept_pq a, const uint8_t *wire)
{
    int failures=0;
    size_t n=VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES;
    struct vcs_package_accept_pq decoded, sentinel;
    uint8_t changed[VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES+1u], pin[48];
    memset(&sentinel,0xa5,sizeof(sentinel));
    /* Each payload field and both ends of the signature are authenticated. */
    const size_t offsets[] = {0,32,64,96,144,152,156,160,223,224,VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES-1u};
    for (size_t i = 0; i < sizeof(offsets)/sizeof(offsets[0]); ++i) {
        memcpy(changed, wire, n); changed[offsets[i]] ^= 1;
        decoded = sentinel;
        VA_CHECK("pq: field mutation refused without output writes",
            !vcs_package_accept_pq_verify(changed,n,a.operator_pk,&decoded) &&
            memcmp(&decoded,&sentinel,sizeof(decoded)) == 0);
    }
    memcpy(pin,a.operator_pk,sizeof(pin)); pin[47] ^= 1;
    decoded = sentinel;
    VA_CHECK("pq: wrong operator pin preserves output",
        !vcs_package_accept_pq_verify(wire,n,pin,&decoded) && !memcmp(&decoded,&sentinel,sizeof(decoded)));
    const size_t lengths[] = {0,223,224,VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES-1u,VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES+1u};
    for (size_t i=0;i<sizeof(lengths)/sizeof(lengths[0]);++i) {
        decoded=sentinel;
        VA_CHECK("pq: exact wire and signature lengths", !vcs_package_accept_pq_verify(wire,lengths[i],NULL,&decoded) && !memcmp(&decoded,&sentinel,sizeof(decoded)));
    }
    return failures;
}

static int va_pq_mismatch(struct vcs_package_accept_pq a, const uint8_t sk[96])
{
    int failures=0;
    struct vcs_package_accept_pq bad;
    uint8_t changed[VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES+1u], untouched[sizeof(changed)];
    bad=a; bad.operator_pk[0]^=1;
    memset(changed,0xa5,sizeof(changed));
    memcpy(untouched,changed,sizeof(changed));
    size_t refused_n=123;
    VA_CHECK("pq: mismatched secret and operator keys preserve outputs",
        !vcs_package_accept_pq_sign(&bad,sk,96,changed,sizeof(changed),&refused_n) && refused_n==123 && !memcmp(changed,untouched,sizeof(changed)));
    return failures;
}

static int va_pq_names(struct vcs_package_accept_pq a, const uint8_t sk[96])
{
    int failures=0;
    struct vcs_package_accept_pq bad;
    uint8_t changed[VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES+1u];
    const char *odd_names[]={"/bad","bad/","bad//name","bad/../name"};
    for(size_t i=0;i<sizeof(odd_names)/sizeof(odd_names[0]);++i) {
        bad=a; memset(bad.package_name,0,sizeof(bad.package_name));
        (void)snprintf(bad.package_name,sizeof(bad.package_name),"%s",odd_names[i]);
        struct vcs_package_accept_pq same=bad;
        VA_CHECK("pq: charset names are not filesystem paths",vcs_package_accept_pq_matches_acceptance(&bad,&same));
    }
    const char *names[] = {"", "bad name", "Bad/name", "bad:name"};
    for (size_t i=0;i<sizeof(names)/sizeof(names[0]);++i) {
        bad=a; memset(bad.package_name,0,sizeof(bad.package_name));
        (void)snprintf(bad.package_name,sizeof(bad.package_name),"%s",names[i]);
        memset(changed,0xa5,sizeof(changed)); size_t out_n=123;
        VA_CHECK("pq: invalid name preserves signing outputs",
            !vcs_package_accept_pq_sign(&bad,sk,96,changed,sizeof(changed),&out_n) && out_n==123 && changed[0]==0xa5 && changed[sizeof(changed)-1u]==0xa5);
    }
    bad=a; bad.package_name[sizeof(bad.package_name)-1u]=1;
    VA_CHECK("pq: nonzero name padding", !vcs_package_accept_pq_matches_acceptance(&bad,&a));
    bad=a; memset(bad.package_name,'x',sizeof(bad.package_name));
    VA_CHECK("pq: unterminated name", !vcs_package_accept_pq_matches_acceptance(&bad,&a));
    bad=a; bad.repro_count=0;
    VA_CHECK("pq: zero reproductions", !vcs_package_accept_pq_matches_acceptance(&bad,&a));
    bad=a; bad.accepted_at_unix++;
    VA_CHECK("pq: statement difference", !vcs_package_accept_pq_matches_acceptance(&bad,&a));
    return failures;
}

static int va_pq_short(struct vcs_package_accept_pq a, const uint8_t sk[96])
{
    int failures=0;
    size_t n=VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES;
    uint8_t changed[VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES+1u];
    size_t out_n=123; memset(changed,0xa5,sizeof(changed));
    VA_CHECK("pq: short secret key", !vcs_package_accept_pq_sign(&a,sk,96-1u,changed,sizeof(changed),&out_n) && out_n==123 && changed[0]==0xa5);
    VA_CHECK("pq: short output", !vcs_package_accept_pq_sign(&a,sk,96,changed,n-1u,&out_n) && out_n==123 && changed[0]==0xa5);
    return failures;
}

static int va_pq_nulls(struct vcs_package_accept_pq a, const uint8_t sk[96], const uint8_t *wire)
{
    int failures=0;
    size_t n=VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES;
    struct vcs_package_accept_pq decoded, sentinel;
    uint8_t changed[VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES+1u], untouched[sizeof(changed)];
    memset(&sentinel,0xa5,sizeof(sentinel)); memset(changed,0xa5,sizeof(changed)); memcpy(untouched,changed,sizeof(changed));
    size_t out_n=123;
    VA_CHECK("pq: null signing arguments preserve outputs",
        !vcs_package_accept_pq_sign(NULL,sk,96,changed,sizeof(changed),&out_n) &&
        !vcs_package_accept_pq_sign(&a,NULL,96,changed,sizeof(changed),&out_n) &&
        !vcs_package_accept_pq_sign(&a,sk,96,NULL,sizeof(changed),&out_n) &&
        !vcs_package_accept_pq_sign(&a,sk,96,changed,sizeof(changed),NULL) &&
        out_n==123 && !memcmp(changed,untouched,sizeof(changed)));
    decoded=sentinel;
    VA_CHECK("pq: null verification arguments preserve output",
        !vcs_package_accept_pq_verify(NULL,n,NULL,&decoded) &&
        !vcs_package_accept_pq_verify(wire,n,NULL,NULL) && !memcmp(&decoded,&sentinel,sizeof(decoded)));
    VA_CHECK("pq: null matching arguments",
        !vcs_package_accept_pq_matches_acceptance(NULL,&a) && !vcs_package_accept_pq_matches_acceptance(&a,NULL));
    return failures;
}

static int t_accept_pq_receipt(void)
{
    int failures = 0;
    struct vcs_package_accept_pq a, decoded={0}, bad;
    uint8_t sk[96], wire[VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES + 1u];

    size_t n = 0;
    memset(wire,0xa5,sizeof(wire));
    bool ready = va_pq_fixture(&a, sk);
    VA_CHECK("pq: real 192s fixture", ready);
    if (!ready) { memory_cleanse(sk, sizeof(sk)); return failures; }
    ready = vcs_package_accept_pq_sign(&a, sk, sizeof(sk), wire, sizeof(wire), &n);
    VA_CHECK("pq: real deterministic signing", ready && n == VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES && wire[n]==0xa5);
    if (!ready) { memory_cleanse(sk, sizeof(sk)); return failures; }
    VA_CHECK("pq: pinned verification", vcs_package_accept_pq_verify(wire, n, a.operator_pk, &decoded));
    VA_CHECK("pq: decoded statement matches", vcs_package_accept_pq_matches_acceptance(&a, &decoded));
    VA_CHECK("pq: optional pin", vcs_package_accept_pq_verify(wire, n, NULL, &decoded));
    VA_CHECK("pq: signature rejects another application domain",
        !zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,"z23.commons.package_accept.pq.v2",
            wire,VCS_PACKAGE_ACCEPT_PQ_PAYLOAD_BYTES,a.operator_pk,48,wire+VCS_PACKAGE_ACCEPT_PQ_PAYLOAD_BYTES,VCS_PACKAGE_ACCEPT_PQ_SIGNATURE_BYTES));
    bad = decoded;
    bad.signature[0] ^= 1;
    VA_CHECK("pq: statement matching ignores signature", vcs_package_accept_pq_matches_acceptance(&a, &bad));
    failures += va_pq_mutations(a,wire);
    failures += va_pq_mismatch(a,sk);
    failures += va_pq_names(a,sk);
    failures += va_pq_short(a,sk);
    failures += va_pq_nulls(a,sk,wire);
    memory_cleanse(sk,sizeof(sk));
    return failures;
}

/* Full objects, rather than tiny stand-ins, make alias failures observable
 * without the test itself supplying undersized storage. */
static int va_pq_alias_pairs(struct vcs_package_accept_pq a, const uint8_t sk[96], const uint8_t *wire)
{
    int failures=0; size_t n=VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES;
    union { struct vcs_package_accept_pq object; size_t length; uint8_t bytes[70000]; } arena,before;
    /* sign: acceptance, sk, output, out_len — every unordered pair. */
    for (unsigned first=0;first<4;++first) for(unsigned second=first+1;second<4;++second) {
        size_t at[4]={0,18000,20000,40000}; at[second]=at[first];
        memset(&arena,0xa5,sizeof(arena));
        memcpy(arena.bytes+at[0],&a,sizeof(a)); memcpy(arena.bytes+at[1],sk,96);
        before=arena;
        VA_CHECK("pq alias: sign pair rejected unchanged",
            !vcs_package_accept_pq_sign((const struct vcs_package_accept_pq *)(const void *)(arena.bytes+at[0]),arena.bytes+at[1],96,arena.bytes+at[2],VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES,(size_t *)(void *)(arena.bytes+at[3])) && !memcmp(&arena,&before,sizeof(arena)));
    }
    /* verify: wire, pin, decoded — every unordered pair, including read/read. */
    for(unsigned first=0;first<3;++first) for(unsigned second=first+1;second<3;++second) {
        size_t at[3]={0,18000,20000}; at[second]=at[first];
        memset(&arena,0xa5,sizeof(arena)); memcpy(arena.bytes+at[0],wire,n); memcpy(arena.bytes+at[1],a.operator_pk,48); before=arena;
        VA_CHECK("pq alias: verify pair rejected unchanged",
            !vcs_package_accept_pq_verify(arena.bytes+at[0],n,arena.bytes+at[1],(struct vcs_package_accept_pq *)(void *)(arena.bytes+at[2])) && !memcmp(&arena,&before,sizeof(arena)));
    }
    memory_cleanse(&arena,sizeof(arena)); memory_cleanse(&before,sizeof(before));
    return failures;
}

static int va_pq_alias_tail(struct vcs_package_accept_pq a, const uint8_t sk[96])
{
    int failures=0;
    union { struct vcs_package_accept_pq object; size_t length; uint8_t bytes[70000]; } arena,before;
    memset(&arena,0xa5,sizeof(arena)); memcpy(arena.bytes+30000,&a,sizeof(a)); before=arena; size_t out_n=123;
    VA_CHECK("pq alias: unused output capacity overlaps input",
        !vcs_package_accept_pq_sign((const struct vcs_package_accept_pq *)(const void *)(arena.bytes+30000),sk,96,arena.bytes,50000,&out_n) && out_n==123 && !memcmp(&arena,&before,sizeof(arena)));
    VA_CHECK("pq alias: unused output capacity overlaps length",
        !vcs_package_accept_pq_sign(&a,sk,96,arena.bytes,50000,(size_t *)(void *)(arena.bytes+40000)) && !memcmp(&arena,&before,sizeof(arena)));
    return failures;
}

static int va_pq_alias_wrap(struct vcs_package_accept_pq a, const uint8_t sk[96], const uint8_t *wire)
{
    int failures=0; size_t n=VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES;
    union { struct vcs_package_accept_pq object; size_t length; uint8_t bytes[70000]; } arena,before;
    memset(&arena,0xa5,sizeof(arena)); before=arena; size_t out_n=123;
    uint8_t *wrap=(uint8_t *)(uintptr_t)(UINTPTR_MAX-15u);
    VA_CHECK("pq alias: identical matching objects", !vcs_package_accept_pq_matches_acceptance(&a,&a));
    VA_CHECK("pq alias: wrapping matching object", !vcs_package_accept_pq_matches_acceptance(&a,(const struct vcs_package_accept_pq *)(const void *)wrap));
    VA_CHECK("pq alias: wrapping output range",
        !vcs_package_accept_pq_sign(&a,sk,96,wrap,100,&out_n) && out_n==123);
    VA_CHECK("pq alias: wrapping wire range",
        !vcs_package_accept_pq_verify(wrap,n,NULL,&arena.object) && !memcmp(&arena,&before,sizeof(arena)));
    VA_CHECK("pq alias: wrapping secret key range",
        !vcs_package_accept_pq_sign(&a,wrap,96,arena.bytes,sizeof(arena.bytes),&out_n) && out_n==123 && !memcmp(&arena,&before,sizeof(arena)));
    VA_CHECK("pq alias: wrapping acceptance range",
        !vcs_package_accept_pq_sign((const struct vcs_package_accept_pq *)(const void *)wrap,sk,96,arena.bytes,sizeof(arena.bytes),&out_n) && out_n==123 && !memcmp(&arena,&before,sizeof(arena)));
    VA_CHECK("pq alias: wrapping pin range",
        !vcs_package_accept_pq_verify(wire,n,wrap,&arena.object) && !memcmp(&arena,&before,sizeof(arena)));
    VA_CHECK("pq alias: wrapping decoded range",
        !vcs_package_accept_pq_verify(wire,n,NULL,(struct vcs_package_accept_pq *)(void *)wrap));
    VA_CHECK("pq alias: wrapping length range",
        !vcs_package_accept_pq_sign(&a,sk,96,arena.bytes,sizeof(arena.bytes),(size_t *)(uintptr_t)(UINTPTR_MAX-3u)) && !memcmp(&arena,&before,sizeof(arena)));
    return failures;
}

static int t_accept_pq_aliases(void)
{
    int failures=0;
    struct vcs_package_accept_pq a;
    uint8_t sk[96], wire[VCS_PACKAGE_ACCEPT_PQ_WIRE_BYTES]; size_t n=0;
    bool ready=va_pq_fixture(&a,sk) && vcs_package_accept_pq_sign(&a,sk,sizeof(sk),wire,sizeof(wire),&n);
    VA_CHECK("pq alias: fixture",ready);
    if (!ready) { memory_cleanse(sk,sizeof(sk)); return failures; }
    failures += va_pq_alias_pairs(a,sk,wire);
    failures += va_pq_alias_tail(a,sk);
    failures += va_pq_alias_wrap(a,sk,wire);
    memory_cleanse(sk,sizeof(sk));
    return failures;
}

static int t_accept_namespace_allocation_failure(void)
{
    int failures = 0;
    struct vcs_package_release first, second;
    struct vcs_package_accept *accept = vcs_package_accept_new();
    bool ready = accept && va_fixture(&first, 1, 1, "first/pkg") &&
                 va_fixture(&second, 1, 2, "second/pkg");
    VA_CHECK("allocation failure fixture", ready);
    if (!ready) {
        vcs_package_accept_free(accept);
        return failures;
    }
    zcl_alloc_fault_fail_next("vcs_accept_namespaces");
    enum vcs_package_accept_result result = vcs_package_accept(accept, &first);
    zcl_alloc_fault_clear();
    VA_CHECK("namespace allocation failure leaves no new cursor",
             result == VCS_PACKAGE_ACCEPT_ERR_ALLOC &&
             !vcs_package_accept_lookup(accept, first.publisher_pubkey, NULL, NULL));
    VA_CHECK("a release refused for allocation can be retried",
             vcs_package_accept(accept, &first) == VCS_PACKAGE_ACCEPT_OK);

    struct vcs_package_accept *copy = vcs_package_accept_clone(accept);
    vcs_package_accept_free(accept);
    VA_CHECK("clone has a full namespace allocation", copy != NULL);
    if (!copy)
        return failures;
    zcl_alloc_fault_fail_next("vcs_accept_namespaces");
    result = vcs_package_accept(copy, &second);
    zcl_alloc_fault_clear();
    uint64_t sequence = 0;
    VA_CHECK("namespace growth failure preserves an existing cursor",
             result == VCS_PACKAGE_ACCEPT_ERR_ALLOC &&
             vcs_package_accept_lookup(copy, first.publisher_pubkey, &sequence, NULL) &&
             sequence == first.publisher_sequence);
    VA_CHECK("a refused update can be retried",
             vcs_package_accept(copy, &second) == VCS_PACKAGE_ACCEPT_OK);
    vcs_package_accept_free(copy);
    return failures;
}

int test_vcs_accept(void)
{
    printf("\n=== vcs_accept: node-bound release acceptance ===\n");
    int failures = 0;
    failures += t_accept_happy_path();
    failures += t_accept_sequence_rules();
    failures += t_accept_node_bound_rules();
    failures += t_accept_namespace_binding();
    failures += t_accept_namespace_allocation_failure();
    failures += t_accept_invalid_and_strings();
    failures += t_observe_store_cursor();
    failures += t_accept_pq_receipt();
    failures += t_accept_pq_aliases();
    printf("=== vcs_accept complete: %d failure(s) ===\n", failures);
    return failures;
}
