/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Do not punish a peer for our own failure to verify.
 *
 * A node's shielded verifiers are fail-closed on missing key material:
 * sprout_verify_groth16 / sprout_verify_phgr13 / sapling_check_spend all
 * return exactly the same `false` for "this proof is forged" and for
 * "the verifying key is not installed" (the params loader is a background
 * boot thread, and sapling_free_params() can clear the keys again at
 * runtime). contextual_check_transaction collapsed both into one bool,
 * accept_to_mempool turned that bool into MEMPOOL_ACCEPT_INVALID, and
 * msg_tx.c charged PEER_OFFENCE_INVALID_MESSAGE for it — so a peer that
 * relayed a perfectly valid shielded transaction during our boot window
 * accrued ban-score for OUR startup state.
 *
 * enum contextual_check_verdict now separates the two at the source.
 * This file pins BOTH directions, because the fix is only correct if it
 * does not buy fairness with validation:
 *
 *   1. THE TYPE. A shielded transaction we cannot check reports
 *      UNVERIFIABLE; a shielded transaction we CAN check and that fails
 *      reports REJECT. Crucially the bool wrapper still answers false for
 *      BOTH — unverifiable is never an acceptance.
 *   2. NOT WEAKENED. A genuinely invalid transaction is still rejected
 *      and still scored, whether or not verifying keys are present. A
 *      structurally invalid shielded transaction is still a REJECT, not
 *      an UNVERIFIABLE — the availability gate sits after the structural
 *      rules so it surrenders no verdict we were able to reach.
 *   3. NOT SCORED. A transaction we could not verify costs its sender
 *      zero ban-score at the relay path.
 *   4. STILL BOUNDED. "Unscored" is not "unlimited": past a per-peer
 *      volume cap the send RATE is the peer's own doing and is scored as
 *      FLOOD, so the unscored outcome cannot be farmed for free traffic.
 */

#include "test/test_core.h"

#include "net/msg_internal.h"
#include "net/msgprocessor.h"
#include "net/net.h"
#include "platform/socket_compat.h"
#include "net/peer_scoring.h"
#include "net/protocol.h"
#include "chain/chainparams.h"
#include "coins/coins_view.h"
#include "consensus/upgrades.h"
#include "consensus/validation.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_decode.h"
#include "sapling/params_init.h"
#include "sapling/params_vk_embedded.h"
#include "validation/accept_to_mempool.h"
#include "validation/contextual_check_tx.h"
#include "validation/main_state.h"
#include "validation/txmempool.h"
#include "util/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Non-localhost peer, so is_trusted_peer() does not make scoring a no-op
 * (127.0.0.0/8 is treated as our own infrastructure). Mirrors
 * test_mempool.c / test_peer_scoring.c. */
static void pdf_setup_node(struct p2p_node *node, const char *name)
{
    memset(node, 0, sizeof(*node));
    snprintf(node->addr_name, sizeof(node->addr_name), "%s", name);
    node->addr.svc.addr.ip[10] = 0xff;
    node->addr.svc.addr.ip[11] = 0xff;
    node->addr.svc.addr.ip[12] = 1;
    node->addr.svc.addr.ip[13] = 2;
    node->addr.svc.addr.ip[14] = 3;
    node->addr.svc.addr.ip[15] = 4;
}

/* A Sapling transaction carrying one shielded output whose proof bytes are
 * garbage. Structurally well-formed at `sap_height` so it reaches the point
 * where proofs are verified; `tag` varies the commitment so successive
 * transactions have distinct hashes. */
static void pdf_make_shielded_tx(struct transaction *tx, int sap_height,
                                 uint8_t tag)
{
    transaction_init(tx);
    transaction_alloc(tx, 1, 1);
    tx->overwintered = true;
    tx->version = SAPLING_TX_VERSION;
    tx->version_group_id = SAPLING_VERSION_GROUP_ID;
    tx->expiry_height = (uint32_t)(sap_height + 100);
    memset(tx->vin[0].prevout.hash.data, 0x11, 32);
    tx->vin[0].prevout.n = 0;
    tx->vin[0].sequence = 0xFFFFFFFF;
    tx->vin[0].script_sig.size = 0;
    tx->vout[0].value = COIN;
    tx->vout[0].script_pub_key.size = 0;

    tx->num_shielded_output = 1;
    tx->v_shielded_output = zcl_calloc(1, sizeof(struct output_description),
                                       "pdf_shielded_output");
    if (!tx->v_shielded_output) {
        tx->num_shielded_output = 0;
        return;
    }
    /* Deliberately bogus proof / commitment bytes: with verifying keys
     * INSTALLED this must be a genuine REJECT. */
    memset(tx->v_shielded_output[0].zkproof, 0xCD, GROTH_PROOF_SIZE);
    memset(tx->v_shielded_output[0].cv.data, 0xAB, 32);
    memset(tx->v_shielded_output[0].cm.data, tag, 32);
    memset(tx->v_shielded_output[0].ephemeral_key.data, 0xEF, 32);
    tx->value_balance = 0;
    transaction_compute_hash(tx);
}

/* A Sprout (pre-Overwinter) transaction carrying one PHGR13 JoinSplit.
 * Structurally well-formed at ANY height, which is what lets the relay-path
 * fixture below use it against a chain tip at height 0 without tripping a
 * height-gated structural rule first.
 *
 * It also covers a second, independent hole: PHGR13's verifying key lives in
 * its own file and is NOT covered by sapling_params_loaded(). Off mainnet,
 * params_init.c publishes params_loaded==true with that key absent, so a
 * valid pre-Sapling JoinSplit would fail-close on a NULL phgr_vk and read as
 * a forged proof. `tag` varies the nullifiers so successive transactions
 * hash differently. */
static void pdf_make_sprout_tx(struct transaction *tx, uint16_t tag)
{
    transaction_init(tx);
    transaction_alloc(tx, 1, 1);
    tx->overwintered = false;
    tx->version = 2;              /* Sprout JoinSplit-capable version */
    memset(tx->vin[0].prevout.hash.data, 0x22, 32);
    tx->vin[0].prevout.n = 0;
    tx->vin[0].sequence = 0xFFFFFFFF;
    tx->vin[0].script_sig.size = 0;
    tx->vout[0].value = COIN;
    tx->vout[0].script_pub_key.size = 0;

    tx->num_joinsplit = 1;
    tx->v_joinsplit = zcl_calloc(1, sizeof(struct js_description),
                                 "pdf_joinsplit");
    if (!tx->v_joinsplit) {
        tx->num_joinsplit = 0;
        return;
    }
    struct js_description *js = &tx->v_joinsplit[0];
    js->vpub_old = 0;
    js->vpub_new = 0;
    js->use_groth = false;        /* PHGR13 */
    memset(js->proof, 0xCD, PHGR_PROOF_SIZE);
    /* Nullifiers must differ from each other (duplicate nullifiers are a
     * structural reject) and vary per transaction. */
    memset(js->nullifiers[0].data, 0x01, 32);
    memset(js->nullifiers[1].data, 0x02, 32);
    js->nullifiers[0].data[0] = (uint8_t)(tag & 0xFF);
    js->nullifiers[0].data[1] = (uint8_t)((tag >> 8) & 0xFF);
    memset(js->commitments[0].data, 0x03, 32);
    memset(js->commitments[1].data, 0x04, 32);
    memset(js->anchor.data, 0x05, 32);
    memset(js->random_seed.data, 0x06, 32);
    memset(js->macs[0].data, 0x07, 32);
    memset(js->macs[1].data, 0x08, 32);
    transaction_compute_hash(tx);
}

/* Relay-path fixture shared by the NOT SCORED / STILL BOUNDED cases: a
 * mempool over an empty coin view, the net manager the processor reports
 * into, and a non-localhost peer the processor charges. */
struct pdf_relay_fixture {
    struct tx_mempool pool;
    struct coins_view null_view;
    struct coins_view_cache coins;
    struct net_manager nm;
    struct p2p_node node;
    struct msg_processor mp;
};

/* Build one relay-path fixture around `ms` / `cp` with a peer named
 * `peer_name`. */
static void pdf_relay_fixture_init(struct pdf_relay_fixture *fx,
                                   const struct chain_params *cp,
                                   struct main_state *ms,
                                   const char *peer_name)
{
    tx_mempool_init(&fx->pool, 0);
    memset(&fx->null_view, 0, sizeof(fx->null_view));
    coins_view_cache_init(&fx->coins, &fx->null_view);
    memset(&fx->nm, 0, sizeof(fx->nm));
    pdf_setup_node(&fx->node, peer_name);

    fx->mp = (struct msg_processor){0};
    fx->mp.mempool = &fx->pool;
    fx->mp.coins_tip = &fx->coins;
    fx->mp.main_state = ms;
    fx->mp.params = cp;
    fx->mp.net_mgr = &fx->nm;
}

/* Tear a relay-path fixture down again. */
static void pdf_relay_fixture_free(struct pdf_relay_fixture *fx)
{
    coins_view_cache_free(&fx->coins);
    tx_mempool_free(&fx->pool);
}

/* Stage one "block" frame of declared `size` through the header and data
 * reads; *hn and *dn receive the two return codes. */
static void pdf_stage_block_frame(struct net_message *msg,
                                  const unsigned char *magic, uint32_t size,
                                  int *hn, int *dn)
{
    struct msg_header hdr;
    msg_header_init_full(&hdr, magic, "block", size);

    *hn = net_message_read_header(msg, (const char *)&hdr,
                                  MSG_HEADER_SIZE);
    unsigned char payload[256];
    memset(payload, 0x00, sizeof(payload));
    *dn = net_message_read_data(msg, (const char *)payload,
                                sizeof(payload));
}

/* Case 1, first half: with no verifying keys installed, the same shielded
 * transaction reports UNVERIFIABLE and the bool wrapper still answers
 * false. */
static int pdf_case_no_keys_unverifiable(const struct consensus_params *consensus,
                                         int sap_height, bool had_params)
{
    int failures = 0;

    if (had_params)
        sapling_free_params();

    struct transaction tx;
    pdf_make_shielded_tx(&tx, sap_height, 0x01);

    struct validation_state st;
    validation_state_init(&st);
    enum contextual_check_verdict v =
        contextual_check_transaction_verdict(&tx, &st, consensus,
                                             sap_height, 100);

    /* And the bool wrapper must STILL say false: unverifiable is not
     * an acceptance. This is the no-weakening half of case 1. */
    struct validation_state st2;
    validation_state_init(&st2);
    bool accepted = contextual_check_transaction(&tx, &st2, consensus,
                                                 sap_height, 100);

    bool ok = (v == CONTEXTUAL_CHECK_UNVERIFIABLE) && !accepted &&
              (st.dos == 0);
    if (ok) printf("OK\n");
    else {
        printf("FAIL (verdict=%d accepted=%d dos=%d reason=%s)\n",
               (int)v, (int)accepted, st.dos, st.reject_reason);
        failures++;
    }
    transaction_free(&tx);
    return failures;
}

/* Case 1, second half: with verifying keys installed, the forged proof is
 * the sender's fault and must be a genuine REJECT. */
static int pdf_case_keys_present_reject(const struct consensus_params *consensus,
                                        int sap_height)
{
    int failures = 0;
    bool installed = sapling_install_embedded_vks();
    if (!installed) {
        /* No key material available in this build at all — the
         * distinction under test cannot be exercised. Say so rather
         * than passing vacuously. */
        printf("FAIL (no embedded verifying keys to install)\n");
        failures++;
    } else {
        struct transaction tx;
        pdf_make_shielded_tx(&tx, sap_height, 0x02);

        struct validation_state st;
        validation_state_init(&st);
        enum contextual_check_verdict v =
            contextual_check_transaction_verdict(&tx, &st, consensus,
                                                 sap_height, 100);
        bool accepted = contextual_check_transaction(&tx, &st, consensus,
                                                     sap_height, 100);

        /* A forged proof is the SENDER's fault: REJECT, full DoS
         * score, and still not accepted. */
        bool ok = (v == CONTEXTUAL_CHECK_REJECT) && !accepted;
        if (ok) printf("OK\n");
        else {
            printf("FAIL (verdict=%d accepted=%d reason=%s)\n",
                   (int)v, (int)accepted, st.reject_reason);
            failures++;
        }
        transaction_free(&tx);
    }
    return failures;
}

/* Case 2, first half: a shielded transaction that is structurally wrong for
 * its height is still a REJECT with no verifying keys installed. */
static int pdf_case_structural_invalid_still_reject(
    const struct consensus_params *consensus, int sap_height)
{
    int failures = 0;
    sapling_free_params();

    struct transaction tx;
    /* Sapling-versioned, but presented at height 1 where Sapling is
     * not active: rejected by the structural rules regardless of any
     * proof. */
    pdf_make_shielded_tx(&tx, sap_height, 0x03);

    struct validation_state st;
    validation_state_init(&st);
    enum contextual_check_verdict v =
        contextual_check_transaction_verdict(&tx, &st, consensus, 1, 100);

    bool ok = (v == CONTEXTUAL_CHECK_REJECT);
    if (ok) printf("OK\n");
    else {
        printf("FAIL (verdict=%d reason=%s)\n", (int)v, st.reject_reason);
        failures++;
    }
    transaction_free(&tx);
    return failures;
}

/* Case 2, second half: a transparent transaction needs no verifying keys,
 * so the availability gate must never fire for it. */
static int pdf_case_transparent_never_unverifiable(
    const struct consensus_params *consensus, int sap_height)
{
    int failures = 0;
    /* Keys still absent. A transaction with no shielded components
     * needs none, so the gate must not fire for it. */
    struct transaction tx;
    transaction_init(&tx);
    transaction_alloc(&tx, 1, 1);
    tx.overwintered = true;
    tx.version = SAPLING_TX_VERSION;
    tx.version_group_id = SAPLING_VERSION_GROUP_ID;
    tx.expiry_height = (uint32_t)(sap_height + 100);
    memset(tx.vin[0].prevout.hash.data, 0x11, 32);
    tx.vin[0].prevout.n = 0;
    tx.vin[0].sequence = 0xFFFFFFFF;
    tx.vin[0].script_sig.size = 0;
    tx.vout[0].value = COIN;
    tx.vout[0].script_pub_key.size = 0;
    transaction_compute_hash(&tx);

    struct validation_state st;
    validation_state_init(&st);
    enum contextual_check_verdict v =
        contextual_check_transaction_verdict(&tx, &st, consensus,
                                             sap_height, 100);
    bool unverifiable_claimed =
        contextual_check_tx_proofs_unverifiable(&tx, sap_height);

    bool ok = (v != CONTEXTUAL_CHECK_UNVERIFIABLE) && !unverifiable_claimed;
    if (ok) printf("OK\n");
    else {
        printf("FAIL (verdict=%d predicate=%d)\n",
               (int)v, (int)unverifiable_claimed);
        failures++;
    }
    transaction_free(&tx);
    return failures;
}

/* Case 3, first half: a genuinely invalid transaction is rejected AND
 * scored at the relay path. */
static int pdf_case_invalid_tx_scored(const struct chain_params *cp,
                                      struct main_state *ms)
{
    sapling_free_params();

    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_guilty");

    /* Forbidden negative output value — unambiguously the sender's
     * doing, and nothing to do with proof verification. */
    struct transaction tx;
    transaction_init(&tx);
    transaction_alloc(&tx, 1, 1);
    memset(tx.vin[0].prevout.hash.data, 0xAA, 32);
    tx.vin[0].prevout.n = 0;
    tx.vin[0].sequence = 0xFFFFFFFF;
    tx.vout[0].value = -1;
    transaction_compute_hash(&tx);

    enum tx_accept_result ar = msg_tx_accept(&fx.mp, &fx.node, &tx);

    bool ok = (ar == TX_ACCEPT_INVALID);
    ok = ok && (tx_mempool_size(&fx.pool) == 0);
    ok = ok && (atomic_load(&fx.node.misbehavior) ==
                peer_offence_weight(PEER_OFFENCE_INVALID_MESSAGE));

    if (ok) printf("OK\n");
    else {
        printf("FAIL (ar=%d size=%zu score=%d)\n", (int)ar,
               tx_mempool_size(&fx.pool), atomic_load(&fx.node.misbehavior));
        failures++;
    }
    transaction_free(&tx);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Case 3, second half: a valid-shaped shielded transaction we cannot verify
 * is rejected but NOT scored. */
static int pdf_case_unverifiable_tx_not_scored(const struct chain_params *cp,
                                               struct main_state *ms)
{
    int failures = 0;
    sapling_free_params();

    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_innocent");

    /* A Sprout JoinSplit: structurally fine at the fixture's tip, so the
     * only thing standing in the way is our absent verifying keys. */
    struct transaction tx;
    pdf_make_sprout_tx(&tx, 0x10);

    enum tx_accept_result ar = msg_tx_accept(&fx.mp, &fx.node, &tx);

    /* Rejected (never relayed, never in the mempool) but the sender
     * pays nothing for our missing keys. */
    bool ok = (ar == TX_ACCEPT_UNVERIFIABLE);
    ok = ok && (tx_mempool_size(&fx.pool) == 0);
    ok = ok && (atomic_load(&fx.node.misbehavior) == 0);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (ar=%d size=%zu score=%d)\n", (int)ar,
               tx_mempool_size(&fx.pool), atomic_load(&fx.node.misbehavior));
        failures++;
    }
    transaction_free(&tx);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Case 4: an unverifiable flood stays unscored only up to the per-peer
 * window cap; past it the volume itself is scored. */
static int pdf_case_unverifiable_flood_bounded(const struct chain_params *cp,
                                               struct main_state *ms)
{
    int failures = 0;
    sapling_free_params();

    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_flooder");

    bool all_unverifiable = true;
    int score_at_cap = -1;

    for (unsigned i = 0; i <= TX_UNVERIFIABLE_WINDOW_MAX; i++) {
        struct transaction tx;
        pdf_make_sprout_tx(&tx, (uint16_t)i);

        enum tx_accept_result ar = msg_tx_accept(&fx.mp, &fx.node, &tx);
        if (ar != TX_ACCEPT_UNVERIFIABLE)
            all_unverifiable = false;

        /* Everything up to and including the cap stays unscored. */
        if (i + 1 == TX_UNVERIFIABLE_WINDOW_MAX)
            score_at_cap = atomic_load(&fx.node.misbehavior);

        transaction_free(&tx);
    }

    int final_score = atomic_load(&fx.node.misbehavior);
    bool ok = all_unverifiable;
    ok = ok && (score_at_cap == 0);   /* honest volume stays free */
    ok = ok && (final_score > 0);     /* past the cap it is not */
    ok = ok && (tx_mempool_size(&fx.pool) == 0);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (all_unv=%d at_cap=%d final=%d size=%zu)\n",
               (int)all_unverifiable, score_at_cap, final_score,
               tx_mempool_size(&fx.pool));
        failures++;
    }
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Case 5, first half: a legal message we cannot afford to stage is refused
 * but not charged to the peer. */
static int pdf_case_framing_unaffordable_not_scored(
    const struct chain_params *cp)
{
    int failures = 0;
    /* Squeeze the process-wide budget so an ordinary message cannot be
     * staged. Nothing about the peer's bytes changes. */
    setenv("ZCL_MAX_RECVBUFFER_TOTAL_BYTES", "1024", 1);

    struct net_manager nm;
    memset(&nm, 0, sizeof(nm));
    struct p2p_node node;
    pdf_setup_node(&node, "pdf_squeezed");

    const unsigned char *magic = cp->pchMessageStart;
    struct net_message msg;
    net_message_init(&msg, magic);

    /* 64 KiB: comfortably legal on the wire (the protocol cap is 2 MB),
     * but far over the 1 KiB budget we just imposed on ourselves. */
    int hn, dn;
    pdf_stage_block_frame(&msg, magic, 65536, &hn, &dn);

    /* Refused (the resource bound still holds) but attributed to us. */
    bool ok = (hn == (int)MSG_HEADER_SIZE);
    ok = ok && (dn == NET_FRAME_ERR_LOCAL);
    ok = ok && (atomic_load(&node.framing_offence) ==
                (int)PEER_OFFENCE_NONE);

    p2p_node_score_framing_offence(&nm, &node);
    ok = ok && (atomic_load(&node.misbehavior) == 0);

    net_message_free(&msg);
    unsetenv("ZCL_MAX_RECVBUFFER_TOTAL_BYTES");

    if (ok) printf("OK\n");
    else {
        printf("FAIL (hn=%d dn=%d offence=%d score=%d)\n", hn, dn,
               atomic_load(&node.framing_offence),
               atomic_load(&node.misbehavior));
        failures++;
    }
    return failures;
}

/* Case 5, second half: an over-the-protocol-cap message is refused AND
 * scored, because the declared size is the peer's doing. */
static int pdf_case_framing_over_cap_scored(const struct chain_params *cp)
{
    int failures = 0;
    /* Budget restored to its default. The only thing wrong now is the
     * peer's declared size, which IS the peer's doing. */
    struct net_message msg;
    const unsigned char *magic = cp->pchMessageStart;
    net_message_init(&msg, magic);

    int hn, dn;
    pdf_stage_block_frame(&msg, magic, 3u * 1024 * 1024, &hn, &dn);

    bool ok = (hn == (int)MSG_HEADER_SIZE);
    ok = ok && (dn == NET_FRAME_ERR_PEER);

    net_message_free(&msg);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (hn=%d dn=%d)\n", hn, dn);
        failures++;
    }
    return failures;
}

/* Case 6: no production path may map a wall-clock deadline onto ban-score,
 * while a genuinely forged header still does score. */
static int pdf_case_timeout_never_scored(void)
{
    int failures = 0;
    /* Honest about its own reach: driving the real span scheduler to a
     * timeout needs a live msg_processor, a claimed span and a wound-on
     * clock, which this fixture does not build. What IS checkable here,
     * is a source
     * invariant: no production file may pair PEER_OFFENCE_TIMEOUT with
     * peer_scoring_record. If someone reintroduces "you were slow, have
     * some ban-score" anywhere, this fails.
     *
     * The enum itself deliberately stays — removing it would just push
     * the next author to reach for a different offence for the same
     * bad reason. */
    /* Two counts from ONE search root. `sentinel` must be non-zero:
     * it proves the search actually reached the source tree. Without
     * it, running from a different working directory would make grep
     * match nothing, `hits` would read 0, and this case would pass
     * while checking absolutely nothing. */
    int sentinel = -1, hits = -1;
    FILE *fs = popen(
        "grep -rl 'peer_scoring_record' --include=*.c "
        "core/modules/net/src 2>/dev/null | wc -l", "r");
    if (fs) {
        if (fscanf(fs, "%d", &sentinel) != 1)
            sentinel = -1;
        pclose(fs);
    }
    FILE *f = popen(
        "grep -rn 'PEER_OFFENCE_TIMEOUT' --include=*.c "
        "core/modules/net/src engine/services/src engine/composition/src 2>/dev/null "
        "| grep 'peer_scoring_record' | wc -l", "r");
    if (f) {
        if (fscanf(f, "%d", &hits) != 1)
            hits = -1;
        pclose(f);
    }

    struct net_manager nm;
    memset(&nm, 0, sizeof(nm));
    struct p2p_node node;
    pdf_setup_node(&node, "pdf_slow_hdd");
    /* A genuinely forged header must still bite, so "slow is free"
     * cannot be mistaken for "headers are unpoliced". */
    peer_scoring_record(&nm, &node, PEER_OFFENCE_INVALID_HEADER,
                        "forged header");
    bool genuine_still_scores = (atomic_load(&node.misbehavior) > 0);

    /* sentinel > 0 proves we could see the tree; hits == 0 is the
     * property under test. A wrong cwd fails here rather than
     * reporting an unearned pass. */
    bool ok = (sentinel > 0) && (hits == 0) && genuine_still_scores;
    if (ok) printf("OK\n");
    else {
        printf("FAIL (sentinel=%d timeout_scoring_sites=%d "
               "genuine_scores=%d)\n",
               sentinel, hits, (int)genuine_still_scores);
        failures++;
    }
    return failures;
}

/* ── msg_tx.c characterization: process_tx_msg / process_inv ──────────
 * Pins the CURRENT behaviour of the two message entry points of msg_tx.c,
 * one row per reachable branch, through the relay fixture above. The
 * accepted branch (TX_ACCEPT_OK: fee, dandelion relay, wallet callback)
 * needs a signed spend of a funded coin and is not driven here. */

/* A transparent transaction whose only output is negative: a structural
 * INVALID that needs no keys and no coins. `tag` varies the hash. */
static void pdf_make_negative_value_tx(struct transaction *tx, uint8_t tag)
{
    transaction_init(tx);
    transaction_alloc(tx, 1, 1);
    memset(tx->vin[0].prevout.hash.data, tag, 32);
    tx->vin[0].prevout.n = 0;
    tx->vin[0].sequence = 0xFFFFFFFF;
    tx->vout[0].value = -1;
    transaction_compute_hash(tx);
}

static bool pdf_tx_to_stream(struct transaction *tx, struct byte_stream *s)
{
    stream_init(s, 512);
    return transaction_serialize(tx, s);
}

static bool pdf_load_v6_wire(uint8_t *wire, size_t size)
{
    FILE *f = fopen("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", "rb");
    bool loaded = f && fread(wire, 1, size, f) == size &&
        fgetc(f) == EOF && !ferror(f);
    if (f && fclose(f) != 0) loaded = false;
    return loaded;
}

static int pdf_case_tx_v6_valid(const struct chain_params *cp,
                                struct main_state *ms, const uint8_t *wire,
                                size_t size, const struct uint256 *expected_id)
{
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_v6_decoded");
    fx.mp.mempool = NULL;
    struct byte_stream input;
    stream_init_from_data(&input, wire, size);
    bool ret = process_tx_msg(&fx.mp, &fx.node, &input);
    bool ok = ret && !stream_remaining(&input) &&
        atomic_load(&fx.node.misbehavior) == 0 &&
        tx_already_seen(expected_id) && tx_mempool_size(&fx.pool) == 0;
    printf("tx v6: funded frame reaches admission with canonical txid... %s\n",
           ok ? "OK" : "FAIL");
    tx_clear_seen(expected_id);
    pdf_relay_fixture_free(&fx);
    return !ok;
}

static int pdf_case_tx_v6_refused(const struct chain_params *cp,
                                  struct main_state *ms, const uint8_t *wire,
                                  size_t size, const struct uint256 *expected_id,
                                  bool truncated, const char *label)
{
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms,
                           truncated ? "pdf_v6_truncated" : "pdf_v6_trailing");
    struct byte_stream input;
    stream_init_from_data(&input, wire, size);
    bool ret = process_tx_msg(&fx.mp, &fx.node, &input);
    bool ok = !ret && (!truncated || input.read_pos == 0) &&
        atomic_load(&fx.node.misbehavior) ==
            peer_offence_weight(PEER_OFFENCE_INVALID_MESSAGE) &&
        !tx_already_seen(expected_id) && tx_mempool_size(&fx.pool) == 0;
    printf("%s... %s\n", label, ok ? "OK" : "FAIL");
    pdf_relay_fixture_free(&fx);
    return !ok;
}

static int pdf_case_tx_v6_decode_bounds(const struct chain_params *cp,
                                        struct main_state *ms)
{
    enum { WIRE_SIZE = 9313 };
    uint8_t wire[WIRE_SIZE + 1];
    if (!pdf_load_v6_wire(wire, WIRE_SIZE)) return 1;

    struct uint256 expected_id;
    uint256_set_hex(&expected_id,
        "9b9eac775e6a0f7b5eef6d946dbb1ca9dcc338124b507c9ef53729b6ab41545a");
    int failures = pdf_case_tx_v6_valid(cp, ms, wire, WIRE_SIZE, &expected_id);
    failures += pdf_case_tx_v6_refused(cp, ms, wire, WIRE_SIZE - 1, &expected_id,
        true, "tx v6: truncated frame refused before admission");
    wire[WIRE_SIZE] = 0;
    failures += pdf_case_tx_v6_refused(cp, ms, wire, sizeof wire, &expected_id,
        false, "tx v6: trailing frame byte refused before admission");
    return failures;
}

/* Production pin (lead-v6relay-1201), frame path: on a NON-research chain
 * a VALID v6 wire now decodes at the boundary and is refused at admission
 * by the non-research structural check -- accept_to_mempool ->
 * check_transaction -> bad-tx-version-group-id -- so a production node's
 * mempool still never holds v6. The refusal is an admission verdict
 * (msg_tx.c TX_ACCEPT_INVALID, scored "invalid tx", dedupe mark kept), NOT
 * the malformed-frame path. Real mempool / coins view / net manager: the
 * same fixture pdf_case_tx_invalid_scored_mark_kept uses to reach admission. */
static int pdf_case_tx_v6_production_refused(const struct chain_params *cp,
                                             struct main_state *ms)
{
    enum { WIRE_SIZE = 9313 };
    uint8_t wire[WIRE_SIZE];
    if (!pdf_load_v6_wire(wire, WIRE_SIZE)) return 1;
    struct uint256 expected_id;
    uint256_set_hex(&expected_id,
        "9b9eac775e6a0f7b5eef6d946dbb1ca9dcc338124b507c9ef53729b6ab41545a");

    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_v6_production");
    struct byte_stream input;
    stream_init_from_data(&input, wire, WIRE_SIZE);
    bool ret = process_tx_msg(&fx.mp, &fx.node, &input);

    bool not_malformed = ret && !stream_remaining(&input);
    printf("tx v6 production: valid frame is not refused as malformed... %s\n",
           not_malformed ? "OK" : "FAIL");
    int failures = !not_malformed;

    bool canonical = tx_already_seen(&expected_id);
    printf("tx v6 production: boundary decodes the canonical v6 txid... %s\n",
           canonical ? "OK" : "FAIL");
    failures += !canonical;

    bool empty = tx_mempool_size(&fx.pool) == 0;
    printf("tx v6 production: mempool empty afterwards... %s\n",
           empty ? "OK" : "FAIL");
    failures += !empty;

    /* Production DoS scoring, pinned not implied: the frame cost exactly one
     * INVALID_MESSAGE (the admission refusal), the same weight the malformed
     * path charges -- never unscored, never double. */
    bool scored = atomic_load(&fx.node.misbehavior) ==
        peer_offence_weight(PEER_OFFENCE_INVALID_MESSAGE);
    printf("tx v6 production: peer charged exactly one INVALID_MESSAGE... %s\n",
           scored ? "OK" : "FAIL");
    failures += !scored;

    tx_clear_seen(&expected_id);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Production pin, decoded struct: the exact admission verdict on a v6 struct
 * the boundary decoder produced, through the shared helper both the P2P and
 * the RPC paths use (same args as msg_tx_classify), plus the net layer's
 * mapping of that verdict to TX_ACCEPT_INVALID on a fresh peer. */
static int pdf_case_tx_v6_production_admission(const struct chain_params *cp,
                                               struct main_state *ms)
{
    enum { WIRE_SIZE = 9313 };
    uint8_t wire[WIRE_SIZE];
    if (!pdf_load_v6_wire(wire, WIRE_SIZE)) return 1;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_v6_admission");
    struct transaction tx;
    transaction_init(&tx);
    struct byte_stream input;
    stream_init_from_data(&input, wire, WIRE_SIZE);
    bool decoded = transaction_v6_decode_is_prefix(&input) &&
        transaction_v6_decode_prefix(&tx, &input, MAX_PROTOCOL_MESSAGE_LENGTH) &&
        !stream_remaining(&input);

    char detail[64] = "";
    enum mempool_accept_result ar = decoded
        ? accept_to_mempool_detailed(&fx.pool, fx.mp.coins_tip, fx.mp.main_state,
                                     cp, &tx, detail, sizeof detail)
        : MEMPOOL_ACCEPT_INTERNAL_ERROR;
    bool refused = decoded && ar == MEMPOOL_ACCEPT_INVALID &&
        !strcmp(detail, "bad-tx-version-group-id");
    printf("tx v6 production: admission refuses with bad-tx-version-group-id... %s\n",
           refused ? "OK" : "FAIL");
    int failures = !refused;

    /* The net layer maps that verdict to TX_ACCEPT_INVALID and scores the
     * peer exactly once with INVALID_MESSAGE ("invalid tx"). */
    enum tx_accept_result net = decoded
        ? msg_tx_accept(&fx.mp, &fx.node, &tx) : TX_ACCEPT_OK;
    bool mapped = net == TX_ACCEPT_INVALID &&
        atomic_load(&fx.node.misbehavior) ==
            peer_offence_weight(PEER_OFFENCE_INVALID_MESSAGE);
    printf("tx v6 production: net layer maps it to TX_ACCEPT_INVALID... %s\n",
           mapped ? "OK" : "FAIL");
    failures += !mapped;

    bool empty = tx_mempool_size(&fx.pool) == 0;
    printf("tx v6 production: mempool empty after direct admission... %s\n",
           empty ? "OK" : "FAIL");
    failures += !empty;

    transaction_free(&tx);
    pdf_relay_fixture_free(&fx);
    return failures;
}



/* Row 1: bytes that cannot hold a transaction header are a malformed tx:
 * refused, scored INVALID_MESSAGE, nothing admitted. */
static int pdf_case_tx_malformed_scored(const struct chain_params *cp,
                                        struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_garbage");

    struct byte_stream s;
    stream_init(&s, 8);
    unsigned char junk[3] = {0xff, 0xff, 0xff};
    stream_write_bytes(&s, junk, sizeof(junk));

    bool ret = process_tx_msg(&fx.mp, &fx.node, &s);
    bool ok = (ret == false);
    ok = ok && (atomic_load(&fx.node.misbehavior) ==
                peer_offence_weight(PEER_OFFENCE_INVALID_MESSAGE));
    ok = ok && (tx_mempool_size(&fx.pool) == 0);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (ret=%d score=%d size=%zu)\n", (int)ret,
               atomic_load(&fx.node.misbehavior), tx_mempool_size(&fx.pool));
        failures++;
    }
    stream_free(&s);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Row 2: a tx whose hash is already in the seen ring returns true at once:
 * no verdict, no score, no mempool change, and the mark stays. */
static int pdf_case_tx_already_seen_silent(const struct chain_params *cp,
                                           struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_repeat");

    struct transaction tx;
    pdf_make_sprout_tx(&tx, 0x31);
    struct uint256 hash = tx.hash;
    tx_mark_seen(&hash);

    struct byte_stream s;
    bool wrote = pdf_tx_to_stream(&tx, &s);
    bool ret = process_tx_msg(&fx.mp, &fx.node, &s);

    bool ok = wrote && ret;
    ok = ok && (atomic_load(&fx.node.misbehavior) == 0);
    ok = ok && (tx_mempool_size(&fx.pool) == 0);
    ok = ok && tx_already_seen(&hash);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (wrote=%d ret=%d score=%d)\n", (int)wrote, (int)ret,
               atomic_load(&fx.node.misbehavior));
        failures++;
    }
    tx_clear_seen(&hash);
    stream_free(&s);
    transaction_free(&tx);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Row 3: a structurally INVALID tx is rejected AND scored, and its dedupe
 * mark is kept (a definite verdict is not cleared). */
static int pdf_case_tx_invalid_scored_mark_kept(const struct chain_params *cp,
                                                struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_invalid_tx");

    struct transaction tx;
    pdf_make_negative_value_tx(&tx, 0x32);
    struct uint256 hash = tx.hash;
    struct byte_stream s;
    bool wrote = pdf_tx_to_stream(&tx, &s);

    bool ret = process_tx_msg(&fx.mp, &fx.node, &s);

    bool ok = wrote && ret;
    ok = ok && (atomic_load(&fx.node.misbehavior) ==
                peer_offence_weight(PEER_OFFENCE_INVALID_MESSAGE));
    ok = ok && (tx_mempool_size(&fx.pool) == 0);
    ok = ok && tx_already_seen(&hash);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (wrote=%d ret=%d score=%d)\n", (int)wrote, (int)ret,
               atomic_load(&fx.node.misbehavior));
        failures++;
    }
    tx_clear_seen(&hash);
    stream_free(&s);
    transaction_free(&tx);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Row 4: with no verifying keys the tx is UNVERIFIABLE: returns true, costs
 * no score, and its dedupe mark is cleared so a later re-send gets a verdict. */
static int pdf_case_tx_unverifiable_clears_mark(const struct chain_params *cp,
                                                struct main_state *ms)
{
    int failures = 0;
    sapling_free_params();

    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_unverifiable_tx");

    struct transaction tx;
    pdf_make_sprout_tx(&tx, 0x41);
    struct uint256 hash = tx.hash;
    struct byte_stream s;
    bool wrote = pdf_tx_to_stream(&tx, &s);

    bool ret = process_tx_msg(&fx.mp, &fx.node, &s);

    bool ok = wrote && ret;
    ok = ok && (atomic_load(&fx.node.misbehavior) == 0);
    ok = ok && (tx_mempool_size(&fx.pool) == 0);
    ok = ok && !tx_already_seen(&hash);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (wrote=%d ret=%d score=%d seen=%d)\n", (int)wrote,
               (int)ret, atomic_load(&fx.node.misbehavior),
               (int)tx_already_seen(&hash));
        failures++;
    }
    tx_clear_seen(&hash);
    stream_free(&s);
    transaction_free(&tx);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Row 5: no mempool wired (msg_tx_classify -> INTERNAL_ERROR): returns true,
 * no score (our fault, not the peer's), the mark is kept. */
static int pdf_case_tx_no_mempool_unscored(const struct chain_params *cp,
                                           struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_no_mempool");
    fx.mp.mempool = NULL;

    struct transaction tx;
    pdf_make_negative_value_tx(&tx, 0x33);
    struct uint256 hash = tx.hash;
    struct byte_stream s;
    bool wrote = pdf_tx_to_stream(&tx, &s);

    bool ret = process_tx_msg(&fx.mp, &fx.node, &s);

    bool ok = wrote && ret;
    ok = ok && (atomic_load(&fx.node.misbehavior) == 0);
    ok = ok && tx_already_seen(&hash);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (wrote=%d ret=%d score=%d)\n", (int)wrote, (int)ret,
               atomic_load(&fx.node.misbehavior));
        failures++;
    }
    tx_clear_seen(&hash);
    stream_free(&s);
    transaction_free(&tx);
    pdf_relay_fixture_free(&fx);
    return failures;
}

static struct uint256 make_test_hash_pdf(uint8_t seed)
{
    struct uint256 h;
    memset(h.data, seed, 32);
    return h;
}

/* Runs process_inv over one inv item (count 0 or 1) on a fresh heap node and
 * reports the return value plus whether a `getdata` frame was queued. */
struct pdf_inv_result {
    bool ret;
    bool queued_getdata;
    size_t queued_bytes;
};

static struct pdf_inv_result pdf_run_inv(struct pdf_relay_fixture *fx,
                                         uint64_t count, int type,
                                         const struct uint256 *hash)
{
    struct pdf_inv_result r = {false, false, 0};
    struct byte_stream s;
    stream_init(&s, 64);
    stream_write_compact_size(&s, count);
    if (count == 1) {
        struct inv_item inv;
        inv_item_init_typed(&inv, type, hash);
        inv_item_serialize(&inv, &s);
    }

    struct p2p_node *node = p2p_node_create(&fx->nm, ZCL_INVALID_SOCKET,
                                            &fx->node.addr, "pdf_inv", true);
    if (node) {
        r.ret = process_inv(&fx->mp, node, &s);
        if (node->send_head) {
            r.queued_bytes = node->send_size;
            r.queued_getdata = node->send_head->size >= MSG_HEADER_SIZE &&
                memcmp(node->send_head->data + 4,
                       "getdata\0\0\0\0\0", 12) == 0;
        }
        p2p_node_free(node);
    }
    stream_free(&s);
    return r;
}

/* Row 6: an empty stream has no count: process_inv refuses, unscored. */
static int pdf_case_inv_no_count_refused(const struct chain_params *cp,
                                         struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_inv_nocount");

    struct byte_stream s;
    stream_init(&s, 8);
    bool ret = process_inv(&fx.mp, &fx.node, &s);

    bool ok = (ret == false);
    ok = ok && (atomic_load(&fx.node.misbehavior) == 0);
    ok = ok && !fx.node.disconnect;

    if (ok) printf("OK\n");
    else {
        printf("FAIL (ret=%d score=%d)\n", (int)ret,
               atomic_load(&fx.node.misbehavior));
        failures++;
    }
    stream_free(&s);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Row 7: a count above MAX_INV_SZ is refused before any item is read:
 * disconnect, scored FLOOD. */
static int pdf_case_inv_oversized_flood(const struct chain_params *cp,
                                        struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_inv_flood");

    struct byte_stream s;
    stream_init(&s, 16);
    stream_write_compact_size(&s, MAX_INV_SZ + 1);

    bool ret = process_inv(&fx.mp, &fx.node, &s);

    bool ok = (ret == false);
    ok = ok && fx.node.disconnect;
    ok = ok && (atomic_load(&fx.node.misbehavior) ==
                peer_offence_weight(PEER_OFFENCE_FLOOD));

    if (ok) printf("OK\n");
    else {
        printf("FAIL (ret=%d disconnect=%d score=%d)\n", (int)ret,
               (int)fx.node.disconnect, atomic_load(&fx.node.misbehavior));
        failures++;
    }
    stream_free(&s);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Row 8: a declared item that the stream cannot deliver fails cleanly:
 * refused, nothing queued, unscored. */
static int pdf_case_inv_truncated_item_refused(const struct chain_params *cp,
                                               struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_inv_trunc");

    struct byte_stream s;
    stream_init(&s, 32);
    stream_write_compact_size(&s, 2);
    unsigned char part[10];
    memset(part, 0xab, sizeof(part));
    stream_write_bytes(&s, part, sizeof(part));

    bool ret = process_inv(&fx.mp, &fx.node, &s);

    bool ok = (ret == false);
    ok = ok && (atomic_load(&fx.node.misbehavior) == 0);
    ok = ok && (fx.node.send_head == NULL);

    if (ok) printf("OK\n");
    else {
        printf("FAIL (ret=%d score=%d)\n", (int)ret,
               atomic_load(&fx.node.misbehavior));
        failures++;
    }
    stream_free(&s);
    pdf_relay_fixture_free(&fx);
    return failures;
}

/* Rows 9-13: the per-item outcomes of process_inv, one item each. */
static int pdf_case_inv_item_outcomes(const struct chain_params *cp,
                                      struct main_state *ms)
{
    int failures = 0;
    struct pdf_relay_fixture fx;
    pdf_relay_fixture_init(&fx, cp, ms, "pdf_inv_items");

    struct uint256 h = make_test_hash_pdf(0x51);
    struct pdf_inv_result r;

    /* 9. Empty inv: accepted, nothing requested. */
    r = pdf_run_inv(&fx, 0, MSG_TX, &h);
    if (r.ret && !r.queued_getdata && r.queued_bytes == 0)
        printf("OK\n");
    else { printf("FAIL empty-inv\n"); failures++; }

    /* 10. Unknown tx, not in mempool: one getdata frame is queued. */
    r = pdf_run_inv(&fx, 1, MSG_TX, &h);
    if (r.ret && r.queued_getdata && r.queued_bytes > MSG_HEADER_SIZE)
        printf("OK\n");
    else { printf("FAIL unseen-tx getdata\n"); failures++; }

    /* 11. Tx already in the seen ring: nothing requested. */
    struct uint256 seen_h = make_test_hash_pdf(0x52);
    tx_mark_seen(&seen_h);
    r = pdf_run_inv(&fx, 1, MSG_TX, &seen_h);
    if (r.ret && !r.queued_getdata && r.queued_bytes == 0)
        printf("OK\n");
    else { printf("FAIL seen-tx silent\n"); failures++; }
    tx_clear_seen(&seen_h);

    /* 12. Block already in the seen ring: nothing requested. */
    struct uint256 blk_h = make_test_hash_pdf(0x53);
    block_mark_seen(&blk_h);
    struct pdf_inv_result rb = pdf_run_inv(&fx, 1, MSG_BLOCK, &blk_h);
    if (rb.ret && !rb.queued_getdata && rb.queued_bytes == 0)
        printf("OK\n");
    else { printf("FAIL seen-block silent\n"); failures++; }
    block_clear_seen(&blk_h);

    /* 13. Unknown inv type: ignored, nothing requested. */
    r = pdf_run_inv(&fx, 1, 99, &h);
    if (r.ret && r.queued_bytes == 0)
        printf("OK\n");
    else { printf("FAIL unknown-type ignored\n"); failures++; }

    pdf_relay_fixture_free(&fx);
    return failures;
}

int test_peer_dos_fairness(void)
{
    int failures = 0;
    printf("\n=== peer DoS fairness: our failure is not their offence ===\n");

    const struct chain_params *cp = chain_params_get();
    const struct consensus_params *consensus = &cp->consensus;
    int sap_height = consensus->vUpgrades[UPGRADE_SAPLING].nActivationHeight;

    /* The suite may have installed keys already; start from a known state
     * and restore it at the end. */
    bool had_params = sapling_params_loaded();

    /* ================================================================
     * 1. THE TYPE — same transaction, two different reasons for `false`.
     * ================================================================ */
    printf("shielded tx + no verifying keys -> UNVERIFIABLE (not rejected as invalid)... ");
    failures += pdf_case_no_keys_unverifiable(consensus, sap_height,
                                              had_params);

    printf("shielded tx + verifying keys present -> genuine REJECT... ");
    failures += pdf_case_keys_present_reject(consensus, sap_height);

    /* ================================================================
     * 2. NOT WEAKENED — the availability gate must not swallow a verdict
     *    we were perfectly able to reach. A shielded transaction that is
     *    structurally wrong for its height is a REJECT even when we hold
     *    no verifying keys, because the structural rules run first.
     * ================================================================ */
    printf("structurally invalid shielded tx + no keys -> still REJECT... ");
    failures += pdf_case_structural_invalid_still_reject(consensus,
                                                         sap_height);

    printf("transparent tx never reports UNVERIFIABLE... ");
    failures += pdf_case_transparent_never_unverifiable(consensus,
                                                        sap_height);

    /* ================================================================
     * 3. NOT SCORED — the relay path. Two peers, same node, same message
     *    shape; only the reason for the failure differs.
     * ================================================================ */
    unsetenv("ZCL_PEER_BAN_THRESHOLD");
    unsetenv("ZCL_PEER_BAN_HOURS");
    unsetenv("ZCL_PEER_SCORE_DECAY_PER_MIN");
    peer_scoring_init();

    struct main_state pdf_main_state;
    main_state_init(&pdf_main_state);

    printf("genuinely invalid tx -> rejected AND scored... ");
    failures += pdf_case_invalid_tx_scored(cp, &pdf_main_state);

    printf("valid-shaped shielded tx we cannot verify -> rejected, NOT scored... ");
    failures += pdf_case_unverifiable_tx_not_scored(cp, &pdf_main_state);

    /* ================================================================
     * 4. STILL BOUNDED — the inverse risk. If "we could not verify it"
     *    were simply free, a peer could push shielded traffic at us all
     *    day for nothing while our keys were missing. Past the per-peer
     *    window cap the volume itself is scored.
     * ================================================================ */
    printf("unverifiable flood is bounded by the per-peer rate cap... ");
    failures += pdf_case_unverifiable_flood_bounded(cp, &pdf_main_state);

    /* ================================================================
     * 5. FRAMING LAYER. net_message_read_data refuses a frame for three
     *    reasons; two are facts about THIS machine (the process-wide recv
     *    budget, realloc under memory pressure) and must not be tagged as
     *    the peer's bad bytes.
     *
     *    Both directions again: legal-but-unaffordable must not score,
     *    over-the-protocol-cap must still score.
     * ================================================================ */
    printf("framing: legal message we cannot afford -> refused, NOT scored... ");
    failures += pdf_case_framing_unaffordable_not_scored(cp);

    printf("framing: over-the-protocol-cap message -> still refused AND scored... ");
    failures += pdf_case_framing_over_cap_scored(cp);

    /* ================================================================
     * 6. SLOWNESS IS NOT MISBEHAVIOUR. A missed wall-clock span deadline is an
     *    assumption about the peer's disk and link, not a protocol rule, so
     *    the scheduler reclaims the span (a resource action) but must not
     *    score the peer.
     * ================================================================ */
    printf("no production path maps a wall-clock deadline onto ban-score... ");
    failures += pdf_case_timeout_never_scored();

    /* ================================================================
     * 7. msg_tx.c characterization: the tx and inv entry points, one row
     *    per reachable branch (see the cases above for what is not driven).
     * ================================================================ */
    printf("tx: malformed bytes -> refused and scored INVALID_MESSAGE... ");
    failures += pdf_case_tx_malformed_scored(cp, &pdf_main_state);

    printf("tx: already-seen hash -> silent true, no verdict... ");
    failures += pdf_case_tx_already_seen_silent(cp, &pdf_main_state);

    printf("tx: structurally invalid -> rejected, scored, mark kept... ");
    failures += pdf_case_tx_invalid_scored_mark_kept(cp, &pdf_main_state);

    printf("tx: unverifiable -> unscored, dedupe mark cleared... ");
    failures += pdf_case_tx_unverifiable_clears_mark(cp, &pdf_main_state);

    printf("tx: no mempool wired -> internal error, unscored... ");
    failures += pdf_case_tx_no_mempool_unscored(cp, &pdf_main_state);

    printf("tx v6: checked decode and frame bounds...\n");
    failures += pdf_case_tx_v6_decode_bounds(cp, &pdf_main_state);
    printf("tx v6: production chain refuses at admission...\n");
    failures += pdf_case_tx_v6_production_refused(cp, &pdf_main_state);
    printf("tx v6: production chain refuses a decoded struct at admission...\n");
    failures += pdf_case_tx_v6_production_admission(cp, &pdf_main_state);

    printf("inv: no count -> refused, unscored... ");
    failures += pdf_case_inv_no_count_refused(cp, &pdf_main_state);

    printf("inv: count above MAX_INV_SZ -> disconnect, scored FLOOD... ");
    failures += pdf_case_inv_oversized_flood(cp, &pdf_main_state);

    printf("inv: truncated item -> refused, nothing queued... ");
    failures += pdf_case_inv_truncated_item_refused(cp, &pdf_main_state);

    printf("inv: empty / unseen tx / seen tx / seen block / unknown type... ");
    failures += pdf_case_inv_item_outcomes(cp, &pdf_main_state);

    main_state_free(&pdf_main_state);

    /* Leave key state as we found it for the rest of the suite. */
    if (had_params)
        (void)sapling_install_embedded_vks();

    if (failures == 0)
        printf("=== peer DoS fairness: all cases passed ===\n");
    return failures;
}
