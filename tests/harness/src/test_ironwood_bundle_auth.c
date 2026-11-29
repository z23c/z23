/* purpose: Check Ironwood bundle cryptographic authentication on public wire fixtures. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "controllers/ironwood_bundle_auth.h"
#include "base/safe_alloc.h"
#include "base/serialize_le.h"
#include "core/serialize.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_decode.h"
#include "primitives/transaction_v6_wire.h"
#include "sapling/params_vk_embedded.h"
#include "sapling/sapling.h"
#include "services/ironwood_verification_setup.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "bundle auth line %d: %s\n", __LINE__, #x); return 1; } } while (0)
/* Verify the other side of the public mixed-pool fixtures using the same v6
 * signing digest as Ironwood. Chain anchors and unspentness require a node. */
static int check_sapling_bundle(const struct transaction *tx, uint32_t branch,
                                int64_t sapling_balance, int64_t ironwood_balance, bool negative)
{
    struct uint256 digest;
    struct sighash_type all = {.raw = SIGHASH_ALL};
    CHECK(tx->num_shielded_spend == 1 && tx->value_balance == sapling_balance &&
          tx->ironwood_value_balance == ironwood_balance && !tx->num_vin && !tx->num_vout);
    CHECK(transaction_v6_sighash(tx, NULL, 0, NOT_AN_INPUT, all, NULL, 0, branch, &digest));
    struct sapling_verification_ctx ctx;
    sapling_verification_ctx_init(&ctx);
    const struct spend_description *spend = tx->v_shielded_spend;
    CHECK(sapling_check_spend(&ctx, spend->cv.data, spend->anchor.data,
        spend->nullifier.data, spend->rk.data, spend->zkproof, spend->spend_auth_sig, digest.data));
    for (size_t i = 0; i < tx->num_shielded_output; i++) {
        const struct output_description *output = &tx->v_shielded_output[i];
        CHECK(sapling_check_output(&ctx, output->cv.data, output->cm.data,
            output->ephemeral_key.data, output->zkproof));
    }
    CHECK(sapling_final_check(&ctx, tx->value_balance, tx->binding_sig, digest.data));
    if (negative) {
        digest.data[0] ^= 1;
        CHECK(!sapling_final_check(&ctx, tx->value_balance, tx->binding_sig, digest.data));
    }
    return 0;
}

static int check_fixture(const char *path, size_t size, int64_t amount,
                         uint64_t sapling_outputs, uint8_t flags, uint32_t branch)
{
    uint8_t wire[11518];
    CHECK(size <= sizeof wire);
    FILE *f = fopen(path, "rb");
    CHECK(f);
    bool loaded = fread(wire, 1, size, f) == size && fgetc(f) == EOF && !ferror(f);
    CHECK(fclose(f) == 0 && loaded);
    struct v6_wire_view view;
    CHECK(v6_core_parse(wire, size, &view) == V6_WIRE_OK);
    CHECK(view.ironwood.count == 2 && view.inputs == 0);
    CHECK(view.outputs == 0 && view.orchard.count == 0 && view.sapling_outputs.count == sapling_outputs);
    CHECK(view.ironwood.flags.size == 1 && view.ironwood.flags.data[0] == flags);
    struct zcl_result r = ironwood_bundle_authenticate(wire, size, NULL, 0);
    if (!r.ok) fprintf(stderr, "valid Ironwood bundle refused: %s\n", r.message);
    CHECK(r.ok);

    struct transaction tx;
    struct byte_stream stream;
    stream_init_from_data(&stream, wire, size);
    CHECK(transaction_v6_decode_prefix(&tx, &stream, size) && !stream_remaining(&stream));
    CHECK(zcl_read_u32_le(view.header.data + 8) == branch);
    CHECK(check_sapling_bundle(&tx, branch, amount, -amount, true) == 0);
    const struct ironwood_verification_setup *setup = ironwood_postnu63_verification_setup();
    r = ironwood_bundle_authenticate_checked(&tx, branch, NULL, 0, setup);
    if (!r.ok) fprintf(stderr, "checked Ironwood bundle refused: %s\n", r.message);
    CHECK(r.ok);
    CHECK(!ironwood_bundle_authenticate_checked(&tx, branch ^ 1, NULL, 0, setup).ok);
    CHECK(!ironwood_bundle_authenticate_checked(&tx, branch, NULL, 0, NULL).ok);
    int foreign = 0;
    CHECK(!ironwood_bundle_authenticate_checked(&tx, branch, NULL, 0,
        (const struct ironwood_verification_setup *)&foreign).ok);
    struct transaction_v6_prevout unexpected_checked = {0};
    CHECK(!ironwood_bundle_authenticate_checked(&tx, branch, &unexpected_checked, 1, setup).ok);
    CHECK(!ironwood_bundle_authenticate_checked(&tx, branch, &unexpected_checked, 0, setup).ok);
    transaction_free(&tx);

    struct v6_action_view action;
    CHECK(v6_core_bundle_action(&view.ironwood, 0, &action));
    size_t spend = (size_t)(action.signature.data - wire);
    size_t binding = (size_t)(view.ironwood.binding_signature.data - wire);
    size_t proof = (size_t)(view.ironwood.proof.data - wire) + view.ironwood.proof.size - 32;
    wire[spend] ^= 1;
    CHECK(!ironwood_bundle_authenticate(wire, size, NULL, 0).ok);
    wire[spend] ^= 1;
    wire[binding] ^= 1;
    CHECK(!ironwood_bundle_authenticate(wire, size, NULL, 0).ok);
    wire[binding] ^= 1;
    wire[proof] ^= 1;
    CHECK(!ironwood_bundle_authenticate(wire, size, NULL, 0).ok);
    wire[proof] ^= 1;
    CHECK(!ironwood_bundle_authenticate(wire, size - 1, NULL, 0).ok);
    struct v6_prevout unexpected = {0};
    CHECK(!ironwood_bundle_authenticate(wire, size, &unexpected, 1).ok);
    zcl_alloc_fault_fail_next("ironwood bundle commitments");
    r = ironwood_bundle_authenticate(wire, size, NULL, 0);
    zcl_alloc_fault_clear();
    CHECK(!r.ok);
    return 0;
}

static int check_funded_prevout(void)
{
    uint8_t wire[9313];
    FILE *f = fopen("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", "rb");
    CHECK(f);
    bool loaded = fread(wire, 1, sizeof wire, f) == sizeof wire &&
        fgetc(f) == EOF && !ferror(f);
    CHECK(fclose(f) == 0 && loaded);
    struct transaction tx;
    struct byte_stream stream;
    stream_init_from_data(&stream, wire, sizeof wire);
    CHECK(transaction_v6_decode_prefix(&tx, &stream, sizeof wire) &&
        !stream_remaining(&stream) && tx.num_vin == 1);
    struct v6_wire_view view;
    CHECK(v6_core_parse(wire, sizeof wire, &view) == V6_WIRE_OK);
    uint32_t branch = zcl_read_u32_le(view.header.data + 8);
    uint8_t script[25] = {
        0x76, 0xa9, 0x14, 0x79, 0xb0, 0x00, 0x88, 0x76, 0x26, 0xb2, 0x94, 0xa9, 0x14,
        0x50, 0x1a, 0x4c, 0xd2, 0x26, 0xb5, 0x8b, 0x23, 0x59, 0x83, 0x88, 0xac
    };
    struct transaction_v6_prevout prevout = {1250000000, script, sizeof script};
    const struct ironwood_verification_setup *setup = ironwood_postnu63_verification_setup();
    struct zcl_result r = ironwood_bundle_authenticate_checked(&tx, branch, &prevout, 1, setup);
    if (!r.ok) fprintf(stderr, "funded checked Ironwood bundle refused: %s\n", r.message);
    CHECK(r.ok);
    --prevout.amount;
    CHECK(!ironwood_bundle_authenticate_checked(&tx, branch, &prevout, 1, setup).ok);
    ++prevout.amount;
    script[3] ^= 1;
    CHECK(!ironwood_bundle_authenticate_checked(&tx, branch, &prevout, 1, setup).ok);
    script[3] ^= 1;
    transaction_free(&tx);
    return 0;
}

/* Public test-key fixture: bundle cryptography only, not coinbase admission. */
static int check_release2_coinbase(void)
{
    uint8_t wire[6054];
    FILE *f = fopen("tests/fixtures/ironwood/direct-reward-note.v6", "rb");
    CHECK(f);
    bool loaded = fread(wire, 1, sizeof wire, f) == sizeof wire &&
        fgetc(f) == EOF && !ferror(f);
    CHECK(fclose(f) == 0 && loaded);
    struct v6_wire_view view;
    CHECK(v6_core_parse(wire, sizeof wire, &view) == V6_WIRE_OK);
    CHECK(view.inputs == 1 && view.outputs == 0 && view.ironwood.count == 1);
    CHECK(zcl_read_u32_le(view.header.data + 8) == UINT32_C(0x3011b17a));
    struct transaction tx;
    struct byte_stream stream;
    stream_init_from_data(&stream, wire, sizeof wire);
    CHECK(transaction_v6_decode_prefix(&tx, &stream, sizeof wire) &&
        !stream_remaining(&stream) && tx.num_vin == 1 && outpoint_is_null(&tx.vin[0].prevout));
    const struct ironwood_verification_setup *setup = ironwood_postnu63_verification_setup();
    struct zcl_result r = ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x3011b17a), NULL, 0, setup);
    if (!r.ok) fprintf(stderr, "release-2 coinbase bundle refused: %s\n", r.message);
    CHECK(r.ok);
    CHECK(!ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x37a5165b), NULL, 0, setup).ok);
    struct transaction_v6_prevout unexpected = {0};
    CHECK(!ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x3011b17a), &unexpected, 1, setup).ok);
    CHECK(!ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x3011b17a), &unexpected, 0, setup).ok);
    tx.vin[0].prevout.n = 0; /* The retained wire remains a coinbase. */
    CHECK(!ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x3011b17a), &unexpected, 1, setup).ok);
    outpoint_set_null(&tx.vin[0].prevout);
    struct v6_action_view action;
    CHECK(v6_core_bundle_action(&view.ironwood, 0, &action));
    size_t spend = (size_t)(action.signature.data - wire);
    size_t binding = (size_t)(view.ironwood.binding_signature.data - wire);
    size_t proof = (size_t)(view.ironwood.proof.data - wire) + view.ironwood.proof.size - 32;
    tx.v6_wire.data[spend] ^= 1;
    CHECK(!ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x3011b17a), NULL, 0, setup).ok);
    tx.v6_wire.data[spend] ^= 1;
    tx.v6_wire.data[binding] ^= 1;
    CHECK(!ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x3011b17a), NULL, 0, setup).ok);
    tx.v6_wire.data[binding] ^= 1;
    tx.v6_wire.data[proof] ^= 1;
    CHECK(!ironwood_bundle_authenticate_checked(&tx, UINT32_C(0x3011b17a), NULL, 0, setup).ok);
    tx.v6_wire.data[proof] ^= 1;
    transaction_free(&tx);
    return 0;
}

/* Public reference wires from librustzcash 84ce70bda7502efb09d978f95c0da007d168efa6
 * with a private Release2 domain fixture adaptation. Alice used synthetic
 * 200000-zatoshi Sapling funding to pay 180000 zatoshis into Ironwood; Bob
 * reopened his file-backed wallet and constructed the recipient spend.
 * Component checks do not establish note linkage, chain state, or admission. */
static int check_reference_fixture(const char *path, size_t size, bool payment)
{
    uint8_t wire[11518];
    CHECK(size <= sizeof wire);
    FILE *f = fopen(path, "rb");
    CHECK(f);
    bool loaded = fread(wire, 1, size, f) == size && fgetc(f) == EOF && !ferror(f);
    CHECK(fclose(f) == 0 && loaded);
    struct v6_wire_view view;
    CHECK(v6_core_parse(wire, size, &view) == V6_WIRE_OK);
    CHECK(zcl_read_u32_le(view.header.data + 8) == UINT32_C(0x3011b17a));
    CHECK(view.inputs == 0 && view.outputs == 0 && view.orchard.count == 0);
    CHECK(view.ironwood.count == 2);
    CHECK(view.sapling_spends.count == (payment ? 1U : 0U));
    CHECK(view.sapling_outputs.count == (payment ? 2U : 0U));
    CHECK(zcl_read_i64_le(view.ironwood.value_balance.data) == (payment ? -180000 : 10000));
    struct transaction tx;
    struct byte_stream stream;
    stream_init_from_data(&stream, wire, size);
    CHECK(transaction_v6_decode_prefix(&tx, &stream, size) && !stream_remaining(&stream));
    CHECK(tx.version == 6);
    if (payment) CHECK(check_sapling_bundle(&tx, UINT32_C(0x3011b17a), 200000, -180000, false) == 0);
    const struct ironwood_verification_setup *setup = ironwood_postnu63_verification_setup();
    struct zcl_result r = ironwood_bundle_authenticate_checked(
        &tx, UINT32_C(0x3011b17a), NULL, 0, setup);
    if (!r.ok) fprintf(stderr, "reference Ironwood bundle refused: %s\n", r.message);
    CHECK(r.ok);
    transaction_free(&tx);
    return 0;
}

int test_ironwood_bundle_auth(void)
{
    CHECK(sapling_install_embedded_vks());
    CHECK(check_reference_fixture("tests/fixtures/ironwood/release2-reference-migration.v6", 11518, true) == 0);
    CHECK(check_reference_fixture("tests/fixtures/ironwood/release2-reference-recipient-spend.v6", 9166, false) == 0);
    CHECK(check_fixture("tests/fixtures/ironwood/postnu63-two-action-payment.bin", 11518,
        200000, 2, 7, UINT32_C(0x37a5165b)) == 0);
    CHECK(check_fixture("tests/fixtures/ironwood/postnu63-ballot-v6.bin", 9622,
        200000, 0, 7, UINT32_C(0x37a5165b)) == 0);
    CHECK(check_fixture("tests/fixtures/ironwood/holder-five-output-only.v6", 9622,
        500000000, 0, 6, UINT32_C(0x3011b17a)) == 0);
    CHECK(check_funded_prevout() == 0);
    CHECK(check_release2_coinbase() == 0);
    return 0;
}
