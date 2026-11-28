/* purpose: Check public prepared note commitments against upstream vectors. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "services/ironwood_note_commitment.h"
#include "services/ironwood_diversify_hash.h"
#include "base/hex.h"
#include "primitives/transaction_v6_wire.h"
#include <stdio.h>
#include <string.h>

/* Independent Orchard 0.16.0 / sinsemilla 0.2.0 / pasta_curves 0.6.0
 * prepared-input oracle: gd=generator, pkd=2*generator, rho=7, psi=11,
 * rcm=5, value=1250000000. All inputs are public synthetic values.
 * Oracle source SHA256 4bc275f925a847a695d93be86b424f0f5fbbdfd515bc9c3ddd51c29bc06b1ab7;
 * lock SHA256 7977b0d9894e961585ab192ec11d96029fdbcadc440a37680ed0e6505dfe4704. */
static bool fixture(struct ironwood_note_commitment_public *in, uint8_t expected[32])
{
    memset(in, 0, sizeof *in);
    in->value = 1250000000;
    in->rho[0] = 7; in->psi[0] = 11; in->rcm[0] = 5;
    return zcl_hex_decode("00000000ed302d991bf94c09fc98462200000000000000000000000000000040", in->gd, 32) &&
        zcl_hex_decode("030000b067c50313fcac1144eee2fe0e0000000000000000000000000000001c", in->pkd, 32) &&
        zcl_hex_decode("d616e31cc8e92456641d355d27867e242c56b0ccc59e43bc4b0ecb429b9ae623", expected, 32);
}
static bool changed_rejected(struct ironwood_note_commitment_public *in, const uint8_t expected[32])
{
    uint8_t out[32], wrong[32];
    uint8_t changed[32];
    if (!zcl_hex_decode("30c2150e82ff977563e85421e74547ebfe734650cf8941668120b2cf59baa928", changed, 32)) return false;
    ++in->value;
    bool ok = ironwood_note_commitment_compute_public(in, out).ok && !memcmp(out, changed, 32) && memcmp(out, expected, 32);
    --in->value;
    memcpy(wrong, expected, 32); wrong[0] ^= 1;
    return ok && ironwood_note_commitment_compute_public(in, out).ok && memcmp(out, wrong, 32);
}
static bool invalid_rejected(struct ironwood_note_commitment_public *in)
{
    uint8_t out[32], before[32];
    memset(out, 0xa5, sizeof out); memcpy(before, out, sizeof out);
    memset(in->rho, 0xff, 32);
    if (ironwood_note_commitment_compute_public(in, out).ok || memcmp(out, before, 32)) return false;
    memset(in->rho, 0, 32); in->rho[0] = 7;
    memset(in->gd, 0, 32);
    if (ironwood_note_commitment_compute_public(in, out).ok || memcmp(out, before, 32)) return false;
    uint8_t expected[32];
    if (!fixture(in, expected)) return false;
    memset(in->rcm, 0xff, 32);
    return !ironwood_note_commitment_compute_public(in, out).ok && !memcmp(out, before, 32);
}
/* Orchard 0.16 decrypts the public synthetic H144 reward and derives these
 * prepared values; native compares the result to the actual action cmx.
 * Oracle source SHA256 c5367e48058298eae33910fccea9a3be562c5d4963920149aebac3bd11b8601d,
 * lock aa7a18398626c85fdb8cf35c15e876b6c8a1a84ccdd885c7cd7339c975b66e26;
 * reward wire SHA256 e5595701e68f6de986cae48161aa05042bf4b1c78b31b8206606934181c44143.
 * The prepared values are public fixture data, not a wallet derivation. */
static bool direct_prepared(struct ironwood_note_commitment_public *in)
{
    memset(in, 0, sizeof *in);
    in->value = 1250000000;
    return zcl_hex_decode("b95dc703ea442cae0d299cdb3a4766c663a255b6058d01217257492833901e82", in->gd, 32) &&
        zcl_hex_decode("a75c17c3a668a97f0d6a8c5ce164a518ea9ba9a50ea75191fd861b0ff10e62b0", in->pkd, 32) &&
        zcl_hex_decode("d786245b3ebf8c0664562a12274c524fca17555847dccd9c808430dfb0d4a905", in->rho, 32) &&
        zcl_hex_decode("7be4b6a6be76326fcf077f01e2870c44b0861ee5748fee4a217af878c84d2f2f", in->psi, 32) &&
        zcl_hex_decode("bfe702aabd01887ce663057982b2d95942d4e7f61701dc8c70ea92cd2c7b3a1c", in->rcm, 32);
}
/* The agreement group checks that native AEAD decryption yields this exact
 * public test seed; Orchard independently derived the expected psi/rcm.
 * Oracle source SHA256 d03eef0fde5b8aaccc81d52d5654cdf65e40bbcbcf452a3cc81a04bb7f4de669,
 * result SHA256 f4a756addd3888102836f3be71428623e130c74cee7daf3100b37bd272b8ba1e. */
static bool direct_derived(const struct ironwood_note_commitment_public *expected,
    struct ironwood_note_commitment_public *out, struct ironwood_note_commitment_public *changed)
{
    uint8_t seed[32], changed_rcm[32];
    if (!zcl_hex_decode("58a30638710c0cf44bfd4ef35de1c01fca398b05b694ea6c46284c55be529e9a",seed,32) ||
        !zcl_hex_decode("baa0b4eabf4d3d054be08e2bec9259ac79312e06d6463d182f44b3b58a28d43d",changed_rcm,32)) return false;
    struct ironwood_note_commitment_public derived = *expected;
    memset(derived.psi, 0, 32); memset(derived.rcm, 0, 32);
    if (!ironwood_note_derive_public(&derived,seed,&derived).ok ||
        memcmp(derived.psi,expected->psi,32) || memcmp(derived.rcm,expected->rcm,32)) return false;
    *out = derived;
    ++derived.value;
    if (!ironwood_note_derive_public(&derived,seed,&derived).ok ||
        memcmp(derived.psi,expected->psi,32) || memcmp(derived.rcm,changed_rcm,32)) return false;
    *changed = derived;
    struct ironwood_note_commitment_public before;
    memcpy(&before,&derived,sizeof before);
    memset(derived.rho,0xff,32);
    struct ironwood_note_commitment_public invalid;
    memcpy(&invalid,&derived,sizeof invalid);
    if (ironwood_note_derive_public(&derived,seed,&derived).ok || memcmp(&derived,&invalid,sizeof invalid)) return false;
    memcpy(&derived,&before,sizeof derived);
    memset(derived.gd,0,32);
    memcpy(&invalid,&derived,sizeof invalid);
    return !ironwood_note_derive_public(&derived,seed,&derived).ok && !memcmp(&derived,&invalid,sizeof invalid);
}
static bool direct_action(uint8_t wire[7000], struct v6_action_view *action)
{
    FILE *f = fopen("tests/fixtures/ironwood/direct-reward-note.v6", "rb");
    if (!f) return false;
    size_t n = fread(wire, 1, 7000, f);
    bool ok = !ferror(f) && feof(f) && n == 6054;
    if (fclose(f)) ok = false;
    struct v6_wire_view view;
    return ok && v6_core_parse(wire,n,&view)==V6_WIRE_OK && view.ironwood.count==1 &&
        v6_core_bundle_action(&view.ironwood,0,action);
}
static bool direct_reward_commitment(void)
{
    uint8_t wire[7000], computed[32], changed[32];
    struct v6_action_view action;
    struct ironwood_note_commitment_public in, derived, altered;
    if (!direct_action(wire,&action) || !direct_prepared(&in) || !direct_derived(&in,&derived,&altered) ||
        memcmp(in.rho,action.nullifier.data,32)) return false;
    if (!ironwood_note_commitment_compute_public(&derived,computed).ok || memcmp(computed,action.cmx.data,32)) return false;
    if (!ironwood_note_commitment_compute_public(&altered,changed).ok || !memcmp(changed,action.cmx.data,32)) return false;
    memcpy(changed,action.cmx.data,32); changed[0] ^= 1;
    return memcmp(computed,changed,32) != 0;
}
static bool diversify_fields(void);
static bool diversify_swu(void);
static bool diversify_point(void);
int test_ironwood_note_commitment(void)
{
    struct ironwood_note_commitment_public in;
    uint8_t expected[32], out[32];
    bool ok = fixture(&in, expected) && ironwood_note_commitment_compute_public(&in, out).ok &&
        !memcmp(out, expected, 32) && changed_rejected(&in, expected) && invalid_rejected(&in) &&
        direct_reward_commitment() && diversify_fields() && diversify_swu() && diversify_point();
    if (!ok) fprintf(stderr, "Ironwood prepared note commitment fixture failed\n");
    return ok ? 0 : 1;
}

/* pasta_curves 0.6.0 XMD inputs, reduced by its FromUniformBytes. All
 * diversifiers are public. The independent oracle source and lock have
 * SHA256 116884450afe3cd320d7faea2ee7e5c3ef20a47db58f2e7058eafa0e491f8a4e
 * and c54596b7cdcc02209df511cf7c1910bab39f1a98b67b68c3610a1127d2039cf5. */
static bool diversify_fields(void)
{
    static const char *vectors[][3] = {
        {"cc36601959213b6b0cdb96", "cac929ef9b3b8c8ebc16fe249223c2ecb32bdc8d2f3589bbeaec1415acbaab2d", "260a849d8804c258e46615f7b1fa5b633e696ba78df90a5c05a00fec12d3423d"},
        {"0000000000000000000000", "a76a91713a9c44ee774c00fd19558615ce0b0a965252523aec5a8dcc55e6f919", "7b5bf9c745363ac7f49cf0a84bf4ecdcb6c580c3976d62918affa8c421e6ab38"},
        {"0101010101010101010101", "7bbb1f294703e53032a090504d7c4c9cbcc1d2cb063423cfaa08799184153b32", "dc36a540df402d207cf9783012d37fe162782219b097aa1f1673144f4613493d"},
        {"ffffffffffffffffffffff", "56d02019b1487e0b055cf7418d3315d7f3bdc0fd3ecaa5adf7473c2d5a3a3c1a", "0245b9ee92c9aaae4dbc15fd66893cbf4464347b94792988f75f47db204bd33a"},
        {"000102030405060708090a", "77494f77d64e7510728f827addb9b6495e7f01047bfe7f95f0d298a694ba9520", "2abce17039f9daa55a987f5a02496c0507e08d33267463113a4adfea372ada3e"},
    };
    uint8_t message[11], out[2][32], expected[2][32], saved[2][32];
    for (size_t i = 0; i < sizeof vectors / sizeof vectors[0]; ++i) {
        if (!zcl_hex_decode(vectors[i][0],message,sizeof message) ||
            !zcl_hex_decode(vectors[i][1],expected[0],32) ||
            !zcl_hex_decode(vectors[i][2],expected[1],32) ||
            !ironwood_diversify_field_public(message,sizeof message,out).ok ||
            memcmp(out,expected,sizeof out)) return false;
    }
    if (!zcl_hex_decode("9ea49a8171e8a93afe2db8e93f6ab589cd54bb523323309d85fbce78a27dc003",expected[0],32) ||
        !zcl_hex_decode("a5b78f7c5bb43a18df8b4c8279ac42a56c153462b3ee81096e033f86267e1814",expected[1],32) ||
        !ironwood_diversify_field_public(NULL,0,out).ok || memcmp(out,expected,sizeof out)) return false;
    memset(out,0xa5,sizeof out); memcpy(saved,out,sizeof out);
    return !ironwood_diversify_field_public(NULL,11,out).ok && !memcmp(out,saved,sizeof out) &&
        !ironwood_diversify_field_public(message,10,out).ok && !memcmp(out,saved,sizeof out) &&
        !ironwood_diversify_field_public(message,11,NULL).ok;
}

/* Public affine SWU oracle, independently evaluated using pasta_curves 0.6.0
 * field arithmetic. Source SHA256 ee3ace74395298f06e633728fe1f20f762504e89688e77356c6c553cd88a7d83;
 * result SHA256 9a12773627ec9aa7dc333e994e030c5cac8fb2f7bef0599674c68789ff7c2af5.
 * It includes u=0 and examples of both square and nonsquare branches. */
static bool diversify_swu(void)
{
    static const char *vectors[][3] = {
        {"cac929ef9b3b8c8ebc16fe249223c2ecb32bdc8d2f3589bbeaec1415acbaab2d", "cb4e1aaa36a11f7846e610ec2076ee547df0ff4f9ad38d659c330dbe1e40b121", "2c24ec1335a1100fc5bbf1ba6c730ab48b40d571311f40a4185da8ce9428c621"},
        {"260a849d8804c258e46615f7b1fa5b633e696ba78df90a5c05a00fec12d3423d", "68be99ddd8a1e53ff87fc320c652d00272bfb39e09753382e6dd9bd1026f9914", "0a56ed6efc6ec91248001368012f398814add7721914836dd7aa27f865e1590c"},
        {"a76a91713a9c44ee774c00fd19558615ce0b0a965252523aec5a8dcc55e6f919", "1e7a3886a1c67e4b43e3d447a6ad2ef6fc222ead5ef1d392ca37941943f0c511", "4147e57fc4ea26ce5ebbc40ff852063f15a7f28d9211fab9107eb05ac471d103"},
        {"7b5bf9c745363ac7f49cf0a84bf4ecdcb6c580c3976d62918affa8c421e6ab38", "31039e1c1bd10b5ff400c69915a503ff90a6df4ec9cd776a6e9d834314bf373c", "cd1e1008967d05dc4e719c665aada58190578ae46fb7f01c32c7803f68dffa14"},
        {"0000000000000000000000000000000000000000000000000000000000000000", "0038a6bc533233af74b6e2e05c6ecaf66071c6a0f15b58e93df06bd23107152c", "e4ab9e4ab95b39733f99e2f079b1a50f76db1727ba2f8fe1d6bbb38c3ffa3303"},
        {"0100000000000000000000000000000000000000000000000000000000000000", "20a13bbf7d671dce4ac9fcd9f9f50714392c28c4e1e9e0373378c972fb22b20b", "7764e85f56bd3f8fd702a5d890b08993d90db304f02606b5268004b837643636"},
    };
    uint8_t in[32], out[64], expected[64], saved[64];
    for (size_t i=0; i<sizeof vectors / sizeof vectors[0]; ++i) {
        if (!zcl_hex_decode(vectors[i][0],in,32) || !zcl_hex_decode(vectors[i][1],expected,32) ||
            !zcl_hex_decode(vectors[i][2],expected+32,32) ||
            !ironwood_diversify_swu_public(in,out).ok || memcmp(out,expected,64)) return false;
        memcpy(out,in,32);
        if (!ironwood_diversify_swu_public(out,out).ok || memcmp(out,expected,64)) return false;
    }
    memset(in,0xff,sizeof in); memset(out,0xa5,sizeof out); memcpy(saved,out,sizeof out);
    return !ironwood_diversify_swu_public(in,out).ok && !memcmp(out,saved,sizeof out) &&
        !ironwood_diversify_swu_public(NULL,out).ok && !memcmp(out,saved,sizeof out) &&
        !ironwood_diversify_swu_public(in,NULL).ok;
}

/* Pinned pasta_curves 0.6.0 hash_to_curve("z.cash:Orchard-gd") oracle.
 * Source SHA256 7bb22f613a9414e7ce65ac04bc98d0dc2be187861ac68e0792f045c95913a9bf,
 * result SHA256 f9334b256fe8ca3ed530023df05f5fe60418d9be055a95c6b7cbe85652bc9e1a. */
static bool diversify_point(void)
{
    static const char *vectors[][2] = {
        {"cc36601959213b6b0cdb96", "b95dc703ea442cae0d299cdb3a4766c663a255b6058d01217257492833901e82"},
        {"0000000000000000000000", "1d7ed0b2047a29ca4ea3bdda09c4f865690d15f376268e15f514cec3e4c8dd9f"},
        {"0101010101010101010101", "37df454cda59b3636298fcf5c8ed223231a285a98599966326ebd91d196fb48d"},
        {"ffffffffffffffffffffff", "79d92bb3fcff185e88f1e1956ef1138d4a64323e735d1d7a8140155104f9868d"},
        {"000102030405060708090a", "e7fcd57cbee192452033787fcb2ed472b68be70b9fecab3f761f6a4d90f35d13"},
    };
    uint8_t input[11], out[32], expected[32], before[32];
    for (size_t i=0; i<sizeof vectors / sizeof vectors[0]; ++i) {
        if (!zcl_hex_decode(vectors[i][0],input,11) || !zcl_hex_decode(vectors[i][1],expected,32) ||
            !ironwood_diversify_hash_public(input,out).ok || memcmp(out,expected,32)) return false;
        memcpy(out,input,11);
        if (!ironwood_diversify_hash_public(out,out).ok || memcmp(out,expected,32)) return false;
    }
    memset(out,0xa5,sizeof out); memcpy(before,out,sizeof out);
    return !ironwood_diversify_hash_public(NULL,out).ok && !memcmp(out,before,sizeof out) &&
        !ironwood_diversify_hash_public(input,NULL).ok;
}
