/* purpose: Check synthetic Orchard agreement against pinned upstream evidence. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../../../engine/services/src/ironwood_pallas_agreement.h"
#include "primitives/transaction_v6_wire.h"
#include "services/ironwood_diversify_hash.h"
#include "services/ironwood_note_commitment.h"
#include "services/ironwood_public_outgoing.h"
#include "services/ironwood_public_recipient.h"
#include "crypto/blake2b.h"
#include "crypto/chacha20poly1305.h"
#include "base/hex.h"
#include "base/serialize_le.h"
#include <stdio.h>
#include <string.h>
/* All-zero and [1;32] test spending keys only. Independent Orchard 0.16.0 /
 * pasta_curves 0.6.0 oracle wrong-oracle.rs SHA256
 * 1a809c6866b643579caafc0c83a1587b97c2937ceff950b5bbe6bb4f98369007.
 * p-1 boundary oracle SHA256 ffabafeab1637fe03b3fb668b439b9434954bf8c2b83c774b4c5efb729470084. */
static bool open_note(const uint8_t shared[32], const uint8_t *action, uint8_t plain[564])
{
    static const uint8_t personal[16] = {0x5a,0x63,0x61,0x73,0x68,0x5f,0x4f,0x72,0x63,0x68,0x61,0x72,0x64,0x4b,0x44,0x46};
    static const uint8_t nonce[12] = {0};
    struct blake2b_ctx ctx; uint8_t key[32];
    if (blake2b_init_salt_personal(&ctx,32,NULL,0,NULL,personal) ||
        blake2b_update(&ctx,shared,32) || blake2b_update(&ctx,action+128,32) ||
        blake2b_final(&ctx,key,32)) return false;
    return chacha20poly1305_decrypt(action+160,580,NULL,0,nonce,key,plain);
}
static bool rejected(const uint8_t ivk[32], const uint8_t epk[32])
{
    uint8_t out[32], before[32]; memset(out,0x59,sizeof out); memcpy(before,out,sizeof out);
    return !ironwood_research_pallas_agree(ivk,epk,out).ok && !memcmp(out,before,sizeof out);
}
static bool boundaries(const uint8_t ivk[32], const uint8_t epk[32])
{
    uint8_t zero[32]={0}, one[32]={1}, p[32]={1,0,0,0,0xed,0x30,0x2d,0x99,0x1b,0xf9,0x4c,0x09,0xfc,0x98,0x46,0x22,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x40};
    uint8_t out[32];
    uint8_t zero_alias[32] = {0};
    if (ironwood_research_pallas_agree(zero_alias,epk,zero_alias).ok ||
        memcmp(zero_alias,zero,sizeof zero)) return false;
    if (!rejected(zero,epk) || !rejected(p,epk) || !rejected(ivk,zero) || !rejected(ivk,p)) return false;
    if (!ironwood_research_pallas_agree(one,epk,out).ok || memcmp(out,epk,32)) return false;
    p[0] = 0;
    uint8_t upper[32];
    if (!zcl_hex_decode("64b6c0d2bc987387e9db2caf87f8b0457081fa2304caa2be5ba6e039774540a3",upper,32) ||
        !ironwood_research_pallas_agree(p,epk,out).ok || memcmp(out,upper,32)) return false;
    memcpy(out,epk,32);
    return ironwood_research_pallas_agree(one,out,out).ok && !memcmp(out,epk,32);
}
static size_t read_fixture(const char *path, uint8_t *wire, size_t capacity)
{
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    size_t n = fread(wire, 1, capacity, f);
    bool complete = !ferror(f) && feof(f);
    if (fclose(f) != 0) return 0;
    return complete ? n : 0;
}

static bool fixture_action(uint8_t wire[10000], const uint8_t **action)
{
    size_t n = read_fixture("tests/fixtures/ironwood/postnu63-h1-reward-spend.v6", wire, 10000);
    struct v6_wire_view view;
    if (!n || v6_core_parse(wire,n,&view)!=V6_WIRE_OK || view.ironwood.count!=2 ||
        view.ironwood.actions.size!=1640) return false;
    *action=view.ironwood.actions.data+820;
    return true;
}
static bool fixture(const uint8_t ivk[32], const uint8_t wrong[32], const uint8_t epk[32])
{
    uint8_t wire[10000], shared[32], want[32], plain[564];
    const uint8_t *action = NULL;
    if (!fixture_action(wire, &action)) return false;
    if (memcmp(action+128,epk,32) ||
        !zcl_hex_decode("4d00929d6d5400b85d40ac60273c821345d3a19f73a94a897fecf356fcb44729",want,32) ||
        !ironwood_research_pallas_agree(ivk,epk,shared).ok || memcmp(shared,want,32) ||
        !open_note(shared,action,plain) || zcl_read_u64_le(plain+12)!=1249985000) return false;
    uint8_t alias[32];
    memcpy(alias, ivk, sizeof alias);
    if (!ironwood_research_pallas_agree(alias,epk,alias).ok || memcmp(alias,want,32)) return false;
    if (!zcl_hex_decode("95571d4bd22454e7319d836cde4ee1a017eef10a11742dde4a52f10cd48183b3",want,32) ||
        !ironwood_research_pallas_agree(wrong,epk,shared).ok || memcmp(shared,want,32)) return false;
    return !open_note(shared,action,plain);
}
/* Public synthetic H144 direct reward. Upstream Orchard 0.16 opens one
 * Ironwood V3 note for the all-zero test key and rejects the [1;32] key.
 * Transaction SHA256 e5595701e68f6de986cae48161aa05042bf4b1c78b31b8206606934181c44143.
 * Public-input authentication only; wallet ownership also requires
 * durable indexing and a custody-safe key path. */
static bool direct_plain_matches(const uint8_t plain[564], const uint8_t seed[32])
{
    return plain[0] == 3 && zcl_read_u64_le(plain + 12) == 1250000000 && !memcmp(plain + 20, seed, 32);
}
static bool direct_auth(const uint8_t ivk[32], const uint8_t action[820], const uint8_t plain[564]);
/* OpenSSL 3.0.13 EC_POINT_mul over the public H144 esk and the independently
 * pinned Orchard gd/pk_d yields the wire EPK and this compressed shared point.
 * Oracle source SHA256 e6dc9944539ab305eee0bbd545fc08ece1a89565ffebb8f7e7aa6a5b396372e1. */
static bool direct_sender(const uint8_t action[820], const uint8_t plain[564], const uint8_t shared[32])
{
    struct ironwood_public_outgoing_input outgoing;
    struct ironwood_public_outgoing_plaintext recovered;
    struct ironwood_public_sender_agreement sender;
    struct ironwood_public_recipient_note note = {.value = zcl_read_u64_le(plain + 12)};
    uint8_t ovk[32] = {0}, ciphertext[580], expected_shared[32];
    if (!zcl_hex_decode("b61a0da14fd0a140de9aeabb613ef65c70bd37008a0f1987965f5415032acc05",
                        expected_shared, sizeof expected_shared)) return false;
    memcpy(outgoing.cv, action, 32);
    memcpy(outgoing.cmx, action + 96, 32);
    memcpy(outgoing.epk, action + 128, 32);
    memcpy(outgoing.ciphertext, action + 740, sizeof outgoing.ciphertext);
    memcpy(note.diversifier, plain + 1, sizeof note.diversifier);
    memcpy(note.rseed, plain + 20, sizeof note.rseed);
    memcpy(note.memo, plain + 52, sizeof note.memo);
    return ironwood_public_outgoing_recover(&outgoing, ovk, &recovered).ok &&
           ironwood_research_sender_agree(recovered.esk, note.diversifier, recovered.pk_d, &sender).ok &&
           !memcmp(sender.epk, action + 128, 32) && !memcmp(sender.shared, shared, 32) &&
           !memcmp(sender.shared, expected_shared, sizeof expected_shared) &&
           ironwood_public_recipient_encrypt(&note, sender.shared, sender.epk, ciphertext).ok &&
           !memcmp(ciphertext, action + 160, sizeof ciphertext);
}

static bool sender_boundaries(const uint8_t pk_d[32])
{
    struct ironwood_public_sender_agreement result, before;
    uint8_t q[32], zero[32] = {0}, d[11] = {0}, one[32] = {1}, gd[32], neg_pk[32];
    memset(&result, 0x5a, sizeof result);
    before = result;
    if (!zcl_hex_decode("0100000021eb468cdda89409fc98462200000000000000000000000000000040", q, 32) ||
        ironwood_research_sender_agree(q, d, pk_d, &result).ok ||
        ironwood_research_sender_agree(zero, d, pk_d, &result).ok ||
        ironwood_research_sender_agree(one, d, zero, &result).ok ||
        ironwood_research_sender_agree(one, d, q, &result).ok || memcmp(&before, &result, sizeof before))
        return false;
    --q[0]; /* q-1 is a valid ESK above the IVK's Fp bound; multiplication negates both points. */
    if (!ironwood_diversify_hash_public(d, gd).ok || !ironwood_research_sender_agree(q, d, pk_d, &result).ok)
        return false;
    memcpy(neg_pk, pk_d, sizeof neg_pk);
    gd[31] ^= 0x80;
    neg_pk[31] ^= 0x80;
    return !memcmp(result.epk, gd, sizeof gd) && !memcmp(result.shared, neg_pk, sizeof neg_pk);
}

static bool invalid_output_preserves_destination(const struct ironwood_public_recipient_note *note,
                                                const uint8_t pk_d[32], const uint8_t rho[32])
{
    struct ironwood_public_recipient_output result, before;
    uint8_t identity[32] = {0}, noncanonical[32];
    memset(noncanonical, 0xff, sizeof noncanonical);
    memset(&result, 0xa5, sizeof result);
    before = result;
    return !ironwood_public_recipient_output_build(note, identity, rho, &result).ok &&
           !ironwood_public_recipient_output_build(note, pk_d, noncanonical, &result).ok &&
           !ironwood_public_recipient_output_build(NULL, pk_d, rho, &result).ok &&
           !memcmp(&before, &result, sizeof result);
}

/* Public Orchard H144 recovery pins pk_d, rho and rseed. Opening the archived
 * recipient body independently with libsodium 1.0.18 pins d and the entire
 * memo (f6 then 511 zeros); oracle SHA256 0f8b8e87724f528721f5fe8ca58ee2a9dad82a85a5bbf1999a689653f694e881.
 * No ESK, shared point, outgoing ciphertext or recipient-side decryption is
 * supplied to construction. Compare each output field to the same wire action. */
static bool direct_output_body(const uint8_t action[820])
{
    uint8_t pk_d[32], rho[32];
    struct ironwood_public_recipient_note note = {.value = 1250000000, .memo = {0xf6}};
    struct ironwood_public_recipient_output output;
    if (!zcl_hex_decode("cc36601959213b6b0cdb96", note.diversifier, sizeof note.diversifier) ||
        !zcl_hex_decode("a75c17c3a668a97f0d6a8c5ce164a518ea9ba9a50ea75191fd861b0ff10e62b0", pk_d, 32) ||
        !zcl_hex_decode("d786245b3ebf8c0664562a12274c524fca17555847dccd9c808430dfb0d4a905", rho, 32) ||
        !zcl_hex_decode("58a30638710c0cf44bfd4ef35de1c01fca398b05b694ea6c46284c55be529e9a", note.rseed, 32))
        return false;
    return ironwood_public_recipient_output_build(&note, pk_d, rho, &output).ok &&
           !memcmp(output.cmx, action + 96, sizeof output.cmx) &&
           !memcmp(output.epk, action + 128, sizeof output.epk) &&
           !memcmp(output.enc_ciphertext, action + 160, sizeof output.enc_ciphertext) &&
           invalid_output_preserves_destination(&note, pk_d, rho);
}

static bool recover_five_coins(struct ironwood_public_recipient_note note, const uint8_t ivk[32],
    const uint8_t rho[32], const uint8_t old_epk[32])
{
    uint8_t pk_d[32], shared[32];
    struct ironwood_public_recipient_output output;
    struct ironwood_public_recipient_note opened;
    note.value = UINT64_C(500000000);
    note.rseed[0] ^= 1;
    if (!zcl_hex_decode("a75c17c3a668a97f0d6a8c5ce164a518ea9ba9a50ea75191fd861b0ff10e62b0", pk_d, 32) ||
        !ironwood_public_recipient_output_build(&note, pk_d, rho, &output).ok ||
        !ironwood_public_recipient_recover(&output, ivk, rho, &opened).ok ||
        opened.value != note.value || memcmp(opened.rseed, note.rseed, 32) ||
        !memcmp(output.epk, old_epk, 32)) return false;
    /* The AEAD and note commitment still match, but this key came from a
     * different seed. Recovery must check the derived ephemeral key too. */
    memcpy(output.epk, old_epk, 32);
    return ironwood_research_pallas_agree(ivk, old_epk, shared).ok &&
        ironwood_public_recipient_encrypt(&note, shared, old_epk, output.enc_ciphertext).ok &&
        !ironwood_public_recipient_recover(&output, ivk, rho, &opened).ok;
}

static bool recover_direct_output(const uint8_t action[820], const uint8_t ivk[32],
    const uint8_t wrong[32], const uint8_t plain[564])
{
    struct ironwood_public_recipient_output output;
    memcpy(output.cmx, action + 96, sizeof output.cmx);
    memcpy(output.epk, action + 128, sizeof output.epk);
    memcpy(output.enc_ciphertext, action + 160, sizeof output.enc_ciphertext);
    struct ironwood_public_recipient_note note;
    uint8_t rho[32];
    memcpy(rho, action + 32, sizeof rho);
    if (!ironwood_public_recipient_recover(&output, ivk, rho, &note).ok ||
        note.value != UINT64_C(1250000000) || memcmp(note.diversifier, plain + 1, 11) ||
        memcmp(note.rseed, plain + 20, 32) || memcmp(note.memo, plain + 52, 512) ||
        !recover_five_coins(note, ivk, rho, output.epk)) return false;
    uint8_t before[sizeof note];
    memcpy(before, &note, sizeof before);
    if (ironwood_public_recipient_recover(&output, wrong, rho, &note).ok) return false;
    rho[0] ^= 1;
    if (ironwood_public_recipient_recover(&output, ivk, rho, &note).ok) return false;
    rho[0] ^= 1;
    output.cmx[0] ^= 1;
    if (ironwood_public_recipient_recover(&output, ivk, rho, &note).ok) return false;
    output.cmx[0] ^= 1;
    output.enc_ciphertext[579] ^= 1;
    return !ironwood_public_recipient_recover(&output, ivk, rho, &note).ok &&
        !memcmp(before, &note, sizeof before);
}

static bool direct_reward(const uint8_t ivk[32], const uint8_t wrong[32])
{
    uint8_t wire[7000], shared[32], plain[564], expected_seed[32];
    size_t n = read_fixture("tests/fixtures/ironwood/direct-reward-note.v6", wire, sizeof wire);
    struct v6_wire_view view;
    if (n != 6054 || v6_core_parse(wire,n,&view)!=V6_WIRE_OK || view.ironwood.count!=1 ||
        view.ironwood.actions.size!=820) return false;
    const uint8_t *action = view.ironwood.actions.data;
    if (!direct_output_body(action)) return false;
    if (!zcl_hex_decode("58a30638710c0cf44bfd4ef35de1c01fca398b05b694ea6c46284c55be529e9a",expected_seed,32) ||
        !ironwood_research_pallas_agree(ivk,action+128,shared).ok ||
        !open_note(shared,action,plain) || !direct_plain_matches(plain,expected_seed) ||
        !direct_auth(ivk,action,plain)) return false;
    if (!direct_sender(action, plain, shared) || !recover_direct_output(action, ivk, wrong, plain)) return false;
    if (!ironwood_research_pallas_agree(wrong,action+128,shared).ok) return false;
    return !open_note(shared,action,plain);
}
int test_ironwood_pallas_agreement(void)
{
    uint8_t ivk[32], wrong[32], epk[32];
    if (!zcl_hex_decode("a1f875872973ea492de3be5ccecfe5567910244cb602994c5800f68c6438b91b",ivk,32) ||
        !zcl_hex_decode("691ab09ae9dc56d92d42d0c9fcc349f03288c3c13acf2de137ef1ba21cc4ee37",wrong,32) ||
        !zcl_hex_decode("54584886e0359da65fb9d846d2f6fb5d6e64869e66b922d02b6c74141004cd2b",epk,32)) return 1;
    return boundaries(ivk,epk) && sender_boundaries(epk) && fixture(ivk,wrong,epk) && direct_reward(ivk,wrong) ? 0 : 1;
}

/* Decrypt and authenticate this public fixture only. Derive gd and pkd from
 * the decrypted diversifier and public test IVK before recomputing wire cmx. */
static bool direct_auth(const uint8_t ivk[32], const uint8_t action[820], const uint8_t plain[564])
{
    struct ironwood_note_commitment_public note = {0}, altered;
    uint8_t expected_pkd[32], cmx[32], changed[32];
    note.value=zcl_read_u64_le(plain+12);
    memcpy(note.rho,action+32,32);
    if (!zcl_hex_decode("a75c17c3a668a97f0d6a8c5ce164a518ea9ba9a50ea75191fd861b0ff10e62b0",expected_pkd,32) ||
        !ironwood_diversify_hash_public(plain+1,note.gd).ok ||
        !ironwood_research_pallas_agree(ivk,note.gd,note.pkd).ok || memcmp(note.pkd,expected_pkd,32) ||
        !ironwood_note_derive_public(&note,plain+20,&note).ok ||
        !ironwood_note_commitment_compute_public(&note,cmx).ok || memcmp(cmx,action+96,32)) return false;
    altered=note; ++altered.value;
    return ironwood_note_derive_public(&altered,plain+20,&altered).ok &&
        ironwood_note_commitment_compute_public(&altered,changed).ok && memcmp(changed,action+96,32);
}
