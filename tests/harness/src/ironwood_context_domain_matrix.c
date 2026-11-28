/* purpose: Compare independently signed public v6 withdrawal replay domains. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "jobs/ironwood_context_auth.h"
#include "chain/chainparams.h"
#include "core/serialize.h"
#include "crypto/sha256.h"
#include "base/hex.h"
#include "primitives/transaction.h"
#include "primitives/transaction_v6_decode.h"
#include "script/script_flags.h"
#include <stdio.h>
#include <string.h>

/* These are synthetic test domains, not a production branch selector. */
#define UPSTREAM_TEST_BRANCH UINT32_C(0x37a5165b)
#define PRIVATE_RELEASE2_TEST_BRANCH UINT32_C(0x3011b17a)
static bool context_domain_case(const char *path, const char *sha256,
                                uint32_t expected, uint32_t other)
{
    uint8_t wire[9200], actual[32], wanted[32];
    FILE *f=fopen(path,"rb");
    if (!f) return false;
    bool read_ok=fread(wire,1,sizeof wire,f)==sizeof wire && fgetc(f)==EOF && !ferror(f);
    if (fclose(f)!=0 || !read_ok || !zcl_hex_decode(sha256,wanted,sizeof wanted)) return false;
    struct sha256_ctx hash;
    sha256_init(&hash); sha256_write(&hash,wire,sizeof wire); sha256_finalize(&hash,actual);
    if (memcmp(actual,wanted,sizeof actual)) return false;
    struct transaction tx; transaction_init(&tx);
    struct byte_stream stream; stream_init_from_data(&stream,wire,sizeof wire);
    bool decoded=transaction_v6_decode_prefix(&tx,&stream,sizeof wire) && !stream_remaining(&stream);
    const unsigned flags=SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    bool ok=decoded && tx.num_vin==0 && tx.num_vout==1 &&
        ironwood_context_authenticate(&tx,expected,flags,NULL,NULL)==IRONWOOD_CONTEXT_COMPONENTS_OK &&
        ironwood_context_authenticate(&tx,other,flags,NULL,NULL)==IRONWOOD_CONTEXT_UNSUPPORTED;
    transaction_free(&tx);
    return ok;
}
/* Called only by the owning private-profile fixture group. COMPONENTS_OK is
 * not proof of chain admission, anchor membership, or wallet ownership. */
bool ironwood_context_domain_matrix_fixture(void)
{
    return chain_research_profile_current()==chain_research_profile_get(CHAIN_RESEARCH_IRONWOOD) &&
        context_domain_case("tests/fixtures/ironwood/postnu63-h1-reward-withdrawal.v6",
            "4f53da1ce9c4017d34959ae363acb3c4e8fe7c4508d8aa821da71ec8fe2c113e",UPSTREAM_TEST_BRANCH,PRIVATE_RELEASE2_TEST_BRANCH) &&
        context_domain_case("tests/fixtures/ironwood/private-release-2-withdrawal.v6",
            "531906ee0328047286fd243b6e832b8af75feba11598cefb12c00c75e30575b1",PRIVATE_RELEASE2_TEST_BRANCH,UPSTREAM_TEST_BRANCH);
}
