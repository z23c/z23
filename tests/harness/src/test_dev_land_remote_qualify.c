/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Acceptance tests for dev.land.qualify_offer and for the receive-policy
 * admission in dev.land.receive (tools/command/native_dev_land_offer.c and
 * native_dev_land_remote.c). "Lab B" and "lab C" are foreign signer keys made
 * the way the receipt tests make one: another XDG_STATE_HOME. Their receipts
 * are signed here over the receipt message with checks that include cx_check
 * (what reverify_offer writes), and their keys are put on this box's
 * signers.allow. Every case asserts the exact reply code. */

#include "test/test_core.h"
#include "test/test_dev_land_remote_rig.h"

#include "base/hex.h"
#include "command/native_dev_land_remote_shared.h"
#include "dev_proof_signer.h"
#include "zsha256/zsha256.h"

#define DLQ_CX "bundle_sha256,bundle_verify,head,base,cx_check"
#define DLQ_PLAIN "bundle_sha256,bundle_verify,head,base"
#define DLQ_VERIFY "bundle_sha256,bundle_verify,head,base,agent_verify"
#define DLQ_GATE "bundle_sha256,bundle_verify,head,base,lint,agent_verify"

struct dlq_fixture {
    struct dlt_rig r;
    char tip[64], bsha[ZSHA256_HEX_LEN];
    char bundle[900], offer[900];
};

/* Signs a receipt for the fixture's offer with the key under `state` (the
 * box's own, or a foreign lab's) and writes it to path. signer gets its key. */
static bool dlq_sign(const struct dlq_fixture *f, const char *state,
                     const char *path, const char *checks, char signer[65])
{
    char msg[512], body[1024], sighex[129];
    uint8_t pub[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    uint8_t sig[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES];
    const char *why = NULL;
    int n = snprintf(msg, sizeof(msg),
                     "zcl.dev_land_offer_receipt.v1\n%s\n%s\n%s\n%s\nok\n",
                     f->tip, f->r.base_sha, f->bsha, checks);
    bool ok;
    (void)mkdir(state, 0700);
    (void)setenv("XDG_STATE_HOME", state, 1);
    ok = n > 0 && zcl_dev_proof_signer_sign((const uint8_t *)msg, (size_t)n,
                                            pub, sig, &why);
    (void)setenv("XDG_STATE_HOME", f->r.state, 1);
    if (!ok)
        return false;
    zcl_hex_encode(pub, sizeof(pub), signer);
    zcl_hex_encode(sig, sizeof(sig), sighex);
    (void)snprintf(body, sizeof(body),
                   "{\"schema\":\"zcl.dev_land_offer_receipt.v1\","
                   "\"commit\":\"%s\",\"base\":\"%s\",\"bundle_sha256\":\"%s\","
                   "\"checks\":\"%s\",\"verdict\":\"ok\",\"signer\":\"%s\","
                   "\"signature\":\"%s\"}\n",
                   f->tip, f->r.base_sha, f->bsha, checks, signer, sighex);
    return dlt_write(path, body, 0644);
}

static bool dlq_tweak_bit(const char *src, const char *dst, const char *key)
{
    char text[2048], pat[40];
    char *p;
    unsigned v;
    if (!dlt_slurp(src, text, sizeof(text)))
        return false;
    (void)snprintf(pat, sizeof(pat), "\"%s\"", key);
    p = strstr(text, pat);
    p = p ? strchr(p + strlen(pat), ':') : NULL;
    p = p ? strchr(p, '"') : NULL;
    if (!p)
        return false;
    if (p[1] >= '0' && p[1] <= '9')
        v = (unsigned)(p[1] - '0');
    else if (p[1] >= 'a' && p[1] <= 'f')
        v = (unsigned)(p[1] - 'a') + 10u;
    else
        return false;
    p[1] = "0123456789abcdef"[v ^ 1u];
    return dlt_write(dst, text, 0644);
}

/* Adds a foreign lab's key to this box's signers.allow. */
static bool dlq_allow(const char *signer)
{
    char allow[1024], line[80];
    if (!zcl_dev_proof_signer_paths(NULL, 0, allow, sizeof(allow)))
        return false;
    (void)snprintf(line, sizeof(line), "%s\n", signer);
    FILE *fp = fopen(allow, "a");
    bool ok = fp && fputs(line, fp) >= 0;
    if (fp)
        ok = fclose(fp) == 0 && ok;
    return ok && chmod(allow, 0600) == 0;
}

static bool dlq_fixture(struct dlq_fixture *f, const char *tag)
{
    struct dlt_call c;
    if (!dlt_rig(&f->r, tag) || !dlt_commit(f->r.sender, "a.txt", "a\n") ||
        DLT_GIT(f->tip, sizeof(f->tip), f->r.sender, "rev-parse", "HEAD") != 0)
        return false;
    f->tip[strcspn(f->tip, "\n")] = '\0';
    (void)snprintf(f->bundle, sizeof(f->bundle), "%s/q.bundle", f->r.base);
    (void)snprintf(f->offer, sizeof(f->offer), "%s/q.bundle.offer.json",
                   f->r.base);
    dlt_send_x(&c, &f->r, f->tip, f->bundle, false);
    (void)snprintf(f->bsha, sizeof(f->bsha), "%s",
                   json_get_str(json_get(&c.reply.data, "bundle_sha256")));
    bool ok = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
    dlt_end(&c);
    return ok;
}

static void dlq_qualify(struct dlt_call *c, const struct dlq_fixture *f,
                        const char *receipts, int require)
{
    dlt_begin(c, "dev.land.qualify_offer");
    (void)json_push_kv_str(&c->input, "offer", f->offer);
    (void)json_push_kv_str(&c->input, "receipts", receipts);
    if (require)
        (void)json_push_kv_int(&c->input, "require", require);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

static void dlq_qualify_check(struct dlt_call *c, const struct dlq_fixture *f,
                              const char *receipts, const char *check)
{
    dlt_begin(c, "dev.land.qualify_offer");
    (void)json_push_kv_str(&c->input, "offer", f->offer);
    (void)json_push_kv_str(&c->input, "receipts", receipts);
    if (check)
        (void)json_push_kv_str(&c->input, "check", check);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

static bool dlq_ready(const struct dlt_call *c, int qualified, int duplicates,
                      int required)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED &&
           strcmp(json_get_str(json_get(&c->reply.data, "verdict")), "ready") ==
               0 &&
           json_get_int(json_get(&c->reply.data, "qualified")) == qualified &&
           json_get_int(json_get(&c->reply.data, "duplicates")) == duplicates &&
           json_get_int(json_get(&c->reply.data, "required")) == required;
}

/* data.rejected has `count` rows and row i is {path, code}. */
static bool dlq_rej_row(const struct dlt_call *c, int count, int i,
                        const char *path, const char *code)
{
    const struct json_value *rej = json_get(&c->reply.data, "rejected");
    const struct json_value *row;
    if (!rej || (int)json_size(rej) != count)
        return false;
    row = json_at(rej, (size_t)i);
    return row && strcmp(json_get_str(json_get(row, "receipt")), path) == 0 &&
           strcmp(json_get_str(json_get(row, "code")), code) == 0;
}

static int dlq_qualify_cases(void)
{
    int failures = 0;
    struct dlq_fixture f;
    struct dlt_call c;
    char sb[900], sc[900], sa[900], rb[900], rc[900], ra[900], rn[900];
    char bad[900], badsha[900], link[900], trunc[900];
    char both[2000], twice[2000], bsign[65], csign[65], asign[65];
    char nsign[65], mixed[3000];
    if (!dlq_fixture(&f, "qualify")) {
        printf("rig setup FAILED\n");
        return 1;
    }
    (void)snprintf(sb, sizeof(sb), "%s/lab-b", f.r.base);
    (void)snprintf(sc, sizeof(sc), "%s/lab-c", f.r.base);
    (void)snprintf(sa, sizeof(sa), "%s", f.r.state);
    (void)snprintf(rb, sizeof(rb), "%s/b.receipt.json", f.r.base);
    (void)snprintf(rc, sizeof(rc), "%s/c.receipt.json", f.r.base);
    (void)snprintf(ra, sizeof(ra), "%s/a.receipt.json", f.r.base);
    (void)snprintf(rn, sizeof(rn), "%s/n.receipt.json", f.r.base);
    (void)snprintf(bad, sizeof(bad), "%s/bad.receipt.json", f.r.base);
    (void)snprintf(badsha, sizeof(badsha), "%s/badsha.receipt.json", f.r.base);
    (void)snprintf(link, sizeof(link), "%s/link.receipt.json", f.r.base);
    (void)snprintf(trunc, sizeof(trunc), "%s/trunc.receipt.json", f.r.base);
    (void)snprintf(both, sizeof(both), "%s,%s", rb, rc);
    (void)snprintf(twice, sizeof(twice), "%s,%s", rb, rb);
    (void)snprintf(mixed, sizeof(mixed), "%s,%s,%s", rb, rn, bad);
    if (!dlq_sign(&f, sb, rb, DLQ_CX, bsign) ||
        !dlq_sign(&f, sc, rc, DLQ_CX, csign) ||
        !dlq_sign(&f, sa, ra, DLQ_CX, asign) ||
        !dlq_sign(&f, sb, rn, DLQ_PLAIN, nsign) || !dlq_allow(bsign) ||
        !dlq_allow(csign) || !dlt_tweak(rb, bad, "signature") ||
        !dlq_tweak_bit(rb, badsha, "bundle_sha256") || symlink(rb, link) != 0 ||
        !dlt_write(trunc, "{\"schema\":\"zcl.dev_land_offer_receipt.v1\"",
                   0644)) {
        printf("receipt setup FAILED\n");
        dlt_done(&f.r);
        return 1;
    }

    TEST("land.qualify_offer: lab B's re-verified receipt on the allow list "
         "is ready with one signer") {
        dlq_qualify(&c, &f, rb, 0);
        ASSERT(dlq_ready(&c, 1, 0, 1));
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "commit")), f.tip);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "base")),
                      f.r.base_sha);
        ASSERT_EQ((int)json_size(json_get(&c.reply.data, "signers")), 1);
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&c.reply.data, "signers"),
                                           0)),
                      bsign);
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: the same receipt twice counts once and reports "
         "one duplicate") {
        dlq_qualify(&c, &f, twice, 0);
        ASSERT(dlq_ready(&c, 1, 1, 1));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: two labs meet require=2") {
        dlq_qualify(&c, &f, both, 2);
        ASSERT(dlq_ready(&c, 2, 0, 2));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: this box's own receipt alone refuses "
         "QUALIFY_SHORT and lists QUALIFY_SIGNER_NOT_DISTINCT as rejected") {
        dlq_qualify(&c, &f, ra, 0);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(dlq_rej_row(&c, 1, 0, ra, "QUALIFY_SIGNER_NOT_DISTINCT"));
        ASSERT(strstr(c.reply.error.evidence, "QUALIFY_SIGNER_NOT_DISTINCT") !=
               NULL);
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: a 4-check receipt alone refuses "
         "QUALIFY_SHORT and lists QUALIFY_NOT_REVERIFIED as rejected") {
        dlq_qualify(&c, &f, rn, 0);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(dlq_rej_row(&c, 1, 0, rn, "QUALIFY_NOT_REVERIFIED"));
        ASSERT(strstr(c.reply.error.evidence, "QUALIFY_NOT_REVERIFIED") !=
               NULL);
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: one flipped signature byte alone refuses "
         "QUALIFY_SHORT and lists RECEIPT_SIGNATURE_INVALID with the path") {
        dlq_qualify(&c, &f, bad, 0);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(dlq_rej_row(&c, 1, 0, bad, "RECEIPT_SIGNATURE_INVALID"));
        ASSERT(strstr(c.reply.error.evidence, "RECEIPT_SIGNATURE_INVALID") !=
               NULL);
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: a single-bit bundle hash change is not verified") {
        dlq_qualify(&c, &f, badsha, 0);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(dlq_rej_row(&c, 1, 0, badsha, "RECEIPT_SIGNATURE_INVALID"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: symlinked and truncated receipts are refused") {
        dlq_qualify(&c, &f, link, 0);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(dlq_rej_row(&c, 1, 0, link, "OFFER_RECEIPT_BAD"));
        dlt_end(&c);
        dlq_qualify(&c, &f, trunc, 0);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(dlq_rej_row(&c, 1, 0, trunc, "OFFER_RECEIPT_BAD"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: a valid receipt, an attest-only one and a "
         "tampered one with require=1 is ready with two rejected rows") {
        dlq_qualify(&c, &f, mixed, 1);
        ASSERT(dlq_ready(&c, 1, 0, 1));
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&c.reply.data, "signers"),
                                           0)),
                      bsign);
        ASSERT(dlq_rej_row(&c, 2, 0, rn, "QUALIFY_NOT_REVERIFIED"));
        ASSERT(dlq_rej_row(&c, 2, 1, bad, "RECEIPT_SIGNATURE_INVALID"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: the same set with require=2 refuses "
         "QUALIFY_SHORT naming both rejected receipts") {
        dlq_qualify(&c, &f, mixed, 2);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(strstr(c.reply.error.evidence, "qualified=1 required=2") !=
               NULL);
        ASSERT(strstr(c.reply.error.evidence, "n.receipt.json "
                                              "QUALIFY_NOT_REVERIFIED") !=
               NULL);
        ASSERT(strstr(c.reply.error.evidence, "bad.receipt.json "
                                              "RECEIPT_SIGNATURE_INVALID") !=
               NULL);
        ASSERT(dlq_rej_row(&c, 2, 0, rn, "QUALIFY_NOT_REVERIFIED"));
        ASSERT(dlq_rej_row(&c, 2, 1, bad, "RECEIPT_SIGNATURE_INVALID"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: require=2 with one signer refuses "
         "QUALIFY_SHORT") {
        dlq_qualify(&c, &f, twice, 2);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        ASSERT(strstr(c.reply.error.evidence, "qualified=1 required=2 "
                                              "duplicates=1") != NULL);
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: require outside 1..16 refuses "
         "QUALIFY_BAD_ARGUMENT") {
        dlq_qualify(&c, &f, rb, 17);
        ASSERT(dlt_refused(&c, "QUALIFY_BAD_ARGUMENT"));
        dlt_end(&c);
        dlq_qualify(&c, &f, rb, -1);
        ASSERT(dlt_refused(&c, "QUALIFY_BAD_ARGUMENT"));
        dlt_end(&c);
        PASS();
    }

_test_next:;
    dlt_done(&f.r);
    return failures;
}

/* qualify_offer --check: lab B's agent_verify receipt counts under
 * check=verify only, lab C's cx_check receipt under the default only. */
static int dlq_check_cases(void)
{
    int failures = 0;
    struct dlq_fixture f;
    struct dlt_call c;
    char sb[900], sc[900], rb[900], rc[900], both[2000], bsign[65], csign[65];
    char sd[900], rd[900], all3[3000], dsign[65];
    if (!dlq_fixture(&f, "qualcheck")) {
        printf("rig setup FAILED\n");
        return 1;
    }
    (void)snprintf(sb, sizeof(sb), "%s/lab-b", f.r.base);
    (void)snprintf(sc, sizeof(sc), "%s/lab-c", f.r.base);
    (void)snprintf(rb, sizeof(rb), "%s/b.receipt.json", f.r.base);
    (void)snprintf(rc, sizeof(rc), "%s/c.receipt.json", f.r.base);
    (void)snprintf(both, sizeof(both), "%s,%s", rb, rc);
    (void)snprintf(sd, sizeof(sd), "%s/lab-d", f.r.base);
    (void)snprintf(rd, sizeof(rd), "%s/d.receipt.json", f.r.base);
    (void)snprintf(all3, sizeof(all3), "%s,%s,%s", rb, rc, rd);
    if (!dlq_sign(&f, sb, rb, DLQ_VERIFY, bsign) ||
        !dlq_sign(&f, sc, rc, DLQ_CX, csign) ||
        !dlq_sign(&f, sd, rd, DLQ_GATE, dsign) || !dlq_allow(bsign) ||
        !dlq_allow(csign) || !dlq_allow(dsign)) {
        printf("receipt setup FAILED\n");
        dlt_done(&f.r);
        return 1;
    }

    TEST("land.qualify_offer --check=verify: counts the agent_verify receipt "
         "and rejects the cx_check one as QUALIFY_NOT_REVERIFIED") {
        dlq_qualify_check(&c, &f, both, "verify");
        ASSERT(dlq_ready(&c, 1, 0, 1));
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&c.reply.data, "signers"),
                                           0)),
                      bsign);
        ASSERT(dlq_rej_row(&c, 1, 0, rc, "QUALIFY_NOT_REVERIFIED"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer --check=cx and the default do not count the "
         "agent_verify receipt") {
        dlq_qualify_check(&c, &f, both, "cx");
        ASSERT(dlq_ready(&c, 1, 0, 1));
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&c.reply.data, "signers"),
                                           0)),
                      csign);
        ASSERT(dlq_rej_row(&c, 1, 0, rb, "QUALIFY_NOT_REVERIFIED"));
        dlt_end(&c);
        dlq_qualify_check(&c, &f, rb, NULL);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        dlt_end(&c);
        dlq_qualify_check(&c, &f, rc, "verify");
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer --check=gate: counts only the lint+agent_verify "
         "receipt; the verify and cx ones are QUALIFY_NOT_REVERIFIED") {
        dlq_qualify_check(&c, &f, all3, "gate");
        ASSERT(dlq_ready(&c, 1, 0, 1));
        ASSERT_STR_EQ(json_get_str(json_at(json_get(&c.reply.data, "signers"),
                                           0)),
                      dsign);
        dlt_end(&c);
        dlq_qualify_check(&c, &f, both, "gate");
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        dlt_end(&c);
        /* the gate receipt does not count under verify, cx or the default */
        dlq_qualify_check(&c, &f, rd, "verify");
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        dlt_end(&c);
        dlq_qualify_check(&c, &f, rd, "cx");
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        dlt_end(&c);
        dlq_qualify_check(&c, &f, rd, NULL);
        ASSERT(dlt_refused(&c, "QUALIFY_SHORT"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.qualify_offer: an unknown check refuses QUALIFY_BAD_ARGUMENT") {
        dlq_qualify_check(&c, &f, rb, "bogus");
        ASSERT(dlt_refused(&c, "QUALIFY_BAD_ARGUMENT"));
        dlt_end(&c);
        PASS();
    }

_test_next:;
    dlt_done(&f.r);
    return failures;
}

/* dev.land.receive on the queue host, with and without receive-policy. */
static void dlq_receive(struct dlt_call *c, const struct dlq_fixture *f,
                        const char *lane, const char *offer,
                        const char *receipts)
{
    dlt_begin(c, "dev.land.receive");
    (void)json_push_kv_str(&c->input, "bundle", f->bundle);
    (void)json_push_kv_str(&c->input, "lane", lane);
    if (offer)
        (void)json_push_kv_str(&c->input, "offer", offer);
    if (receipts)
        (void)json_push_kv_str(&c->input, "receipts", receipts);
    dlt_cd(f->r.queue);
    zcl_native_handle_dev_land_remote(&c->request, &c->reply);
}

static bool dlq_policy(const char *text)
{
    char st[600], dir[700], path[800];
    if (!platform_state_root(st, sizeof(st)))
        return false;
    (void)snprintf(dir, sizeof(dir), "%s/land", st);
    (void)snprintf(path, sizeof(path), "%s/receive-policy", dir);
    (void)mkdir(dir, 0700);
    (void)remove(path);
    return !text || dlt_write(path, text, 0600);
}

static bool dlq_queued(const struct dlt_call *c)
{
    return c->reply.status == ZCL_COMMAND_STATUS_PASSED &&
           json_get_int(json_get(&c->reply.data, "seq")) >= 1;
}

static int dlq_receive_cases(void)
{
    int failures = 0;
    struct dlq_fixture f;
    struct dlt_call c;
    char sb[900], sa[900], rb[900], ra[900], bsign[65], asign[65];
    if (!dlq_fixture(&f, "admit")) {
        printf("rig setup FAILED\n");
        return 1;
    }
    (void)snprintf(sb, sizeof(sb), "%s/lab-b", f.r.base);
    (void)snprintf(sa, sizeof(sa), "%s", f.r.state);
    (void)snprintf(rb, sizeof(rb), "%s/b.receipt.json", f.r.base);
    (void)snprintf(ra, sizeof(ra), "%s/a.receipt.json", f.r.base);
    if (!dlq_sign(&f, sb, rb, DLQ_CX, bsign) ||
        !dlq_sign(&f, sa, ra, DLQ_CX, asign) || !dlq_allow(bsign)) {
        printf("receipt setup FAILED\n");
        dlt_done(&f.r);
        return 1;
    }

    TEST("land.receive: no receive-policy file queues as before") {
        ASSERT(dlq_policy(NULL));
        dlq_receive(&c, &f, "plain", NULL, NULL);
        ASSERT(dlq_queued(&c));
        dlt_end(&c);
        PASS();
    }

    TEST("land.receive: require_receipts=0 queues without receipts") {
        ASSERT(dlq_policy("require_receipts=0\n"));
        dlq_receive(&c, &f, "zero", NULL, NULL);
        ASSERT(dlq_queued(&c));
        dlt_end(&c);
        PASS();
    }

    TEST("land.receive: require_receipts=1 without receipts refuses "
         "RECEIVE_RECEIPTS_REQUIRED") {
        ASSERT(dlq_policy("require_receipts=1\n"));
        dlq_receive(&c, &f, "needs", NULL, NULL);
        ASSERT(dlt_refused(&c, "RECEIVE_RECEIPTS_REQUIRED"));
        dlt_end(&c);
        dlq_receive(&c, &f, "needs", f.offer, NULL);
        ASSERT(dlt_refused(&c, "RECEIVE_RECEIPTS_REQUIRED"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.receive: require_receipts=1 with lab B's receipt queues") {
        ASSERT(dlq_policy("require_receipts=1\n"));
        dlq_receive(&c, &f, "admitted", f.offer, rb);
        ASSERT(dlq_queued(&c));
        dlt_end(&c);
        PASS();
    }

    TEST("land.receive: this box's own receipt refuses "
         "RECEIVE_NOT_QUALIFIED naming QUALIFY_SIGNER_NOT_DISTINCT") {
        ASSERT(dlq_policy("require_receipts=1\n"));
        dlq_receive(&c, &f, "selfish", f.offer, ra);
        ASSERT(dlt_refused(&c, "RECEIVE_NOT_QUALIFIED"));
        ASSERT(dlq_rej_row(&c, 1, 0, ra, "QUALIFY_SIGNER_NOT_DISTINCT"));
        ASSERT(strstr(c.reply.error.evidence, "QUALIFY_SIGNER_NOT_DISTINCT") !=
               NULL);
        dlt_end(&c);
        PASS();
    }

    TEST("land.receive: require_receipts=2 with one signer refuses "
         "RECEIVE_NOT_QUALIFIED with the counts") {
        ASSERT(dlq_policy("require_receipts=2\n"));
        dlq_receive(&c, &f, "short", f.offer, rb);
        ASSERT(dlt_refused(&c, "RECEIVE_NOT_QUALIFIED"));
        ASSERT(strstr(c.reply.error.evidence,
                      "QUALIFY_SHORT qualified=1 required=2 duplicates=0") !=
               NULL);
        dlt_end(&c);
        PASS();
    }

    TEST("land.receive: an unreadable offer refuses OFFER_BAD_MANIFEST before "
         "anything is queued") {
        char other[900];
        ASSERT(dlq_policy("require_receipts=1\n"));
        (void)snprintf(other, sizeof(other), "%s/none.offer.json", f.r.base);
        dlq_receive(&c, &f, "ghost", other, rb);
        ASSERT(dlt_refused(&c, "OFFER_BAD_MANIFEST"));
        dlt_end(&c);
        PASS();
    }

    TEST("land.receive: require_receipts=x refuses RECEIVE_BAD_POLICY even "
         "with good receipts") {
        ASSERT(dlq_policy("require_receipts=x\n"));
        dlq_receive(&c, &f, "badpol", f.offer, rb);
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_POLICY"));
        dlt_end(&c);
        ASSERT(dlq_policy("require_receipts=1 \n"));
        dlq_receive(&c, &f, "badpol", f.offer, rb);
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_POLICY"));
        dlt_end(&c);
        ASSERT(dlq_policy("require_receipts=17\n"));
        dlq_receive(&c, &f, "badpol", f.offer, rb);
        ASSERT(dlt_refused(&c, "RECEIVE_BAD_POLICY"));
        dlt_end(&c);
        PASS();
    }

_test_next:;
    dlt_done(&f.r);
    return failures;
}

enum dlq_verify_mode {
    DLQ_VERIFY_PASS,
    DLQ_VERIFY_STALE,
    DLQ_VERIFY_SYMLINK,
    DLQ_VERIFY_BAD_BASE,
    DLQ_VERIFY_NUL
};
static enum dlq_verify_mode g_dlq_verify_mode;
static char g_dlq_verify_base[64];
static int g_dlq_verify_calls;

static bool dlq_verdict_path(const char *wt, char *path, size_t cap)
{
    char dir[1200];
    int n = snprintf(dir, sizeof(dir), "%s/build", wt);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return false;
    (void)mkdir(dir, 0755);
    n = snprintf(dir, sizeof(dir), "%s/build/scratch", wt);
    if (n < 0 || (size_t)n >= sizeof(dir))
        return false;
    (void)mkdir(dir, 0755);
    n = snprintf(path, cap, "%s/agent-verify.rc", dir);
    return n >= 0 && (size_t)n < cap;
}

static bool dlq_write_nul_verdict(const char *path, const char *base)
{
    static const char prefix[] =
        "agent-verify: selection targeted groups=1 base=";
    static const char tail[] = "\nagent-verify: OK\n\0junk";
    FILE *fp = fopen(path, "wb");
    bool ok = fp && fwrite(prefix, 1, sizeof(prefix) - 1, fp) ==
                              sizeof(prefix) - 1 &&
                  fwrite(base, 1, strlen(base), fp) == strlen(base) &&
                  fwrite(tail, 1, sizeof(tail) - 1, fp) == sizeof(tail) - 1;
    if (fp)
        ok = fclose(fp) == 0 && ok;
    return ok;
}

static int dlq_verify_spawn(const char *const argv[], const char *cwd, char *buf,
                            size_t cap, int timeout_ms, bool *timed_out)
{
    char path[1200], target[1200], text[512];
    const char *base = g_dlq_verify_mode == DLQ_VERIFY_BAD_BASE
                           ? "not-a-commit-hash"
                           : g_dlq_verify_base;
    (void)argv;
    (void)timeout_ms;
    g_dlq_verify_calls++;
    *timed_out = false;
    (void)snprintf(buf, cap, "child output\n");
    if (g_dlq_verify_mode == DLQ_VERIFY_STALE)
        return 0;
    if (!dlq_verdict_path(cwd, path, sizeof(path)))
        return -1;
    if (g_dlq_verify_mode == DLQ_VERIFY_NUL)
        return dlq_write_nul_verdict(path, base) ? 0 : -1;
    (void)snprintf(text, sizeof(text),
                   "agent-verify: selection targeted groups=1 base=%s\n"
                   "agent-verify: OK\n",
                   base);
    if (g_dlq_verify_mode == DLQ_VERIFY_SYMLINK) {
        int n = snprintf(target, sizeof(target), "%s.target", path);
        if (n < 0 || (size_t)n >= sizeof(target) ||
            !dlt_write(target, text, 0644) || symlink(target, path) != 0)
            return -1;
    } else if (!dlt_write(path, text, 0644)) {
        return -1;
    }
    return 0;
}

static bool dlq_verify_refused(const struct dlt_rig *r, const char *wt,
                               const char *tip, const char *code, int calls)
{
    struct dlt_call c;
    bool ok;
    g_dlq_verify_calls = 0;
    if (DLT_GIT(NULL, 0, wt, "reset", "--quiet", "--hard", r->base_sha) != 0)
        return false;
    dlt_begin(&c, "dev.land.reverify_offer");
    ok = !zcl_dlr_verify_run(wt, tip, 5, ZCL_DLR_CHECK_VERIFY,
                             "dev.land.reverify_offer", &c.reply) &&
         dlt_refused(&c, code) && g_dlq_verify_calls == calls;
    dlt_end(&c);
    return ok;
}

static int dlq_verify_security_cases(void)
{
    int failures = 0;
    struct dlt_rig r;
    char tip[64], long_tip[65], wt[900], rail[900], path[1200], stale[1200];
    const struct zcl_dlr_verify_seam seam = {rail, dlq_verify_spawn};
    if (!dlt_rig(&r, "verifysec"))
        return 1;
    if (!dlt_commit(r.sender, "security.c", "int x;\n") ||
        DLT_GIT(tip, sizeof(tip), r.sender, "rev-parse", "HEAD") != 0) {
        dlt_done(&r);
        return 1;
    }
    tip[strcspn(tip, "\n")] = '\0';
    (void)snprintf(wt, sizeof(wt), "%s/verify-wt", r.base);
    (void)snprintf(rail, sizeof(rail), "%s/verify-rail", r.base);
    (void)snprintf(g_dlq_verify_base, sizeof(g_dlq_verify_base), "%s", r.base_sha);
    if (!dlt_write(rail, "stub\n", 0755) ||
        DLT_GIT(NULL, 0, r.sender, "worktree", "add", "--quiet", "--detach", wt,
                r.base_sha) != 0) {
        dlt_done(&r);
        return 1;
    }
    zcl_dlr_verify_seam_set(&seam);

    TEST("land.reverify_offer: a stale verdict without a fresh child verdict "
         "refuses REVERIFY_VERIFY_FAILED") {
        g_dlq_verify_mode = DLQ_VERIFY_STALE;
        ASSERT(dlq_verdict_path(wt, path, sizeof(path)));
        (void)snprintf(stale, sizeof(stale),
                       "agent-verify: selection targeted groups=1 base=%s\n"
                       "agent-verify: OK\n",
                       r.base_sha);
        ASSERT(dlt_write(path, stale, 0644));
        ASSERT(dlq_verify_refused(&r, wt, tip, "REVERIFY_VERIFY_FAILED", 1));
        PASS();
    }

    TEST("land.reverify_offer: an undeletable verdict path refuses setup before "
         "the child runs") {
        g_dlq_verify_mode = DLQ_VERIFY_PASS;
        ASSERT(dlq_verdict_path(wt, path, sizeof(path)));
        ASSERT(mkdir(path, 0755) == 0);
        ASSERT(dlq_verify_refused(&r, wt, tip, "REVERIFY_SETUP", 0));
        ASSERT(rmdir(path) == 0);
        PASS();
    }

    TEST("land.reverify_offer: a symlinked verdict is never followed") {
        g_dlq_verify_mode = DLQ_VERIFY_SYMLINK;
        ASSERT(dlq_verify_refused(&r, wt, tip, "REVERIFY_VERIFY_FAILED", 1));
        PASS();
    }

    TEST("land.reverify_offer: malformed offered commits and non-hex selected "
         "bases fail closed") {
        ASSERT(dlq_verify_refused(&r, wt, "not-a-commit", "REVERIFY_NOT_SINGLE", 0));
        ASSERT(snprintf(long_tip, sizeof(long_tip), "%s0", tip) == 41);
        ASSERT(dlq_verify_refused(&r, wt, long_tip, "REVERIFY_NOT_SINGLE", 0));
        g_dlq_verify_mode = DLQ_VERIFY_BAD_BASE;
        ASSERT(dlq_verify_refused(&r, wt, tip, "REVERIFY_SELECTION_BASE", 1));
        PASS();
    }

    TEST("land.reverify_offer: an embedded-NUL verdict fails closed") {
        g_dlq_verify_mode = DLQ_VERIFY_NUL;
        ASSERT(dlq_verify_refused(&r, wt, tip, "REVERIFY_VERIFY_FAILED", 1));
        PASS();
    }

_test_next:;
    zcl_dlr_verify_seam_set(NULL);
    (void)DLT_GIT(NULL, 0, r.sender, "worktree", "remove", "--force", wt);
    dlt_done(&r);
    return failures;
}

int dlq_remote_cases(void);
int dlq_remote_cases(void)
{
    return dlq_qualify_cases() + dlq_check_cases() + dlq_receive_cases() +
           dlq_verify_security_cases();
}
