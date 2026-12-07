/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "test/test_core.h"

#include "vcs/zcode_sovereignty_policy.h"
#include "base/cleanse.h"
#include "base/serialize_le.h"
#include "slhdsa/slhdsa_envelope.h"
#include "slhdsa/slhdsa_kat.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* mkdtemp(3) is POSIX-only. Windows fills the same trailing XXXXXX
 * template and creates it with _mkdir, which fails if the name exists.
 * POSIX returns mkdtemp(templ) unchanged. */
static char *zsp_mkdtemp(char *templ)
{
#if defined(_WIN32)
  static unsigned seq;
  static const char digits[] = "abcdefghijklmnopqrstuvwxyz0123456789";
  size_t len;
  if (!templ) {
    errno = EINVAL;
    return NULL;
  }
  len = strlen(templ);
  if (len < 6u || memcmp(templ + (len - 6u), "XXXXXX", 6u) != 0) {
    errno = EINVAL;
    return NULL;
  }
  for (int attempt = 0; attempt < 64; attempt++) {
    unsigned v = (unsigned)_getpid() * 747796405u + seq * 2891336453u;
    seq++;
    for (int i = 0; i < 6; i++) {
      templ[len - 6u + (size_t)i] = digits[v % 36u];
      v /= 36u;
    }
    if (_mkdir(templ) == 0) return templ;
    if (errno != EEXIST) return NULL;
  }
  errno = EEXIST;
  return NULL;
#else
  return mkdtemp(templ);
#endif
}

static void policy_value_text(uint8_t out[32], const char *text)
{
  memset(out, 0, 32);
  (void)snprintf((char *)out, 32, "%s", text);
}

static void policy_cleanup(const char *datadir)
{
  char path[512];
  (void)snprintf(path, sizeof(path), "%s/%s", datadir,
                 VCS_ZCODE_SOVEREIGNTY_POLICY_FILE);
  (void)unlink(path);
  (void)snprintf(path, sizeof(path), "%s/zcode/policy", datadir);
  (void)rmdir(path);
  (void)snprintf(path, sizeof(path), "%s/zcode", datadir);
  (void)rmdir(path);
  (void)rmdir(datadir);
}

static int test_policy_precedence(void)
{
  int failures = 0;
  TEST("zcode sovereignty: unknown defaults and local block precedence") {
    uint8_t genesis[32];
    memset(genesis, 0x11, 32);
    struct vcs_zcode_sovereignty_policy *policy =
        vcs_zcode_sovereignty_policy_create(genesis);
    ASSERT(policy != NULL);
    struct vcs_zcode_sovereignty_subject subject;
    memset(&subject, 0, sizeof(subject));
    memset(subject.semantic_root, 0x61, 32);
    (void)snprintf(subject.service_type, sizeof(subject.service_type),
                   "science.study");
    ASSERT(vcs_zcode_sovereignty_policy_check(
               policy, VCS_ZCODE_SOVEREIGNTY_DISCOVER, &subject)
               .allow);
    ASSERT(!vcs_zcode_sovereignty_policy_check(
                policy, VCS_ZCODE_SOVEREIGNTY_FETCH, &subject)
                .allow);
    ASSERT(!vcs_zcode_sovereignty_policy_check(
                policy, VCS_ZCODE_SOVEREIGNTY_SERVE, &subject)
                .allow);
    ASSERT(!vcs_zcode_sovereignty_policy_check(
                policy, VCS_ZCODE_SOVEREIGNTY_EXECUTE, &subject)
                .allow);

    uint8_t value[32];
    policy_value_text(value, "science.study");
    struct vcs_zcode_sovereignty_rule allow;
    ASSERT_EQ(vcs_zcode_sovereignty_rule_build(
                  &allow, VCS_ZCODE_SOVEREIGNTY_LOCAL,
                  VCS_ZCODE_SOVEREIGNTY_ALLOW,
                  VCS_ZCODE_SOVEREIGNTY_SERVICE_TYPE,
                  (uint8_t)(1u << VCS_ZCODE_SOVEREIGNTY_STORE), value),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_add(policy, &allow),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT(vcs_zcode_sovereignty_policy_check(
               policy, VCS_ZCODE_SOVEREIGNTY_STORE, &subject)
               .allow);

    struct vcs_zcode_sovereignty_rule block;
    ASSERT_EQ(vcs_zcode_sovereignty_rule_build(
                  &block, VCS_ZCODE_SOVEREIGNTY_LOCAL,
                  VCS_ZCODE_SOVEREIGNTY_BLOCK,
                  VCS_ZCODE_SOVEREIGNTY_FULL_ROOT,
                  (uint8_t)(1u << VCS_ZCODE_SOVEREIGNTY_STORE),
                  subject.semantic_root),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_add(policy, &block),
              VCS_ZCODE_SOVEREIGNTY_OK);
    struct vcs_zcode_sovereignty_decision decision =
        vcs_zcode_sovereignty_policy_check(
            policy, VCS_ZCODE_SOVEREIGNTY_STORE, &subject);
    ASSERT(!decision.allow && !decision.defaulted);
    ASSERT(memcmp(decision.rule_id, block.id, 32) == 0);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_remove(policy, block.id),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT(vcs_zcode_sovereignty_policy_check(
               policy, VCS_ZCODE_SOVEREIGNTY_STORE, &subject)
               .allow);
    vcs_zcode_sovereignty_policy_free(policy);
    PASS();
  }
  _test_next:;
  return failures;
}

static int test_policy_advisory(void)
{
  int failures = 0;
  TEST("zcode sovereignty: shared blocklists are advisory and opt-in") {
    uint8_t genesis[32], publisher[32];
    memset(genesis, 0x11, 32);
    memset(publisher, 0x77, 32);
    struct vcs_zcode_sovereignty_policy *policy =
        vcs_zcode_sovereignty_policy_create(genesis);
    ASSERT(policy != NULL);
    struct vcs_zcode_sovereignty_rule local_allow, advisory_block;
    uint8_t service[32];
    policy_value_text(service, "science.study");
    ASSERT_EQ(vcs_zcode_sovereignty_rule_build(
                  &local_allow, VCS_ZCODE_SOVEREIGNTY_LOCAL,
                  VCS_ZCODE_SOVEREIGNTY_ALLOW,
                  VCS_ZCODE_SOVEREIGNTY_SERVICE_TYPE,
                  (uint8_t)(1u << VCS_ZCODE_SOVEREIGNTY_DISCOVER), service),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_rule_build(
                  &advisory_block, VCS_ZCODE_SOVEREIGNTY_ADVISORY,
                  VCS_ZCODE_SOVEREIGNTY_BLOCK,
                  VCS_ZCODE_SOVEREIGNTY_PUBLISHER_ZID,
                  (uint8_t)(1u << VCS_ZCODE_SOVEREIGNTY_DISCOVER), publisher),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_add(policy, &local_allow),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_add(policy, &advisory_block),
              VCS_ZCODE_SOVEREIGNTY_OK);
    struct vcs_zcode_sovereignty_subject subject;
    memset(&subject, 0, sizeof(subject));
    memcpy(subject.publisher_zid, publisher, 32);
    memcpy(subject.service_type, service, 32);
    ASSERT(vcs_zcode_sovereignty_policy_check(
               policy, VCS_ZCODE_SOVEREIGNTY_DISCOVER, &subject)
               .allow);
    vcs_zcode_sovereignty_policy_set_advisory(policy, true);
    struct vcs_zcode_sovereignty_decision decision =
        vcs_zcode_sovereignty_policy_check(
            policy, VCS_ZCODE_SOVEREIGNTY_DISCOVER, &subject);
    ASSERT(!decision.allow && decision.advisory);
    vcs_zcode_sovereignty_policy_free(policy);
    PASS();
  }
  _test_next:;
  return failures;
}

static int test_policy_restart(void)
{
  int failures = 0;
  TEST("zcode sovereignty: canonical local policy survives restart and tamper") {
    uint8_t genesis[32], value[32];
    memset(genesis, 0x11, 32);
    policy_value_text(value, "trusted.lab");
    struct vcs_zcode_sovereignty_policy *before =
        vcs_zcode_sovereignty_policy_create(genesis);
    struct vcs_zcode_sovereignty_policy *after =
        vcs_zcode_sovereignty_policy_create(genesis);
    ASSERT(before != NULL && after != NULL);
    struct vcs_zcode_sovereignty_rule rule;
    ASSERT_EQ(vcs_zcode_sovereignty_rule_build(
                  &rule, VCS_ZCODE_SOVEREIGNTY_LOCAL,
                  VCS_ZCODE_SOVEREIGNTY_ALLOW,
                  VCS_ZCODE_SOVEREIGNTY_CLASSIFICATION,
                  (uint8_t)((1u << VCS_ZCODE_SOVEREIGNTY_FETCH) |
                            (1u << VCS_ZCODE_SOVEREIGNTY_INDEX)),
                  value),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_add(before, &rule),
              VCS_ZCODE_SOVEREIGNTY_OK);
    vcs_zcode_sovereignty_policy_set_advisory(before, true);
    /* Absolute: the atomic write this save goes through refuses a relative
     * parent by design, so a relative fixture path fails before it starts. */
    char datadir[PATH_MAX];
    test_make_tmpdir(datadir, sizeof(datadir), "zcode_sovereignty", "save");
    char error[160] = {0};
    ASSERT_EQ(vcs_zcode_sovereignty_policy_save(before, datadir, error,
                                                 sizeof(error)),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_load(after, datadir, error,
                                                 sizeof(error)),
              VCS_ZCODE_SOVEREIGNTY_OK);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_count(after), 1);
    ASSERT(vcs_zcode_sovereignty_policy_advisory(after));
    struct vcs_zcode_sovereignty_rule loaded[1];
    ASSERT_EQ(vcs_zcode_sovereignty_policy_rules(after, loaded, 1), 1);
    ASSERT(memcmp(loaded[0].id, rule.id, 32) == 0);

    char path[512];
    (void)snprintf(path, sizeof(path), "%s/%s", datadir,
                   VCS_ZCODE_SOVEREIGNTY_POLICY_FILE);
    struct stat st;
    ASSERT(stat(path, &st) == 0 && (st.st_mode & 0777) == 0600);
    int fd = open(path, O_RDWR | O_CLOEXEC);
    ASSERT(fd >= 0);
    uint8_t byte = 0;
    ASSERT(pread(fd, &byte, 1, 90) == 1);
    byte ^= 1;
    ASSERT(pwrite(fd, &byte, 1, 90) == 1);
    ASSERT(close(fd) == 0);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_load(after, datadir, error,
                                                 sizeof(error)),
              VCS_ZCODE_SOVEREIGNTY_CORRUPT);
    ASSERT_EQ(vcs_zcode_sovereignty_policy_count(after), 1);
    vcs_zcode_sovereignty_policy_free(after);
    vcs_zcode_sovereignty_policy_free(before);
    policy_cleanup(datadir);
    PASS();
  }
  _test_next:;
  return failures;
}

static int test_policy_load_is_read_only(void)
{
  int failures = 0;
  TEST("zcode sovereignty: loading absent policy creates no directories") {
    uint8_t genesis[32];
    memset(genesis, 0x11, sizeof(genesis));
    struct vcs_zcode_sovereignty_policy *policy =
        vcs_zcode_sovereignty_policy_create(genesis);
    ASSERT(policy != NULL);
    char datadir[] = "test-tmp/zcode_sovereignty_read_XXXXXX";
    ASSERT(zsp_mkdtemp(datadir) != NULL);
    char error[160] = {0};
    ASSERT_EQ(vcs_zcode_sovereignty_policy_load(policy, datadir, error,
                                                sizeof(error)),
              VCS_ZCODE_SOVEREIGNTY_OK);
    char path[512];
    (void)snprintf(path, sizeof(path), "%s/zcode", datadir);
    ASSERT(access(path, F_OK) != 0 && errno == ENOENT);
    vcs_zcode_sovereignty_policy_free(policy);
    ASSERT(rmdir(datadir) == 0);
    PASS();
  }
  _test_next:;
  return failures;
}

struct policy_pq_fixture {
  struct zcode_sovereignty_policy_pq policy;
  uint8_t sk[96];
  uint8_t wire[16433];
};

static int policy_pq_roundtrip(struct policy_pq_fixture *f)
{
  int failures = 0;
  TEST("sovereignty PQ: FIPS 205 SHAKE-192s canonical wire and domain") {
    struct zcode_sovereignty_policy_pq got;
    ASSERT_EQ(ZCODE_SOVEREIGNTY_POLICY_PQ_PAYLOAD_BYTES, 208);
    ASSERT_EQ(ZCODE_SOVEREIGNTY_POLICY_PQ_SIGNATURE_BYTES, 16224);
    ASSERT_EQ(ZCODE_SOVEREIGNTY_POLICY_PQ_WIRE_BYTES, 16432);
    ASSERT(zcode_sovereignty_policy_pq_verify(f->wire, 16432,
                                               f->policy.owner_pk, &got));
    ASSERT(memcmp(&got, &f->policy, sizeof(got)) == 0);
    ASSERT(zcode_sovereignty_policy_pq_verify(f->wire, 16432, NULL, &got));
    uint8_t payload[208] = {0};
    memcpy(payload, f->policy.policy_root, 32);
    memcpy(payload + 32, f->policy.allowed_roots_merkle, 32);
    memcpy(payload + 64, f->policy.owner_pk, 48);
    zcl_write_u64_le(payload + 112, f->policy.effective_at_unix);
    zcl_write_u64_le(payload + 120, f->policy.expires_at_unix);
    zcl_write_u64_le(payload + 128, f->policy.max_unverified_bytes);
    zcl_write_u32_le(payload + 136, f->policy.min_reproducers);
    zcl_write_u32_le(payload + 140, f->policy.sovereignty_flags);
    memcpy(payload + 144, f->policy.policy_slug, 64);
    ASSERT(memcmp(payload, f->wire, sizeof(payload)) == 0);
    ASSERT(zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.zcode.sovereignty_policy.pq.v1", payload, sizeof(payload),
        f->policy.owner_pk, 48, f->wire + 208, 16224));
    ASSERT(!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
        "z23.zcode.sovereignty_policy.pq.v2", payload, sizeof(payload),
        f->policy.owner_pk, 48, f->wire + 208, 16224));
    ASSERT(!zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_256S,
        "z23.zcode.sovereignty_policy.pq.v1", payload, sizeof(payload),
        f->policy.owner_pk, 48, f->wire + 208, 16224));
    PASS();
  } _test_next:;
  return failures;
}

static int policy_pq_tamper(struct policy_pq_fixture *f)
{
  int failures = 0;
  TEST("sovereignty PQ: every signed field and signature binds; failures preserve output") {
    static const size_t offsets[] = {0, 31, 32, 63, 64, 111, 112, 119,
        120, 127, 128, 135, 136, 139, 140, 143, 144, 207, 208, 8311, 16431};
    uint8_t wire[16433];
    struct zcode_sovereignty_policy_pq got, before;
    memset(&before, 0xa5, sizeof(before));
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
      memcpy(wire, f->wire, sizeof(wire));
      wire[offsets[i]] ^= 1;
      got = before;
      ASSERT(!zcode_sovereignty_policy_pq_verify(wire, 16432, NULL, &got));
      ASSERT(memcmp(&got, &before, sizeof(got)) == 0);
    }
    uint8_t wrong_pk[48];
    memcpy(wrong_pk, f->policy.owner_pk, sizeof(wrong_pk));
    wrong_pk[47] ^= 1;
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, 16432, wrong_pk, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, 16431, NULL, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, 16433, NULL, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(NULL, 16432, NULL, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, 16432, NULL, NULL));
    PASS();
  } _test_next:;
  return failures;
}

static int policy_pq_admission(struct policy_pq_fixture *f)
{
  int failures = 0;
  TEST("sovereignty PQ: authenticated commitment, inclusive time and resource boundaries") {
    uint64_t start = f->policy.effective_at_unix;
    uint64_t end = f->policy.expires_at_unix;
    uint64_t cap = f->policy.max_unverified_bytes;
    uint32_t min = f->policy.min_reproducers;
    ASSERT(zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        f->policy.owner_pk, f->policy.allowed_roots_merkle, start, cap, min));
    ASSERT(zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, f->policy.allowed_roots_merkle, end, 0, UINT32_MAX));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, f->policy.allowed_roots_merkle, start - 1, cap, min));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, f->policy.allowed_roots_merkle, end + 1, cap, min));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, f->policy.allowed_roots_merkle, start, cap + 1, min));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, f->policy.allowed_roots_merkle, start, cap, min - 1));
    uint8_t wrong[48];
    memset(wrong, 0x99, sizeof(wrong));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        wrong, f->policy.allowed_roots_merkle, start, cap, min));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, wrong, start, cap, min));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, NULL, start, cap, min));
    uint8_t wire[16432];
    memcpy(wire, f->wire, sizeof(wire));
    wire[208] ^= 1;
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(wire, sizeof(wire),
        NULL, f->policy.allowed_roots_merkle, start, cap, min));
    PASS();
  } _test_next:;
  return failures;
}

static int policy_pq_invalid_sign(struct policy_pq_fixture *f)
{
  int failures = 0;
  uint8_t bad_sk[96];
  memcpy(bad_sk, f->sk, sizeof(bad_sk));
  TEST("sovereignty PQ: invalid fields, keys, capacities preserve outputs") {
    uint8_t out[16433], before[16433];
    memset(before, 0xa5, sizeof(before));
    memcpy(out, before, sizeof(out));
    size_t len = 77;
    struct zcode_sovereignty_policy_pq p;
    for (unsigned i = 0; i < 7; ++i) {
      p = f->policy;
      switch (i) {
      case 0: p.effective_at_unix = p.expires_at_unix + 1; break;
      case 1: p.min_reproducers = 0; break;
      case 2: p.policy_slug[0] = '\0'; break;
      case 3: p.policy_slug[0] = 'A'; break;
      case 4: p.policy_slug[0] = '/'; break;
      case 5: memset(p.policy_slug, 'a', 64); break;
      default: p.policy_slug[63] = 'x'; break;
      }
      ASSERT(!zcode_sovereignty_policy_pq_sign(&p, f->sk, out, sizeof(out), &len));
      ASSERT_EQ(len, 77);
      ASSERT(memcmp(out, before, sizeof(out)) == 0);
    }
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk, out, 16431, &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk, out, 0, &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(NULL, f->sk, out, sizeof(out), &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, NULL, out, sizeof(out), &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk, NULL, sizeof(out), &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk, out, sizeof(out), NULL));
    /* A corrupt secret root must fail the post-sign self verification. */
    bad_sk[95] ^= 1;
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, bad_sk, out, sizeof(out), &len));
    memcpy(bad_sk, f->sk, sizeof(bad_sk));
    bad_sk[0] ^= 1;
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, bad_sk, out, sizeof(out), &len));
    p = f->policy;
    p.owner_pk[47] ^= 1;
    ASSERT(!zcode_sovereignty_policy_pq_sign(&p, f->sk, out, sizeof(out), &len));
    ASSERT_EQ(len, 77);
    ASSERT(memcmp(out, before, sizeof(out)) == 0);
    PASS();
  } _test_next:;
  memory_cleanse(bad_sk, sizeof(bad_sk));
  return failures;
}

/* Every alias fixture is large enough for the full advertised wire/output
 * range, including tests where a key or length lives beyond the wire end. */
union policy_pq_alias {
  struct zcode_sovereignty_policy_pq policy;
  size_t length;
  uint8_t bytes[65536];
};

static int policy_pq_sign_aliases(struct policy_pq_fixture *f)
{
  int failures = 0;
  union policy_pq_alias a = {0}, b = {0}, saved;
  TEST("sovereignty PQ: all six signing alias pairs and full capacity tails") {
    size_t len = 77;
    a.policy = f->policy;
    memcpy(a.policy.signature, f->sk, sizeof(f->sk));
    saved = a;
    ASSERT(!zcode_sovereignty_policy_pq_sign(&a.policy, a.policy.signature,
        b.bytes, 16432, &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&a.policy, f->sk,
        a.bytes, 16432, &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&a.policy, f->sk,
        b.bytes, 16432, &a.length));
    ASSERT(memcmp(&a, &saved, sizeof(a)) == 0);
    memcpy(a.bytes, f->sk, sizeof(f->sk));
    saved = a;
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, a.bytes,
        a.bytes, 16432, &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, a.bytes,
        b.bytes, 16432, &a.length));
    ASSERT(memcmp(&a, &saved, sizeof(a)) == 0);
    a.length = 77;
    saved = a;
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk,
        a.bytes, 16432, &a.length));
    ASSERT(memcmp(&a, &saved, sizeof(a)) == 0);
    /* No overlap in written 16432 bytes, but in advertised capacity. */
    memcpy(a.bytes + 16432, f->sk, sizeof(f->sk));
    saved = a;
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, a.bytes + 16432,
        a.bytes, sizeof(a.bytes), &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk,
        a.bytes, sizeof(a.bytes), (size_t *)(void *)(a.bytes + 16432)));
    ASSERT(memcmp(&a, &saved, sizeof(a)) == 0);
    memcpy(a.bytes + 16432, &f->policy, sizeof(f->policy));
    saved = a;
    ASSERT(!zcode_sovereignty_policy_pq_sign(
        (const void *)(a.bytes + 16432), f->sk,
        a.bytes, sizeof(a.bytes), &len));
    ASSERT(memcmp(&a, &saved, sizeof(a)) == 0);
    ASSERT_EQ(len, 77);
    PASS();
  } _test_next:;
  memory_cleanse(&a, sizeof(a));
  memory_cleanse(&b, sizeof(b));
  memory_cleanse(&saved, sizeof(saved));
  return failures;
}

static int policy_pq_verify_aliases(struct policy_pq_fixture *f)
{
  int failures = 0;
  TEST("sovereignty PQ: verification and admission reject every alias pair") {
    union policy_pq_alias a = {0}, before;
    struct zcode_sovereignty_policy_pq got;
    memcpy(a.bytes, f->wire, 16432);
    before = a;
    ASSERT(!zcode_sovereignty_policy_pq_verify(a.bytes, 16432, NULL, &a.policy));
    ASSERT(!zcode_sovereignty_policy_pq_verify(a.bytes, 16432, a.bytes + 64, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, 16432,
        a.policy.owner_pk, &a.policy));
    ASSERT(memcmp(&a, &before, sizeof(a)) == 0);
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(a.bytes, 16432,
        a.bytes + 64, f->policy.allowed_roots_merkle, 150, 0, 3));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(a.bytes, 16432,
        NULL, a.bytes + 32, 150, 0, 3));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        f->policy.owner_pk, f->policy.owner_pk + 1, 150, 0, 3));
    ASSERT(memcmp(&a, &before, sizeof(a)) == 0);
    PASS();
  } _test_next:;
  return failures;
}

static int policy_pq_wrap(struct policy_pq_fixture *f)
{
  int failures = 0;
  TEST("sovereignty PQ: each input and output address range rejects wrap") {
    uint8_t *bad = (uint8_t *)(uintptr_t)(UINTPTR_MAX - 7);
    uint8_t out[16432];
    struct zcode_sovereignty_policy_pq got;
    size_t len = 77;
    ASSERT(!zcode_sovereignty_policy_pq_sign((const void *)bad, f->sk, out, sizeof(out), &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, bad, out, sizeof(out), &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk, bad, sizeof(out), &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk, out, SIZE_MAX, &len));
    ASSERT(!zcode_sovereignty_policy_pq_sign(&f->policy, f->sk, out, sizeof(out),
        (size_t *)(uintptr_t)(UINTPTR_MAX - sizeof(size_t) + 1)));
    ASSERT_EQ(len, 77);
    ASSERT(!zcode_sovereignty_policy_pq_verify(bad, 16432, NULL, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, SIZE_MAX, NULL, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, 16432, bad, &got));
    ASSERT(!zcode_sovereignty_policy_pq_verify(f->wire, 16432, NULL, (void *)bad));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(bad, 16432,
        NULL, f->policy.allowed_roots_merkle, 150, 0, 3));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        bad, f->policy.allowed_roots_merkle, 150, 0, 3));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(f->wire, 16432,
        NULL, bad, 150, 0, 3));
    PASS();
  } _test_next:;
  return failures;
}

static int policy_pq_signed_invalid(struct policy_pq_fixture *f)
{
  int failures = 0;
  TEST("sovereignty PQ: authentic signatures do not admit malformed policies") {
    uint8_t wire[16432];
    struct zcode_sovereignty_policy_pq got;
    for (unsigned i = 0; i < 3; ++i) {
      memcpy(wire, f->wire, sizeof(wire));
      if (i == 0)
        zcl_write_u32_le(wire + 136, 0);
      else if (i == 1)
        zcl_write_u64_le(wire + 112, f->policy.expires_at_unix + 1);
      else
        wire[207] = 'x';
      size_t n = 0;
      ASSERT(zcl_slhdsa_envelope_sign(ZCL_SLHDSA_ENV_SHAKE_192S,
          "z23.zcode.sovereignty_policy.pq.v1", wire, 208,
          f->sk, sizeof(f->sk), wire + 208, 16224, &n));
      ASSERT_EQ(n, 16224);
      ASSERT(zcl_slhdsa_envelope_verify(ZCL_SLHDSA_ENV_SHAKE_192S,
          "z23.zcode.sovereignty_policy.pq.v1", wire, 208,
          f->policy.owner_pk, 48, wire + 208, 16224));
      ASSERT(!zcode_sovereignty_policy_pq_verify(wire, sizeof(wire), NULL, &got));
      ASSERT(!zcode_sovereignty_policy_pq_admits_peer(wire, sizeof(wire),
          NULL, f->policy.allowed_roots_merkle, 150, 0, 3));
    }
    PASS();
  } _test_next:;
  return failures;
}

static int policy_pq_edges(struct policy_pq_fixture *f)
{
  int failures = 0;
  TEST("sovereignty PQ: single-instant window, zero cap, longest slug and pin alias") {
    struct zcode_sovereignty_policy_pq p = f->policy, got;
    p.effective_at_unix = UINT64_MAX;
    p.expires_at_unix = UINT64_MAX;
    p.max_unverified_bytes = 0;
    p.min_reproducers = 1;
    memset(p.policy_slug, 'z', 63);
    p.policy_slug[63] = '\0';
    memcpy(p.allowed_roots_merkle, p.owner_pk, 32);
    uint8_t wire[16432];
    size_t len = 0;
    ASSERT(zcode_sovereignty_policy_pq_sign(&p, f->sk, wire, sizeof(wire), &len));
    ASSERT(zcode_sovereignty_policy_pq_verify(wire, len, p.owner_pk, &got));
    ASSERT(memcmp(got.policy_slug, p.policy_slug, 64) == 0);
    ASSERT(zcode_sovereignty_policy_pq_admits_peer(wire, len,
        p.owner_pk, p.allowed_roots_merkle, UINT64_MAX, 0, 1));
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(wire, len,
        p.owner_pk, p.allowed_roots_merkle, UINT64_MAX, 1, 1));
    /* Both pins have correct bytes, so only their overlap disallows this. */
    ASSERT(!zcode_sovereignty_policy_pq_admits_peer(wire, len,
        p.owner_pk, p.owner_pk, UINT64_MAX, 0, 1));
    PASS();
  } _test_next:;
  return failures;
}

static int test_policy_pq(void)
{
  int failures = 0;
  struct policy_pq_fixture f = {0};
  uint8_t seed[72];
  for (size_t i = 0; i < sizeof(seed); ++i)
    seed[i] = (uint8_t)i;
  TEST("sovereignty PQ: deterministic FIPS 205 fixture signs without touching tail") {
    ASSERT_EQ(zcl_slhdsa_keygen_internal(ZCL_SLHDSA_SHAKE_192S,
        seed, sizeof(seed), f.policy.owner_pk, 48, f.sk, sizeof(f.sk)), ZCL_SLHDSA_OK);
    memset(f.policy.policy_root, 0x11, 32);
    memset(f.policy.allowed_roots_merkle, 0x22, 32);
    f.policy.effective_at_unix = 100;
    f.policy.expires_at_unix = 200;
    f.policy.max_unverified_bytes = UINT64_C(0x0102030405060708);
    f.policy.min_reproducers = 3;
    f.policy.sovereignty_flags = UINT32_C(0x89abcdef);
    memcpy(f.policy.policy_slug, "sovereign.lab-1_2", 17);
    memset(f.wire, 0xa5, sizeof(f.wire));
    size_t len = 0;
    ASSERT(zcode_sovereignty_policy_pq_sign(&f.policy, f.sk,
        f.wire, sizeof(f.wire), &len));
    ASSERT_EQ(len, 16432);
    ASSERT_EQ(f.wire[16432], 0xa5);
    memcpy(f.policy.signature, f.wire + 208, 16224);
    uint8_t second[16432];
    ASSERT(zcode_sovereignty_policy_pq_sign(&f.policy, f.sk, second, sizeof(second), &len));
    ASSERT(memcmp(second, f.wire, sizeof(second)) == 0);
    failures += policy_pq_roundtrip(&f);
    failures += policy_pq_tamper(&f);
    failures += policy_pq_admission(&f);
    failures += policy_pq_invalid_sign(&f);
    failures += policy_pq_sign_aliases(&f);
    failures += policy_pq_verify_aliases(&f);
    failures += policy_pq_wrap(&f);
    failures += policy_pq_signed_invalid(&f);
    failures += policy_pq_edges(&f);
    PASS();
  } _test_next:;
  memory_cleanse(f.sk, sizeof(f.sk));
  memory_cleanse(seed, sizeof(seed));
  return failures;
}

int test_zcode_sovereignty_policy(void)
{
  int failures = 0;
  failures += test_policy_precedence();
  failures += test_policy_advisory();
  failures += test_policy_restart();
  failures += test_policy_load_is_read_only();
  failures += test_policy_pq();
  printf("=== zcode_sovereignty_policy: %d failures ===\n", failures);
  return failures;
}
