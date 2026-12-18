/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Registered mesh_status_compute group. Proves the compute block
 * of the ZMSTAT capsule: the shed-first append against the 4096-byte
 * budget, the bounded-TTL cache, the allowlisted machines-row projection
 * (untrusted fields dropped or bounded), and the compute line. */

#include "test/test_core.h"
#include "command/cli_render.h"
#include "config/boot_mesh_status.h"
#include "config/boot_mesh_status_compute.h"
#include "config/mesh_distcc.h"
#include "base/hex.h"
#include "crypto/sha3.h"
#include "json/json.h"
#include "models/database.h"
#include "models/mesh_machine_observation.h"
#include "models/mesh_pairing.h"
#include "platform/clock.h"
#include "platform/private_directory.h"
#include "platform/time_compat.h"

#include <stdio.h>
#include <string.h>
#define MSC_NOW INT64_C(2500)
#define MSC_ID_A "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define MSC_ID_B "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
#define MSC_FP "abababababababababababababababababababababababababababababababab"

static const char msc_good_compute[] =
    "{\"arch\":\"linux-x86_64\",\"cpu_cores\":32,\"load1_centi\":150,"
    "\"spare_cores_centi\":2850,\"ram_total_mib\":64224,"
    "\"ram_avail_mib\":80896,\"disk_free_mib\":8192,\"c23_ready\":true,"
    "\"toolchain_fp\":\"" MSC_FP "\","
    "\"ai_drivers\":[\"opencode\",\"agy\"]}";
/* A fixed advertisement every assertion can pin exactly. */
static void msc_fill(struct mesh_status_compute *c)
{
    memset(c, 0, sizeof(*c));
    snprintf(c->arch, sizeof(c->arch), "linux-x86_64");
    c->cpu_cores = 32;
    c->load1_centi = 150;
    c->spare_cores_centi = 2850;
    c->ram_total_mib = 64224;
    c->ram_avail_mib = 80896;
    c->disk_free_mib = 8192;
    c->c23_ready = true;
    memset(c->toolchain_fp, 0xab, sizeof(c->toolchain_fp));
    c->toolchain_fp_valid = true;
    c->toolchain_verified_c23 = true;
    c->ai_count = 2;
    snprintf(c->ai_drivers[0], sizeof(c->ai_drivers[0]), "opencode");
    snprintf(c->ai_drivers[1], sizeof(c->ai_drivers[1]), "agy");
}
/* Identity base padded to `pad` bytes (caller owns the buffer), then the
 * compute block appended; the caller reads the base back for compares. */
static bool msc_capsule(const struct mesh_status_compute *c, char *base,
                        size_t base_cap, size_t pad,
                        uint8_t out[MESH_STATUS_CAPSULE_MAX + 1],
                        size_t *len)
{
    int n = snprintf(base, base_cap,
                     "{\"schema\":\"zcl.machine_mesh_identity.v1\","
                     "\"machine\":\"m1\",\"pad\":\"%*s\"}", (int)pad, "");
    if (n <= 0 || (size_t)n >= base_cap ||
        !mesh_status_capsule_with_compute(base, (size_t)n, c, out, len))
        return false;
    out[*len] = '\0';
    return true;
}
/* Signed-receipt observation fixture (same shape the wire tests use). */
static bool msc_observation(const struct db_mesh_pairing *pairing,
                            const char *capsule,
                            struct db_mesh_machine_observation *out)
{
    uint8_t seed[32];
    memset(seed, 0xb1, 32);
    struct mesh_status_receipt_v1 receipt = {
        .version = MESH_STATUS_PROTO_VERSION,
        .flags = MESH_STATUS_PROTO_FLAGS_NONE,
        .status = MESH_STATUS_RECEIPT_OK,
        .connection_generation = 1,
        .observed_unix = (uint64_t)(MSC_NOW - 5),
        .expires_unix = (uint64_t)(MSC_NOW + 25),
        .capsule_len = (uint16_t)strlen(capsule),
    };
    memset(receipt.request_id, 0xa1, 32);
    memset(receipt.request_root, 0xa2, 32);
    memcpy(receipt.network_genesis, pairing->network_genesis, 32);
    memcpy(receipt.responder_master_pubkey, pairing->peer_master_pubkey, 32);
    memcpy(receipt.responder_noise_static, pairing->peer_noise_pubkey, 32);
    if (!zcl_hex_decode_lower(pairing->pairing_id, receipt.pairing_id, 32))
        return false;
    static const uint8_t k_pub[32] = {
        0x47, 0x21, 0xb5, 0xb6, 0x32, 0x27, 0x2e, 0x65,
        0xa6, 0x8d, 0xda, 0x7a, 0xc2, 0x5b, 0x41, 0x85,
        0xf8, 0xb0, 0x19, 0x16, 0xdb, 0x18, 0x5c, 0x14,
        0x28, 0x7d, 0xb9, 0x2e, 0x2b, 0x77, 0x0f, 0xae,
    };
    memcpy(receipt.responder_online_pubkey, k_pub, 32);
    memset(receipt.transcript_hash, 0xa3, 32);
    memcpy(receipt.capsule, capsule, receipt.capsule_len);
    if (mesh_status_capsule_v1_root(receipt.capsule, receipt.capsule_len,
                                    receipt.capsule_root) !=
            MESH_STATUS_PROTO_OK ||
        mesh_status_receipt_v1_sign(&receipt, seed) != MESH_STATUS_PROTO_OK)
        return false;
    memset(out, 0, sizeof(*out));
    memcpy(out->pairing_id, pairing->pairing_id, sizeof(out->pairing_id));
    if (mesh_status_receipt_v1_encode(&receipt, out->receipt_wire,
                                      sizeof(out->receipt_wire),
                                      &out->receipt_len) !=
            MESH_STATUS_PROTO_OK ||
        mesh_status_receipt_v1_root(&receipt, out->receipt_root) !=
            MESH_STATUS_PROTO_OK)
        return false;
    out->status = receipt.status;
    out->observed_unix = MSC_NOW - 5;
    out->expires_unix = MSC_NOW + 25;
    out->received_unix = MSC_NOW - 4;
    return true;
}
/* One pairing row + one fresh observation carrying `capsule`, rendered. */
static bool msc_render(const char *dir, const char *capsule,
                       struct json_value *doc)
{
    struct node_db ndb;
    struct db_mesh_pairing row = {
        .auth_mode = MESH_PAIR_AUTH_OWNER_KEY,
        .capability_mask = MESH_PAIRING_CAP_STATUS_READ,
        .delegation_sequence = 1,
        .paired_at = MSC_NOW - 100,
        .expires_at = MSC_NOW + 2500,
    };
    struct db_mesh_machine_observation observation;
    uint8_t noise[32], master[32];
    char path[320];
    memset(&ndb, 0, sizeof(ndb));
    memset(noise, 0x22, 32);
    memset(master, 0x51, 32);
    sha3_256(noise, 32, row.network_genesis);
    memcpy(row.peer_master_pubkey, master, 32);
    memcpy(row.peer_noise_pubkey, noise, 32);
    snprintf(path, sizeof(path), "%s/node.db", dir);
    bool ok = node_db_open(&ndb, path) &&
              mesh_pairing_id_derive(row.network_genesis, master, noise,
                                     row.pairing_id) &&
              db_mesh_pairing_insert(&ndb, &row) &&
              msc_observation(&row, capsule, &observation) &&
              db_mesh_machine_observation_save(&ndb, &observation);
    if (ok)
        boot_mesh_status_machines_test_render(&ndb, MSC_NOW, doc);
    if (ndb.open)
        node_db_close(&ndb);
    return ok;
}
/* A canonical zcl.mesh.machines.v1 document: one Desk row carrying the
 * given compute JSON (or none) and one Old-laptop row without it. */
static size_t msc_cli_doc(const char *compute, char *out, size_t cap)
{
    int n = snprintf(out, cap,
        "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.mesh.machines\","
        "\"ok\":true,\"data_schema\":\"zcl.mesh.machines.v1\",\"data\":{"
        "\"observed_at\":2000,\"total\":2,\"returned\":2,"
        "\"truncated\":false,\"machines\":["
        "{\"pairing_id\":\""MSC_ID_A"\",\"label\":\"Desk\","
        "\"auth_mode\":\"owner_key\",\"pairing_state\":\"active\","
        "\"observation_state\":\"unknown\"%s%s},"
        "{\"pairing_id\":\""MSC_ID_B"\",\"label\":\"Old laptop\","
        "\"auth_mode\":\"zid_chain\",\"pairing_state\":\"active\","
        "\"observation_state\":\"unknown\",\"live_reachability\":\"online\"}]}}",
        compute ? ",\"compute\":" : "", compute ? compute : "");
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}
/* Pure ASCII, and every line within `width` display columns. */
static bool msc_ascii_within(const char *out, size_t width)
{
    size_t cur = 0;
    for (const unsigned char *p = (const unsigned char *)out; *p; p++) {
        if (*p == '\n') {
            if (cur > width)
                return false;
            cur = 0;
            continue;
        }
        if (*p < 0x20 || *p > 0x7e)
            return false;
        cur++;
    }
    return cur <= width;
}
/* The full block at pad 0, then the shed boundary, then the refusal. */
static int msc_case_capsule(void)
{
    int failures = 0;
    TEST("mesh status compute: capsule block carries and sheds the facts") {
        struct mesh_status_compute c;
        msc_fill(&c);
        char base[MESH_STATUS_CAPSULE_MAX + 64];
        uint8_t out[MESH_STATUS_CAPSULE_MAX + 1];
        size_t len = 0;
        ASSERT(msc_capsule(&c, base, sizeof(base), 0, out, &len));
        struct json_value doc;
        ASSERT(json_read(&doc, (const char *)out, len));
        ASSERT_STR_EQ(json_get_str(json_get(&doc, "schema")),
                      "zcl.machine_mesh_identity.v1");
        const struct json_value *compute = json_get(&doc, "compute");
        ASSERT(compute && compute->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(compute, "arch")),
                      "linux-x86_64");
        ASSERT_EQ(json_get_int(json_get(compute, "cpu_cores")), 32);
        ASSERT_EQ(json_get_int(json_get(compute, "spare_cores_centi")), 2850);
        ASSERT_EQ(json_get_int(json_get(compute, "ram_avail_mib")), 80896);
        ASSERT_EQ(json_get_int(json_get(compute, "disk_free_mib")), 8192);
        ASSERT_STR_EQ(json_get_str(json_get(compute, "toolchain_fp")), MSC_FP);
        ASSERT(json_get_bool(json_get(compute, "c23_ready")));
        const struct json_value *ai = json_get(compute, "ai_drivers");
        ASSERT_STR_EQ(json_get_str(json_at(ai, 1)), "agy");
        ASSERT(!json_get_bool(json_get(compute, "ai_truncated")));
        json_free(&doc);
        /* Squeeze the identity toward the cap (the base stays within it):
         * AI rows shed from the end with ai_truncated=true; once even zero
         * rows do not fit, the capsule is the base byte for byte. */
        bool saw_shed = false, saw_bare = false;
        for (size_t pad = 3600; pad + 128 < MESH_STATUS_CAPSULE_MAX; pad++) {
            ASSERT(msc_capsule(&c, base, sizeof(base), pad, out, &len));
            ASSERT(len <= MESH_STATUS_CAPSULE_MAX);
            ASSERT(json_read(&doc, (const char *)out, len));
            compute = json_get(&doc, "compute");
            ai = json_get(compute, "ai_drivers");
            if (compute) {
                ASSERT_STR_EQ(json_get_str(json_get(compute, "toolchain_fp")),
                              MSC_FP);
                bool shed = json_get_bool(json_get(compute, "ai_truncated"));
                if (shed)
                    saw_shed = true;
                ASSERT(shed ? json_size(ai) <= 1u : json_size(ai) == 2u);
            } else {
                ASSERT(len == strlen(base) && memcmp(out, base, len) == 0);
                saw_bare = true;
            }
            json_free(&doc);
        }
        ASSERT(saw_shed && saw_bare);
        PASS();
    } _test_next:;
    return failures;
}
static int msc_case_unknown(void)
{
    int failures = 0;
    TEST("mesh status compute: unknown workspace and compiler stay absent") {
        struct mesh_status_compute c;
        msc_fill(&c);
        c.disk_free_mib = -1;
        c.toolchain_fp_valid = false;
        c.toolchain_verified_c23 = false;
        char base[128];
        uint8_t out[MESH_STATUS_CAPSULE_MAX + 1];
        size_t len;
        struct json_value doc;
        ASSERT(msc_capsule(&c, base, sizeof(base), 0, out, &len));
        ASSERT(json_read(&doc, (const char *)out, len));
        const struct json_value *compute = json_get(&doc, "compute");
        ASSERT(compute && !json_get(compute, "disk_free_mib") &&
               !json_get(compute, "toolchain_fp") &&
               !json_get_bool(json_get(compute, "c23_ready")));
        json_free(&doc);
        PASS();
    } _test_next:;
    return failures;
}

static int msc_case_non_c23(void)
{
    int failures = 0;
    TEST("mesh status compute: fingerprinted non-C23 compiler is unready") {
        struct mesh_status_compute c;
        msc_fill(&c);
        c.toolchain_verified_c23 = false;
        char base[128];
        uint8_t out[MESH_STATUS_CAPSULE_MAX + 1];
        size_t len;
        struct json_value doc;
        ASSERT(msc_capsule(&c, base, sizeof(base), 0, out, &len));
        ASSERT(json_read(&doc, (const char *)out, len));
        const struct json_value *compute = json_get(&doc, "compute");
        ASSERT_STR_EQ(json_get_str(json_get(compute, "toolchain_fp")), MSC_FP);
        const struct json_value *ready = json_get(compute, "c23_ready");
        ASSERT(ready && ready->type == JSON_BOOL && !json_get_bool(ready));
        json_free(&doc);
        PASS();
    } _test_next:;
    return failures;
}

static int msc_case_cache(void)
{
    int failures = 0;
    TEST("mesh status compute: TTL cache serves memory, expiry re-probes") {
        struct mesh_status_compute forced, got;
        msc_fill(&forced);
        snprintf(forced.arch, sizeof(forced.arch), "zz-probe");
        int64_t now = platform_time_monotonic_ms();
        mesh_status_compute_cache_set(&forced, now);
        mesh_status_compute_snapshot(&got);
        ASSERT(memcmp(&got, &forced, sizeof(got)) == 0);
        mesh_status_compute_cache_set(&forced, now - 6000);
        mesh_status_compute_snapshot(&got);
        ASSERT(memcmp(&got, &forced, sizeof(got)) != 0);
        ASSERT(strcmp(got.arch, "zz-probe") != 0);
        mesh_status_compute_cache_reset();
        PASS();
    } _test_next:;
    return failures;
}

static unsigned msc_c23_attempts;

static bool msc_verify_c23_on_retry(const char *driver)
{
    (void)driver;
    return ++msc_c23_attempts > 1;
}

static int msc_case_toolchain_retry(void)
{
    int failures = 0;
    const uint8_t fingerprint[MESH_STATUS_COMPUTE_TOOLCHAIN_FP_BYTES] = {0xab};
    struct mesh_status_compute snapshot;
    msc_c23_attempts = 0;
    mesh_status_compute_test_reset_toolchain();
    mesh_distcc_test_set_toolchain_fp(fingerprint);
    TEST("mesh status compute: C23 probe retries with a cached fingerprint") {
        ASSERT(mesh_status_compute_test_refresh_toolchain(1000, msc_verify_c23_on_retry));
        mesh_status_compute_snapshot(&snapshot);
        ASSERT(snapshot.toolchain_fp_valid);
        ASSERT(!snapshot.c23_ready);
        ASSERT(mesh_status_compute_test_refresh_toolchain(60999, msc_verify_c23_on_retry));
        ASSERT_EQ(msc_c23_attempts, 1);
        ASSERT(mesh_status_compute_test_refresh_toolchain(61000, msc_verify_c23_on_retry));
        mesh_status_compute_snapshot(&snapshot);
        ASSERT(snapshot.c23_ready);
        ASSERT(memcmp(snapshot.toolchain_fp, fingerprint, sizeof(fingerprint)) == 0);
        ASSERT(mesh_status_compute_test_refresh_toolchain(361000, msc_verify_c23_on_retry));
        ASSERT_EQ(msc_c23_attempts, 2);
        PASS();
    } _test_next:;
    mesh_distcc_test_clear_toolchain_fp();
    mesh_status_compute_test_reset_toolchain();
    return failures;
}

static int msc_case_rpc(const char *good, const char *hostile,
                        const char *absent, const char *nonobject)
{
    int failures = 0;
    TEST("mesh status compute: machines rows project the allowlist only") {
        static const char hostile_capsule[] =
            "{\"schema\":\"zcl.machine_mesh_identity.v1\","
            "\"compute\":{\"arch\":\"Bad Arch;;\",\"cpu_cores\":-5,"
            "\"load1_centi\":\"x\",\"spare_cores_centi\":99999999999,"
            "\"ram_total_mib\":99999999999,\"ram_avail_mib\":false,"
            "\"disk_free_mib\":-1,\"toolchain_fp\":\"" MSC_ID_A "0\","
            "\"c23_ready\":\"yes\",\"ai_drivers\":[\"ok\","
            "\"Bad Driver\",\"curl\",\"wget\",\"ssh\",\"docker\","
            "\"podman\",\"jq\",\"git\",\"extra\"]}}";
        char good_capsule[512];
        int written = snprintf(good_capsule, sizeof(good_capsule),
                        "{\"schema\":\"zcl.machine_mesh_identity.v1\","
                        "\"compute\":%s}", msc_good_compute);
        ASSERT(written > 0 && (size_t)written < sizeof(good_capsule));
        struct json_value doc;
        json_init(&doc);
        ASSERT(msc_render(good, good_capsule, &doc));
        const struct json_value *machines = json_get(&doc, "machines");
        const struct json_value *compute =
            json_get(json_at(machines, 0), "compute");
        ASSERT(compute && compute->type == JSON_OBJ);
        ASSERT_STR_EQ(json_get_str(json_get(compute, "arch")),
                      "linux-x86_64");
        ASSERT_EQ(json_get_int(json_get(compute, "cpu_cores")), 32);
        ASSERT_EQ(json_get_int(json_get(compute, "disk_free_mib")), 8192);
        ASSERT_STR_EQ(json_get_str(json_get(compute, "toolchain_fp")), MSC_FP);
        ASSERT(json_get_bool(json_get(compute, "c23_ready")));
        const struct json_value *ai = json_get(compute, "ai_drivers");
        ASSERT(ai && json_size(ai) == 2);
        json_free(&doc);
        json_init(&doc);
        ASSERT(msc_render(hostile, hostile_capsule, &doc));
        machines = json_get(&doc, "machines");
        compute = json_get(json_at(machines, 0), "compute");
        ASSERT(compute && compute->type == JSON_OBJ);
        ASSERT(!json_get(compute, "arch") && !json_get(compute, "cpu_cores"));
        ASSERT(!json_get(compute, "load1_centi") &&
               !json_get(compute, "spare_cores_centi"));
        ASSERT(!json_get(compute, "ram_total_mib") &&
               !json_get(compute, "ram_avail_mib") &&
               !json_get(compute, "c23_ready"));
        ASSERT(!json_get(compute, "disk_free_mib") &&
               !json_get(compute, "toolchain_fp"));
        ai = json_get(compute, "ai_drivers");
        ASSERT(ai && json_size(ai) == 8);
        ASSERT_STR_EQ(json_get_str(json_at(ai, 0)), "ok");
        ASSERT_STR_EQ(json_get_str(json_at(ai, 7)), "git");
        json_free(&doc);
        /* A missing or non-object compute member adds none to its row. */
        static const char *const bare[] = {"{}", "{\"compute\":\"nope\"}"};
        for (size_t i = 0; i < 2; i++) {
            json_init(&doc);
            ASSERT(msc_render(i ? nonobject : absent, bare[i], &doc));
            machines = json_get(&doc, "machines");
            ASSERT(json_get(json_at(machines, 0), "compute") == NULL);
            json_free(&doc);
        }
        PASS();
    } _test_next:;
    return failures;
}
static int msc_rpc_run(void)
{
    char root[256], dir[4][320];
    static const char *const leaf[4] = {"good", "hostile", "absent", "bare"};
    test_make_tmpdir(root, sizeof(root), "mesh_status_compute", "rpc");
    bool ready = true;
    for (int i = 0; i < 4; i++) {
        snprintf(dir[i], sizeof(dir[i]), "%s/%s", root, leaf[i]);
        ready = ready && platform_private_directory_create(dir[i]);
    }
    int failures = 1;
    if (ready)
        failures = msc_case_rpc(dir[0], dir[1], dir[2], dir[3]);
    test_rm_rf_recursive(root);
    return failures;
}
static int msc_case_cli(void)
{
    static const char hostile_compute[] =
        "{\"arch\":\"li\\u0001nux\",\"cpu_cores\":8,"
        "\"spare_cores_centi\":750,\"ram_avail_mib\":300,"
        "\"c23_ready\":true,\"ai_drivers\":[\"co\\u0001dex\"]}";
    int failures = 0;
    TEST("mesh status compute: machines card renders the compute line") {
        char doc[1024], out[8192];
        struct zcl_cli_render_env env = {0};
        env.human = true;
        env.max_rows = 8;
        size_t doc_len = msc_cli_doc(msc_good_compute, doc, sizeof(doc));
        ASSERT(doc_len > 0);
        for (int width = 40; width <= 80; width += 40) {
            env.width = width;
            size_t n = zcl_cli_render_doc(doc, doc_len, "machines", &env,
                                          out, sizeof(out));
            ASSERT(n > 0 && n == strlen(out));
            ASSERT(strstr(out, "32 cores") && strstr(out, "opencode, agy"));
            ASSERT(msc_ascii_within(out, (size_t)width));
        }
        /* Wide enough to stay on one line: the full advertisement. */
        env.width = 120;
        ASSERT(zcl_cli_render_doc(doc, doc_len, "machines", &env, out,
                                  sizeof(out)) > 0);
        ASSERT(strstr(out, "  compute   32 cores (28.50 free), "
                           "79 GiB RAM free, C23 ready, "
                           "AI: opencode, agy") != NULL);
        /* Exactly one machine advertised: the other carries no line. */
        const char *line = strstr(out, "\n  compute");
        ASSERT(line && strstr(line + 1, "\n  compute") == NULL &&
               strstr(out, "Old laptop"));
        ASSERT(strstr(out, "Status only (no compute advertised)"));
        ASSERT(strstr(out, "ZCL_DISTCC=1") == NULL);
        /* Hostile text is sanitized to pure ASCII before printing. */
        doc_len = msc_cli_doc(hostile_compute, doc, sizeof(doc));
        ASSERT(doc_len > 0);
        ASSERT(zcl_cli_render_doc(doc, doc_len, "machines", &env, out,
                                  sizeof(out)) > 0);
        ASSERT(strstr(out, "8 cores (7.50 free), 300 MiB RAM free") != NULL);
        ASSERT(msc_ascii_within(out, 240));
        PASS();
    } _test_next:;
    return failures;
}
static int msc_case_dashboard(void)
{
    static const struct {
        const char *pairing;
        const char *live;
        const char *diagnostic;
        const char *action;
        bool offload;
    } cases[] = {
        {"active", "refused:capability", "Compile permission denied", "z23 pair invite --allow=compile", false},
        {"active", "refused:capability-unavailable", "The peer denied the status check", "fresh z23 pair invite", false},
        {"active", "refused:expired", "Pairing expired", "z23 pair invite", false},
        {"active", "refused:revoked", "Pairing revoked", "z23 pair invite", false},
        {"active", "refused:offline", "Machine offline", "Check both nodes and the network", false},
        {"active", "refused:unreachable", "offline: unreachable", "retry z23 machines", false},
        {"active", "refused:toolchain", "C23 toolchain is unavailable", "Check its toolchain", false},
        {"active", "refused:busy", "The peer is busy", "retry z23 machines", false},
        {"active", "refused:unknown", "refused (unknown)", "retry z23 machines", false},
        {"active", "refused:key-mismatch", "refused (key-mismatch)", "retry z23 machines", false},
        {"active", "refused:key\\u001b-mismatch", "refused (key?-mismatch)", "retry z23 machines", false},
        {"expired", NULL, "Pairing expired", "z23 pair invite", false},
        {"revoked", NULL, "Pairing revoked", "z23 pair invite", false},
        {"active", "online", "live online", "Try a C23 offload", true},
    };
    int failures = 0;
    TEST("machines diagnoses refusals and offers offload for online C23 peers") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char doc[1024], out[4096];
            char live[80] = "";
            if (cases[i].live)
                (void)snprintf(live, sizeof(live), "\"live_reachability\":\"%s\",",
                               cases[i].live);
            int n = snprintf(doc, sizeof(doc),
                "{\"schema\":\"zcl.result.v1\",\"ok\":true,"
                "\"data_schema\":\"zcl.mesh.machines.v1\",\"data\":{"
                "\"total\":1,\"returned\":1,\"truncated\":false,\"machines\":[{"
                "\"pairing_id\":\""MSC_ID_A"\",\"auth_mode\":\"owner_key\","
                "\"pairing_state\":\"%s\",\"observation_state\":\"unknown\","
                "%s\"compute\":%s}]}}",
                cases[i].pairing, live, msc_good_compute);
            ASSERT(n > 0 && (size_t)n < sizeof(doc));
            struct zcl_cli_render_env env = {.human = true, .width = 160, .max_rows = 8};
            ASSERT(zcl_cli_render_doc(doc, (size_t)n, "machines", &env, out, sizeof(out)) > 0);
            ASSERT(strstr(out, cases[i].diagnostic) && strstr(out, cases[i].action));
            ASSERT(strstr(out, "live refused") == NULL);
            ASSERT(strstr(out, "live unknown") == NULL);
            ASSERT(strstr(out, "32 cores (28.50 free), 79 GiB RAM free, C23 ready"));
            ASSERT(strstr(out, "next: z23 pair"));
            ASSERT((strstr(out, "ZCL_DISTCC=1") != NULL) == cases[i].offload);
            env.human = false;
            ASSERT_EQ(zcl_cli_render_doc(doc, (size_t)n, "machines", &env, out, sizeof(out)), 0);
        }
        PASS();
    } _test_next:;
    return failures;
}

static int msc_case_clamped(void)
{
    int failures = 0;
    TEST("mesh status compute: a capped driver list reports truncation") {
        struct mesh_status_compute c;
        msc_fill(&c);
        c.ai_count = MESH_STATUS_COMPUTE_AI_MAX + 1u;
        char base[128];
        uint8_t out[MESH_STATUS_CAPSULE_MAX + 1];
        size_t len;
        struct json_value doc;
        ASSERT(msc_capsule(&c, base, sizeof(base), 0, out, &len));
        ASSERT(json_read(&doc, (const char *)out, len));
        const struct json_value *block = json_get(&doc, "compute");
        bool truncated = json_get_bool(json_get(block, "ai_truncated"));
        size_t count = json_size(json_get(block, "ai_drivers"));
        json_free(&doc);
        ASSERT(truncated && count == MESH_STATUS_COMPUTE_AI_MAX);
        PASS();
    } _test_next:;
    return failures;
}

/* Fixed workload, no timing threshold. Signing and host probes are outside
 * the timed loops. Refresh measures publishing and reading one sample. */
static bool msc_baseline(const struct db_mesh_machine_observation *row)
{
    enum { samples = 4096 };
    struct mesh_status_receipt_v1 receipt;
    uint8_t wire[MESH_STATUS_RECEIPT_V1_MAX_WIRE_BYTES];
    size_t len = 0;
    int64_t start = clock_now_monotonic_ns();
    for (int i = 0; i < samples; i++)
        if (mesh_status_receipt_v1_decode(&receipt, row->receipt_wire,
                row->receipt_len) != MESH_STATUS_PROTO_OK)
            return false;
    int64_t decoded = clock_now_monotonic_ns();
    for (int i = 0; i < samples; i++)
        if (mesh_status_receipt_v1_encode(&receipt, wire, sizeof(wire),
                &len) != MESH_STATUS_PROTO_OK)
            return false;
    int64_t encoded = clock_now_monotonic_ns();
    if (len != row->receipt_len || memcmp(wire, row->receipt_wire, len) != 0)
        return false;
    struct mesh_status_compute sample, got;
    msc_fill(&sample);
    int64_t begin = clock_now_monotonic_ns();
    for (int i = 0; i < samples; i++) {
        sample.disk_free_mib = i;
        mesh_status_compute_cache_set(&sample, platform_time_monotonic_ms());
        mesh_status_compute_snapshot(&got);
        if (got.disk_free_mib != i)
            return false;
    }
    int64_t end = clock_now_monotonic_ns();
    double scale = 1000.0 * samples;
    printf("mesh_status baseline n=%d bytes=%zu us/snapshot encode=%.3f "
           "decode=%.3f cache_refresh=%.3f\n", samples, len,
           (encoded - decoded) / scale, (decoded - start) / scale,
           (end - begin) / scale);
    return true;
}

static int msc_case_baseline(void)
{
    int failures = 0;
    TEST("mesh status compute: fixed receipt and cache baseline") {
        struct db_mesh_pairing row = {.pairing_id = MSC_ID_A};
        memset(row.network_genesis, 1, 32);
        memset(row.peer_master_pubkey, 2, 32);
        memset(row.peer_noise_pubkey, 3, 32);
        struct db_mesh_machine_observation observation;
        char capsule[sizeof(msc_good_compute) + 16];
        snprintf(capsule, sizeof(capsule), "{\"compute\":%s}", msc_good_compute);
        ASSERT(msc_observation(&row, capsule, &observation));
        ASSERT(msc_baseline(&observation));
        PASS();
    } _test_next:;
    mesh_status_compute_cache_reset();
    return failures;
}

int test_mesh_status_compute(void)
{
    int failures = 0;
    failures += msc_case_clamped();
    failures += msc_case_baseline();
    failures += msc_case_capsule();
    failures += msc_case_unknown();
    failures += msc_case_non_c23();
    failures += msc_case_cache();
    failures += msc_case_toolchain_retry();
    failures += msc_rpc_run();
    failures += msc_case_cli();
    failures += msc_case_dashboard();
    printf("=== mesh_status_compute: %d failures ===\n", failures);
    return failures;
}
