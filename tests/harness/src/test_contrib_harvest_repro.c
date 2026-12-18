/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: Tier-0 Commons package reproduction cards are pure CPU. */
#include "test/test_core.h"
#include "test/windows_compat.h"
#include "command/native_command.h"
#include "command/native_contrib_mission_catalog.h"
#include "command/native_contrib_policy_sim.h"
#include "command/native_dev_contrib_harvest.h"
#include "config/command_catalog.h"
#include "json/json.h"
#include "platform/directory_compat.h"
#include "base/hex.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <unistd.h>
#endif

static const char HR_COMMIT[] = "0123456789abcdef0123456789abcdef01234567";
static const char HR_PATH[] =
    "contexts/commons/packages/zdemo/zcode-package.json";
static const char HR_SUM[] =
    "Reproduce Commons package zdemo (Tier-0 CPU, 0 AI tokens)";

static int hr_join(char *out, size_t cap, const char *a, const char *b)
{
    int n = snprintf(out, cap, "%s/%s", a, b);
    if (n < 0 || (size_t)n >= cap) return 1;
    return 0;
}

static int hr_dir(const char *root, const char *rel)
{
    char p[512];
    if (hr_join(p, sizeof p, root, rel)) return 1;
    if (!platform_directory_ensure(p, 0700)) return 1;
    return 0;
}

static int hr_write(const char *path, const char *body)
{
    FILE *f = fopen(path, "wb");
    size_t n;
    if (!f) return 1;
    n = strlen(body);
    if (fwrite(body, 1, n, f) != n) {
        fclose(f);
        return 1;
    }
    return fclose(f) != 0;
}

static int hr_put(const char *root, const char *rel, const char *body)
{
    char path[512];
    if (hr_join(path, sizeof path, root, rel)) return 1;
    return hr_write(path, body);
}

static int hr_seed(const char *root)
{
    if (hr_dir(root, "contexts")) return 1;
    if (hr_dir(root, "contexts/commons")) return 1;
    if (hr_dir(root, "contexts/commons/packages")) return 1;
    if (hr_dir(root, "contexts/commons/packages/zdemo")) return 1;
    return hr_put(root, HR_PATH, "{\"schema\":1,\"name\":\"zdemo\"}\n");
}

static int hr_fp(const struct zcl_harvest_card *c)
{
    char pre[512];
    unsigned char dig[32];
    char hex[65];
    int n = snprintf(pre, sizeof pre, "%s\n%s\n%s\nv1",
                     zcl_harvest_signal_name(c->signal), c->owned_path,
                     c->symbol);
    if (n < 0 || (size_t)n >= sizeof pre) return 1;
    zcl_sha3_256((const unsigned char *)pre, (size_t)n, dig);
    zcl_hex_encode(dig, 32, hex);
    if (strcmp(hex, c->fingerprint) != 0) return 1;
    if (strncmp(c->card_id, "hv-", 3) != 0) return 1;
    if (strncmp(c->card_id + 3, c->fingerprint, 59) != 0) return 1;
    if (c->card_id[62] != '\0') return 1;
    return 0;
}

static const struct zcl_harvest_card *hr_scan(const char *root,
                                             struct zcl_harvest_card *cards,
                                             size_t cap, size_t *n)
{
    struct zcl_harvest_options o;
    memset(&o, 0, sizeof o);
    o.repo_root = root;
    *n = zcl_harvest_scan(&o, cards, cap);
    if (*n != 1) return NULL;
    if (strcmp(cards[0].owned_path, HR_PATH) != 0) return NULL;
    return &cards[0];
}

static int hr_shape(const struct zcl_harvest_card *c)
{
    if (!c) return 1;
    if (c->signal != ZCL_HARVEST_PACKAGE_REPRO) return 1;
    if (strcmp(c->area, "commons-packages") != 0) return 1;
    if (strcmp(c->difficulty, "S") != 0) return 1;
    if (strcmp(c->symbol, "zdemo") != 0) return 1;
    if (strcmp(c->summary, HR_SUM) != 0) return 1;
    if (c->est_tokens != 0 || c->priority != 20) return 1;
    if (!c->offload_ok) return 1;
    return hr_fp(c);
}

static int hr_job_ok(const struct json_value *data, const char *card_id)
{
    const struct json_value *job;
    const char *id;
    const char *area;
    if (json_get_int(json_get(data, "harvested_cards")) != 1) return 1;
    if (json_get_int(json_get(data, "emitted_count")) != 1) return 1;
    if (json_get_int(json_get(data, "rejected_invalid")) != 0) return 1;
    job = json_at(json_get(data, "jobs"), 0);
    if (!job || !json_get(job, "est_tokens")) return 1;
    id = json_get_str(json_get(job, "card_id"));
    area = json_get_str(json_get(job, "area"));
    if (!id || strcmp(id, card_id) != 0) return 1;
    if (json_get_int(json_get(job, "est_tokens")) != 0) return 1;
    if (!area || strcmp(area, "commons-packages") != 0) return 1;
    return 0;
}

static int hr_feed_in(struct json_value *in, const char *root)
{
    if (!json_push_kv_str(in, "harvest_repo", root)) return 1;
    if (!json_push_kv_str(in, "base_commit", HR_COMMIT)) return 1;
    if (!json_push_kv_int(in, "now", 1700000000)) return 1;
    if (!json_push_kv_int(in, "target_open", 1)) return 1;
    return 0;
}

static int hr_feed(const char *root, const char *card_id)
{
    struct json_value in;
    struct zcl_command_request req;
    struct zcl_command_reply reply;
    int bad = 1;
    zcl_command_reply_init(&reply, "zcl.contrib_feeder.v1");
    json_init(&in);
    json_set_object(&in);
    if (hr_feed_in(&in, root)) goto done;
    memset(&req, 0, sizeof req);
    req.spec = zcl_command_registry_find(zcl_command_catalog(),
                                         "dev.fleet.contrib.feed", NULL);
    req.input = &in;
    if (!req.spec) goto done;
    zcl_native_handle_dev_fleet_contrib_feed(&req, &reply);
    if (reply.status != ZCL_COMMAND_STATUS_PASSED) goto done;
    bad = hr_job_ok(&reply.data, card_id);
done:
    json_free(&in);
    zcl_command_reply_free(&reply);
    return bad;
}

static int hr_cpu_plan(struct zcl_contrib_compiled_mission_plan *plan)
{
    struct zcl_contrib_mission_spec specs[4];
    uint8_t denied[ZCL_CONTRIB_AREA_COUNT];
    char err[64];
    size_t nspec = 0;
    uint32_t mask = 0;
    uint32_t budget = 0;
    memset(specs, 0, sizeof specs);
    memset(denied, 0, sizeof denied);
    if (!zcl_contrib_preset_resolve("cpu-only", specs, 4, &nspec, &mask,
                                    &budget, err, sizeof err))
        return 1;
    if (budget != 0 || (mask & ZCL_CONTRIB_ROLE_MASK_PURE_CPU) == 0) return 1;
    if (!zcl_contrib_mission_compile(specs, nspec, mask, denied, plan, err,
                                     sizeof err))
        return 1;
    return 0;
}

static int hr_pick_ok(const struct zcl_contrib_policy_pick *p, const char *id)
{
    if (strcmp(p->card_id, id) != 0) return 1;
    if (strcmp(p->area, "commons-packages") != 0) return 1;
    if (p->roi_score != 112000u) return 1;
    return 0;
}

static int hr_policy(const char *card_id)
{
    struct zcl_contrib_compiled_mission_plan plan;
    struct zcl_contrib_policy_job jobs[4];
    struct zcl_contrib_policy_pick picks[4];
    char line[640];
    char err[64];
    size_t njobs = 0;
    size_t npicks = 0;
    int wr;
    memset(&plan, 0, sizeof plan);
    memset(jobs, 0, sizeof jobs);
    if (hr_cpu_plan(&plan)) return 1;
    wr = snprintf(line, sizeof line,
                  "{\"card_id\":\"%s\",\"area\":\"commons-packages\","
                  "\"difficulty\":\"S\",\"needle\":8000,\"est_tokens\":0}\n"
                  "{\"card_id\":\"cli-other\",\"area\":\"cli-ux\","
                  "\"difficulty\":\"S\",\"needle\":9000,\"est_tokens\":500}\n",
                  card_id);
    if (wr < 0 || (size_t)wr >= sizeof line) return 1;
    if (!zcl_contrib_policy_parse_jobs(line, (size_t)wr, jobs, 4, &njobs, err,
                                       sizeof err))
        return 1;
    if (njobs != 2 || jobs[0].est_tokens != 0) return 1;
    if (jobs[0].role_bit != ZCL_CONTRIB_ROLE_BUILD_VERIFY) return 1;
    if ((plan.effective_role_mask & jobs[0].role_bit) == 0) return 1;
    if (!zcl_contrib_policy_rank(&plan, jobs, njobs, picks, 4, &npicks))
        return 1;
    if (npicks != 1 || hr_pick_ok(&picks[0], card_id)) return 1;
    return 0;
}

static int hr_links(const char *root)
{
#if !defined(_WIN32)
    char real_p[512];
    char link_p[512];
    char dir_p[512];
    char demo[512];
    struct zcl_harvest_card cards[8];
    struct zcl_harvest_options o;
    size_t n;
    size_t i;
    if (hr_dir(root, "contexts/commons/packages/zlink")) return 1;
    if (hr_put(root, "contexts/commons/packages/zlink/note.txt", "x\n"))
        return 1;
    if (hr_join(real_p, sizeof real_p, root,
                "contexts/commons/packages/zlink/note.txt"))
        return 1;
    if (hr_join(link_p, sizeof link_p, root,
                "contexts/commons/packages/zlink/zcode-package.json"))
        return 1;
    if (symlink(real_p, link_p) != 0) return 1;
    if (hr_join(demo, sizeof demo, root, "contexts/commons/packages/zdemo"))
        return 1;
    if (hr_join(dir_p, sizeof dir_p, root, "contexts/commons/packages/zdir"))
        return 1;
    if (symlink(demo, dir_p) != 0) return 1;
    memset(&o, 0, sizeof o);
    o.repo_root = root;
    n = zcl_harvest_scan(&o, cards, 8);
    if (n != 1) return 1;
    for (i = 0; i < n; i++) {
        if (strstr(cards[i].owned_path, "/zlink/")) return 1;
        if (strstr(cards[i].owned_path, "/zdir/")) return 1;
    }
    return strcmp(cards[0].owned_path, HR_PATH) != 0;
#else
    (void)root;
    return 0;
#endif
}

static int hr_seed_complex(const char *root, int idx)
{
    char rel[128];
    char body[1024];
    int used = 0;
    int i;
    if (snprintf(rel, sizeof rel, "tools/mix_complex_%02d.c", idx) < 0) return 1;
    used = snprintf(body, sizeof body, "int fn_%02d(int x) {\n", idx);
    for (i = 0; i < 18 && used > 0 && (size_t)used < sizeof body; i++)
        used += snprintf(body + used, sizeof body - (size_t)used,
                         "    if (x == %d) return %d;\n", i, i);
    snprintf(body + used, sizeof body - (size_t)used, "    return 0;\n}\n");
    return hr_put(root, rel, body);
}

static int hr_seed_pkg(const char *root, int idx)
{
    char dir[128], rel[160], body[128];
    snprintf(dir, sizeof dir, "contexts/commons/packages/pkg%02d", idx);
    snprintf(rel, sizeof rel, "%s/zcode-package.json", dir);
    snprintf(body, sizeof body, "{\"schema\":1,\"name\":\"pkg%02d\"}\n", idx);
    return hr_dir(root, dir) || hr_put(root, rel, body);
}

static int hr_balance(void)
{
    char root[512];
    struct zcl_harvest_card cards[12];
    struct zcl_harvest_options o;
    size_t n;
    size_t repro_n = 0;
    size_t other_n = 0;
    int i;
    if (!test_mkdtemp(root, sizeof root, "hvbal")) return 1;
    if (hr_dir(root, "contexts") || hr_dir(root, "contexts/commons") ||
        hr_dir(root, "contexts/commons/packages") || hr_dir(root, "tools"))
        return 1;
    for (i = 0; i < 12; i++)
        if (hr_seed_pkg(root, i)) return 1;
    for (i = 0; i < 9; i++)
        if (hr_seed_complex(root, i)) return 1;
    memset(&o, 0, sizeof o);
    o.repo_root = root;
    n = zcl_harvest_scan(&o, cards, 12);
    if (n != 12) return 1;
    for (i = 0; i < (int)n; i++) {
        if (cards[i].signal == ZCL_HARVEST_PACKAGE_REPRO) repro_n++;
        else other_n++;
    }
    return !(repro_n == 3 && other_n == 9);
}

int contrib_harvest_repro_cases(void)
{
    char root[512];
    struct zcl_harvest_card a[4];
    struct zcl_harvest_card b[4];
    const struct zcl_harvest_card *card;
    size_t n = 0;
    size_t n2 = 0;
    int bad = 0;
    if (!test_mkdtemp(root, sizeof root, "hvrepro")) return 1;
    if (hr_seed(root)) return 1;
    card = hr_scan(root, a, 4, &n);
    bad += hr_shape(card);
    if (card) {
        const struct zcl_harvest_card *again = hr_scan(root, b, 4, &n2);
        if (!again || strcmp(again->card_id, card->card_id) != 0) bad += 1;
        bad += hr_feed(root, card->card_id);
        bad += hr_policy(card->card_id);
    } else {
        bad += 1;
    }
    bad += hr_links(root);
    bad += hr_balance();
    if (bad) printf("contrib_harvest_repro_cases: %d FAILED\n", bad);
    else printf("contrib_harvest_repro_cases: all passed\n");
    return bad;
}
