/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: verify receiver workspace refusals in the native fleet brief. */

static int fmx_t_workspace_refusal(void)
{
    int failures = 0;
    TEST("steer: self-reported workspace refusal and unrelated controls") {
        struct fmx_call b;
        const struct json_value *w;
        fmx_isolate("workspace_refusal");
        fmx_prime_mail();
        fmx_seed_inbox("box-a", "2026-09-15T00:00:00Z", 1, "box-a",
                       FMX_SENDER, "claim",
                       "receiver=box-a\\nstate=accepted\\n"
                       "workspace_selector=receiver\\nworkspace_head=abc\\n",
                       "old-work");
        fmx_seed_inbox("box-a", "2026-09-16T00:00:00Z", 2, "box-a",
                       FMX_SENDER, "problem",
                       "receiver=box-a\\nstate=refused\\nsrc=5513adb35acdceb7\\n"
                       "reason=RECEIVE_WORKSPACE_UNCONFIGURED\\n",
                       "new-work");
        fmx_seed_inbox("box-b", "2026-09-16T00:00:00Z", 3, "box-b",
                       FMX_SENDER, "problem",
                       "receiver=box-b\\nstate=refused\\nsrc=inbox\\n"
                       "reason=WORKSPACE_DIRTY\\n", "other-work");
        fmx_seed_inbox("box-c", "2026-09-16T00:00:00Z", 4, "other",
                       FMX_SENDER, "problem",
                       "receiver=box-c\\nstate=refused\\nsrc=inbox\\n"
                       "reason=RECEIVE_WORKSPACE_UNCONFIGURED\\n", "spoof");
        fmx_seed_inbox("box-d", "2026-09-16T00:00:00Z", 5, "box-d",
                       FMX_SENDER, "note",
                       "receiver=box-d\\nstate=refused\\nsrc=inbox\\n"
                       "reason=RECEIVE_WORKSPACE_UNCONFIGURED\\n", "note");
        fmx_brief(&b, NULL, 0);
        ASSERT(fmx_run(&b, zcl_native_handle_fleet_steer_brief));
        ASSERT(fmx_ok(&b));
        w = fmx_worker(&b, "box-a");
        ASSERT(w != NULL);
        ASSERT_STR_EQ(fmx_wstr(w, "state"), "blocked");
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_code"), "RECEIVE_WORKSPACE_UNCONFIGURED");
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_evidence"), "self_reported_unverified");
        ASSERT(json_get_bool(json_get(w, "workspace_evidence_historical")));
        ASSERT(strstr(fmx_wstr(w, "next"), "verify receiver workspace configuration"));
        ASSERT_STR_EQ(fmx_wstr(w, "workspace_selector"), "receiver");
        ASSERT_STR_EQ(fmx_wstr(w, "workspace_head"), "abc");
        char evidence[4096];
        size_t n = json_write(w, evidence, sizeof(evidence));
        ASSERT(n < sizeof(evidence));
        evidence[n] = '\0';
        printf("workspace_refusal_worker=%s\n", evidence);
        w = fmx_worker(&b, "box-b");
        ASSERT(w != NULL);
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_code"), "WORKSPACE_DIRTY");
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_evidence"), "self_reported_unverified");
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_ref"), "other-work");
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        w = fmx_worker(&b, "box-c");
        ASSERT(w != NULL && fmx_wnull(w, "refusal_code"));
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        w = fmx_worker(&b, "box-d");
        ASSERT(w != NULL && fmx_wnull(w, "refusal_code"));
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        fmx_end(&b);

        fmx_seed_inbox("box-a", "2026-09-16T00:00:01Z", 7, "other",
                       FMX_SENDER, "claim",
                       "receiver=box-a\\nstate=accepted\\nsrc=inbox\\n",
                       "spoof-recovery");
        fmx_brief_all(&b, NULL, 0);
        ASSERT(fmx_run(&b, zcl_native_handle_fleet_steer_brief));
        ASSERT(fmx_ok(&b));
        w = fmx_worker(&b, "box-a");
        ASSERT(w != NULL);
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_code"), "RECEIVE_WORKSPACE_UNCONFIGURED");
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        fmx_end(&b);

        char now[32];
        fmx_now_ts(now, sizeof(now));
        fmx_seed_inbox("box-a", now, 8, "box-a", FMX_SENDER, "result",
                       "worker=box-a\\nterminal=pass\\n", "later-result");
        fmx_brief(&b, NULL, 0);
        ASSERT(fmx_run(&b, zcl_native_handle_fleet_steer_brief));
        ASSERT(fmx_ok(&b));
        w = fmx_worker(&b, "box-a");
        ASSERT(w != NULL);
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_code"), "RECEIVE_WORKSPACE_UNCONFIGURED");
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        ASSERT_STR_EQ(fmx_wstr(w, "state"), "idle");
        fmx_end(&b);
        fmx_seed_inbox("box-a", now, 6, "box-a",
                       FMX_SENDER, "claim",
                       "receiver=box-a\\nstate=accepted\\nsrc=inbox\\n",
                       "recovered");
        fmx_brief(&b, NULL, 0);
        ASSERT(fmx_run(&b, zcl_native_handle_fleet_steer_brief));
        ASSERT(fmx_ok(&b));
        w = fmx_worker(&b, "box-a");
        ASSERT(w != NULL && fmx_wnull(w, "refusal_code"));
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        n = json_write(w, evidence, sizeof(evidence));
        ASSERT(n < sizeof(evidence));
        evidence[n] = '\0';
        printf("workspace_recovered_worker=%s\n", evidence);
        fmx_end(&b);
        fmx_restore();
        PASS();
    }
_test_next:;
    fmx_restore();
    return failures;
}


static int fmx_t_workspace_same_second(void)
{
    int failures = 0;
    TEST("steer: same-stream same-second acceptance clears refusal") {
        struct fmx_call b;
        const struct json_value *w;
        char now[32];
        fmx_isolate("workspace_same_second");
        fmx_prime_mail();
        fmx_now_ts(now, sizeof(now));
        fmx_seed_inbox("box-a", now, 1, "box-a", FMX_SENDER, "problem",
                       "receiver=box-a\\nstate=refused\\nsrc=inbox\\n"
                       "reason=RECEIVE_WORKSPACE_UNCONFIGURED\\n", "old");
        fmx_seed_inbox("box-a", now, 2, "box-a", FMX_SENDER, "claim",
                       "receiver=box-a\\nstate=accepted\\nsrc=inbox\\n", "new");
        fmx_brief(&b, NULL, 0);
        ASSERT(fmx_run(&b, zcl_native_handle_fleet_steer_brief));
        ASSERT(fmx_ok(&b));
        w = fmx_worker(&b, "box-a");
        ASSERT(w != NULL && fmx_wnull(w, "refusal_code"));
        ASSERT_STR_EQ(fmx_wstr(w, "state"), "unknown");
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        fmx_end(&b);
        fmx_restore();
        PASS();
    }
_test_next:;
    fmx_restore();
    return failures;
}

static int fmx_t_workspace_same_ref(void)
{
    int failures = 0;
    TEST("steer: same-second later result does not inherit refusal guidance") {
        struct fmx_call b;
        const struct json_value *w;
        char now[32];
        fmx_isolate("workspace_same_ref");
        fmx_prime_mail();
        fmx_now_ts(now, sizeof(now));
        fmx_seed_inbox("box-a", now, 1, "box-a", FMX_SENDER, "problem",
                       "receiver=box-a\\nstate=refused\\nsrc=inbox\\n"
                       "reason=RECEIVE_WORKSPACE_UNCONFIGURED\\n", "work");
        fmx_seed_inbox("box-a", now, 2, "box-a", FMX_SENDER, "result",
                       "worker=box-a\\nterminal=pass\\n", "work");
        fmx_brief(&b, NULL, 0);
        ASSERT(fmx_run(&b, zcl_native_handle_fleet_steer_brief));
        ASSERT(fmx_ok(&b));
        w = fmx_worker(&b, "box-a");
        ASSERT(w != NULL);
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_code"), "RECEIVE_WORKSPACE_UNCONFIGURED");
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_evidence"), "self_reported_unverified");
        ASSERT_STR_EQ(fmx_wstr(w, "refusal_ref"), "work");
        ASSERT_STR_EQ(fmx_wstr(w, "next"), "fleet.steer.evidence");
        ASSERT_STR_EQ(fmx_wstr(w, "state"), "idle");
        fmx_end(&b);
        fmx_restore();
        PASS();
    }
_test_next:;
    fmx_restore();
    return failures;
}
