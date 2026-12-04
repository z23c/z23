/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * Cold Ironwood rehearsal with source, binary and log-bound evidence. */
#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define PATH_CAP 1024
#define REPLAY_DIR_TEMPLATE "build/ironwood-replay/run.XXXXXX"
struct check {
  const char *name, *group, *mode;
  const char *status;
};
static struct check checks[] = {
    {"signal_round", "miner_signal_round", NULL, "unobserved"},
    {"signal_catalog", "miner_signal_catalog", NULL, "unobserved"},
    {"migration", "migration_activation", NULL, "unobserved"},
    {"mixed_restart", "ironwood_node_e2e", "mixed_restart", "unobserved"},
    {"fork_restart", "ironwood_node_e2e", "fork_restart", "unobserved"},
    {"fresh_genesis_sync", "ironwood_node_e2e", NULL, "unobserved"},
    {"storage_migration", "db_migration_idempotent", NULL, "unobserved"},
    {"fixed_rule_gate", "research_rules_gate", NULL, "unobserved"},
    {"sapling_wallet_restart", "research_freeze_node", NULL, "unobserved"},
    {"withdrawal_domains", "ironwood_context_domain_matrix", NULL, "unobserved"},
};
static bool hex_digest(const char *s) {
  if (strlen(s) != 64)
    return false;
  bool nonzero = false;
  for (size_t i = 0; i < 64; i++) {
    if (!isxdigit((unsigned char)s[i]))
      return false;
    if (s[i] != '0')
      nonzero = true;
  }
  return nonzero;
}
static bool source_record(const char *s) {
  char id[65], mutation[65], tail;
  int clean;
  return sscanf(s, "%64s %d %64s %c", id, &clean, mutation, &tail) == 3 &&
         hex_digest(id) && clean == 1 && hex_digest(mutation);
}
static bool capture(char *const argv[], const char *input, char *out,
                    size_t cap) {
  int pipefd[2];
  if (pipe(pipefd))
    return false;
  pid_t p = fork();
  if (p < 0) {
    close(pipefd[0]);
    close(pipefd[1]);
    return false;
  }
  if (!p) {
    close(pipefd[0]);
    if (input) {
      int fd = open(input, O_RDONLY);
      if (fd < 0 || dup2(fd, STDIN_FILENO) < 0)
        _exit(126);
      close(fd);
    }
    if (dup2(pipefd[1], STDOUT_FILENO) < 0)
      _exit(126);
    close(pipefd[1]);
    execvp(argv[0], argv);
    _exit(127);
  }
  close(pipefd[1]);
  FILE *f = fdopen(pipefd[0], "r");
  bool ok = f && fgets(out, (int)cap, f) != NULL;
  if (f)
    fclose(f);
  else
    close(pipefd[0]);
  int status;
  while (waitpid(p, &status, 0) < 0)
    if (errno != EINTR)
      return false;
  if (!ok || !WIFEXITED(status) || WEXITSTATUS(status))
    return false;
  out[strcspn(out, "\r\n")] = 0;
  return true;
}
static bool capture_source(char *out, size_t cap) {
  char *args[] = {"tools/dev/source-identity.sh", "capture-record", NULL};
  return capture(args, NULL, out, cap);
}
static bool capture_head(char *out, size_t cap) {
  char *args[] = {"git", "rev-parse", "--verify", "HEAD", NULL};
  if (!capture(args, NULL, out, cap) || strlen(out) != 40)
    return false;
  for (size_t i = 0; i < 40; i++)
    if (!isxdigit((unsigned char)out[i]))
      return false;
  return true;
}
static bool digest(const char *path, char out[65]) {
  char line[PATH_CAP + 100];
  char *args[] = {"sha256sum", NULL};
  if (!capture(args, path, line, sizeof(line)) || strlen(line) < 64)
    return false;
  memcpy(out, line, 64);
  out[64] = 0;
  return hex_digest(out);
}
static int run(char *const argv[], const char *log, const char *mode) {
  pid_t p = fork();
  if (p < 0)
    return -1;
  if (!p) {
    int fd = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0)
      _exit(126);
    close(fd);
    if (mode) {
      if (setenv("ZCL_TEST_IRONWOOD_TRANSITION", mode, 1))
        _exit(126);
    } else if (unsetenv("ZCL_TEST_IRONWOOD_TRANSITION"))
      _exit(126);
    execvp(argv[0], argv);
    _exit(127);
  }
  int status;
  while (waitpid(p, &status, 0) < 0)
    if (errno != EINTR)
      return -1;
  return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}
static bool verdict_pass(const char *line, bool *present) {
  char mode[32];
  size_t total, ran, cached, gated;
  int failures, skips, unobserved, flaky;
  *present = sscanf(line,
                    "SUITE VERDICT mode=%31s groups_total=%zu groups_ran=%zu "
                    "groups_cached=%zu groups_gated=%zu groups_failed=%d "
                    "self_skips=%d env_unobserved=%d load_flaky=%d",
                    mode, &total, &ran, &cached, &gated, &failures, &skips,
                    &unobserved, &flaky) == 9;
  if (!*present)
    return true;
  /* The replay receipt binds the linked runner. */
  if (strstr(line, " hotswap_module="))
    return false;
  return !strcmp(mode, "cold") && ran == 1 && !cached && gated + 1 == total &&
         !failures && !skips && !unobserved && !flaky;
}
struct log_counts {
  int groups, markers, verdicts;
  int research, regtest;
  bool bad;
};
/* runner_timing_label renders valid elapsed times as seconds.milliseconds. */
static bool result_banner(const char *line, const char *prefix) {
  size_t n = strlen(prefix);
  if (strncmp(line, prefix, n))
    return false;
  const char *p = line + n;
  if (!isdigit((unsigned char)*p))
    return false;
  while (isdigit((unsigned char)*p))
    p++;
  if (*p++ != '.')
    return false;
  for (int i = 0; i < 3; i++) {
    if (!isdigit((unsigned char)*p))
      return false;
    p++;
  }
  return !strcmp(p, "s) ====================");
}
static void inspect_log_line(char *line, const struct check *c,
                             const char *group, const char *marker,
                             struct log_counts *counts) {
  line[strcspn(line, "\r\n")] = 0;
  if (result_banner(line, group))
    counts->groups++;
  if (c->mode && !strcmp(line, marker))
    counts->markers++;
  if (c->mode && strstr(line, "IRONWOOD_REPLAY ") && strcmp(line, marker))
    counts->bad = true;
  if (!strcmp(c->name, "fresh_genesis_sync")) {
    if (!strcmp(line, "IRONWOOD_PROFILE research passed")) counts->research++;
    if (!strcmp(line, "IRONWOOD_PROFILE regtest passed")) counts->regtest++;
  }
  if (strstr(line, "SKIP (") || strstr(line, "UNOBSERVED ("))
    counts->bad = true;
  bool present;
  if (!verdict_pass(line, &present))
    counts->bad = true;
  if (present)
    counts->verdicts++;
}
static bool log_pass(const char *path, const struct check *c) {
  FILE *f = fopen(path, "r");
  if (!f)
    return false;
  char line[4096], group[160], marker[160];
  snprintf(group, sizeof(group), "==================== test_%s (PASS, ",
           c->group);
  snprintf(marker, sizeof(marker), "IRONWOOD_REPLAY %s passed",
           c->mode ? c->mode : "");
  struct log_counts counts = {0};
  while (fgets(line, sizeof(line), f))
    inspect_log_line(line, c, group, marker, &counts);
  if (ferror(f))
    counts.bad = true;
  fclose(f);
  return !counts.bad && counts.groups == 1 && counts.verdicts == 1 &&
         (!c->mode || counts.markers == 1) &&
         (strcmp(c->name, "fresh_genesis_sync") ||
          (counts.research == 1 && counts.regtest == 1));
}
static bool read_line(const char *path, char *out, size_t cap) {
  FILE *f = fopen(path, "r");
  if (!f)
    return false;
  bool ok = fgets(out, (int)cap, f) != NULL && !ferror(f);
  fclose(f);
  if (ok)
    out[strcspn(out, "\r\n")] = 0;
  return ok;
}
static bool write_line(const char *path, const char *value) {
  FILE *f = fopen(path, "w");
  if (!f)
    return false;
  bool ok = fprintf(f, "%s\n", value) >= 0;
  if (fclose(f))
    ok = false;
  return ok;
}
static bool log_failed(const char *path, const struct check *c) {
  FILE *f = fopen(path, "r");
  if (!f)
    return false;
  char line[4096], group[160], marker[160];
  snprintf(group, sizeof(group), "test_%s (FAIL", c->group);
  snprintf(marker, sizeof(marker), "IRONWOOD_REPLAY %s failed",
           c->mode ? c->mode : "");
  bool failed = false;
  while (fgets(line, sizeof(line), f))
    if (strstr(line, group) || (c->mode && strstr(line, marker)))
      failed = true;
  fclose(f);
  return failed;
}
static bool banner_selftest(const char *path) {
  const char *progress =
      "[done    ] [192] test_ironwood_node_e2e (PASS, 35.067s)\n";
  const char *banner =
      "==================== test_ironwood_node_e2e (PASS, 35.067s) "
      "====================\n";
  const char *verdict =
      "IRONWOOD_REPLAY mixed_restart passed\nSUITE VERDICT mode=cold "
      "groups_total=9 groups_ran=1 groups_cached=0 groups_gated=8 "
      "groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0\n";
  FILE *f = fopen(path, "w");
  if (!f)
    return false;
  fprintf(f, "%s%s", progress, verdict);
  if (fclose(f))
    return false;
  bool ok = !log_pass(path, &checks[3]);
  f = fopen(path, "a");
  if (!f)
    return false;
  fprintf(f, "%s%s", banner, banner);
  if (fclose(f))
    return false;
  return ok && !log_pass(path, &checks[3]);
}
static bool malformed_banner_selftest(const char *path) {
  const char *times[] = {"",         "1s",
                         ".067s",    "35.06s",
                         "35.0670s", "35.067xs",
                         "unknown",  "35.067s) ==================== trailing"};
  for (size_t i = 0; i < sizeof(times) / sizeof(times[0]); i++) {
    FILE *f = fopen(path, "w");
    if (!f)
      return false;
    fprintf(f,
            "==================== test_ironwood_node_e2e (PASS, %s) "
            "====================\n"
            "IRONWOOD_REPLAY mixed_restart passed\nSUITE VERDICT mode=cold "
            "groups_total=9 groups_ran=1 groups_cached=0 groups_gated=8 "
            "groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0\n",
            times[i]);
    if (fclose(f) || log_pass(path, &checks[3]))
      return false;
  }
  return true;
}
static bool fresh_sync_selftest(const char *path) {
  const struct check *check = NULL;
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
    if (strcmp(checks[i].name, "fresh_genesis_sync") == 0) {
      check = &checks[i];
      break;
    }
  }
  if (!check) return false;
  FILE *f = fopen(path, "w");
  if (!f) return false;
  fputs("==================== test_ironwood_node_e2e (PASS, 35.067s) ====================\n"
        "SUITE VERDICT mode=cold groups_total=9 groups_ran=1 groups_cached=0 "
        "groups_gated=8 groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0\n", f);
  if (fclose(f)) return false;
  bool ok = !log_pass(path, check);
  f = fopen(path, "a");
  if (!f) return false;
  fputs("IRONWOOD_PROFILE regtest passed\nIRONWOOD_PROFILE regtest passed\n", f);
  if (fclose(f)) return false;
  ok &= !log_pass(path, check);
  f = fopen(path, "w");
  if (!f) return false;
  fputs("==================== test_ironwood_node_e2e (PASS, 35.067s) ====================\n"
        "SUITE VERDICT mode=cold groups_total=9 groups_ran=1 groups_cached=0 "
        "groups_gated=8 groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0\n"
        "IRONWOOD_PROFILE regtest passed\nIRONWOOD_PROFILE research passed\n", f);
  if (fclose(f)) return false;
  ok &= log_pass(path, check);
  f = fopen(path, "a");
  if (!f) return false;
  fputs("UNOBSERVED (missing node)\n", f);
  return !fclose(f) && ok && !log_pass(path, check);
}
static bool linked_verdict_selftest(void) {
  const char linked[] = "SUITE VERDICT mode=cold groups_total=1 groups_ran=1 "
      "groups_cached=0 groups_gated=0 groups_failed=0 self_skips=0 "
      "env_unobserved=0 load_flaky=0 toolkey=123456789abc";
  char module[sizeof(linked) + 96];
  snprintf(module, sizeof(module), "%s hotswap_module=123456789abc hotswap_source=fixture.c", linked);
  bool present;
  return verdict_pass(linked, &present) && present &&
         !verdict_pass(module, &present) && present;
}
/* The externally supplied --run directory must leave room for every
 * artifact name, its separator and the terminating NUL. */
static bool group_dir_fits(const char *dir) {
  size_t suffix = sizeof("/runner.sha256");
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
    size_t length = strlen(checks[i].name) + sizeof("/.status");
    if (length > suffix)
      suffix = length;
  }
  return *dir && suffix <= PATH_CAP && strlen(dir) <= PATH_CAP - suffix;
}


static int selftest(void) {
  char path[PATH_CAP];
  const char *tmp = getenv("TMPDIR");
  if (!tmp || !*tmp)
    tmp = "/tmp";
  if (snprintf(path, sizeof(path), "%s/ironwood-readiness.XXXXXX", tmp) >=
      (int)sizeof(path))
    return 1;
  int fd = mkstemp(path);
  if (fd < 0)
    return 1;
  FILE *f = fdopen(fd, "w");
  if (!f) {
    close(fd);
    unlink(path);
    return 1;
  }
  fputs("[done    ] [192] test_ironwood_node_e2e (PASS, "
        "35.067s)\n==================== test_ironwood_node_e2e (PASS, 35.067s) "
        "====================\nSUITE VERDICT mode=cold "
        "groups_total=9 groups_ran=1 groups_cached=0 groups_gated=8 "
        "groups_failed=0 self_skips=0 env_unobserved=0 "
        "load_flaky=0\nIRONWOOD_REPLAY fork_restart passed\n",
        f);
  fclose(f);
  bool ok = !log_pass(path, &checks[3]);
  f = fopen(path, "a");
  if (!f) {
    unlink(path);
    return 1;
  }
  fputs("IRONWOOD_REPLAY mixed_restart passed\n", f);
  fclose(f);
  ok &= !log_pass(path, &checks[3]) && !source_record("unknown 0 unknown") &&
        !source_record("");
  f = fopen(path, "w");
  if (!f) {
    unlink(path);
    return 1;
  }
  fputs("[done    ] [192] test_ironwood_node_e2e (PASS, "
        "35.067s)\n==================== test_ironwood_node_e2e (PASS, 35.067s) "
        "====================\nSUITE VERDICT mode=cold "
        "groups_total=9 groups_ran=1 groups_cached=0 groups_gated=8 "
        "groups_failed=0 self_skips=0 env_unobserved=0 "
        "load_flaky=0\nIRONWOOD_REPLAY mixed_restart passed\n",
        f);
  fclose(f);
  ok &= log_pass(path, &checks[3]);
  f = fopen(path, "w");
  if (!f) {
    unlink(path);
    return 1;
  }
  fputs("[done    ] [192] test_ironwood_node_e2e (PASS, "
        "35.067s)\n==================== test_ironwood_node_e2e (PASS, 35.067s) "
        "====================\nSUITE VERDICT mode=cold "
        "groups_total=9 groups_ran=1 groups_cached=0 groups_gated=8 "
        "groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0\n",
        f);
  fclose(f);
  ok &= !log_pass(path, &checks[3]);
  ok &= source_record(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1 "
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  ok &= !source_record(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 0 "
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  ok &= banner_selftest(path);
  ok &= linked_verdict_selftest();
  char long_dir[PATH_CAP];
  memset(long_dir, 'x', sizeof(long_dir) - 1);
  long_dir[sizeof(long_dir) - 1] = 0;
  ok &= group_dir_fits(REPLAY_DIR_TEMPLATE) && !group_dir_fits("") &&
        !group_dir_fits(long_dir);
  ok &= malformed_banner_selftest(path);
  ok &= fresh_sync_selftest(path);
  unlink(path);
  puts(ok ? "ironwood readiness selftest passed"
          : "ironwood readiness selftest failed");
  return ok ? 0 : 1;
}
static void json_string(FILE *f, const char *s) {
  fputc('"', f);
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p == '"' || *p == '\\') {
      fputc('\\', f);
      fputc(*p, f);
    } else if (*p < 32)
      fprintf(f, "\\u%04x", *p);
    else
      fputc(*p, f);
  }
  fputc('"', f);
}
static bool report(const char *dir, const char *head, const char *before,
                   const char *after, const char *node, const char *runner,
                   const char *runner_path, const char *failure) {
  char path[PATH_CAP], temporary[PATH_CAP];
  snprintf(path, sizeof(path), "%s/readiness.json", dir);
  snprintf(temporary, sizeof(temporary), "%s/readiness.json.tmp", dir);
  FILE *f = fopen(temporary, "w");
  if (!f) {
    perror("readiness report");
    return false;
  }
  fputs("{\n  \"schema\": \"ironwood-readiness-v1\",\n"
        "  \"scope\": \"research_rehearsal\",\n"
        "  \"status\": ", f);
  json_string(f, *failure ? "not_ready" : "passed");
  fputs(",\n  \"git_head\": ", f);
  json_string(f, head);
  fputs(",\n  \"source_before\": ", f);
  json_string(f, before);
  fputs(",\n  \"source_after\": ", f);
  json_string(f, after);
  fputs(",\n  \"node_sha256\": ", f);
  json_string(f, node);
  fputs(",\n  \"runner_path\": ", f);
  json_string(f, runner_path);
  fputs(",\n  \"runner_sha256\": ", f);
  json_string(f, runner);
  fputs(",\n  \"failed_stage\": ", f);
  json_string(f, failure);
  fputs(",\n  \"checks\": [\n", f);
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
    char logpath[PATH_CAP], hash[65];
    snprintf(logpath, sizeof(logpath), "%s/%s.log", dir, checks[i].name);
    bool have_log = digest(logpath, hash);
    fprintf(f,
            "    {\"stage\":\"%s\",\"group\":\"%s\",\"status\":\"%s\",\"log\":",
            checks[i].name, checks[i].group, checks[i].status);
    if (have_log) {
      char name[100];
      snprintf(name, sizeof(name), "%s.log", checks[i].name);
      json_string(f, name);
    } else
      fputs("null", f);
    fputs(",\"log_sha256\":", f);
    if (have_log)
      json_string(f, hash);
    else
      fputs("null", f);
    fprintf(f, "}%s\n", i + 1 == sizeof(checks) / sizeof(checks[0]) ? "" : ",");
  }
  fputs("  ]\n}\n", f);
  bool ok = !ferror(f);
  if (fclose(f))
    ok = false;
  if (!ok || rename(temporary, path)) {
    perror("readiness report publish");
    unlink(temporary);
    return false;
  }
  return true;
}
static bool artifacts_match(const char *runner_path, const char *runner,
                            const char *initial_node) {
  char current[65], node[65];
  return digest(runner_path, current) && !strcmp(runner, current) &&
         digest("build/bin/z23", node) && !strcmp(initial_node, node);
}
static bool run_group(const char *dir, const char *runner_path,
                      const char *runner, const char *initial_node,
                      struct check *c) {
  char path[PATH_CAP], exact[160];
  snprintf(path, sizeof(path), "%s/%s.log", dir, c->name);
  snprintf(exact, sizeof(exact), "--exact=test_%s", c->group);
  char *args[] = {(char *)runner_path, exact, "--no-cache", "--verbose", NULL};
  int rc = run(args, path, c->mode);
  if (rc == 0 && artifacts_match(runner_path, runner, initial_node) &&
      log_pass(path, c))
    c->status = "passed";
  else if (log_failed(path, c))
    c->status = "failed";
  snprintf(path, sizeof(path), "%s/%s.status", dir, c->name);
  return write_line(path, c->status) && !strcmp(c->status, "passed");
}
static bool invalidate_group_results(const char *dir) {
  char path[PATH_CAP];
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
    if (!strcmp(checks[i].status, "passed"))
      checks[i].status = "unobserved";
    snprintf(path, sizeof(path), "%s/%s.status", dir, checks[i].name);
    if (!write_line(path, checks[i].status))
      return false;
  }
  return true;
}
static int run_groups(const char *dir, const char *runner_path) {
  if (!group_dir_fits(dir)) {
    fputs("ironwood replay: invalid evidence directory length\n", stderr);
    return 1;
  }
  char path[PATH_CAP], initial_node[65], node[65], runner[65];
  snprintf(path, sizeof(path), "%s/node.sha256", dir);
  if (!read_line(path, initial_node, sizeof(initial_node)) ||
      !hex_digest(initial_node) || !digest("build/bin/z23", node) ||
      strcmp(node, initial_node) || !digest(runner_path, runner))
    return 1;
  snprintf(path, sizeof(path), "%s/runner.path", dir);
  if (!write_line(path, runner_path))
    return 1;
  snprintf(path, sizeof(path), "%s/runner.sha256", dir);
  if (!write_line(path, runner))
    return 1;
  bool ok = true;
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++)
    if (!run_group(dir, runner_path, runner, initial_node, &checks[i]))
      ok = false;
  if (!artifacts_match(runner_path, runner, initial_node)) {
    (void)invalidate_group_results(dir);
    return 1;
  }
  return ok ? 0 : 1;
}
struct replay {
  char dir[sizeof(REPLAY_DIR_TEMPLATE)], before[256], after[256], head[64], node[65];
  char runner[65], runner_path[PATH_CAP];
  const char *failure;
};
static void invalidate_passes(void) {
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++)
    if (!strcmp(checks[i].status, "passed"))
      checks[i].status = "unobserved";
}
static bool read_status(const char *dir, struct check *c) {
  char path[PATH_CAP], status[32], log_hash[65];
  snprintf(path, sizeof(path), "%s/%s.status", dir, c->name);
  bool observed = read_line(path, status, sizeof(status));
  if (observed && !strcmp(status, "passed"))
    c->status = "passed";
  else if (observed && !strcmp(status, "failed"))
    c->status = "failed";
  snprintf(path, sizeof(path), "%s/%s.log", dir, c->name);
  if (!strcmp(c->status, "passed") && !digest(path, log_hash))
    c->status = "unobserved";
  return observed;
}
static void collect_results(struct replay *r, int test_rc) {
  char path[PATH_CAP];
  snprintf(path, sizeof(path), "%s/runner.path", r->dir);
  (void)read_line(path, r->runner_path, sizeof(r->runner_path));
  snprintf(path, sizeof(path), "%s/runner.sha256", r->dir);
  (void)read_line(path, r->runner, sizeof(r->runner));
  r->failure = "";
  bool any_status = false;
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
    any_status |= read_status(r->dir, &checks[i]);
    if (strcmp(checks[i].status, "passed") && !*r->failure)
      r->failure = checks[i].name;
  }
  if (test_rc && (!any_status || !*r->failure))
    r->failure = "runner_setup";
  if (!hex_digest(r->runner) ||
      !artifacts_match(r->runner_path, r->runner, r->node)) {
    r->failure =
        (test_rc && !any_status) ? "runner_setup" : "artifact_identity";
    invalidate_passes();
  }
}
static void verify_source(struct replay *r) {
  char head_after[64];
  if (!capture_head(head_after, sizeof(head_after)) ||
      strcmp(r->head, head_after) ||
      !capture_source(r->after, sizeof(r->after)) || !source_record(r->after) ||
      strcmp(r->before, r->after)) {
    r->failure = "source_after";
    invalidate_passes();
  }
}
static void execute_replay(struct replay *r, const char *make) {
  char path[PATH_CAP];
  if (!make || !*make) {
    r->failure = "make_setup";
    return;
  }
  r->failure = "source_before";
  if (unsetenv("ZCL_SOURCE_IDENTITY_SESSION") ||
      !capture_head(r->head, sizeof(r->head)) ||
      !capture_source(r->before, sizeof(r->before)) ||
      !source_record(r->before))
    return;
  r->failure = "build_node";
  snprintf(path, sizeof(path), "%s/build.log", r->dir);
  char *build[] = {(char *)make, "z23", NULL};
  int build_rc = run(build, path, NULL);
  bool have_node = digest("build/bin/z23", r->node);
  if (build_rc || !have_node)
    return;
  snprintf(path, sizeof(path), "%s/node.sha256", r->dir);
  if (!write_line(path, r->node))
    return;
  char dirarg[PATH_CAP + 32];
  snprintf(dirarg, sizeof(dirarg), "IRONWOOD_REPLAY_DIR=%s", r->dir);
  char *test[] = {(char *)make, "ironwood-replay-runner", dirarg, NULL};
  snprintf(path, sizeof(path), "%s/runner-build.log", r->dir);
  int test_rc = run(test, path, NULL);
  collect_results(r, test_rc);
  verify_source(r);
}
static int replay(void) {
  if (mkdir("build", 0755) && errno != EEXIST) {
    perror("ironwood replay: cannot create build; check checkout permissions and free space");
    return 1;
  }
  if (mkdir("build/ironwood-replay", 0755) && errno != EEXIST) {
    perror("ironwood replay: cannot create build/ironwood-replay; check directory permissions and free space");
    return 1;
  }
  struct replay r = {.dir = REPLAY_DIR_TEMPLATE,
                     .failure = "source_before"};
  if (!mkdtemp(r.dir)) {
    perror("ironwood replay: cannot create a private evidence directory in build/ironwood-replay; check permissions and free space");
    return 1;
  }
  printf("Ironwood replay evidence: %s\n", r.dir);
  fflush(stdout);
  execute_replay(&r, getenv("IRONWOOD_REPLAY_MAKE"));
  if (!*r.after)
    (void)capture_source(r.after, sizeof(r.after));
  if (!report(r.dir, r.head, r.before, r.after, r.node, r.runner, r.runner_path,
              r.failure))
    return 1;
  if (*r.failure)
    fprintf(stderr, "ironwood replay: %s failed or unobserved; inspect %s\n",
            r.failure, r.dir);
  return *r.failure ? 1 : 0;
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "--selftest"))
    return selftest();
  if (argc == 4 && !strcmp(argv[1], "--run"))
    return run_groups(argv[2], argv[3]);
  if (argc != 1)
    return 2;
  return replay();
}
