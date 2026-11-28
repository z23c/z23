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
static bool log_pass(const char *path, const struct check *c) {
  FILE *f = fopen(path, "r");
  if (!f)
    return false;
  char line[4096], group[160], marker[160], failed[160];
  snprintf(group, sizeof(group), "test_%s (PASS,", c->group);
  snprintf(marker, sizeof(marker), "IRONWOOD_REPLAY %s passed",
           c->mode ? c->mode : "");
  snprintf(failed, sizeof(failed), "IRONWOOD_REPLAY %s failed",
           c->mode ? c->mode : "");
  int groups = 0, markers = 0, verdicts = 0;
  bool bad = false;
  while (fgets(line, sizeof(line), f)) {
    line[strcspn(line, "\r\n")] = 0;
    if (strstr(line, group))
      groups++;
    if (c->mode && !strcmp(line, marker))
      markers++;
    if (c->mode && strstr(line, "IRONWOOD_REPLAY ") && strcmp(line, marker))
      bad = true;
    if ((c->mode && strstr(line, failed)) || strstr(line, "SKIP (") ||
        strstr(line, "UNOBSERVED ("))
      bad = true;
    char mode[32];
    size_t total, ran, cached, gated;
    int failures, skips, unobserved, flaky;
    if (sscanf(line,
               "SUITE VERDICT mode=%31s groups_total=%zu groups_ran=%zu "
               "groups_cached=%zu groups_gated=%zu groups_failed=%d "
               "self_skips=%d env_unobserved=%d load_flaky=%d",
               mode, &total, &ran, &cached, &gated, &failures, &skips,
               &unobserved, &flaky) == 9) {
      verdicts++;
      if (strcmp(mode, "cold") || ran != 1 || cached || gated + 1 != total ||
          failures || skips || unobserved || flaky)
        bad = true;
    }
  }
  if (ferror(f))
    bad = true;
  fclose(f);
  return !bad && groups == 1 && verdicts == 1 && (!c->mode || markers == 1);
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
  fputs("test_ironwood_node_e2e (PASS, 1s)\nSUITE VERDICT mode=cold "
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
  ok = ok && !log_pass(path, &checks[3]) &&
       !source_record("unknown 0 unknown") && !source_record("");
  f = fopen(path, "w");
  if (!f) {
    unlink(path);
    return 1;
  }
  fputs("test_ironwood_node_e2e (PASS, 1s)\nSUITE VERDICT mode=cold "
        "groups_total=9 groups_ran=1 groups_cached=0 groups_gated=8 "
        "groups_failed=0 self_skips=0 env_unobserved=0 "
        "load_flaky=0\nIRONWOOD_REPLAY mixed_restart passed\n",
        f);
  fclose(f);
  ok = ok && log_pass(path, &checks[3]);
  f = fopen(path, "w");
  if (!f) {
    unlink(path);
    return 1;
  }
  fputs("test_ironwood_node_e2e (PASS, 1s)\nSUITE VERDICT mode=cold "
        "groups_total=9 groups_ran=1 groups_cached=0 groups_gated=8 "
        "groups_failed=0 self_skips=0 env_unobserved=0 load_flaky=0\n",
        f);
  fclose(f);
  ok = ok && !log_pass(path, &checks[3]);
  ok = ok &&
       source_record(
           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1 "
           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
  ok = ok &&
       !source_record(
           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 0 "
           "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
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
  fputs("{\n  \"schema\": \"ironwood-readiness-v1\",\n  \"status\": ", f);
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
static int run_groups(const char *dir, const char *runner_path) {
  char path[PATH_CAP], initial_node[65], node[65], runner[65], current[65];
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
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
    struct check *c = &checks[i];
    snprintf(path, sizeof(path), "%s/%s.log", dir, c->name);
    char exact[160];
    snprintf(exact, sizeof(exact), "--exact=test_%s", c->group);
    char *args[] = {(char *)runner_path, exact, "--no-cache", "--verbose",
                    NULL};
    int rc = run(args, path, c->mode);
    bool identity = digest(runner_path, current) && !strcmp(runner, current) &&
                    digest("build/bin/z23", node) &&
                    !strcmp(initial_node, node);
    if (rc == 0 && identity && log_pass(path, c))
      c->status = "passed";
    else if (log_failed(path, c))
      c->status = "failed";
    if (strcmp(c->status, "passed"))
      ok = false;
    snprintf(path, sizeof(path), "%s/%s.status", dir, c->name);
    if (!write_line(path, c->status))
      return 1;
  }
  if (!digest(runner_path, current) || strcmp(runner, current) ||
      !digest("build/bin/z23", node) || strcmp(initial_node, node)) {
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
      if (!strcmp(checks[i].status, "passed"))
        checks[i].status = "unobserved";
      snprintf(path, sizeof(path), "%s/%s.status", dir, checks[i].name);
      if (!write_line(path, checks[i].status))
        return 1;
    }
    ok = false;
  }
  return ok ? 0 : 1;
}
int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "--selftest"))
    return selftest();
  if (argc == 4 && !strcmp(argv[1], "--run"))
    return run_groups(argv[2], argv[3]);
  if (argc != 1)
    return 2;
  const char *make = getenv("IRONWOOD_REPLAY_MAKE");
  if (mkdir("build", 0755) && errno != EEXIST) {
    perror("build");
    return 1;
  }
  if (mkdir("build/ironwood-replay", 0755) && errno != EEXIST) {
    perror("replay directory");
    return 1;
  }
  char dir[] = "build/ironwood-replay/run.XXXXXX";
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 1;
  }
  printf("Ironwood replay evidence: %s\n", dir);
  fflush(stdout);
  char before[256] = "", after[256] = "", head[64] = "", head_after[64] = "",
       node[65] = "", runner[65] = "", runner_path[PATH_CAP] = "",
       path[PATH_CAP];
  const char *failure = "source_before";
  if (!make || !*make) {
    failure = "make_setup";
    goto done;
  }
  if (unsetenv("ZCL_SOURCE_IDENTITY_SESSION") ||
      !capture_head(head, sizeof(head)) ||
      !capture_source(before, sizeof(before)) || !source_record(before))
    goto done;
  failure = "build_node";
  snprintf(path, sizeof(path), "%s/build.log", dir);
  char *build[] = {(char *)make, "z23", NULL};
  int build_rc = run(build, path, NULL);
  bool have_node = digest("build/bin/z23", node);
  if (build_rc != 0 || !have_node)
    goto done;
  snprintf(path, sizeof(path), "%s/node.sha256", dir);
  if (!write_line(path, node))
    goto done;
  char dirarg[PATH_CAP + 32];
  snprintf(dirarg, sizeof(dirarg), "IRONWOOD_REPLAY_DIR=%s", dir);
  char *test[] = {(char *)make, "ironwood-replay-runner", dirarg, NULL};
  snprintf(path, sizeof(path), "%s/runner-build.log", dir);
  int test_rc = run(test, path, NULL);
  snprintf(path, sizeof(path), "%s/runner.path", dir);
  (void)read_line(path, runner_path, sizeof(runner_path));
  snprintf(path, sizeof(path), "%s/runner.sha256", dir);
  (void)read_line(path, runner, sizeof(runner));
  failure = "";
  bool any_status = false;
  for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
    struct check *c = &checks[i];
    char status[32];
    snprintf(path, sizeof(path), "%s/%s.status", dir, c->name);
    if (read_line(path, status, sizeof(status))) {
      any_status = true;
      if (!strcmp(status, "passed"))
        c->status = "passed";
      else if (!strcmp(status, "failed"))
        c->status = "failed";
    }
    snprintf(path, sizeof(path), "%s/%s.log", dir, c->name);
    char log_hash[65];
    if (!strcmp(c->status, "passed") && !digest(path, log_hash))
      c->status = "unobserved";
    if (strcmp(c->status, "passed") && !*failure)
      failure = c->name;
  }
  if (test_rc && (!any_status || !*failure))
    failure = "runner_setup";
  char final_hash[65];
  if (!hex_digest(runner) || !digest(runner_path, final_hash) ||
      strcmp(runner, final_hash) || !digest("build/bin/z23", final_hash) ||
      strcmp(node, final_hash)) {
    failure = "artifact_identity";
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++)
      if (!strcmp(checks[i].status, "passed"))
        checks[i].status = "unobserved";
    if (test_rc && !any_status)
      failure = "runner_setup";
  }
  if (!capture_head(head_after, sizeof(head_after)) ||
      strcmp(head, head_after) || !capture_source(after, sizeof(after)) ||
      !source_record(after) || strcmp(before, after)) {
    failure = "source_after";
    for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++)
      if (!strcmp(checks[i].status, "passed"))
        checks[i].status = "unobserved";
  }
done:
  if (!*after)
    (void)capture_source(after, sizeof(after));
  if (!report(dir, head, before, after, node, runner, runner_path, failure))
    return 1;
  if (*failure)
    fprintf(stderr, "ironwood replay: %s failed or unobserved; inspect %s\n",
            failure, dir);
  return *failure ? 1 : 0;
}
