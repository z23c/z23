/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zgpuqual/zgpuqual.h"
#include <stdio.h>
static zg_sim simulation;
int main(int argc, char **argv) {
  (void)argv;
  if (argc != 1) {
    fputs("usage: zgpuqual\n", stderr);
    return 2;
  }
  zg_result result;
  char report[768];
  bool passed = zg_run(&simulation, &result, 8u << 20);
  if (!zgpuqual_report_json(&result, report, sizeof(report)))
    return 2;
  puts(report);
  return passed ? 0 : 1;
}
