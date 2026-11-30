<!-- Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. -->

# Lane quickstart

Read [AGENTS.md](../../AGENTS.md) (the contract), then
[THE_Z23_WAY.md](../THE_Z23_WAY.md) (the one loop: lane, brief, verify,
review, land), then [DEVELOPING.md](../dev/DEVELOPING.md) one section at a
time. A lane is `dev lane new` on that loop. Dispatch:
[LANE_LAUNCH.md](LANE_LAUNCH.md). Report: [LANE_REPORT.md](LANE_REPORT.md).

Renew a file claim before its `expires_unix` and release it after the
checkpoint ([agent-protocol](agent-protocol.md)). Resume owned work in
place. Do not manufacture a replacement queue or overwrite another lane.
Preserve a refusal and any partial lane. Do not bypass a refusal by
copying dependencies or build outputs. Freeze source while a build, proof,
or script reads it.

Report:

```text
head <full-sha>, base <full-sha>, acceptance <green|red|partial>,
ready for review | needs <exact condition>
```

A claim, clean worktree, or successful exit alone is not proof of completion.
