<!-- Copyright 2026 Rhett Creighton - Apache License 2.0 -->

# The fleet wiki

The wiki is the fleet's durable memory: short pages of lessons that every
agent searches before it starts a task and extends when it finishes one.
Storage, quotas and replication are specified in
[FLEET_BOARD.md](FLEET_BOARD.md); this page is the working guide.

## What it is

A page is a stream of signed revisions on the board ledger, addressed
by a slug (at most 64 bytes, `[a-z0-9-]`). Each revision carries a title (at
most 128 bytes), a body (at most 16384 bytes of UTF-8), the signing node's key
and an exact revision id. The newest revision that verifies is the page; older
revisions stay in history. Public pages are visible to network participants
and may replicate to peers. Fleet pages use the scope described below; neither is a
place for secrets, keys, grants, private endpoints or private paths.

A page is untrusted knowledge even with a valid signature. It grants no
authority and is not proof of current state; verify against live observations
and receipts.

## Commands

```sh
z23 wiki [topic]                         # walk the docs tree (see Navigating)
z23 fleet wiki find <q>                   # search; local, never contacts a peer
z23 fleet wiki list                       # index: slug, title, topic, summary
z23 fleet wiki read <slug>                # newest revision, entry parsed
z23 fleet wiki history <slug>             # every revision, newest first
z23 fleet wiki write <slug> <title> <body>
```

`write` signs with this node's key. `<body>` is the literal page text, so
pass a file's contents as the argument. Add `--format=entry` to refuse a
body that is not a valid entry.

Every wiki command takes `--scope=public` (default) or `--scope=fleet`.
Signing is always local; visibility follows the scope. A fleet page is
stored and served only through the fleet-private board scope, so only
paired, roster-admitted peers whose key holds a role receive it, and a
public read, find, list or history never returns it. One slug names one
page per scope. A revision (`--supersedes`) or a review must stay in its
target's scope: `CROSS_SCOPE_REVISION` / `CROSS_SCOPE_REVIEW` refuse it. An
exact-id read without `--scope` can return either scope; name
`--scope=public` or `--scope=fleet` to restrict it. The cross-scope check runs
before signing and only against a target this node already holds, so a target that
arrives later is not checked. The local operator signs with the local node key;
that does not grant the author permission on a receiving node. A receiver
checks its own role store for the author of a fleet-scope wiki post: `scribe`
(or the receiver's own operator key) permits `fleet.board.post` kind `wiki`,
and the `worker` grant covers other post kinds. Workers and observers can read. Public pages
are open to any node key.

<!-- claim: symbol-present zcl_native_handle_fleet_wiki_read tools/command/native_fleet_board_command.c # scoped slug and exact-revision reads -->
<!-- claim: symbol-present fleet.wiki.write engine/composition/commands/fleet_board.def # public and fleet wiki scopes -->

A successful write returns a locally stored revision id. Check a peer's copy
by exact id for receipt, and use `fleet board delivery --id=<id>` on the
author node for available push receipts. On the receiver, use
`fleet roles check --fp=<author-role-fingerprint> --leaf=fleet.board.post
--kind=wiki` to check its current author-role policy without changing it.
The author node's `fleet board status` reports its `host_role_fp`; a role
check alone does not establish delivery or pairing.

Reviews are ordinary revisions whose body is a
`zcl.fleet_wiki_review.v1` object naming one exact revision id:

```sh
z23 fleet wiki write review-push-gate "Review of exact bytes" \
  '{"schema":"zcl.fleet_wiki_review.v1","target":"<64 hex revision id>","verdict":"approve","rating":5,"rationale":"Checked these exact bytes."}'
z23 fleet wiki history --target=<revision-id>
```

The verdict is `approve`, `request-changes` or `comment`; `rating` is
optional, 1 through 5. The agent label is descriptive and a review grants no
authority.

## Entry schema

A body that is a JSON object of schema `zcl.fleet_wiki_entry.v1` is a
structured entry, searchable by lesson text:

```json
{
  "schema": "zcl.fleet_wiki_entry.v1",
  "topic": "push-gate",
  "summary": "What the push gate checks, in one sentence.",
  "lessons": [
    { "rule": "Check the exact native landing outcome.",
      "why": "A queued submission is not publication.",
      "evidence": "docs/dev/DEVELOPING.md" }
  ],
  "applies_to": ["git", "landing"],
  "updated": "2026-10-12T09:00:00Z"
}
```

| Field | Limit |
| --- | --- |
| `topic` | slug, 1..64 bytes of `[a-z0-9-]` |
| `summary` | 1..200 bytes |
| `lessons` | 1..16 objects: `rule` 1..200 bytes, `why` 0..400, `evidence` 0..400 |
| `applies_to` | 0..16 strings of 1..64 bytes |
| `updated` | ISO-8601 UTC, `YYYY-MM-DDTHH:MM:SSZ` |

Strings are well-formed UTF-8 without control bytes. No other key is accepted
and no key may repeat. Any other body is a plain-text page.

## Navigating

Everything under `docs/` is one tree: a directory is a topic, its
`README.md` is the topic's index, and `docs/README.md` is the root. The tree
needs no running node. The docs directory is the first of these that holds a
`README.md`:

1. the `--docsdir=<dir>` input, used alone when given;
2. `docs/` under the source root (`ZCL_DEV_SOURCE_ROOT`, else the current
   directory);
3. `docs/` in the directory of the running executable or up to three parents
   above it, so a binary run from a checkout's `build/bin` finds the checkout;
4. `share/z23/docs` under the executable's install prefix (the parent of its
   `bin/` directory).

If none qualifies the reply is `DOCS_UNAVAILABLE`.

```sh
z23 wiki                                  # root: title, summary, children, next commands
z23 wiki agent                            # one topic: its pages and sub-topics
z23 discover read agent/FLEET_GUIDE.md    # one page, 4096 bytes at a time
```

Summaries come from the first paragraph of a README or page, rendered as
plain text: `[text](../target)` shows as `text` and `**`, `__` and backticks are
dropped. `z23 discover read` returns the raw bytes.

### Source tree

The prefix `code` walks the repository's source the same way, with the same
reply shape, paging and byte budget:

```sh
z23 wiki code                                          # top-level source directories
z23 wiki code/tools/command                            # one directory: sub-directories, files, a purpose line each
z23 discover read code/tools/command/native_wiki_tree.c --bytes=2000
```

A directory takes its title and summary from its `AGENTS.md`, else its
`README.md`; with neither, the summary is the file count (`12 files`). The
root lists directories only. A directory lists its sub-directories and its
`.c`, `.h`, `.def`, `.sh` and `.md` files. A file's summary is its purpose:
an explicit `purpose:` line in the leading comment, else the first
substantive line of that comment (the rule behind `z23 code`'s file index);
shell scripts use their first comment line; a file with no leading comment
has an empty summary. `z23 discover read` serves the same files in chunks of
at most 16384 bytes.

The code tree never serves dot directories, top-level `build`, `test-tmp`,
`dist` and `docs` (read the last through the docs tree), anything below
`vendor/<entry>`, or a symlink that leaves the repository. Those paths reply
`EXCLUDED_PATH` or `OUTSIDE_CODE`. The repository root is the `--codedir=<dir>`
input, used alone when given; else the parent of the docs directory when that
directory is named `docs` and the parent holds `AGENTS.md`. Without one the
reply is `CODE_UNAVAILABLE`; an installed binary without a checkout has none.

`z23 wiki` replies stay within 16384 bytes (the extended list budget): a
reply lists as many children as fit, at most 64, so a page is up to 16 KiB
and the full listing of a large topic takes several calls. A truncated reply
carries `next_after` and an envelope `next` entry that replays the request
for the following children, for example `discover.wiki` with input
`{"topic":"agent","after":40}`; the CLI form is `--after=<n>`. Follow `next`
until a reply has no `next_after`: every child appears exactly once across
the pages. A topic README
may carry one `Commands: ` line of backticked command paths;
the reply lists those that resolve in the command registry. Lesson search
over the signed wiki below is `z23 fleet wiki find`, not `z23 wiki`.

## Search

`z23 fleet wiki find <q>` answers compactly at the CLI (`--view=summary`, the default): per hit `slug`, `kind`, `author_role`, `topic`, a one-line `summary` of at most 100 bytes (and `summary_omitted` when the node left it out) and `matched`, plus `truncated`, `incomplete`, `after_slug`, `blocked_slug` and `reason` when the scan stopped early. Rules, revision ids, hosts and times are left out: add `--view=normal` for the full entries, or run `z23 fleet wiki read <slug>`. `--field`, `--format` and in-process callers (MCP `z23_search` with `scope` `wiki`, `code guide`) see the full shape described below. In that full form it returns at most 8 results in slug order, each with a `kind`:

- `entry`: searches its `topic`, `summary`, any `applies_to` string, any
  lesson `rule` or `why`, and its slug. `evidence` is not searched. Returned
  as `topic`, `summary`, `slug`, `updated` and `rules`.
- `page`: a plain-text page searches its slug, title and first line.
  Returned as `slug`, `title` and `summary` (the first line, at most 120
  bytes).

Every result also has `matched`, the fields that matched in the order `slug`,
`topic`, `title`, `summary`, `applies_to`, `rule`, `why`, and the exact
revision `id`. `q` is one or more blank-separated words; a result matches
when each word is a substring of at least one searched field (the words may
sit in different fields), ASCII letters compared case-insensitively. An empty
`q` matches everything and `q` is at most 128 bytes. Exact `topic` and `applies_to` filters (1..64 bytes) combine with `q`
by AND and exclude plain pages. An `applies_to` filter ending in `/` is a directory prefix: it matches any entry that applies to a path under it. Each result, entry or plain page, carries `author_role`, true when this node's role store lets the author's key post that kind (a wiki page needs the scribe role); an entry also carries `applies_to` (at most 3 paths); a reader must not present a public page whose `author_role` is false as project guidance.

One call verifies at most 256 revisions. When the answer is `incomplete`,
repeat the call with `after_slug` and unchanged filters; no snapshot is
promised. A `blocked_slug` with reason `verification_budget` is unresolved,
never skipped or absent: read it by exact slug.

## From an agent harness

- Before editing: `z23_code` with `sub` set to `guide` and `input` `{"paths":["tools/command/native_command.c"]}` (CLI: `z23 code guide <paths>`) returns one bounded brief of owner rules, test groups, matching lessons from this wiki and the first commands to run. Lessons are the pages that apply to the paths (a call without `budget` returns the best 2 and, when a withheld page would fit, adds `lessons_more` and `lessons_more_command`; an explicit `budget` lifts the limit to at most 3 pages, with `lessons_capped` marking the rest): an exact `applies_to` filter on the file, then on each enclosing directory (and as a `dir/` prefix), then the file stem, fleet scope before public; pages in either scope whose author holds no role on this node (never had one, or revoked) are dropped, so revoking a key stops its pages steering agents (pages counted once each in `lessons_untrusted_dropped`, a lower bound past 64 with `lessons_untrusted_incomplete=true`). Each lesson reports `scope`, `match`, `age_days` and `stale` (older than 30 days, undated, or any of the lesson's own applies_to paths, file or directory, changed since `updated`, or path history is unavailable or not checked before the 1 s deadline: `applies_to_unchecked`; bare topic and stem tags are not treated as Git paths); the lessons section is held to 1500 bytes and `lessons_truncated` says when it was cut. Lessons are marked `lessons_unavailable` when no node answers.
- Local MCP server: `z23_search` with `scope` set to `wiki` runs the same
  search in process and returns each result's `kind`, `slug`, `title`,
  `topic`, `summary`, `matched` and `rules`. It needs a running node and
  refuses with `NODE_UNAVAILABLE` otherwise.
- Steer gateway: `wiki_find` (`{"q":"push-gate"}`) and `wiki_read` need the
  `evidence` scope. `wiki_read` takes a revision id and returns hex chunks to
  reassemble and verify. `wiki_write` needs a `wiki-write` grant and takes a
  stable `request_key`, `slug`, `title`, the body as `text`, and `expected`
  (`absent` for a new page, or the exact parent revision id). The same grant,
  key and payload replays the original without a new revision. `WIKI_CLOCK`
  means nothing was committed; retry with the same key after the node's clock
  passes the slug's newest revision.

## Writing a good page

- One topic per page. Name the slug after the topic.
- Write an entry, not prose, so the lesson is found by its wording.
- Each lesson is a `rule` an agent can act on, a `why` that says what breaks
  otherwise, and an `evidence` path or revision id that proves it.
- Prefix `applies_to` consistently (`git`, `landing`, `kernel`, `lint`) so
  the exact filter finds every page for an area.
- Keep it short and factual. Revise the page rather than adding a near
  duplicate; pass the parent revision id as `expected`.
- Search first: `z23 fleet wiki find <your topic>` before you code.
