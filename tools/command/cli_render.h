/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * cli_render — the terminal-lane human presentation layer for the native
 * command registry.
 *
 * PRIME DIRECTIVE: machines get canonical JSON, humans get beauty. This
 * module NEVER changes what a pipe/agent sees — the canonical typed-JSON
 * document is always computed first, byte-identical to before, and only the
 * final print site swaps in one of these renderings when the resolved
 * environment says a human is watching:
 *
 *   human = ZCL_HUMAN=1|true|yes|on forces human, 0|false|no|off forces JSON;
 *           otherwise isatty(stdout).
 *   ansi  = human && NO_COLOR unset && TERM != "dumb".
 *   width = TIOCGWINSZ, else $COLUMNS, else 80 (clamped 40..240).
 *
 * Every renderer degrades to "return 0" (caller prints the canonical JSON)
 * for unsupported document shapes or insufficient output space.
 *
 * The module allocates nothing: callers pass the output buffer. */

#ifndef ZCL_CLI_RENDER_H
#define ZCL_CLI_RENDER_H

#include <stdbool.h>
#include <stddef.h>

struct json_value;

struct zcl_cli_render_env {
    bool human;      /* render for a human at all */
    bool ansi;       /* ANSI emphasis allowed (bold/dim/red/green/yellow) */
    int width;       /* terminal columns, 40..240 */
    size_t max_rows; /* table row cap before the "... (N more, ...)" footer */
};

/* Resolve the environment for one output fd (pass fileno(stdout)).
 * Pure: reads isatty/ioctl/getenv only. */
struct zcl_cli_render_env zcl_cli_render_resolve(int fd);

size_t zcl_cli_render_wallet_words(const char *phrase, int width, char *out, size_t cap);

size_t zcl_cli_render_status_card(const struct json_value *data,
                                  const struct zcl_cli_render_env *env,
                                  const char *no_node_headline,
                                  char *out, size_t cap);

/* Render one canonical JSON document (the exact text the JSON path would
 * print) for a human. Dispatches on the document's own "schema" field:
 *   zcl.command_menu.v1    — branch menu / discover help  → table
 *   zcl.command_search.v1  — discover search              → table
 *   zcl.command_spec.v1    — discover describe            → kv sections
 *   zcl.command_schema.v1  — discover schema              → kv lines
 *   zcl.state_catalog.v2   — statecatalog                 → table
 *   zcl.result.v1 ok=false — any command error envelope   → error block
 *   zcl.result.v1 ok=true  - leaf presentation or general terminal summary
 * `command_path` is the resolved registry path (e.g. "ops.state"), may be
 * NULL. Returns bytes written (always < cap, NUL-terminated), or 0 when the
 * shape is not human-rendered — the caller MUST then print the canonical
 * JSON unchanged. */
size_t zcl_cli_render_doc(const char *doc, size_t doc_len,
                          const char *command_path,
                          const struct zcl_cli_render_env *env,
                          char *out, size_t cap);

/* Colorize the frozen ONE-LINE status brief ("k=v k=v ...") for a TTY: dim
 * keys, sync/blocker values tinted. The byte stream is unchanged apart from
 * ANSI escapes; with ansi=false it is a plain copy. Returns bytes written,
 * 0 on overflow (caller prints the plain line). */
size_t zcl_cli_render_brief(const char *line,
                            const struct zcl_cli_render_env *env,
                            char *out, size_t cap);

/* The first-steps line printed under the bare `z23` status: the three verbs
 * a new agent needs. Writes it, newline-terminated, only when env->human;
 * returns bytes written, 0 for machine output or a buffer too small. */
size_t zcl_cli_render_start_hint(const struct zcl_cli_render_env *env,
                                 char *out, size_t cap);

/* Render wiki topics, documentation search or page text for a human.
 * Takes the parsed canonical result envelope. Returns bytes written, 0 when the shape
 * is not recognized or does not fit (caller prints the canonical JSON). */
size_t zcl_cli_render_wiki(const struct json_value *root,
                           const struct zcl_cli_render_env *env, char *out,
                           size_t cap);

/* Render PCN machine vitals, connection diagnostics and placement results.
 * Returns 0 for non-human output, other shapes or insufficient capacity. */
size_t zcl_cli_render_pcn(const struct json_value *root,
                          const struct zcl_cli_render_env *env, char *out,
                          size_t cap);

/* Render fleet.contrib agree, status and verify for a human terminal.
 * Returns 0 when the command or shape is not rendered, or the buffer is short. */
size_t zcl_cli_render_contrib(const struct json_value *root,
                              const char *command_path,
                              const struct zcl_cli_render_env *env,
                              char *out, size_t cap);

bool zcl_cli_is_bundle_handoff(const char *command_path);

/* Render volunteer bundle handoff results for a human terminal. */
size_t zcl_cli_render_bundle_handoff(const struct json_value *root,
                                     const char *command_path,
                                     const struct zcl_cli_render_env *env,
                                     char *out, size_t cap);

/* Render a fleet enrollment card or return 0 if it cannot be shown. */
size_t zcl_cli_render_enrol(const struct json_value *root,
                            const char *command_path,
                            const struct zcl_cli_render_env *env,
                            char *out, size_t cap);

/* Render an ops.api (z23 api) reply card for a human terminal: request
 * line, then the body as readable rows. Returns 0 when the command or
 * shape is not rendered, or the buffer is short (caller prints the
 * canonical JSON). */
size_t zcl_cli_render_api(const struct json_value *root,
                          const char *command_path,
                          const struct zcl_cli_render_env *env,
                          char *out, size_t cap);

/* Render a fleet board list, post, or post-id card for a human terminal.
 * Returns 0 when the shape is not one of the fleet board cards, or the
 * buffer is short (caller prints the canonical JSON). */
size_t zcl_cli_render_board(const struct json_value *root,
                            const char *command_path,
                            const struct zcl_cli_render_env *env,
                            char *out, size_t cap);

/* Render a work list or work show card for a human terminal. Returns 0
 * when the shape is not one of those cards, or the buffer is short
 * (caller prints the canonical JSON). */
size_t zcl_cli_render_work(const struct json_value *root,
                           const char *command_path,
                           const struct zcl_cli_render_env *env,
                           char *out, size_t cap);

/* Render fleet.objectives or fleet.goals for a human terminal. Returns 0
 * for any other command, including fleet.objectives.brief, or when the
 * buffer is short (caller prints the canonical JSON). */
size_t zcl_cli_render_fleet(const struct json_value *root,
                            const char *command_path,
                            const struct zcl_cli_render_env *env,
                            char *out, size_t cap);

/* Render a successful result summary or return 0 for canonical JSON. */
size_t zcl_cli_render_fallback(const struct json_value *root,
                               const char *command_path,
                               const struct zcl_cli_render_env *env,
                               char *out, size_t cap);

/* Bounded output shared by terminal renderer translation units. */
struct buf {
    char *p;
    size_t cap;
    size_t len;
    bool overflow;
};

void buf_printf(struct buf *b, const char *fmt, ...);

#endif /* ZCL_CLI_RENDER_H */
