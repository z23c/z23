/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer pages loading VIEW: the token-index status page served while its
 * background cache warms. */

#include "views/explorer_pages_loading_view.h"
#include "controllers/explorer_internal.h"

#include <stddef.h>
#include <stdint.h>

size_t explorer_view_tokens_loading(uint8_t *r, size_t max)
{
    size_t off = 0;
    APPEND(off, r, max,
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<link rel='stylesheet' href='/explorer/style.css'>"
        "<title>Token Index Warming | Z23</title></head><body>" EXPLORER_NAV
        "<main id='content' class='measure' style='padding:32px 20px;color:var(--ink,#e9eef6)'><section class='hero'>"
        "<h1 style='color:var(--ink,#e9eef6)'>Token Index Warming</h1>"
        "<p class='lead' style='color:var(--muted,#97a3b6)'>The ZSLP projection is being "
        "built in the background. Blocks, stats, and node status remain "
        "available now.</p></section>"
        "<div style='display:flex;gap:12px;flex-wrap:wrap;margin-top:22px'>"
        "<a href='/explorer' style='display:inline-block;background:var(--panel,#121722);"
        "color:var(--accent,#5ea8ff);border:1px solid var(--border,#232b3a);padding:10px 14px;border-radius:6px;font-weight:700;"
        "text-decoration:none'>Open blocks</a>"
        "<a href='/api/v1/status' style='display:inline-block;border:1px solid var(--border,#232b3a);"
        "color:var(--ink,#e9eef6);padding:10px 14px;border-radius:6px;text-decoration:none'>"
        "Open node status JSON</a>"
        "</div>"
        "<nav class='nav' aria-label='Explore more'>"
        "<a href='/zcode'>Zcode</a>"
        "<a href='/wiki/start'>Getting started</a></nav>"
        "</main>" EXPLORER_FOOTER);
    return off;
}
