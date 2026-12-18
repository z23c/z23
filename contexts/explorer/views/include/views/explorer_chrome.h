/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer document chrome: HTTP header, section nav, and footer.
 * Public to views. Controllers keep seeing it through
 * controllers/explorer_internal.h, which includes this header. */

#ifndef ZCL_VIEWS_EXPLORER_CHROME_H
#define ZCL_VIEWS_EXPLORER_CHROME_H

#include "views/site_layout.h"

#define EXPLORER_HEADER(title) \
    "HTTP/1.1 200 OK\r\n" \
    "Content-Type: text/html; charset=utf-8\r\n" \
    "Connection: close\r\n\r\n" \
    "<!DOCTYPE html><html><head><meta charset='utf-8'>" \
    "<meta name='viewport' content='width=device-width,initial-scale=1'>" \
    "<title>" title "</title>" \
    "<link rel='icon' type='image/png' href='/explorer/favicon.png'>" \
    "<link rel='stylesheet' href='/explorer/style.css'>" \
    "</head><body>"

/* Nav helper: emits the global site nav (active "explorer") followed by the
 * explorer section <nav> with active class on the matching link.
 * Pass NULL for active to highlight nothing in the section nav. */
static inline size_t explorer_emit_nav(char *buf, size_t max, const char *active)
{
    static const struct { const char *href; const char *label; const char *id; } links[] = {
        { "/explorer",          "Blocks",    "blocks"   },
        { "/explorer/stats",    "Stats",     "stats"    },
        { "/explorer/hodl",     "HODL Wave", "hodl"     },
        { "/explorer/tokens",   "Tokens",    "tokens"   },
        { "/explorer/events",   "Events",    "events"   },
        { "/explorer/factoids", "Factoids",  "factoids" },
        { "/explorer/names",    "Names",     "names"    },
        { "/explorer/network",  "Network",   "network"  },
        { "/explorer/market",   "Market",    "market"   },
        { "/explorer/swaps",    "Swaps",     "swaps"    },
        { "/explorer/contrib",  "Contrib",   "contrib"  },
    };
    size_t off = site_emit_global_nav(buf, max, "explorer");
    SITE_APPEND(off, buf, max, "<nav class='nav' aria-label='Explorer sections'>");
    for (size_t i = 0; i < sizeof(links)/sizeof(links[0]); i++) {
        bool act = active && strcmp(active, links[i].id) == 0;
        SITE_APPEND(off, buf, max, "<a href='%s'%s>%s</a>",
               links[i].href, act ? " class='active'" : "", links[i].label);
    }
    SITE_APPEND(off, buf, max,
        "<div class='search'>"
        "<form action='/explorer/search' method='get'>"
        "<label for='explorer-search' class='sr-only'>Search</label>"
        "<input id='explorer-search' name='q' placeholder='Search block, tx, or address...' "
        "aria-label='Search blocks, transactions, or addresses'>"
        "</form></div></nav>");
    return off;
}

/* Legacy EXPLORER_NAV macro, kept for error pages and one-shot snprintf.
 * Does not highlight any active link; use explorer_emit_nav() for that. */
#define EXPLORER_NAV \
    SITE_GLOBAL_NAV \
    "<nav class='nav' aria-label='Explorer sections'>" \
    "<a href='/explorer'>Blocks</a>" \
    "<a href='/explorer/stats'>Stats</a>" \
    "<a href='/explorer/hodl'>HODL Wave</a>" \
    "<a href='/explorer/tokens'>Tokens</a>" \
    "<a href='/explorer/events'>Events</a>" \
    "<a href='/explorer/factoids'>Factoids</a>" \
    "<a href='/explorer/names'>Names</a>" \
    "<a href='/explorer/network'>Network</a>" \
    "<a href='/explorer/market'>Market</a>" \
    "<a href='/explorer/swaps'>Swaps</a>" \
    "<a href='/explorer/contrib'>Contrib</a>" \
    "<div class='search'>" \
    "<form action='/explorer/search' method='get'>" \
    "<input name='q' placeholder='Search block, tx, or address...'>" \
    "</form></div></nav>"

#define EXPLORER_FOOTER \
    "<footer>Z23 Block Explorer &mdash; one binary, one onion, one stack</footer>" \
    "</body></html>"

#endif
