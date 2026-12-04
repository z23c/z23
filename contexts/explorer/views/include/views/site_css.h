/* Auto-generated from contexts/explorer/views/src/site.css -- do not edit.
 * Regenerate: make site-css */

#ifndef SITE_CSS_H
#define SITE_CSS_H

static const char site_css_0[] =
    ":root{--bg:#090c11;--bg-raise:#101620;--panel:#111822;--panel-2:#17212e;--border:#263241;--border"
    "-strong:#3b4e63;--ink:#f0f4f8;--ink-dim:#c3ccd9;--muted:#a3b1c3;--faint:#8b9bb0;--accent:#78b7ff;"
    "--accent-ink:#b9d9ff;--accent-soft:#78b7ff14;--ok:#3ddc97;--ok-soft:#3ddc971a;--warn:#f0b44c;--wa"
    "rn-soft:#f0b44c1a;--bad:#f2708a;--bad-soft:#f2708a1a;--violet:#a78bfa;--violet-soft:#a78bfa1a;--m"
    "ono:ui-monospace,'SF Mono','Cascadia Code',Menlo,Consolas,'Liberation Mono',monospace;--r-sm:6px;"
    "--r:10px;--r-lg:14px;color-scheme:dark}@media (prefers-color-scheme:light){:root{color-scheme:lig"
    "ht;--bg:#f6f5f2;--bg-raise:#eeede8;--panel:#ffffff;--panel-2:#faf9f6;--border:#d9e0e9;--border-st"
    "rong:#bfc9d6;--ink:#182233;--ink-dim:#33405a;--muted:#5b6779;--faint:#687589;--accent:#0b63ce;--a"
    "ccent-ink:#084a9e;--accent-soft:#0b63ce12;--ok:#087346;--ok-soft:#0e8a5814;--warn:#9a6700;--warn-"
    "soft:#9a670014;--bad:#c22744;--bad-soft:#c2274412;--violet:#6d47d8;--violet-soft:#6d47d814}}*{box"
    "-sizing:border-box}html{scroll-behavior:smooth}body{margin:0 auto;max-width:1180px;padding:16px 2"
    "4px 40px;background:var(--bg);background-image:radial-gradient(ellipse at 50% 0,var(--accent-soft"
    "),transparent 600px);background-repeat:no-repeat;color:var(--ink);font-family:-apple-system,Blink"
    "MacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;line-height:1.6;-webkit-font-smoothing"
    ":antialiased}body.measure{max-width:860px}h1{letter-spacing:-.015em;line-height:1.2;margin:0 0 12"
    "px;color:var(--ink)}h2{letter-spacing:-.01em;margin:32px 0 14px;padding-bottom:8px;border-bottom:"
    "1px solid var(--border);color:var(--ink)}h3{margin:0 0 10px}p{margin:0 0 14px}hr{border:none;bord"
    "er-top:1px solid var(--border);margin:24px 0}code,.mono{font-family:var(--mono)}code{color:var(--"
    "accent-ink)}a{color:var(--accent);text-decoration:none}a:hover{color:var(--accent-ink);text-decor"
    "ation:underline}a:focus-visible,input:focus-visible,select:focus-visible,button:focus-visible,[ta"
    "bindex]:focus-visible{outline:3px solid var(--ok);outline-offset:2px;border-radius:var(--r-sm)}.s"
    "r-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0"
    ",0,0);white-space:nowrap;border:0}.skip{position:absolute;left:12px;top:-64px;z-index:30;padding:"
    "8px 14px;border-radius:var(--r-sm);background:var(--accent);color:var(--bg)}.skip:focus{top:12px;"
    "text-decoration:none}.site-top{display:flex;align-items:center;gap:4px 18px;flex-wrap:wrap;paddin"
    "g:12px 16px;background:var(--panel);backdrop-filter:blur(16px);background:color-mix(in srgb,var(-"
    "-panel) 88%,transparent);border:1px solid var(--border);border-radius:var(--r-lg);box-shadow:0 4p"
    "x 24px #0000000d;margin-bottom:18px}.site-top .brand{display:flex;align-items:center;gap:10px;mar"
    "gin-right:auto;letter-spacing:-.01em;color:var(--ink);white-space:nowrap}.site-top .brand:hover{t"
    "ext-decoration:none}.site-top .brand .glyph{display:grid;place-items:center;width:30px;height:30p"
    "x;border-radius:4px 10px;border:1px solid var(--border-strong);background:linear-gradient(";
static const char site_css_1[] =
    "145deg,var(--accent-soft),var(--violet-soft));color:var(--accent-ink)}.site-top nav{display:flex;"
    "gap:2px;flex-wrap:wrap}.site-top nav a{padding:6px 11px;border-radius:var(--r-sm);border:1px soli"
    "d transparent;color:var(--muted);white-space:nowrap}.site-top nav a:hover{color:var(--ink);backgr"
    "ound:var(--panel);border-color:var(--border);text-decoration:none}.site-top nav a.active{color:va"
    "r(--accent-ink);background:var(--accent-soft);border-color:var(--border-strong)}.nav{display:flex"
    ";gap:6px;align-items:center;flex-wrap:wrap;padding:10px 12px;margin-bottom:22px;background:var(--"
    "panel);border:1px solid var(--border);border-radius:var(--r);box-shadow:0 4px 16px #0000000a}.nav"
    " a{color:var(--ink-dim);line-height:1.2;padding:7px 10px;border-radius:var(--r-sm);border:1px sol"
    "id transparent;white-space:nowrap}.nav a:hover{color:var(--ink);background:var(--panel-2);text-de"
    "coration:none}.nav a.active{color:var(--accent-ink);background:var(--accent-soft);border-color:va"
    "r(--border-strong)}.nav .search{flex:1;min-width:220px}.nav input{padding:9px 13px}.nav input::pl"
    "aceholder{color:var(--faint)}.card,.panel,.product{background:var(--panel);border:1px solid var(-"
    "-border);border-radius:var(--r);padding:18px 22px;margin:14px 0;box-shadow:0 4px 16px #0000000a}."
    "grid{display:grid;grid-template-columns:180px 1fr;gap:8px 16px}.grid .label,.kv b{color:var(--mut"
    "ed)}.grid .val,.kv .val{color:var(--ink);word-break:break-all}.kv{display:flex;gap:10px;margin:5p"
    "x 0}.kv b{min-width:130px;display:inline-block}table{width:100%;border-collapse:separate;border-s"
    "pacing:0;background:var(--panel);border:1px solid var(--border);border-radius:var(--r);overflow:h"
    "idden}th{text-align:left;color:var(--muted);padding:11px 14px;border-bottom:1px solid var(--borde"
    "r-strong);letter-spacing:.04em}td{padding:11px 14px;border-bottom:1px solid var(--border)}tbody t"
    "r:last-child td{border-bottom:none}tbody tr:hover,table tr:hover{background:var(--panel-2)}.table"
    "-wrap{overflow-x:auto;max-width:100%;margin:12px 0}.hash{color:var(--accent);font-family:var(--mo"
    "no);word-break:break-all}.amount{color:var(--ok);text-align:right}.muted{color:var(--muted)}td,.c"
    "v,.bb-value,.val,.amount,.io-val,.stat .num,.num-mono{font-variant-numeric:tabular-nums}.num-mono"
    "{font-family:var(--mono)}.tag,.pill{display:inline-block;padding:3px 11px;border-radius:999px;let"
    "ter-spacing:.02em;border:1px solid var(--border)}.tag-cb,.pill-ok,.paid{background:var(--ok-soft)"
    ";color:var(--ok);border-color:var(--ok)}.tag-shielded,.pill-violet{background:var(--violet-soft);"
    "color:var(--violet);border-color:var(--violet)}.tag-slp{background:var(--violet-soft);color:var(-"
    "-violet)}.tag-mempool,.pill-warn,.pending{background:var(--warn-soft);color:var(--warn);border-co"
    "lor:var(--warn)}.pill-bad,.failed{background:var(--bad-soft);color:var(--bad);border-color:var(--"
    "bad)}.pill-info{background:var(--accent-soft);color:var(--accent-ink);border-color:var(--accent)}"
    ".status{padding:7px 15px;border-radius:999px;display:inline-block}.stat{text-align:center;";
static const char site_css_2[] =
    "padding:16px 12px}.stat .num{color:var(--ok);line-height:1.15;letter-spacing:-.02em}.stat .lbl{co"
    "lor:var(--muted);letter-spacing:.05em;margin-top:4px}.stats-row{display:flex;gap:14px;margin:16px"
    " 0}.stats-row .stat{flex:1;min-width:0;background:var(--panel);border:1px solid var(--border);bor"
    "der-radius:var(--r);box-shadow:0 4px 16px #0000000a}.chaincards{display:flex;gap:14px;flex-wrap:w"
    "rap;margin:16px 0}.chaincard{flex:1;min-width:160px;padding:16px}label{display:block;color:var(--"
    "muted);margin:12px 0 4px}input,select,textarea{background:var(--bg);color:var(--ink);border:1px s"
    "olid var(--border-strong);border-radius:var(--r-sm);padding:9px 12px;font-family:inherit;box-sizi"
    "ng:border-box}input{width:100%}input:focus,select:focus,textarea:focus{outline:none;border-color:"
    "var(--ok);box-shadow:0 0 0 3px var(--ok-soft)}.btn,button.btn{display:inline-block;background:var"
    "(--ok);color:var(--bg);padding:10px 22px;border-radius:var(--r-sm);border:none;font-family:inheri"
    "t;cursor:pointer;margin-top:12px}.btn:hover{filter:brightness(1.1);text-decoration:none}.btn-ghos"
    "t,.btn.secondary{background:var(--panel);color:var(--ink);border:1px solid var(--border-strong)}."
    "pager{display:flex;gap:10px;margin:16px 0}.pager a{background:var(--panel);padding:9px 18px;borde"
    "r-radius:var(--r-sm);border:1px solid var(--border-strong)}.pager a:hover{background:var(--panel-"
    "2);text-decoration:none}.io-box{background:var(--panel);border:1px solid var(--border);border-rad"
    "ius:var(--r);padding:14px 16px;margin:10px 0}.io-row{display:flex;gap:14px;padding:9px 4px;border"
    "-bottom:1px solid var(--border);align-items:center}.io-row:last-child{border-bottom:none}.io-idx{"
    "color:var(--faint);min-width:36px}.io-addr{flex:1;word-break:break-all;font-family:var(--mono)}.i"
    "o-val{color:var(--ok);min-width:140px;text-align:right}.price{color:var(--ok)}.addr{background:va"
    "r(--bg);border:1px solid var(--border);padding:10px 12px;border-radius:var(--r-sm);word-break:bre"
    "ak-all;font-family:var(--mono);margin:10px 0}.toc{position:sticky;top:0;z-index:10;background:var"
    "(--bg-raise);border:1px solid var(--border);border-radius:var(--r);padding:12px 16px;margin:16px "
    "0}.toc h3{margin:0 0 8px;color:var(--muted)}.toc a{display:inline-block;margin:3px 10px 3px 0;whi"
    "te-space:nowrap}.back-to-top{position:fixed;right:20px;bottom:20px;z-index:20;background:var(--pa"
    "nel);color:var(--ok);border:1px solid var(--border-strong);border-radius:var(--r-sm);padding:9px "
    "13px}.back-to-top:hover{background:var(--panel-2);text-decoration:none;color:var(--ink)}.hero{pad"
    "ding:48px 0 32px}.hero-kicker,.eyebrow{text-transform:uppercase;margin:0 0 10px;color:var(--accen"
    "t);letter-spacing:.12em}.hero-lead,.lede{max-width:640px;color:var(--ink-dim)}.feed{display:grid;"
    "gap:12px;margin:18px 0}.post-card{display:block;padding:20px 22px;border:1px solid var(--border);"
    "border-radius:var(--r-lg);background:var(--panel);color:var(--ink);text-decoration:none}.post-car"
    "d h3{margin:4px 0 6px}.post-card .meta,.meta{color:var(--muted)}.identity{color:var(--acce";
static const char site_css_3[] =
    "nt)}.article{border:1px solid var(--border);border-radius:var(--r-lg);background:var(--panel);pad"
    "ding:28px 32px;margin:24px 0}.article-body{padding:20px 0 8px}.article-body pre{margin:0;white-sp"
    "ace:pre-wrap;overflow-wrap:anywhere;font:inherit;color:var(--ink-dim)}.proof{margin-top:20px;padd"
    "ing:20px;border:1px solid var(--border-strong);border-radius:var(--r-lg);background:var(--panel-2"
    ")}.proof-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:14px"
    "}.proof-item{min-width:0;padding:14px;border:1px solid var(--border);border-radius:var(--r);backg"
    "round:var(--panel)}.proof-label{display:flex;align-items:center;gap:8px;margin-bottom:5px;letter-"
    "spacing:.08em}.status-dot{width:8px;height:8px;border-radius:50%;background:currentColor;box-shad"
    "ow:0 0 8px currentColor}.good{color:var(--ok)}.bad{color:var(--bad)}.pending-label{color:var(--wa"
    "rn)}.chips{display:flex;flex-wrap:wrap;gap:8px}.chip{display:inline-flex;align-items:center;gap:6"
    "px;border:1px solid var(--border);border-radius:999px;background:var(--panel);padding:5px 11px;co"
    "lor:var(--ink-dim)}svg text{font-family:inherit}footer{text-align:center;color:var(--muted);margi"
    "n-top:48px;padding:18px 16px;border-top:1px solid var(--border)}@media (max-width:768px){body{pad"
    "ding:12px 14px 32px}h2{margin:24px 0 12px}.site-top{gap:4px 10px}.nav{padding:8px 10px}.nav a{pad"
    "ding:7px 9px}.nav .search{flex:1 1 100%;min-width:unset}.stats-row{flex-wrap:wrap;gap:10px}.stats"
    "-row .stat{flex:1 1 45%;min-width:140px}.grid{grid-template-columns:1fr;gap:3px 0}.grid .label{ma"
    "rgin-top:8px}.card,.panel,.product{padding:14px 16px}table{display:block;width:max-content;max-wi"
    "dth:100%;overflow-x:auto;-webkit-overflow-scrolling:touch}.table-wrap table{display:table;width:1"
    "00%;overflow-x:visible}th{padding:8px 8px}td{padding:8px 8px}.pager{flex-wrap:wrap}.pager a{paddi"
    "ng:8px 14px;flex:1;text-align:center}.io-row{flex-wrap:wrap;gap:4px;padding:8px 4px}.io-idx{min-w"
    "idth:24px}.io-addr{min-width:100%}.io-val{min-width:unset;text-align:left}.proof-grid{grid-templa"
    "te-columns:1fr}.article{padding:20px}}@media (max-width:600px){.chaincards{flex-direction:column;"
    "gap:10px}.chaincard{flex:1 1 100%;min-width:0}.stats-row{flex-direction:column}.stats-row .stat{f"
    "lex:1 1 100%}.toc{position:static}.back-to-top{right:12px;bottom:12px;padding:8px 12px}}@media (m"
    "ax-width:480px){body{padding:8px 10px 24px}td,th{padding:6px 5px}}@media (prefers-reduced-motion:"
    "reduce){html{scroll-behavior:auto}*{transition:none !important}}body{font-size:17px}h1{font-size:"
    "32px}h2{font-size:23px}h3,.price,.hero-lead,.lede{font-size:18px}h1,h2,h3,.brand,.btn,.stat .num,"
    ".cv,.bb-value,th{font-weight:700}.io-addr,input,select,textarea,.btn,.site-top nav a,.nav a,.mono"
    ",.hash,.kv,footer{font-size:14px}label,.proof-label,.chip,.identity,.meta,.tag,.pill,.stat .lbl,."
    "hero-kicker,.eyebrow{font-size:13px}.stat .num{font-size:34px}.hero h1{font-size:clamp(32px,5vw,5"
    "2px);max-width:20ch;letter-spacing:-.04em}.hero-actions{display:flex;flex-wrap:wrap;gap:12";
static const char site_css_4[] =
    "px;align-items:center;margin:24px 0}.hero-actions .btn{margin:0}.hero-cmd,pre{background:var(--pa"
    "nel-2);border:1px solid var(--border);border-radius:var(--r);padding:16px;overflow:auto;max-width"
    ":100%}.hero-cmd{display:block;font-family:var(--mono);color:var(--accent-ink)}.pillar-grid,.chain"
    "card-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:14p"
    "x;margin:24px 0}.pillar{background:var(--panel);border:1px solid var(--border);border-radius:var("
    "--r);padding:24px;min-width:0}.pillar h2{margin:0 0 12px;border:0}.btn-ghost{display:inline-block"
    ";padding:10px 22px;border-radius:var(--r-sm)}.btn-ghost:hover{background:var(--panel-2);color:var"
    "(--ink);text-decoration:none}body .chaincard,body .bootstrap-band .bb{background:var(--panel);bor"
    "der:1px solid var(--border);border-radius:var(--r);color:var(--ink)}body .chaincard .cv,body .boo"
    "tstrap-band .bb-value{color:var(--ink);font:700 22px var(--mono);font-variant-numeric:tabular-num"
    "s}body .chaincard .cl,body .chaincard .cs,body .bootstrap-band .bb-title,body .bootstrap-band .bb"
    "-note{color:var(--muted)}.bootstrap-band{display:grid;grid-template-columns:repeat(auto-fit,minma"
    "x(min(100%,200px),1fr));gap:12px;margin:24px 0}.bootstrap-band .bb{padding:16px}body .bootstrap-b"
    "and .bootstrap-ready .bb-value{color:var(--ok)}body .bootstrap-band .bootstrap-watch .bb-value{co"
    "lor:var(--warn)}.post-card:hover,body .chaincard:hover,.pillar:hover{border-color:var(--accent)}@"
    "media (max-width:600px){.hero{padding:28px 0}.site-top nav{width:100%}.stat .num{font-size:26px}}";

static char _site_css_buf[13553];
__attribute__((unused))
static const char *site_css_get(void) {
    size_t off = 0;
    size_t l0 = __builtin_strlen(site_css_0);
    __builtin_memcpy(_site_css_buf + off, site_css_0, l0); off += l0;
    size_t l1 = __builtin_strlen(site_css_1);
    __builtin_memcpy(_site_css_buf + off, site_css_1, l1); off += l1;
    size_t l2 = __builtin_strlen(site_css_2);
    __builtin_memcpy(_site_css_buf + off, site_css_2, l2); off += l2;
    size_t l3 = __builtin_strlen(site_css_3);
    __builtin_memcpy(_site_css_buf + off, site_css_3, l3); off += l3;
    size_t l4 = __builtin_strlen(site_css_4);
    __builtin_memcpy(_site_css_buf + off, site_css_4, l4); off += l4;
    _site_css_buf[off] = 0;
    return _site_css_buf;
}
#define site_css (site_css_get())

#endif
