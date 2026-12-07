/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Explorer /contrib view. Same document header as the other explorer
 * pages (no Content-Security-Policy header, same-origin stylesheet,
 * inline script). Browser text from the API is assigned with
 * textContent only. */

#include "views/explorer_chrome.h"
#include "views/explorer_pages_view.h"

#include <string.h>

static size_t cv_add(char *b, size_t max, size_t off, const char *s)
{
    size_t n;

    if (!b || !s || off >= max)
        return max;
    n = strlen(s);
    if (n >= max - off)
        return max;
    memcpy(b + off, s, n);
    b[off + n] = '\0';
    return off + n;
}

/* Truncation drops the closing tag, so a short buffer cannot pass. */
static size_t cv_nav(char *b, size_t max, size_t off)
{
    size_t room;
    size_t nav;

    if (!b || off >= max)
        return max;
    room = max - off;
    nav = explorer_emit_nav(b + off, room, "contrib");
    if (nav < 6 || nav >= room ||
        memcmp(b + off + nav - 6, "</nav>", 6) != 0)
        return max;
    return off + nav;
}

static const char k_markup[] =
    "<div class='content' id='content'>"
    "<h1 id='contrib-hero'>Volunteer compute</h1>"
    "<p class='muted'>Zero-friction live telemetry for this node. "
    "The page reads the public contrib routes and stays on the last "
    "good snapshot if the live stream closes.</p>"
    "<h2>Zero-friction quickstart</h2>"
    "<ol id='contrib-quickstart'>"
    "<li><h3>1. Probe</h3>"
    "<p>z23 contrib probe detects 7 AI drivers automatically: "
    "grok, opencode/GLM, codex, claude, agy, ollama, and custom. "
    "It also picks a hardware tier: patch-only-offload on a "
    "lightweight or laptop machine (under 8 cores, under 8192 MiB "
    "free RAM, or no C23 compiler) and local-verify on a full "
    "build machine.</p>"
    "<pre><code>z23 contrib probe</code></pre>"
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib probe'>Copy</button></li>"
    "<li><h3>2. Init</h3>"
    "<p>z23 contrib init writes a private worker policy. Pass a "
    "handle and the pinned maintainer key. Mode auto follows the "
    "probe tier (patch-only-offload or local-verify).</p>"
    "<pre><code>z23 contrib init</code></pre>"
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib init'>Copy</button></li>"
    "<li><h3>3. Autopilot</h3>"
    "<p>z23 contrib autopilot keeps taking the next open card. "
    "z23 contrib init can also write z23-contrib-autopilot.service, "
    "which runs z23 contrib next.</p>"
    "<pre><code>z23 contrib autopilot</code></pre>"
    "<button type='button' class='btn secondary' "
    "data-copy='z23 contrib autopilot'>Copy</button></li>"
    "</ol>"
    "<p id='cv-copy-status' class='muted'></p>"
    "<h2>Live verdicts</h2>"
    "<p id='cv-sse-status' class='muted'>connecting</p>"
    "<ul id='cv-ticker'></ul>"
    "<h2>Leaderboard</h2>"
    "<p id='cv-board-status' class='muted'>loading</p>"
    "<div id='cv-totals' class='stats-row'></div>"
    "<table class='block-table'><thead><tr>"
    "<th>rank</th><th>handle</th><th>contributor_key</th><th>tier</th>"
    "<th>landed_slices</th><th>first_try_pct</th>"
    "<th>median_turnaround_s</th><th>assertions_added</th>"
    "<th>defects_resolved</th><th>areas_distinct</th>"
    "</tr></thead><tbody id='cv-board'></tbody></table>"
    "<h2>My stats</h2>"
    "<form id='cv-me-form' action='#'>"
    "<label for='cv-key'>64-hex pubkey</label>"
    "<input id='cv-key' class='num-mono' maxlength='64' "
    "autocomplete='off' spellcheck='false' autocapitalize='off' "
    "inputmode='text'>"
    "<button type='submit' class='btn' id='cv-lookup'>Lookup</button>"
    "<label><input id='cv-save' type='checkbox' style='width:auto'> "
    "Remember this key in this browser</label>"
    "</form>"
    "<p id='cv-me-status' class='muted'></p>"
    "<dl id='cv-me'></dl>"
    "<h3>Driver breakdown</h3>"
    "<ul id='cv-drivers'></ul>"
    "<h2>Open jobs</h2>"
    "<p class='muted'>Each row shows card_id, summary (title), "
    "difficulty (tier), area, and owned_paths. The tier control "
    "sends tier_max. difficulty is S, M, or L.</p>"
    "<label for='cv-area'>area</label>"
    "<select id='cv-area'>"
    "<option value=''>all</option>"
    "<option value='crypto-tests'>crypto-tests</option>"
    "<option value='codecs-parsers'>codecs-parsers</option>"
    "<option value='commons-packages'>commons-packages</option>"
    "<option value='cli-ux'>cli-ux</option>"
    "<option value='rest-api'>rest-api</option>"
    "<option value='docs-claims'>docs-claims</option>"
    "<option value='win32-portability'>win32-portability</option>"
    "<option value='review-audit'>review-audit</option>"
    "</select>"
    "<label for='cv-tier'>tier</label>"
    "<select id='cv-tier'>"
    "<option value='2'>2</option>"
    "<option value='1'>1</option>"
    "<option value='0'>0</option>"
    "</select>"
    "<p id='cv-jobs-status' class='muted'>loading</p>"
    "<table class='block-table'><thead><tr>"
    "<th>card_id</th><th>summary</th><th>difficulty</th>"
    "<th>area</th><th>owned_paths</th>"
    "</tr></thead><tbody id='cv-jobs'></tbody></table>"
    "</div>";

/* Each array stays under the 4095-byte string-literal limit. */
static const char k_js_a[] =
    "<script>"
    "function show(v){"
    "if(v===null||v===undefined||v==='')return 'n/a';"
    "if(typeof v==='number'&&isFinite(v))return String(v);"
    "if(typeof v==='string')return v;"
    "if(typeof v==='boolean')return v?'true':'false';"
    "return 'n/a';}"
    "function pick(d,key){"
    "if(!d)return null;"
    "if(d[key]===0||d[key]===false||d[key])return d[key];"
    "if(d.stats&&(d.stats[key]===0||d.stats[key]===false||d.stats[key]))"
    "return d.stats[key];"
    "return null;}"
    "function clear(node){"
    "while(node.firstChild)node.removeChild(node.firstChild);}"
    "function el(tag,cls,text){"
    "var n=document.createElement(tag);"
    "if(cls)n.className=cls;"
    "if(text!==undefined)n.textContent=text;"
    "return n;}"
    "function outcomeClass(o){"
    "if(o==='landed')return 'pill pill-ok';"
    "if(o==='rejected')return 'pill pill-bad';"
    "if(o==='needs_changes')return 'pill pill-warn';"
    "return 'pill';}"
    "function emptyRow(tb,cols,text){"
    "var tr=document.createElement('tr');"
    "var c=document.createElement('td');"
    "c.colSpan=cols;c.textContent=text;"
    "tr.appendChild(c);tb.appendChild(tr);}"
    "function paintTotals(d){"
    "var box=document.getElementById('cv-totals');"
    "var keys=['total_contributors','total_landed_slices',"
    "'total_assertions_added','total_defects_resolved'];"
    "var i;clear(box);"
    "for(i=0;i<keys.length;i++){"
    "var s=el('div','stat');"
    "s.appendChild(el('div','num',show(d?d[keys[i]]:null)));"
    "s.appendChild(el('div','lbl',keys[i]));"
    "box.appendChild(s);}}"
    "function paintBoard(entries){"
    "var tb=document.getElementById('cv-board');"
    "var cols=['rank','handle','contributor_key','tier','landed_slices',"
    "'first_try_pct','median_turnaround_s','assertions_added',"
    "'defects_resolved','areas_distinct'];"
    "var i,j;clear(tb);"
    "if(!entries||!entries.length){"
    "emptyRow(tb,cols.length,'No contributors yet');return;}"
    "for(i=0;i<entries.length;i++){"
    "var tr=document.createElement('tr');"
    "var row=entries[i]||{};"
    "for(j=0;j<cols.length;j++)tr.appendChild(el('td','',show(row[cols[j]])));"
    "tb.appendChild(tr);}}"
    "function loadBoard(){"
    "var st=document.getElementById('cv-board-status');"
    "st.textContent='loading';"
    "fetch('/api/v1/contrib/leaderboard').then(function(r){"
    "if(!r.ok)throw new Error('http');"
    "return r.json();}).then(function(d){"
    "paintTotals(d||{});"
    "paintBoard(d&&d.entries?d.entries:[]);"
    "st.textContent='updated';}).catch(function(){"
    "st.textContent='leaderboard unavailable';});}";

static const char k_js_b[] =
    "function pair(li,name,value){"
    "li.appendChild(el('span','',' '+name+'='+show(value)));}"
    "function onVerdict(ev){"
    "var ul=document.getElementById('cv-ticker');"
    "var li=document.createElement('li');"
    "var d=null;"
    "try{d=JSON.parse(ev.data);}catch(e){d=null;}"
    "if(!d||typeof d!=='object'){li.textContent='unreadable verdict';}"
    "else{"
    "li.appendChild(el('span',outcomeClass(d.outcome),show(d.outcome)));"
    "pair(li,'card_id',d.card_id);"
    "pair(li,'contributor_key',d.contributor_key);"
    "pair(li,'reason_code',d.reason_code);"
    "pair(li,'landed_commit',d.landed_commit);"
    "pair(li,'tier',d.tier);"
    "pair(li,'rank',d.rank);}"
    "ul.insertBefore(li,ul.firstChild);"
    "while(ul.children.length>12)ul.removeChild(ul.lastChild);"
    "loadBoard();}"
    "function armStream(){"
    "var st=document.getElementById('cv-sse-status');"
    "if(typeof EventSource!=='function'){"
    "st.textContent='EventSource unavailable; leaderboard stays on fetch';"
    "return;}"
    "var es;try{es=new EventSource('/api/v1/events');}"
    "catch(e){st.textContent='live stream failed';return;}"
    "es.addEventListener('contrib_verdict',onVerdict);"
    "es.onerror=function(){"
    "st.textContent='live stream closed';"
    "try{es.close();}catch(e2){}"
    "};"
    "st.textContent='listening for contrib_verdict';}"
    "function keyOk(s){return /^[0-9a-f]{64}$/.test(s);}"
    "function remember(key){"
    "var box=document.getElementById('cv-save');"
    "try{if(box.checked)localStorage.setItem('z23.contrib.pubkey',key);"
    "else localStorage.removeItem('z23.contrib.pubkey');}"
    "catch(e){}}"
    "var meGen=0;"
    "function meRow(dl,label,value){"
    "dl.appendChild(el('dt','',label));"
    "dl.appendChild(el('dd','',show(value)));}"
    "function paintDrivers(d){"
    "var box=document.getElementById('cv-drivers');"
    "var list=pick(d,'drivers');"
    "var k;clear(box);"
    "if(list&&typeof list==='object'&&typeof list.length==='number'){"
    "var i;if(!list.length){box.appendChild(el('li','','No driver rows'));return;}"
    "for(i=0;i<list.length;i++){"
    "var item=list[i];"
    "var text;"
    "if(item&&typeof item==='object')"
    "text=show(item.id||item.driver||item.name)+': '+show(item.count||item.landed||item.installed);"
    "else text=show(item);"
    "box.appendChild(el('li','',text));}"
    "return;}"
    "if(list&&typeof list==='object'){"
    "var any=false;"
    "for(k in list){"
    "if(!Object.prototype.hasOwnProperty.call(list,k))continue;"
    "any=true;"
    "box.appendChild(el('li','',k+': '+show(list[k])));}"
    "if(any)return;}"
    "box.appendChild(el('li','','No driver field on this response'));}";

static const char k_js_c[] =
    "function paintMe(d){"
    "var dl=document.getElementById('cv-me');"
    "var rows=[['rank','rank'],['accepted','accepted'],"
    "['landed','landed_slices'],['rejected','rejected'],"
    "['accept rate','first_try_pct'],['current streak','current_streak'],"
    "['tier','tier'],['verified count','commons_repros'],"
    "['known','known'],['total_ranked','total_ranked'],"
    "['handle','handle'],['contributor_key','contributor_key'],"
    "['median_turnaround_s','median_turnaround_s'],"
    "['assertions_added','assertions_added'],"
    "['defects_resolved','defects_resolved'],"
    "['warnings_delta','warnings_delta'],"
    "['areas_distinct','areas_distinct']];"
    "var prog=['current_tier','next_tier','landed_have','landed_need',"
    "'areas_have','areas_need','first_try_pct_have','first_try_pct_need'];"
    "var i;clear(dl);"
    "for(i=0;i<rows.length;i++)meRow(dl,rows[i][0],pick(d,rows[i][1]));"
    "if(d&&d.tier_progress){"
    "for(i=0;i<prog.length;i++)meRow(dl,prog[i],d.tier_progress[prog[i]]);}"
    "paintDrivers(d);}"
    "function lookup(){"
    "var key=document.getElementById('cv-key').value;"
    "var st=document.getElementById('cv-me-status');"
    "var gen;"
    "if(!keyOk(key)){st.textContent='Key must match /^[0-9a-f]{64}$/';return;}"
    "remember(key);gen=++meGen;st.textContent='loading';"
    "fetch('/api/v1/contrib/me?key='+key).then(function(r){"
    "if(!r.ok)throw new Error('http');"
    "return r.json();}).then(function(d){"
    "if(gen!==meGen)return;"
    "paintMe(d||{});"
    "st.textContent=d&&d.known===false?'not on the board yet':'loaded';"
    "}).catch(function(){if(gen===meGen)st.textContent='lookup failed';});}"
    "function tierMax(){"
    "var v=document.getElementById('cv-tier').value;"
    "if(v==='0'||v==='1'||v==='2')return v;return '2';}"
    "function areaOk(v){"
    "var ok=['','crypto-tests','codecs-parsers','commons-packages','cli-ux',"
    "'rest-api','docs-claims','win32-portability','review-audit'];"
    "var i;for(i=0;i<ok.length;i++)if(ok[i]===v)return v;return '';}"
    "function paintJobs(jobs){"
    "var tb=document.getElementById('cv-jobs');"
    "var i;clear(tb);"
    "if(!jobs||!jobs.length){emptyRow(tb,5,'No open jobs');return;}"
    "for(i=0;i<jobs.length;i++){"
    "var job=jobs[i]||{};"
    "var tr=document.createElement('tr');"
    "var path=document.createElement('td');"
    "var paths=job.owned_paths;"
    "var p;"
    "tr.appendChild(el('td','',show(job.card_id)));"
    "tr.appendChild(el('td','',show(job.summary)));"
    "tr.appendChild(el('td','',show(job.difficulty)));"
    "tr.appendChild(el('td','',show(job.area)));"
    "if(!paths||typeof paths.length!=='number'||!paths.length)"
    "path.textContent='n/a';"
    "else for(p=0;p<paths.length;p++)"
    "path.appendChild(el('div','',show(paths[p])));"
    "tr.appendChild(path);tb.appendChild(tr);}}"
    "function loadJobs(){"
    "var st=document.getElementById('cv-jobs-status');"
    "var area=areaOk(document.getElementById('cv-area').value);"
    "var url='/api/v1/contrib/jobs?limit=50&tier_max='+tierMax();"
    "st.textContent='loading';"
    "if(area)url+='&area='+encodeURIComponent(area);"
    "fetch(url).then(function(r){"
    "if(!r.ok)throw new Error('http');"
    "return r.json();}).then(function(d){"
    "paintJobs(d&&d.jobs?d.jobs:[]);"
    "st.textContent='open '+show(d?d.total_open:null)+"
    "' returned '+show(d?d.returned:null);"
    "}).catch(function(){st.textContent='jobs unavailable';});}";

static const char k_js_d[] =
    "function copyText(text){"
    "var st=document.getElementById('cv-copy-status');"
    "function mark(ok){st.textContent=ok?'copied':'copy failed';}"
    "function fallback(){"
    "var ta=document.createElement('textarea');"
    "var ok=false;ta.value=text;document.body.appendChild(ta);ta.select();"
    "try{ok=document.execCommand('copy');}catch(e){ok=false;}"
    "document.body.removeChild(ta);mark(!!ok);}"
    "if(navigator.clipboard&&navigator.clipboard.writeText){"
    "navigator.clipboard.writeText(text).then(function(){mark(true);},"
    "function(){fallback();});return;}"
    "fallback();}"
    "function bind(){"
    "var nodes=document.querySelectorAll('[data-copy]');"
    "var i;"
    "for(i=0;i<nodes.length;i++){"
    "nodes[i].addEventListener('click',function(){"
    "copyText(this.getAttribute('data-copy')||'');});}"
    "document.getElementById('cv-me-form').addEventListener('submit',"
    "function(ev){ev.preventDefault();lookup();});"
    "document.getElementById('cv-area').addEventListener('change',loadJobs);"
    "document.getElementById('cv-tier').addEventListener('change',loadJobs);}"
    "function loadSaved(){"
    "var saved='';"
    "try{saved=localStorage.getItem('z23.contrib.pubkey')||'';}catch(e){saved='';}"
    "if(!keyOk(saved))return;"
    "document.getElementById('cv-key').value=saved;"
    "document.getElementById('cv-save').checked=true;lookup();}"
    "function boot(){"
    "if(typeof fetch!=='function'){"
    "document.getElementById('cv-board-status').textContent='fetch unavailable';"
    "document.getElementById('cv-jobs-status').textContent='fetch unavailable';"
    "document.getElementById('cv-sse-status').textContent='fetch unavailable';"
    "return;}"
    "bind();loadBoard();loadJobs();armStream();loadSaved();}"
    "boot();"
    "</script>";

size_t explorer_view_contrib_page(uint8_t *r, size_t max)
{
    char *b;
    size_t off;

    if (!r || max < 2)
        return 0;
    b = (char *)r;
    b[0] = '\0';
    off = cv_add(b, max, 0, EXPLORER_HEADER("Volunteer Compute - Z23"));
    off = cv_nav(b, max, off);
    off = cv_add(b, max, off, k_markup);
    off = cv_add(b, max, off, k_js_a);
    off = cv_add(b, max, off, k_js_b);
    off = cv_add(b, max, off, k_js_c);
    off = cv_add(b, max, off, k_js_d);
    off = cv_add(b, max, off, EXPLORER_FOOTER);
    if (off >= max || off < 14)
        return 0;
    if (memcmp(b + off - 14, "</body></html>", 14) != 0)
        return 0;
    return off;
}
