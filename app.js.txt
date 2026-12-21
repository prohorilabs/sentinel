/* SENTINEL page logic. All log text is shown with textContent, never as HTML,
 * because log lines can contain attack code (that is often the point of them). */
(function () {
  'use strict';
  const E = window.SentinelEngine;
  const SAMPLES = window.SentinelSamples || [];
  const $ = id => document.getElementById(id);
  const PAGE = 300;                       // timeline rows per "Show more"
  const MAX_FILE = 50 * 1024 * 1024;      // 50 MB per file keeps phones from freezing

  // Build DOM nodes. Strings always go in as text.
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : String(kid));
    return el;
  }
  const svgEl = (tag, attrs) => { const el = document.createElementNS('http://www.w3.org/2000/svg', tag); for (const k in attrs) el.setAttribute(k, attrs[k]); return el; };

  const load = (k, fallback) => { try { const v = JSON.parse(localStorage.getItem(k)); return v == null ? fallback : v; } catch (e) { return fallback; } };
  const store = (k, v) => { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* storage blocked: the page still works */ } };

  const state = {
    logs: [],                  // { name, text, parsed }
    result: null,
    rules: load('sentinel.rules.v1', {}),
    tz: load('sentinel.tz.v1', 'device'),
    sev: 'all',
    tl: { flagged: false, search: '', range: null, finding: null, shown: PAGE }
  };

  /* ---------- time ---------- */
  const deviceTz = () => -new Date().getTimezoneOffset();
  const tzMin = () => state.tz === 'device' ? deviceTz() : Number(state.tz);
  const tzLabel = m => 'UTC' + (m < 0 ? '−' : '+') + String(Math.floor(Math.abs(m) / 60)).padStart(2, '0') + ':' + String(Math.abs(m) % 60).padStart(2, '0');
  const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  function parts(ts) { const d = new Date(ts + tzMin() * 60000); return { d, day: MON[d.getUTCMonth()] + ' ' + d.getUTCDate(), time: [d.getUTCHours(), d.getUTCMinutes(), d.getUTCSeconds()].map(n => String(n).padStart(2, '0')).join(':') }; }
  const fmt = ts => ts == null ? 'no time' : (p => p.day + ', ' + p.time)(parts(ts));
  function fmtSpan(a, b) {
    if (a == null) return 'no times';
    const pa = parts(a), pb = parts(b);
    return pa.day === pb.day ? pa.day + ', ' + pa.time.slice(0, 5) + ' to ' + pb.time.slice(0, 5) : fmt(a).slice(0, -3) + ' to ' + fmt(b).slice(0, -3);
  }

  function fillTz() {
    const sel = $('tzSelect');
    const offsets = [];
    for (let m = -720; m <= 840; m += 60) offsets.push(m);
    offsets.push(-210, 270, 330, 345, 390, 570, 630);
    offsets.sort((a, b) => a - b);
    sel.append(h('option', { value: 'device' }, 'This device (' + tzLabel(deviceTz()) + ')'));
    for (const m of offsets) sel.append(h('option', { value: String(m) }, tzLabel(m)));
    sel.value = String(state.tz);
    if (sel.value !== String(state.tz)) { state.tz = 'device'; sel.value = 'device'; }
    sel.addEventListener('change', () => { state.tz = sel.value; store('sentinel.tz.v1', state.tz); reparse(); });
  }

  /* ---------- loading ---------- */
  function addLog(name, text) {
    let base = name, n = 2;
    while (state.logs.some(l => l.name === name)) name = base + ' (' + n++ + ')';
    state.logs.push({ name, text, parsed: E.parseText(text, { name, tzOffsetMin: tzMin() }) });
  }
  function reparse() {
    for (const l of state.logs) l.parsed = E.parseText(l.text, { name: l.name, tzOffsetMin: tzMin() });
    run();
  }

  function readFiles(files) {
    $('loadErr').textContent = '';
    const list = Array.from(files || []);
    if (!list.length) return;
    let left = list.length;
    const done = () => { if (--left === 0) run(true); };
    for (const f of list) {
      if (f.size > MAX_FILE) { $('loadErr').textContent = f.name + ' is over 50 MB. Cut it down first, for example to the last day of lines.'; done(); continue; }
      const r = new FileReader();
      r.onload = () => { addLog(f.name, String(r.result)); done(); };
      r.onerror = () => { $('loadErr').textContent = 'Couldn\u2019t read ' + f.name + '.'; done(); };
      r.readAsText(f);
    }
  }

  function loadSamples() {
    state.logs = state.logs.filter(l => !SAMPLES.some(s => s.name === l.name));
    for (const s of SAMPLES) addLog(s.name, s.text);
    run(true);
  }

  /* ---------- analysis ---------- */
  function run(scroll) {
    if (!state.logs.length) { state.result = null; render(); return; }
    const events = [].concat(...state.logs.map(l => l.parsed.events));
    state.result = E.analyze(events, { rules: state.rules, tzOffsetMin: tzMin() });
    state.tl.range = null; state.tl.finding = null; state.tl.shown = PAGE;
    render();
    if (scroll && state.result.findings.length) $('summary').scrollIntoView({ behavior: 'smooth', block: 'center' });
  }

  /* ---------- rendering ---------- */
  function render() {
    renderFiles();
    renderSummary();
    renderFindings();
    renderSources();
    renderTimeline();
    renderMatrix();
  }

  function renderFiles() {
    const ul = $('fileList');
    ul.replaceChildren();
    for (const l of state.logs) {
      const p = l.parsed;
      const kind = { linux: 'Linux log', web: 'web access log', json: 'JSON', csv: 'CSV', mixed: 'mixed', unknown: 'not recognised' }[p.format] || p.format;
      ul.append(h('li', null,
        h('b', null, l.name),
        h('span', { class: p.unparsed ? 'warn' : null }, kind + ' · ' + p.events.length + ' events' + (p.unparsed ? ' · ' + p.unparsed + ' lines not understood' : '')),
        h('button', { type: 'button', 'aria-label': 'Remove ' + l.name, onclick: () => { state.logs = state.logs.filter(x => x !== l); run(); } }, '×')
      ));
      if (p.events.length === 0 && p.unparsedSamples.length) {
        ul.append(h('li', { class: 'tiny' }, 'SENTINEL didn\u2019t recognise this format. First line: ', h('code', null, p.unparsedSamples[0].raw.slice(0, 160))));
      }
    }
    $('clearBtn').hidden = !state.logs.length;
  }

  function renderSummary() {
    const r = state.result;
    $('summary').hidden = !r;
    if (!r) return;
    $('sEvents').textContent = r.stats.events.toLocaleString();
    $('sFindings').textContent = r.findings.length;
    for (const s of ['critical', 'high', 'medium', 'low']) $('s' + s[0].toUpperCase() + s.slice(1)).textContent = r.stats.bySeverity[s];
    const machines = r.stats.hosts.length;
    $('sSpan').textContent = fmtSpan(r.stats.firstTs, r.stats.lastTs) + ' (' + tzLabel(tzMin()) + ') · ' + machines + ' machine' + (machines === 1 ? '' : 's') + ' · ' + r.stats.flagged + ' events set off a rule';
  }

  function mitreLinks(ids) {
    return h('div', { class: 'mitre' }, ids.map(id => h('a', { href: E.techniqueUrl(id), target: '_blank', rel: 'noopener', title: (E.TECHNIQUES[id] || {}).name || id }, id + ' ' + ((E.TECHNIQUES[id] || {}).name || '').replace(/^.*?: /, ''))));
  }

  function renderFindings() {
    const r = state.result;
    const list = $('findingList');
    list.replaceChildren();
    $('fiEmpty').hidden = !!(r && r.findings.length);
    $('fiEmpty').textContent = r ? 'No rule was set off by these logs. That\u2019s good news, but it isn\u2019t proof nothing happened: check the Rules section to see what SENTINEL looks for.' : 'Load a log above, or try the sample attack, to see what SENTINEL finds.';
    $('exports').hidden = !(r && r.findings.length);
    const chips = $('sevFilter');
    chips.hidden = !(r && r.findings.length);
    chips.replaceChildren();
    if (!r || !r.findings.length) return;
    for (const s of ['all', 'critical', 'high', 'medium', 'low']) {
      const n = s === 'all' ? r.findings.length : r.stats.bySeverity[s];
      if (s !== 'all' && !n) continue;
      chips.append(h('button', { type: 'button', class: 'chip', 'aria-pressed': String(state.sev === s), onclick: () => { state.sev = s; renderFindings(); } }, (s === 'all' ? 'All' : s[0].toUpperCase() + s.slice(1)) + ' ' + n));
    }
    for (const f of r.findings) {
      if (state.sev !== 'all' && f.severity !== state.sev) continue;
      const evs = f.eventIds.map(id => r.events[id]);
      const shown = evs.slice(0, 60);
      list.append(h('li', { class: 'card c-' + f.severity },
        h('div', { class: 'row' }, h('span', { class: 'sev ' + f.severity }, f.severity), h('span', { class: 'rule' }, f.ruleName)),
        h('h3', null, f.title),
        h('p', { class: 'detail' }, f.detail),
        h('div', { class: 'meta' },
          f.ip ? h('span', null, 'Address ', h('b', null, f.ip)) : null,
          f.user ? h('span', null, 'Account ', h('b', null, f.user)) : null,
          f.hosts.length ? h('span', null, 'Machine ', h('b', null, f.hosts.join(', '))) : null,
          h('span', null, 'When ', h('b', null, fmtSpan(f.firstTs, f.lastTs))),
          h('span', null, 'Events ', h('b', null, String(f.count)))
        ),
        mitreLinks(f.techniques),
        h('p', { class: 'advice' }, h('b', null, 'What to do: '), f.advice),
        h('div', { class: 'acts' },
          h('button', { type: 'button', class: 'link', onclick: () => { Object.assign(state.tl, { finding: f, search: '', range: null, flagged: false, shown: PAGE }); syncTlControls(); renderTimeline(); $('timeline').scrollIntoView({ behavior: 'smooth' }); } }, 'Show in timeline')
        ),
        h('details', null,
          h('summary', null, 'Evidence: ' + evs.length + ' log line' + (evs.length === 1 ? '' : 's') + (evs.length > shown.length ? ' (first ' + shown.length + ')' : '')),
          h('ol', { class: 'raw' }, shown.map(e => h('li', null, h('span', { class: 'src' }, (e.file || '') + ':' + (e.line || '?') + '  '), e.raw)))
        )
      ));
    }
  }

  function renderSources() {
    const r = state.result;
    const list = $('sourceList');
    list.replaceChildren();
    $('soEmpty').hidden = !!(r && r.sources.length);
    $('soEmpty').textContent = r ? 'No address set off a rule.' : 'Nothing yet.';
    if (!r) return;
    for (const s of r.sources) {
      const bar = h('i');
      bar.style.width = s.score + '%';
      list.append(h('li', { class: 'src' },
        h('div', null,
          h('div', { class: 'ip' }, s.ip),
          h('div', { class: 'score', title: 'Risk score out of 100' }, h('b', null, s.score + '/100'), h('span', { class: 'bar' }, bar))
        ),
        h('div', null,
          h('ol', { class: 'chain', 'aria-label': 'Attack stages reached' }, s.tactics.map(t => h('li', null, t))),
          h('p', { class: 'who' }, s.findings.length + ' finding' + (s.findings.length === 1 ? '' : 's') + ' · ' + s.events + ' events · ' + fmtSpan(s.firstTs, s.lastTs) + (s.users.length ? ' · accounts: ' + s.users.join(', ') : ''))
        ),
        h('button', { type: 'button', class: 'btn small', onclick: () => { Object.assign(state.tl, { search: s.ip, finding: null, range: null, shown: PAGE }); syncTlControls(); renderTimeline(); $('timeline').scrollIntoView({ behavior: 'smooth' }); } }, 'Show in timeline')
      ));
    }
  }

  // One plain-language line per event.
  function describe(e) {
    const ip = e.srcIp ? ' from ' + e.srcIp : '';
    switch (e.action) {
      case 'login_failure': return 'Failed login for ' + (e.invalidUser ? 'unknown user ' : '') + '"' + (e.user || '?') + '"' + ip;
      case 'login_success': return 'Logged in as "' + (e.user || '?') + '"' + ip + (e.method ? ' with ' + e.method : '');
      case 'invalid_user': return 'Login attempt for unknown user "' + (e.user || '') + '"' + ip;
      case 'sudo': return e.user + ' ran as ' + (e.runAs || 'root') + ': ' + e.command;
      case 'sudo_denied': return e.user + ' was refused sudo: ' + e.command;
      case 'su': return e.user + ' switched to ' + e.runAs;
      case 'account_created': return 'New account "' + (e.target || e.user) + '"' + (e.actor ? ' made by ' + e.actor : '');
      case 'group_add': return '"' + (e.target || e.user) + '" added to group ' + e.group;
      case 'http_request': return (e.method || '') + ' ' + E.safeDecode(e.path) + ' → ' + e.status + (e.srcIp ? ' (' + e.srcIp + ')' : '');
      case 'process': return 'Program started' + (e.user ? ' by ' + e.user : '') + ': ' + (e.command || e.image);
      case 'service_installed': return 'Service "' + e.service + '" installed: ' + e.servicePath;
      case 'log_cleared': return 'Event log cleared' + (e.user ? ' by ' + e.user : '');
      case 'special_logon': return 'Admin rights given to a new session' + (e.actor ? ' (' + e.actor + ')' : '');
      case 'account_locked': return 'Account "' + e.user + '" locked out';
      default: {
        const m = /\]?:\s(.*)$/.exec(e.raw || '');
        return (e.eventId ? 'Event ' + e.eventId + ': ' : '') + (m ? m[1] : e.raw || e.action).slice(0, 200);
      }
    }
  }

  function tlFilter() {
    const r = state.result, f = state.tl;
    let evs = f.finding ? f.finding.eventIds.map(id => r.events[id]) : r.events;
    if (f.flagged) evs = evs.filter(e => e.flags.length);
    if (f.range) evs = evs.filter(e => e.ts != null && e.ts >= f.range[0] && e.ts < f.range[1]);
    if (f.search) {
      const q = f.search.toLowerCase();
      evs = evs.filter(e => (e.raw || '').toLowerCase().includes(q) || (e.viaIp || '').includes(q) || (e.user || '').toLowerCase() === q);
    }
    return evs;
  }

  function syncTlControls() {
    $('flaggedOnly').checked = state.tl.flagged;
    $('tlSearch').value = state.tl.search;
  }

  function renderTimeline() {
    const r = state.result;
    $('tlEmpty').hidden = !!r;
    $('tlBody').hidden = !r;
    if (!r) return;
    const f = state.tl;
    renderHist();
    const evs = tlFilter();
    const notes = [];
    if (f.finding) notes.push('events behind "' + f.finding.title + '"');
    if (f.range) notes.push(fmtSpan(f.range[0], f.range[1] - 1000));
    $('tlClear').hidden = !(f.finding || f.range || f.search || f.flagged);
    $('tlCount').textContent = 'Showing ' + Math.min(evs.length, f.shown).toLocaleString() + ' of ' + evs.length.toLocaleString() + ' events' + (notes.length ? ': ' + notes.join(', ') : '') + '. Times in ' + tzLabel(tzMin()) + '. Tap a row to see the original line.';
    const ol = $('eventList');
    ol.replaceChildren();
    let lastDay = '';
    for (const e of evs.slice(0, f.shown)) {
      const p = e.ts != null ? parts(e.ts) : null;
      const worst = e.flags[0];
      const dayLabel = p && p.day !== lastDay ? p.day : '';
      if (p) lastDay = p.day;
      ol.append(h('li', { class: 'ev' + (worst ? ' flag ' + worst + '-t' : '') },
        h('details', null,
          h('summary', null,
            h('time', null, p ? p.time : '--:--:--', dayLabel ? h('span', { class: 'day' }, h('br'), dayLabel) : null),
            h('span', { class: 'dot', title: worst ? worst + ' severity' : 'normal' }),
            h('span', { class: 'what' }, describe(e), e.viaIp && !e.srcIp ? h('span', { class: 'tiny' }, '  (session from ' + e.viaIp + ')') : null),
            h('span', { class: 'kind' }, e.source + (e.host ? ' · ' + e.host.split('.')[0] : ''))
          ),
          h('pre', null, (e.file || '') + ':' + (e.line || '?') + '\n' + e.raw)
        )
      ));
    }
    $('tlMore').hidden = evs.length <= f.shown;
  }

  function renderHist() {
    const r = state.result, svg = $('histSvg');
    svg.replaceChildren();
    const timed = r.events.filter(e => e.ts != null);
    if (!timed.length) { svg.setAttribute('viewBox', '0 0 600 20'); return; }
    const a = r.stats.firstTs, b = r.stats.lastTs + 1;
    const N = Math.max(1, Math.min(60, Math.ceil((b - a) / 60000)));
    const step = (b - a) / N;
    const all = new Array(N).fill(0), flagged = new Array(N).fill(0);
    for (const e of timed) { const i = Math.min(N - 1, Math.floor((e.ts - a) / step)); all[i]++; if (e.flags.length) flagged[i]++; }
    const max = Math.max(...all), W = 600, H = 100, bw = W / N;
    svg.setAttribute('viewBox', '0 0 ' + W + ' ' + (H + 18));
    svg.setAttribute('preserveAspectRatio', 'none');
    for (let i = 0; i < N; i++) {
      const range = [a + i * step, a + (i + 1) * step];
      const hn = all[i] ? Math.max(2, all[i] / max * H) : 0, hf = flagged[i] ? Math.max(2, flagged[i] / max * H) : 0;
      const g = svgEl('g', {});
      const hit = svgEl('rect', { x: i * bw, y: 0, width: bw, height: H, fill: 'transparent' });
      const t = svgEl('title', {}); t.textContent = fmtSpan(range[0], range[1] - 1000) + ': ' + all[i] + ' events, ' + flagged[i] + ' flagged';
      g.append(t, hit, svgEl('rect', { class: 'n', x: i * bw + 0.5, y: H - hn, width: Math.max(1, bw - 1), height: hn }), svgEl('rect', { class: 'f', x: i * bw + 0.5, y: H - hf, width: Math.max(1, bw - 1), height: hf }));
      if (state.tl.range && Math.abs(state.tl.range[0] - range[0]) < 1) g.append(svgEl('rect', { class: 'sel', x: i * bw + 0.75, y: 0.75, width: Math.max(1, bw - 1.5), height: H - 1.5 }));
      g.addEventListener('click', () => { state.tl.range = state.tl.range && Math.abs(state.tl.range[0] - range[0]) < 1 ? null : range; state.tl.shown = PAGE; renderTimeline(); });
      svg.append(g);
    }
    const s = svgEl('text', { x: 0, y: H + 14 }); s.textContent = fmt(a).slice(0, -3);
    const e = svgEl('text', { x: W, y: H + 14, 'text-anchor': 'end' }); e.textContent = fmt(b - 1).slice(0, -3);
    svg.append(s, e);
  }

  function renderMatrix() {
    const r = state.result, m = $('matrix');
    m.replaceChildren();
    for (const tac of E.TACTICS) {
      const col = h('div', { class: 'tac' }, h('h3', null, tac.name, h('small', null, tac.id)));
      for (const [id, t] of Object.entries(E.TECHNIQUES)) {
        if (!t.tactics.includes(tac.key)) continue;
        const hit = r && r.techniques[id];
        col.append(h('a', { class: 'tech' + (hit ? ' on ' + hit.worst : ''), href: E.techniqueUrl(id), target: '_blank', rel: 'noopener' },
          h('code', null, id), t.name.replace(/^.*?: /, ''),
          hit ? h('span', { class: 'hits c-' + hit.worst }, hit.findings.length + ' finding' + (hit.findings.length === 1 ? '' : 's')) : null));
      }
      m.append(col);
    }
  }

  function renderRules() {
    const ul = $('ruleList');
    ul.replaceChildren();
    const settings = E.ruleSettings(state.rules);
    for (const rule of E.RULES) {
      const s = settings[rule.id];
      const save = () => { store('sentinel.rules.v1', state.rules); run(); };
      const cb = h('input', { type: 'checkbox', id: 'rule-' + rule.id });
      cb.checked = s.enabled;
      cb.addEventListener('change', () => { state.rules[rule.id] = Object.assign({}, state.rules[rule.id], { enabled: cb.checked }); li.classList.toggle('off', !cb.checked); save(); });
      const params = Object.keys(rule.params).map(k => {
        const inp = h('input', { type: 'number', min: k.endsWith('Hour') ? '0' : '1', max: k.endsWith('Hour') ? '24' : '100000', step: '1', value: String(s.params[k]) });
        inp.addEventListener('change', () => {
          let v = Math.round(Number(inp.value));
          if (!isFinite(v)) v = rule.params[k];
          v = Math.max(Number(inp.min), Math.min(Number(inp.max), v));
          inp.value = String(v);
          const cur = state.rules[rule.id] || {};
          state.rules[rule.id] = Object.assign({}, cur, { params: Object.assign({}, cur.params, { [k]: v }) });
          save();
        });
        return h('label', null, (rule.paramLabels || {})[k] || k, inp);
      });
      const li = h('li', { class: 'rule-item' + (s.enabled ? '' : ' off') },
        h('div', { class: 'rule-top' }, cb, h('label', { for: 'rule-' + rule.id }, rule.name), h('span', { class: 'sev ' + rule.severity }, rule.severity)),
        h('p', null, rule.description),
        mitreLinks(rule.techniques),
        params.length ? h('div', { class: 'params' }, params) : null
      );
      ul.append(li);
    }
  }

  /* ---------- export ---------- */
  function download(name, type, text) {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = h('a', { href: url, download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  }
  const stamp = () => new Date().toISOString().slice(0, 10);

  /* ---------- wiring ---------- */
  function init() {
    fillTz();
    renderRules();
    render();
    $('sampleBtn').addEventListener('click', loadSamples);
    $('fileInput').addEventListener('change', ev => { readFiles(ev.target.files); ev.target.value = ''; });
    $('pasteBtn').addEventListener('click', () => {
      const text = $('pasteInput').value;
      if (!text.trim()) { $('loadErr').textContent = 'Paste some log lines first.'; return; }
      $('loadErr').textContent = '';
      addLog('pasted', text);
      $('pasteInput').value = '';
      run(true);
    });
    $('clearBtn').addEventListener('click', () => { state.logs = []; run(); });
    const box = document.querySelector('.loader');
    box.addEventListener('dragover', ev => { ev.preventDefault(); box.classList.add('drag'); });
    box.addEventListener('dragleave', () => box.classList.remove('drag'));
    box.addEventListener('drop', ev => { ev.preventDefault(); box.classList.remove('drag'); readFiles(ev.dataTransfer.files); });
    $('exportJson').addEventListener('click', () => state.result && download('sentinel-findings-' + stamp() + '.json', 'application/json', E.findingsToJson(state.result)));
    $('exportCsv').addEventListener('click', () => state.result && download('sentinel-findings-' + stamp() + '.csv', 'text/csv', E.findingsToCsv(state.result)));
    $('flaggedOnly').addEventListener('change', ev => { state.tl.flagged = ev.target.checked; state.tl.shown = PAGE; renderTimeline(); });
    let timer;
    $('tlSearch').addEventListener('input', ev => { clearTimeout(timer); timer = setTimeout(() => { state.tl.search = ev.target.value.trim(); state.tl.shown = PAGE; renderTimeline(); }, 200); });
    $('tlClear').addEventListener('click', () => { Object.assign(state.tl, { flagged: false, search: '', range: null, finding: null, shown: PAGE }); syncTlControls(); renderTimeline(); });
    $('tlMore').addEventListener('click', () => { state.tl.shown += PAGE; renderTimeline(); });
    $('resetRules').addEventListener('click', () => { state.rules = {}; store('sentinel.rules.v1', {}); renderRules(); run(); });
    $('selfCheckBtn').addEventListener('click', () => {
      const res = E.selfCheck(SAMPLES), ul = $('checkList');
      ul.replaceChildren(...res.map(c => h('li', { class: c.ok ? '' : 'fail' }, h('b', null, c.ok ? 'PASS' : 'FAIL'), c.name + ' (' + c.detail + ')')));
      const ok = res.filter(c => c.ok).length;
      ul.append(h('li', { class: 'sum' }, ok + ' of ' + res.length + ' checks passed'));
    });
  }

  if (!E) { document.body.prepend(h('p', { class: 'err' }, 'engine.js didn\u2019t load. Check that it was uploaded with the exact name engine.js.')); return; }
  init();
})();
