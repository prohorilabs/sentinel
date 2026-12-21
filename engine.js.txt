/* SENTINEL engine: log parsers, detection rules and correlation.
 * Pure functions with no page code, so the same file runs in the browser and in Node
 * (tests, or a future server-side collector). Every log line is treated as hostile text:
 * nothing here builds HTML.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SentinelEngine = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const VERSION = '0.1.0';
  const MAX_RAW = 2000;            // characters of each raw line kept for evidence
  const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

  /* ------------------------------------------------------------------ */
  /* MITRE ATT&CK catalogue (only the techniques SENTINEL can detect)    */
  /* ------------------------------------------------------------------ */

  const TACTICS = [
    { id: 'TA0043', key: 'recon', name: 'Reconnaissance' },
    { id: 'TA0001', key: 'initial', name: 'Initial Access' },
    { id: 'TA0002', key: 'execution', name: 'Execution' },
    { id: 'TA0003', key: 'persistence', name: 'Persistence' },
    { id: 'TA0004', key: 'privesc', name: 'Privilege Escalation' },
    { id: 'TA0005', key: 'defense', name: 'Defense Evasion' },
    { id: 'TA0006', key: 'credential', name: 'Credential Access' },
    { id: 'TA0011', key: 'c2', name: 'Command and Control' }
  ];

  const TECHNIQUES = {
    'T1595.002': { name: 'Active Scanning: Vulnerability Scanning', tactics: ['recon'] },
    'T1595.003': { name: 'Active Scanning: Wordlist Scanning', tactics: ['recon'] },
    'T1190': { name: 'Exploit Public-Facing Application', tactics: ['initial'] },
    'T1078': { name: 'Valid Accounts', tactics: ['initial', 'persistence', 'privesc', 'defense'] },
    'T1078.003': { name: 'Valid Accounts: Local Accounts', tactics: ['initial', 'persistence', 'privesc', 'defense'] },
    'T1059.001': { name: 'Command and Scripting Interpreter: PowerShell', tactics: ['execution'] },
    'T1059.004': { name: 'Command and Scripting Interpreter: Unix Shell', tactics: ['execution'] },
    'T1136.001': { name: 'Create Account: Local Account', tactics: ['persistence'] },
    'T1098': { name: 'Account Manipulation', tactics: ['persistence', 'privesc'] },
    'T1543.003': { name: 'Create or Modify System Process: Windows Service', tactics: ['persistence', 'privesc'] },
    'T1548.003': { name: 'Abuse Elevation Control Mechanism: Sudo and Sudo Caching', tactics: ['privesc', 'defense'] },
    'T1070.001': { name: 'Indicator Removal: Clear Windows Event Logs', tactics: ['defense'] },
    'T1070.002': { name: 'Indicator Removal: Clear Linux or Mac System Logs', tactics: ['defense'] },
    'T1070.003': { name: 'Indicator Removal: Clear Command History', tactics: ['defense'] },
    'T1027': { name: 'Obfuscated Files or Information', tactics: ['defense'] },
    'T1110.001': { name: 'Brute Force: Password Guessing', tactics: ['credential'] },
    'T1110.003': { name: 'Brute Force: Password Spraying', tactics: ['credential'] },
    'T1105': { name: 'Ingress Tool Transfer', tactics: ['c2'] }
  };

  function techniqueUrl(id) {
    return 'https://attack.mitre.org/techniques/' + id.replace('.', '/') + '/';
  }

  /* ------------------------------------------------------------------ */
  /* Small helpers                                                      */
  /* ------------------------------------------------------------------ */

  function clip(s) {
    s = String(s == null ? '' : s);
    return s.length > MAX_RAW ? s.slice(0, MAX_RAW) + '…' : s;
  }

  function safeDecode(s) {
    let out = String(s || '');
    for (let i = 0; i < 2; i++) {           // twice, to catch double encoding like %252e
      try {
        const next = decodeURIComponent(out.replace(/\+/g, ' '));
        if (next === out) break;
        out = next;
      } catch (e) {
        out = out.replace(/%([0-9a-f]{2})/gi, (m, h) => String.fromCharCode(parseInt(h, 16)));
        break;
      }
    }
    return out;
  }

  function isRemoteIp(ip) {
    if (!ip || ip === '-' || ip === '::1' || ip === '127.0.0.1' || /^localhost$/i.test(ip)) return false;
    return true;
  }

  function parseOffset(str) {                // "+0600", "+06:00", "Z" -> minutes east of UTC
    if (!str) return null;
    if (/^z$/i.test(str)) return 0;
    const m = /^([+-])(\d\d):?(\d\d)$/.exec(str);
    if (!m) return null;
    return (m[1] === '-' ? -1 : 1) * (parseInt(m[2], 10) * 60 + parseInt(m[3], 10));
  }

  // "2026-12-20T02:45:01.123+06:00" (zone optional) -> { ts, tz }
  function isoTime(s, opts) {
    const m = /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d)(?:[.,](\d+))?)?\s*(Z|[+-]\d\d:?\d\d)?$/i.exec(String(s).trim());
    if (!m) return null;
    const tz = m[8] ? parseOffset(m[8]) : (opts.tzOffsetMin || 0);
    const ms = m[7] ? Math.round(Number('0.' + m[7]) * 1000) : 0;
    const ts = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0), ms) - tz * 60000;
    return { ts, tz };
  }

  // Classic syslog "Dec 20 02:45:01" has no year and no zone.
  function syslogTime(mon, day, hms, opts) {
    const mi = MONTHS[String(mon).toLowerCase()];
    if (mi == null) return null;
    const [h, m, s] = hms.split(':').map(Number);
    const tz = opts.tzOffsetMin || 0;
    let year = opts.year || new Date().getUTCFullYear();
    let ts = Date.UTC(year, mi, +day, h, m, s) - tz * 60000;
    if (!opts.year && ts > Date.now() + 2 * 86400000) ts = Date.UTC(year - 1, mi, +day, h, m, s) - tz * 60000;
    return { ts, tz };
  }

  // Web server time "20/Dec/2026:02:12:01 +0600"
  function clfTime(s) {
    const m = /^(\d{1,2})\/(\w{3})\/(\d{4}):(\d\d):(\d\d):(\d\d)\s*([+-]\d{4})?$/.exec(s);
    if (!m) return null;
    const mi = MONTHS[m[2].toLowerCase()];
    if (mi == null) return null;
    const tz = m[7] ? parseOffset(m[7]) : 0;
    return { ts: Date.UTC(+m[3], mi, +m[1], +m[4], +m[5], +m[6]) - tz * 60000, tz };
  }

  function anyTime(v, opts) {
    if (v == null || v === '') return null;
    if (typeof v === 'number') return { ts: v < 1e12 ? v * 1000 : v, tz: null };
    if (typeof v === 'object') return anyTime(v.SystemTime || v['@SystemTime'] || v.value || v.DateTime || null, opts);
    const s = String(v).trim();
    const ms = /\/Date\((-?\d+)\)\//.exec(s);     // PowerShell ConvertTo-Json style
    if (ms) return { ts: +ms[1], tz: null };
    const iso = isoTime(s, opts);
    if (iso) return iso;
    // Event Viewer CSV: "12/20/2026 3:20:01 AM" (US style, device local time)
    const us = /^(\d{1,2})\/(\d{1,2})\/(\d{4})\s+(\d{1,2}):(\d\d)(?::(\d\d))?\s*(AM|PM)?$/i.exec(s);
    if (us) {
      let h = +us[4];
      if (us[7]) { const pm = /pm/i.test(us[7]); if (h === 12) h = pm ? 12 : 0; else if (pm) h += 12; }
      const tz = opts.tzOffsetMin || 0;
      return { ts: Date.UTC(+us[3], +us[1] - 1, +us[2], h, +us[5], +(us[6] || 0)) - tz * 60000, tz };
    }
    const p = Date.parse(s);
    return isNaN(p) ? null : { ts: p, tz: null };
  }

  /* ------------------------------------------------------------------ */
  /* Parsers                                                            */
  /* ------------------------------------------------------------------ */

  const SYSLOG_HEAD = /^(?:<\d+>\d?\s*)?(?:(\w{3})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)|(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?))\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s?(.*)$/;

  function parseAuthLine(line, opts) {
    const h = SYSLOG_HEAD.exec(line);
    if (!h) return null;
    const t = h[1] ? syslogTime(h[1], h[2], h[3], opts) : isoTime(h[4], opts);
    if (!t) return null;
    const ev = { ts: t.ts, tz: t.tz, host: h[5], process: h[6], source: 'linux', action: 'other' };
    const msg = h[8];
    let m;
    if ((m = /^Failed (password|publickey|none|keyboard-interactive\/pam) for (invalid user )?(\S*) from (\S+) port (\d+)/.exec(msg))) {
      Object.assign(ev, { action: 'login_failure', outcome: 'failure', method: m[1], invalidUser: !!m[2], user: m[3], srcIp: m[4] });
    } else if ((m = /^Accepted (password|publickey|keyboard-interactive\/pam|gssapi-with-mic) for (\S+) from (\S+) port (\d+)/.exec(msg))) {
      Object.assign(ev, { action: 'login_success', outcome: 'success', method: m[1], user: m[2], srcIp: m[3] });
    } else if ((m = /^Invalid user (\S*) from (\S+)/.exec(msg))) {
      Object.assign(ev, { action: 'invalid_user', outcome: 'failure', user: m[1], srcIp: m[2] });
    } else if (h[6] === 'sudo' && (m = /^\s*(\S+) : user NOT in sudoers ; .*?USER=(\S+) ; COMMAND=(.*)$/.exec(msg))) {
      Object.assign(ev, { action: 'sudo_denied', outcome: 'failure', user: m[1], runAs: m[2], command: m[3] });
    } else if (h[6] === 'sudo' && (m = /^\s*(\S+) : (?:(\d+) incorrect password attempts? ; )?TTY=\S+ ; PWD=\S+ ; USER=(\S+) ; (?:.*?; )?COMMAND=(.*)$/.exec(msg))) {
      if (m[2]) Object.assign(ev, { action: 'sudo_denied', outcome: 'failure', user: m[1], runAs: m[3], command: m[4], attempts: +m[2] });
      else Object.assign(ev, { action: 'sudo', outcome: 'success', user: m[1], runAs: m[3], command: m[4] });
    } else if (h[6] === 'su' && (m = /^(?:\(to (\S+)\) (\S+) on|Successful su for (\S+) by (\S+))/.exec(msg))) {
      Object.assign(ev, { action: 'su', outcome: 'success', runAs: m[1] || m[3], user: m[2] || m[4] });
    } else if ((m = /^new user: name=([^,\s]+)/.exec(msg))) {
      Object.assign(ev, { action: 'account_created', outcome: 'success', target: m[1] });
    } else if ((m = /^(?:add '([^']+)' to (?:shadow )?group '([^']+)'|user (\S+) added by \S+ to group (\S+))/.exec(msg))) {
      Object.assign(ev, { action: 'group_add', outcome: 'success', target: m[1] || m[3], group: m[2] || m[4] });
    }
    return ev;
  }

  const WEB_LINE = /^(\S+) \S+ (\S+) \[([^\]]+)\] "(?:([A-Z]{3,10}) (.+?)(?: (HTTP\/\d(?:\.\d)?))?|(-|[^"]*))" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?/;

  function parseWebLine(line) {
    const m = WEB_LINE.exec(line);
    if (!m) return null;
    const t = clfTime(m[3]);
    if (!t) return null;
    const path = m[5] || m[7] || '';
    return {
      ts: t.ts, tz: t.tz, source: 'web', action: 'http_request',
      srcIp: m[1], user: m[2] === '-' ? '' : m[2], method: m[4] || '', path,
      status: +m[8], bytes: m[9] === '-' ? 0 : +m[9], referrer: m[10] || '', ua: m[11] || '',
      outcome: +m[8] < 400 ? 'success' : 'failure'
    };
  }

  // Case-insensitive, space-insensitive field lookup in a JSON or CSV record.
  function picker(obj) {
    const flat = {};
    (function walk(o, depth) {
      if (!o || typeof o !== 'object' || depth > 3) return;
      for (const k of Object.keys(o)) {
        const v = o[k];
        if (v && typeof v === 'object' && !Array.isArray(v) && !('#text' in v)) walk(v, depth + 1);
        else if (v && typeof v === 'object' && '#text' in v) flat[k.toLowerCase().replace(/[\s_.@-]/g, '')] = v['#text'];
        else if (!(k.toLowerCase().replace(/[\s_.@-]/g, '') in flat)) flat[k.toLowerCase().replace(/[\s_.@-]/g, '')] = v;
      }
    })(obj, 0);
    return function (...names) {
      for (const n of names) {
        const v = flat[n.toLowerCase().replace(/[\s_.@-]/g, '')];
        if (v != null && v !== '' && v !== '-') return v;
      }
      return '';
    };
  }

  // Pull "Field Name:   value" out of a Windows event message. Takes the last non-empty match,
  // because in 4624/4625 the first "Account Name" is the subject, not the target.
  function fromMessage(msg, label, which) {
    if (!msg) return '';
    const re = new RegExp(label.replace(/ /g, '\\s+') + ':[ \\t]*([^\\r\\n]*)', 'gi');
    const found = [];
    let m;
    while ((m = re.exec(msg))) { const v = m[1].trim(); if (v && v !== '-' && v !== 'NULL SID') found.push(v); }
    if (!found.length) return '';
    return which === 'first' ? found[0] : found[found.length - 1];
  }

  const WIN_ACTIONS = {
    4625: 'login_failure', 4624: 'login_success', 4720: 'account_created', 4728: 'group_add', 4732: 'group_add',
    4756: 'group_add', 1102: 'log_cleared', 104: 'log_cleared', 4688: 'process', 7045: 'service_installed',
    4697: 'service_installed', 4740: 'account_locked', 4672: 'special_logon', 4648: 'explicit_credentials'
  };
  const MACHINE_USERS = /^(system|local service|network service|anonymous logon|dwm-\d+|umfd-\d+|.*\$)$/i;

  function parseWindowsRecord(obj, opts) {
    const get = picker(obj);
    const idRaw = get('EventID', 'Id', 'EventId', 'Event ID', 'event_id', 'eventcode');
    const id = parseInt(idRaw, 10);
    if (!id) return null;
    const msg = String(get('Message', 'Description', 'RenderedDescription', 'Details') || '');
    const t = anyTime(get('TimeCreated', 'TimeGenerated', 'Date and Time', 'timestamp', 'SystemTime', 'EventTime', 'Time', 'Date'), opts);
    const ev = {
      ts: t ? t.ts : null, tz: t ? t.tz : null, source: 'windows', eventId: id,
      action: WIN_ACTIONS[id] || 'other',
      host: String(get('Computer', 'MachineName', 'Hostname', 'host', 'ComputerName') || ''),
      user: String(get('TargetUserName') || fromMessage(msg, 'Account Name') || ''),
      actor: String(get('SubjectUserName') || fromMessage(msg, 'Account Name', 'first') || ''),
      srcIp: String(get('IpAddress', 'SourceNetworkAddress', 'Source Network Address', 'src_ip') || fromMessage(msg, 'Source Network Address') || ''),
      logonType: parseInt(get('LogonType', 'Logon Type') || fromMessage(msg, 'Logon Type'), 10) || null,
      command: String(get('CommandLine', 'Process Command Line') || fromMessage(msg, 'Process Command Line') || ''),
      image: String(get('NewProcessName', 'Image', 'New Process Name') || fromMessage(msg, 'New Process Name') || ''),
      service: String(get('ServiceName', 'Service Name') || fromMessage(msg, 'Service Name') || ''),
      servicePath: String(get('ImagePath', 'ServiceFileName', 'Service File Name') || fromMessage(msg, 'Service File Name') || '')
    };
    if (ev.action === 'login_failure') ev.outcome = 'failure';
    if (ev.action === 'login_success') {
      ev.outcome = 'success';
      // Machine accounts and service logons are background noise, not people logging in.
      if (MACHINE_USERS.test(ev.user) || ev.logonType === 5 || ev.logonType === 0) ev.action = 'other';
    }
    if (ev.action === 'group_add') {
      ev.group = String(get('GroupName', 'Group Name') || fromMessage(msg, 'Group Name') || get('TargetUserName') || '');
      ev.target = String(get('MemberName', 'MemberUserName') || fromMessage(msg, 'Account Name') || '').replace(/^CN=([^,]+).*$/i, '$1');
      ev.user = ev.target;
    }
    if (ev.action === 'account_created') ev.target = ev.user;
    if (ev.action === 'process' || ev.action === 'service_installed' || ev.action === 'log_cleared') ev.user = ev.actor || ev.user;
    if (!ev.command && ev.action === 'process') ev.command = ev.image;
    return ev;
  }

  // Our own normalized format (what a future SENTINEL collector will send).
  function parseNormalized(obj, opts) {
    if (!obj || typeof obj !== 'object' || !obj.action || !('ts' in obj || 'time' in obj)) return null;
    const t = anyTime(obj.ts != null ? obj.ts : obj.time, opts);
    const ev = {};
    for (const k of ['host', 'source', 'action', 'outcome', 'user', 'srcIp', 'method', 'path', 'status', 'ua', 'command', 'runAs', 'target', 'group', 'eventId', 'logonType', 'service', 'servicePath', 'actor', 'invalidUser', 'process']) {
      if (obj[k] != null) ev[k] = obj[k];
    }
    ev.ts = t ? t.ts : null;
    ev.tz = t ? t.tz : null;
    if (!ev.source) ev.source = 'json';
    return ev;
  }

  function parseJsonRecord(obj, opts) {
    if (!obj || typeof obj !== 'object') return null;
    const n = parseNormalized(obj, opts);
    if (n) return n;
    const w = parseWindowsRecord(obj, opts);
    if (w) return w;
    const get = picker(obj);
    const text = get('message', 'msg', 'log', 'line');
    if (typeof text === 'string') {
      const inner = parseAuthLine(text, opts) || parseWebLine(text);
      if (inner) return inner;
    }
    return null;
  }

  // RFC 4180 CSV: handles quotes, doubled quotes and line breaks inside quoted cells.
  function parseCsv(text) {
    const rows = [];
    let row = [], cell = '', i = 0, q = false;
    while (i < text.length) {
      const c = text[i];
      if (q) {
        if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; }
        else cell += c;
      } else if (c === '"') q = true;
      else if (c === ',') { row.push(cell); cell = ''; }
      else if (c === '\n' || c === '\r') {
        if (c === '\r' && text[i + 1] === '\n') i++;
        row.push(cell); rows.push(row); row = []; cell = '';
      } else cell += c;
      i++;
    }
    if (cell !== '' || row.length) { row.push(cell); rows.push(row); }
    return rows.filter(r => r.some(x => x.trim() !== ''));
  }

  function looksLikeCsvHeader(line) {
    return /,/.test(line) && /(^|,)\s*"?(event ?id|id|eventcode)"?\s*(,|$)/i.test(line);
  }

  /**
   * Turn one pasted or uploaded log into normalized events.
   * opts: { name, year, tzOffsetMin }
   */
  function parseText(text, opts) {
    opts = opts || {};
    const name = opts.name || 'pasted';
    text = String(text || '').replace(/^\uFEFF/, '');
    const out = { name, events: [], lines: 0, unparsed: 0, unparsedSamples: [], format: 'unknown' };
    const add = (ev, lineNo, raw) => {
      if (!ev) { out.unparsed++; if (out.unparsedSamples.length < 5 && String(raw).trim()) out.unparsedSamples.push({ line: lineNo, raw: clip(raw).slice(0, 300) }); return; }
      ev.file = name; ev.line = lineNo; ev.raw = clip(raw);
      out.events.push(ev);
    };
    const trimmed = text.trim();
    if (!trimmed) return out;

    // 1. A whole JSON document (array, or object holding an array)
    if (/^[\[{]/.test(trimmed)) {
      let doc = null;
      try { doc = JSON.parse(trimmed); } catch (e) { doc = null; }
      if (doc) {
        let list = Array.isArray(doc) ? doc : (doc.events || doc.Records || doc.records || doc.Events || [doc]);
        if (!Array.isArray(list)) list = [list];
        out.format = 'json';
        list.forEach((o, i) => { out.lines++; add(parseJsonRecord(o, opts), i + 1, JSON.stringify(o)); });
        return out;
      }
    }

    const lines = text.split(/\r?\n/);
    // 2. CSV with a header row (Windows Event Viewer export, or any table with an Event ID column)
    if (looksLikeCsvHeader(lines[0])) {
      const rows = parseCsv(text);
      const head = rows.shift().map(s => s.trim());
      out.format = 'csv';
      rows.forEach((r, i) => {
        out.lines++;
        const obj = {};
        head.forEach((k, j) => { obj[k || 'Message'] = r[j]; });
        // Event Viewer puts the description in a column with no header
        if (!head.some(k => /message|description/i.test(k)) && r.length > head.length) obj.Message = r.slice(head.length).join(',');
        add(parseWindowsRecord(obj, opts), i + 2, r.join(','));
      });
      return out;
    }

    // 3. Line by line: JSON lines, Linux auth/syslog, web access logs
    const seen = {};
    lines.forEach((line, i) => {
      if (!line.trim()) return;
      out.lines++;
      let ev = null;
      if (line.trim()[0] === '{') {
        try { ev = parseJsonRecord(JSON.parse(line), opts); if (ev) seen.json = 1; } catch (e) { ev = null; }
      }
      if (!ev) { ev = parseWebLine(line); if (ev) seen.web = 1; }
      if (!ev) { ev = parseAuthLine(line, opts); if (ev) seen.linux = 1; }
      add(ev, i + 1, line);
    });
    const kinds = Object.keys(seen);
    out.format = kinds.length === 1 ? kinds[0] : kinds.length ? 'mixed' : 'unknown';
    return out;
  }

  /* ------------------------------------------------------------------ */
  /* Detection patterns                                                 */
  /* ------------------------------------------------------------------ */

  const PATTERNS = {
    sqli: /(\bunion\b[\s\S]{0,40}\bselect\b)|('|")\s*(or|and)\s+('?\w*'?\s*=\s*'?\w*|\d+\s*=\s*\d+)|\b(or|and)\s+\d+\s*=\s*\d+\b|\border\s+by\s+\d+\s*(--|#)|\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b|information_schema|\b(extractvalue|updatexml|load_file)\s*\(|('|")\s*;?\s*--|;\s*(drop|delete|insert|update)\s+\w+/i,
    traversal: /(\.\.[\/\\])|[=?&]\s*(file:\/\/)?\/(etc\/(passwd|shadow|hosts|group)|proc\/self\/environ)|c:\\+windows\\+win\.ini|boot\.ini/i,
    xss: /<\s*script|javascript\s*:|\bon(error|load|mouseover|focus)\s*=|<\s*svg[^>]*\bon\w+\s*=|<\s*img[^>]*\bsrc\s*=|document\.cookie|\balert\s*\(/i,
    cmdi: /(;|\||&&|\$\(|`)\s*(cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|ls|powershell|cmd)\b|\/bin\/(ba)?sh\b/i,
    scannerUa: /(sqlmap|nikto|nmap|masscan|gobuster|dirbuster|dirb\/|wpscan|nuclei|zgrab|feroxbuster|ffuf|wfuzz|acunetix|nessus|openvas|hydra|w3af|burp|zmeu|jorgee)/i,
    sensitive: /\/\.env\b|\/\.git\/|\/\.svn\/|\/\.htpasswd|\/\.htaccess|\/wp-config\.php|\.(bak|old|swp)\b|\/backup\.(zip|sql|tar|gz)|\/\.aws\/|\/id_rsa|\/server-status|\/phpinfo\.php|\/\.ds_store/i,
    rootShell: /^(\/usr)?\/bin\/(ba|z|da|k|c|tc)?sh\b|^(\/usr)?\/bin\/su\b|\bbash\s+-i\b|pty\.spawn|^\/bin\/sh -c/i,
    clearLinuxLogs: /(\brm|\bshred|\btruncate|>\s*)[^;|]*\/var\/log\b|\bjournalctl\b[^;|]*--vacuum/i,
    clearHistory: /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|(\brm|\bshred|ln\s+-sf\s+\/dev\/null)[^;|]*\.(bash|zsh)_history|HISTSIZE=0/i,
    clearWinLogs: /\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bClear-EventLog\b|Remove-EventLog/i,
    psSuspicious: /powershell(\.exe)?[\s\S]*?(\s-e(nc(odedcommand)?)?\s|\biex\b|invoke-expression|downloadstring|downloadfile|frombase64string|-w(indowstyle)?\s+hid(den)?|-ep\s+bypass|-exec(utionpolicy)?\s+bypass)/i,
    psEncoded: /\s-e(nc(odedcommand)?)?\s+[A-Za-z0-9+\/=]{16,}/i,
    download: /\b(wget|curl)\b[^|;]*https?:\/\/[^|;]*(\||;|&&)\s*(sudo\s+)?(ba|da)?sh\b|\b(wget|curl)\b[^;|]*https?:\/\/\S+\.(sh|py|elf|bin)\b|certutil(\.exe)?[^|;]*-urlcache|bitsadmin(\.exe)?[^|;]*\/transfer|Invoke-WebRequest|\biwr\s+https?:|downloadstring\s*\(|downloadfile\s*\(/i,
    adminGroup: /^(sudo|wheel|admin|adm|root|administrators|domain admins|enterprise admins|schema admins|remote desktop users|backup operators)$/i,
    suspiciousPath: /\\(temp|tmp|users\\public|programdata|appdata)\\|powershell|cmd(\.exe)?\s+\/c|\\perflogs\\/i
  };

  /* ------------------------------------------------------------------ */
  /* Rules                                                              */
  /* ------------------------------------------------------------------ */

  const MIN = 60000;

  function groupBy(list, keyFn) {
    const map = new Map();
    for (const x of list) {
      const k = keyFn(x);
      if (k == null || k === '') continue;
      if (!map.has(k)) map.set(k, []);
      map.get(k).push(x);
    }
    return map;
  }

  // Densest burst: the largest set of events (sorted by time) that fits in windowMs.
  function densest(list, windowMs) {
    const timed = list.filter(e => e.ts != null).sort((a, b) => a.ts - b.ts);
    let best = { count: 0, start: 0, end: 0 };
    let j = 0;
    for (let i = 0; i < timed.length; i++) {
      while (timed[i].ts - timed[j].ts > windowMs) j++;
      if (i - j + 1 > best.count) best = { count: i - j + 1, start: j, end: i };
    }
    return { count: best.count, events: timed.slice(best.start, best.end + 1) };
  }

  const uniq = arr => Array.from(new Set(arr.filter(Boolean)));
  const listNames = (arr, max) => {
    const u = uniq(arr);
    return u.slice(0, max || 6).join(', ') + (u.length > (max || 6) ? ' and ' + (u.length - (max || 6)) + ' more' : '');
  };
  const web = evs => evs.filter(e => e.action === 'http_request');
  const decodedPath = e => e._dpath != null ? e._dpath : (e._dpath = safeDecode(e.path));

  // A web rule that flags requests matching a pattern, one finding per source IP.
  function webPatternRule(test, describe) {
    return function (events) {
      const hits = web(events).filter(test);
      const out = [];
      for (const [ip, evs] of groupBy(hits, e => e.srcIp)) {
        out.push(describe(ip, evs));
      }
      return out;
    };
  }

  const okStatus = evs => evs.filter(e => e.status >= 200 && e.status < 300);

  const RULES = [
    {
      id: 'brute-force', name: 'Brute-force login', severity: 'high', techniques: ['T1110.001'],
      description: 'Many failed logins for the same account from one address in a short time.',
      advice: 'Block the address at the firewall, use key-based SSH login or a strong unique password, and add fail2ban or account lockout.',
      params: { threshold: 10, windowMin: 5 },
      paramLabels: { threshold: 'Failed logins', windowMin: 'Within (minutes)' },
      detect(events, p) {
        const fails = events.filter(e => e.action === 'login_failure');
        const out = [];
        for (const [key, evs] of groupBy(fails, e => (e.srcIp || '?') + '|' + (e.user || '?'))) {
          const burst = densest(evs, p.windowMin * MIN);
          if (burst.count >= p.threshold) {
            const [ip, user] = key.split('|');
            out.push({
              entity: ip !== '?' ? ip : user, user,
              title: burst.count + ' failed logins for "' + user + '" in ' + p.windowMin + ' minutes',
              detail: (ip !== '?' ? ip + ' tried ' : 'Someone tried ') + 'to guess the password for "' + user + '" ' + evs.length + ' times in total.',
              events: evs
            });
          }
        }
        return out;
      }
    },
    {
      id: 'password-spray', name: 'Password spraying', severity: 'high', techniques: ['T1110.003'],
      description: 'One address tries a few passwords against many different accounts, to stay under lockout limits.',
      advice: 'Block the address, check that none of the listed accounts logged in afterwards, and remove or disable accounts that should not exist.',
      params: { accounts: 5, windowMin: 10 },
      paramLabels: { accounts: 'Different accounts', windowMin: 'Within (minutes)' },
      detect(events, p) {
        const tries = events.filter(e => e.action === 'login_failure' || e.action === 'invalid_user');
        const out = [];
        for (const [ip, evs] of groupBy(tries.filter(e => isRemoteIp(e.srcIp)), e => e.srcIp)) {
          const sorted = evs.filter(e => e.ts != null).sort((a, b) => a.ts - b.ts);
          let best = [], j = 0;
          for (let i = 0; i < sorted.length; i++) {
            while (sorted[i].ts - sorted[j].ts > p.windowMin * MIN) j++;
            const win = sorted.slice(j, i + 1);
            if (uniq(win.map(e => e.user)).length > uniq(best.map(e => e.user)).length) best = win;
          }
          const users = uniq(best.map(e => e.user));
          if (users.length >= p.accounts) {
            out.push({
              entity: ip,
              title: ip + ' tried ' + users.length + ' different accounts',
              detail: 'Accounts tried: ' + listNames(users, 8) + '.',
              events: evs
            });
          }
        }
        return out;
      }
    },
    {
      id: 'brute-force-success', name: 'Login after many failures', severity: 'critical', techniques: ['T1110.001', 'T1078'],
      description: 'An address that failed to log in many times then logged in successfully. The password may have been guessed.',
      advice: 'Treat the account as compromised: lock it, change its password, end its sessions and check what it did after logging in.',
      params: { failures: 5, withinMin: 60 },
      paramLabels: { failures: 'Failures first', withinMin: 'Success within (minutes)' },
      detect(events, p) {
        const out = [];
        const byIp = groupBy(events.filter(e => isRemoteIp(e.srcIp) && (e.action === 'login_failure' || e.action === 'login_success' || e.action === 'invalid_user')), e => e.srcIp);
        for (const [ip, evs] of byIp) {
          const sorted = evs.filter(e => e.ts != null).sort((a, b) => a.ts - b.ts);
          for (const s of sorted.filter(e => e.action === 'login_success')) {
            const before = sorted.filter(e => e.action !== 'login_success' && e.ts <= s.ts && s.ts - e.ts <= p.withinMin * MIN);
            if (before.length >= p.failures) {
              out.push({
                entity: ip, user: s.user,
                title: ip + ' logged in as "' + s.user + '" after ' + before.length + ' failures',
                detail: 'The successful login came ' + Math.max(1, Math.round((s.ts - before[0].ts) / MIN)) + ' minutes after the first failure.',
                events: before.concat([s]), startsSession: true
              });
              break;
            }
          }
        }
        return out;
      }
    },
    {
      id: 'admin-login', name: 'Remote login as root or Administrator', severity: 'medium', techniques: ['T1078.003'],
      description: 'Someone logged in over the network straight to the most powerful account.',
      advice: 'Turn off direct root login (PermitRootLogin no) and use a normal account with sudo. On Windows, rename or disable the built-in Administrator for remote use.',
      params: {},
      detect(events) {
        const hits = events.filter(e => e.action === 'login_success' && isRemoteIp(e.srcIp) && /^(root|administrator)$/i.test(e.user || ''));
        return Array.from(groupBy(hits, e => e.srcIp + '|' + e.user)).map(([k, evs]) => ({
          entity: evs[0].srcIp, user: evs[0].user,
          title: evs[0].srcIp + ' logged in as ' + evs[0].user,
          detail: evs.length + ' successful login' + (evs.length > 1 ? 's' : '') + (evs[0].host ? ' on ' + evs[0].host : '') + '.',
          events: evs
        }));
      }
    },
    {
      id: 'off-hours-login', name: 'Login at an unusual hour', severity: 'low', techniques: ['T1078'],
      description: 'A successful login in the middle of the night, by the clock of the log itself.',
      advice: 'Check with the account owner that it was them. If it is normal for this person, raise the hours or turn this rule off.',
      params: { fromHour: 0, toHour: 5 },
      paramLabels: { fromHour: 'From hour', toHour: 'Until hour' },
      detect(events, p, ctx) {
        const hits = events.filter(e => {
          if (e.action !== 'login_success' || e.ts == null) return false;
          const tz = e.tz != null ? e.tz : ctx.tzOffsetMin;
          const h = new Date(e.ts + tz * 60000).getUTCHours();
          return p.fromHour <= p.toHour ? h >= p.fromHour && h < p.toHour : h >= p.fromHour || h < p.toHour;
        });
        return Array.from(groupBy(hits, e => e.user)).map(([user, evs]) => ({
          entity: user, user,
          title: '"' + user + '" logged in between ' + p.fromHour + ':00 and ' + p.toHour + ':00',
          detail: evs.length + ' login' + (evs.length > 1 ? 's' : '') + ' from ' + listNames(evs.map(e => e.srcIp || 'local')) + '.',
          events: evs
        }));
      }
    },
    {
      id: 'sudo-denied', name: 'Blocked attempt to get admin rights', severity: 'medium', techniques: ['T1548.003'],
      description: 'A user tried sudo without being allowed to, or kept typing the wrong password.',
      advice: 'Ask the user what they were doing. If they did not expect admin rights, someone else may be using their account.',
      params: {},
      detect(events) {
        const hits = events.filter(e => e.action === 'sudo_denied');
        return Array.from(groupBy(hits, e => e.user)).map(([user, evs]) => ({
          entity: user, user,
          title: '"' + user + '" was refused admin rights ' + evs.length + ' time' + (evs.length > 1 ? 's' : ''),
          detail: 'Tried to run: ' + listNames(evs.map(e => e.command), 3),
          events: evs
        }));
      }
    },
    {
      id: 'root-shell', name: 'Admin shell opened', severity: 'medium', techniques: ['T1548.003'],
      description: 'A user used sudo or su to open a full root shell instead of running one command.',
      advice: 'Give users only the commands they need in the sudoers file. Check what was done in that shell if it was not expected.',
      params: {},
      detect(events) {
        const hits = events.filter(e => (e.action === 'sudo' && /^root$/i.test(e.runAs || 'root') && PATTERNS.rootShell.test(e.command || '')) || (e.action === 'su' && /^root$/i.test(e.runAs || '')));
        return Array.from(groupBy(hits, e => e.user)).map(([user, evs]) => ({
          entity: user, user,
          title: '"' + user + '" opened a root shell',
          detail: evs.length + ' time' + (evs.length > 1 ? 's' : '') + ': ' + listNames(evs.map(e => e.command || 'su'), 3),
          events: evs
        }));
      }
    },
    {
      id: 'new-account', name: 'New account created', severity: 'medium', techniques: ['T1136.001'],
      description: 'A new local account appeared. Attackers add accounts so they can come back later.',
      advice: 'Check that someone on your team made this account on purpose. If not, disable it and look at who created it.',
      params: {},
      detect(events) {
        return events.filter(e => e.action === 'account_created').map(e => ({
          entity: e.target || e.user, user: e.target,
          title: 'Account "' + (e.target || '?') + '" created' + (e.host ? ' on ' + e.host : ''),
          detail: e.actor ? (e.actorInferred ? 'Probably created by ' + e.actor + ', who had a root shell open.' : 'Created by ' + e.actor + '.') : 'Created with useradd.',
          events: [e]
        }));
      }
    },
    {
      id: 'admin-group-add', name: 'Account given admin rights', severity: 'high', techniques: ['T1098'],
      description: 'An account was added to an admin group such as sudo, wheel or Administrators.',
      advice: 'Remove the account from the group unless the change was planned, and find out who made it.',
      params: {},
      detect(events) {
        const seen = new Set();
        return events.filter(e => {
          if (e.action !== 'group_add' || !PATTERNS.adminGroup.test(String(e.group || '').trim())) return false;
          const k = [e.host, e.target, e.group].join('|').toLowerCase();   // usermod logs the shadow group too
          if (seen.has(k)) return false;
          seen.add(k); return true;
        }).map(e => ({
          entity: e.target || e.user, user: e.target,
          title: '"' + (e.target || '?') + '" added to the ' + e.group + ' group',
          detail: (e.actor ? (e.actorInferred ? 'Probably changed by ' + e.actor + ', who had a root shell open. ' : 'Changed by ' + e.actor + '. ') : '') + 'This gives the account full control of ' + (e.host || 'the machine') + '.',
          events: [e]
        }));
      }
    },
    {
      id: 'log-cleared', name: 'Logs or history wiped', severity: 'high', techniques: ['T1070.001', 'T1070.002', 'T1070.003'],
      description: 'Security logs were cleared or shell history was deleted. Attackers do this to hide what they did.',
      advice: 'Assume something was hidden. Keep a copy of logs somewhere the attacker cannot reach, such as a separate log server.',
      params: {},
      detect(events) {
        const out = [];
        for (const e of events) {
          const cmd = e.command || '';
          let tech = null, what = '';
          if (e.action === 'log_cleared') { tech = 'T1070.001'; what = 'The Windows ' + (e.eventId === 104 ? 'System' : 'Security') + ' log was cleared'; }
          else if (PATTERNS.clearWinLogs.test(cmd)) { tech = 'T1070.001'; what = 'A command cleared Windows event logs'; }
          else if (PATTERNS.clearLinuxLogs.test(cmd)) { tech = 'T1070.002'; what = 'A command deleted files in /var/log'; }
          else if (PATTERNS.clearHistory.test(cmd)) { tech = 'T1070.003'; what = 'A command wiped shell history'; }
          if (tech) out.push({ entity: e.user || e.host, user: e.user, title: what + (e.user ? ' by ' + e.user : ''), detail: cmd ? 'Command: ' + cmd : 'Event ID ' + e.eventId + (e.host ? ' on ' + e.host : '') + '.', events: [e], techniques: [tech] });
        }
        return out;
      }
    },
    {
      id: 'download-exec', name: 'File downloaded from the internet and run', severity: 'high', techniques: ['T1105'],
      description: 'A command fetched a script or program from a web address, often piping it straight into a shell.',
      advice: 'Find the downloaded file, block the address it came from, and check what the script changed.',
      params: {},
      detect(events) {
        return events.filter(e => (e.action === 'sudo' || e.action === 'process' || e.command) && PATTERNS.download.test(e.command || '')).map(e => {
          const url = (/(https?:\/\/[^\s'")|;]+)/i.exec(e.command) || [])[1] || '';
          return { entity: e.user || e.host, user: e.user, title: (e.user ? '"' + e.user + '" downloaded ' : 'Download of ') + (url ? 'a file from ' + url : 'a file'), detail: 'Command: ' + e.command, events: [e] };
        });
      }
    },
    {
      id: 'powershell', name: 'Suspicious PowerShell', severity: 'high', techniques: ['T1059.001'],
      description: 'PowerShell started with hidden windows, encoded commands or download functions, a common way to run malware.',
      advice: 'Decode the command (SENTINEL shows it when it can), check the machine for new files and services, and turn on PowerShell script block logging.',
      params: {},
      detect(events) {
        return events.filter(e => e.command && PATTERNS.psSuspicious.test(e.command)).map(e => {
          const encoded = PATTERNS.psEncoded.test(e.command);
          let decoded = '';
          if (encoded) decoded = decodePowerShell((/\s-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+\/=]{16,})/i.exec(e.command) || [])[1]);
          return {
            entity: e.user || e.host, user: e.user,
            title: 'PowerShell ' + (encoded ? 'ran an encoded command' : 'ran with suspicious options') + (e.host ? ' on ' + e.host : ''),
            detail: decoded ? 'Decoded command: ' + decoded : 'Command: ' + e.command,
            events: [e], techniques: encoded ? ['T1059.001', 'T1027'] : ['T1059.001']
          };
        });
      }
    },
    {
      id: 'service-installed', name: 'New service installed', severity: 'medium', techniques: ['T1543.003'],
      description: 'A program was installed as a Windows service, so it starts with the machine. Malware uses this to survive reboots.',
      advice: 'Check that the service and its file are expected. A service running from Temp, Public or ProgramData is a strong warning sign.',
      params: {},
      detect(events) {
        return events.filter(e => e.action === 'service_installed').map(e => {
          const bad = PATTERNS.suspiciousPath.test(e.servicePath || '');
          return { entity: e.user || e.host, user: e.user, severity: bad ? 'high' : undefined, title: 'Service "' + (e.service || '?') + '" installed' + (bad ? ' from an unusual folder' : ''), detail: 'File: ' + (e.servicePath || 'unknown') + (e.host ? ' on ' + e.host : '') + '.', events: [e] };
        });
      }
    },
    {
      id: 'web-sqli', name: 'SQL injection attempt', severity: 'high', techniques: ['T1190'],
      description: 'Web requests containing database commands, trying to make the site run the attacker\u2019s SQL.',
      advice: 'Use parameterized queries in the site code, block the address, and check the database for changes.',
      params: {},
      detect: webPatternRule(e => PATTERNS.sqli.test(decodedPath(e)), (ip, evs) => ({
        entity: ip, title: ip + ' sent ' + evs.length + ' SQL injection request' + (evs.length > 1 ? 's' : ''),
        detail: 'Pages targeted: ' + listNames(evs.map(e => decodedPath(e).split('?')[0]), 4) + '. The server answered ' + listNames(evs.map(e => String(e.status)), 5) + '.',
        events: evs
      }))
    },
    {
      id: 'web-traversal', name: 'Path traversal attempt', severity: 'high', techniques: ['T1190'],
      description: 'Requests using ../ or system file names, trying to read files outside the website folder.',
      advice: 'If the server answered 200 OK, assume the file was read: check what it contained and fix the page that served it.',
      params: {},
      detect: webPatternRule(e => PATTERNS.traversal.test(decodedPath(e)), (ip, evs) => {
        const ok = okStatus(evs);
        return {
          entity: ip, severity: ok.length ? 'critical' : undefined,
          title: ip + ' tried to read system files' + (ok.length ? ' and the server answered 200 OK' : ''),
          detail: 'Requests: ' + listNames(evs.map(e => decodedPath(e)), 3) + '.',
          events: evs
        };
      })
    },
    {
      id: 'web-cmdi', name: 'Command injection attempt', severity: 'high', techniques: ['T1190', 'T1059.004'],
      description: 'Requests that slip shell commands like ;cat or |id into a form field or address.',
      advice: 'Never pass user input to a shell in the site code. If the server answered 200 OK, check the server for new files and processes.',
      params: {},
      detect: webPatternRule(e => PATTERNS.cmdi.test(decodedPath(e)), (ip, evs) => {
        const ok = okStatus(evs);
        return {
          entity: ip, severity: ok.length ? 'critical' : undefined,
          title: ip + ' tried to run commands on the server' + (ok.length ? ' and got 200 OK' : ''),
          detail: 'Requests: ' + listNames(evs.map(e => decodedPath(e)), 3) + '.',
          events: evs
        };
      })
    },
    {
      id: 'web-xss', name: 'Cross-site scripting attempt', severity: 'medium', techniques: ['T1190'],
      description: 'Requests carrying script code, hoping the site will show it to other visitors.',
      advice: 'Escape everything the site prints back and add a Content-Security-Policy header.',
      params: {},
      detect: webPatternRule(e => PATTERNS.xss.test(decodedPath(e)), (ip, evs) => ({
        entity: ip, title: ip + ' sent ' + evs.length + ' script injection request' + (evs.length > 1 ? 's' : ''),
        detail: 'Requests: ' + listNames(evs.map(e => decodedPath(e)), 3) + '.',
        events: evs
      }))
    },
    {
      id: 'web-scan', name: 'Directory scanning', severity: 'medium', techniques: ['T1595.003'],
      description: 'One address asked for many pages that do not exist, guessing names from a wordlist.',
      advice: 'Block or rate-limit the address. Scans usually come before a real attack, so watch it closely.',
      params: { notFound: 20, windowMin: 5 },
      paramLabels: { notFound: 'Missing pages (404)', windowMin: 'Within (minutes)' },
      detect(events, p) {
        const out = [];
        for (const [ip, evs] of groupBy(web(events).filter(e => e.status === 404), e => e.srcIp)) {
          const burst = densest(evs, p.windowMin * MIN);
          if (burst.count >= p.notFound) out.push({ entity: ip, title: ip + ' asked for ' + burst.count + ' missing pages in ' + p.windowMin + ' minutes', detail: 'For example: ' + listNames(evs.map(e => decodedPath(e)), 6) + '.', events: evs });
        }
        return out;
      }
    },
    {
      id: 'scanner-ua', name: 'Attack tool detected', severity: 'medium', techniques: ['T1595.002'],
      description: 'The browser name sent with the requests belongs to a known hacking or scanning tool.',
      advice: 'Block the address. Tools can fake their name, so also look at what the requests did.',
      params: {},
      detect(events) {
        const hits = web(events).filter(e => PATTERNS.scannerUa.test(e.ua || ''));
        return Array.from(groupBy(hits, e => e.srcIp + '|' + PATTERNS.scannerUa.exec(e.ua)[1].toLowerCase())).map(([k, evs]) => {
          const tool = k.split('|')[1];
          return { entity: evs[0].srcIp, title: evs[0].srcIp + ' used ' + tool, detail: evs.length + ' request' + (evs.length > 1 ? 's' : '') + ' with "' + clip(evs[0].ua).slice(0, 80) + '".', events: evs };
        });
      }
    },
    {
      id: 'web-sensitive', name: 'Secret file probe', severity: 'medium', techniques: ['T1595.003'],
      description: 'Requests for files that hold passwords or source code, like .env, .git or backups.',
      advice: 'Make sure these files are not in the website folder. If the server answered 200 OK, change every password or key the file held.',
      params: {},
      detect: webPatternRule(e => PATTERNS.sensitive.test(decodedPath(e).split('?')[0]), (ip, evs) => {
        const ok = okStatus(evs);
        return {
          entity: ip, severity: ok.length ? 'high' : undefined,
          title: ip + ' looked for secret files' + (ok.length ? ' and ' + ok.length + ' were served' : ''),
          detail: 'Files: ' + listNames(evs.map(e => decodedPath(e) + ' (' + e.status + ')'), 6) + '.',
          events: evs
        };
      })
    }
  ];

  function decodePowerShell(b64) {
    if (!b64) return '';
    try {
      let bin;
      if (typeof atob === 'function') bin = atob(b64);
      else bin = Buffer.from(b64, 'base64').toString('binary');
      let s = '';
      for (let i = 0; i + 1 < bin.length; i += 2) s += String.fromCharCode(bin.charCodeAt(i) | (bin.charCodeAt(i + 1) << 8));
      return /^[\x09\x0a\x0d\x20-\x7e]+$/.test(s) ? s : '';
    } catch (e) { return ''; }
  }

  /* ------------------------------------------------------------------ */
  /* Correlation and analysis                                           */
  /* ------------------------------------------------------------------ */

  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };
  const SEV_POINTS = { critical: 40, high: 20, medium: 8, low: 3 };
  const SESSION_MS = 12 * 3600000;

  // Link actions with no address (sudo, useradd, PowerShell...) to the remote login that
  // started that user's session on that machine, so a whole intrusion reads as one story.
  function attributeSessions(events) {
    const logins = events.filter(e => e.action === 'login_success' && isRemoteIp(e.srcIp) && e.ts != null);
    for (const e of events) {
      if (e.srcIp || e.ts == null) continue;
      const who = [e.user, e.actor].filter(Boolean).map(s => s.toLowerCase());
      if (!who.length) continue;
      let best = null;
      for (const l of logins) {
        if (l.ts > e.ts || e.ts - l.ts > SESSION_MS) continue;
        if (!who.includes(String(l.user).toLowerCase())) continue;
        if (l.host && e.host && l.host.toLowerCase() !== e.host.toLowerCase()) continue;
        if (!best || l.ts > best.ts) best = l;
      }
      if (best) e.viaIp = best.srcIp;
    }
  }

  // useradd and usermod don't say who ran them. If someone had a root shell open on the
  // same machine a few minutes before, they are the likely actor (marked as inferred).
  function inferActors(events) {
    const roots = events.filter(e => (e.action === 'sudo' || e.action === 'su') && e.ts != null && /^root$/i.test(e.runAs || ''));
    for (const e of events) {
      if (e.actor || e.source !== 'linux' || e.ts == null || (e.action !== 'account_created' && e.action !== 'group_add')) continue;
      let best = null;
      for (const r of roots) if (r.ts <= e.ts && e.ts - r.ts <= 15 * MIN && r.host === e.host && (!best || r.ts > best.ts)) best = r;
      if (best) { e.actor = best.user; e.actorInferred = true; }
    }
  }

  function ruleSettings(overrides) {
    const s = {};
    for (const r of RULES) {
      const o = (overrides && overrides[r.id]) || {};
      s[r.id] = { enabled: o.enabled !== false, params: Object.assign({}, r.params, o.params || {}) };
    }
    return s;
  }

  /**
   * Run every enabled rule over normalized events.
   * opts: { rules: {id: {enabled, params}}, tzOffsetMin }
   */
  function analyze(events, opts) {
    opts = opts || {};
    const settings = ruleSettings(opts.rules);
    const ctx = { tzOffsetMin: opts.tzOffsetMin || 0 };
    events = events.slice().sort((a, b) => (a.ts == null) - (b.ts == null) || (a.ts || 0) - (b.ts || 0));
    events.forEach((e, i) => { e.id = i; e.flags = []; delete e.viaIp; delete e._dpath; if (e.actorInferred) { delete e.actor; delete e.actorInferred; } });
    inferActors(events);
    attributeSessions(events);

    const findings = [];
    for (const rule of RULES) {
      const s = settings[rule.id];
      if (!s.enabled) continue;
      let found = [];
      try { found = rule.detect(events, s.params, ctx) || []; } catch (err) { found = []; }
      for (const f of found) {
        const evs = f.events.filter(Boolean).sort((a, b) => (a.ts || 0) - (b.ts || 0));
        const severity = f.severity || rule.severity;
        const ips = uniq(evs.map(e => e.srcIp || e.viaIp).filter(isRemoteIp));
        const finding = {
          id: rule.id + ':' + findings.length,
          rule: rule.id, ruleName: rule.name, severity,
          techniques: f.techniques || rule.techniques,
          title: f.title, detail: f.detail, advice: rule.advice,
          entity: f.entity || ips[0] || '', ip: ips[0] || '', user: f.user || '',
          hosts: uniq(evs.map(e => e.host)),
          count: evs.length,
          firstTs: evs.length ? evs[0].ts : null, lastTs: evs.length ? evs[evs.length - 1].ts : null,
          eventIds: evs.map(e => e.id)
        };
        findings.push(finding);
        for (const e of evs) if (!e.flags.includes(severity)) e.flags.push(severity);
      }
    }
    findings.sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || (a.firstTs || 0) - (b.firstTs || 0));
    for (const e of events) e.flags.sort((a, b) => SEV_ORDER[a] - SEV_ORDER[b]);

    // Sources: every remote address, with a risk score and the attack stages it reached.
    const byIp = new Map();
    for (const f of findings) {
      if (!f.ip) continue;
      if (!byIp.has(f.ip)) byIp.set(f.ip, { ip: f.ip, score: 0, findings: [], tactics: new Set(), users: new Set(), firstTs: f.firstTs, lastTs: f.lastTs });
      const s = byIp.get(f.ip);
      s.findings.push(f.id);
      s.score += SEV_POINTS[f.severity];
      if (f.user) s.users.add(f.user);
      f.techniques.forEach(t => (TECHNIQUES[t] ? TECHNIQUES[t].tactics : []).forEach(k => s.tactics.add(k)));
      if (f.firstTs != null && (s.firstTs == null || f.firstTs < s.firstTs)) s.firstTs = f.firstTs;
      if (f.lastTs != null && (s.lastTs == null || f.lastTs > s.lastTs)) s.lastTs = f.lastTs;
    }
    const sources = Array.from(byIp.values()).map(s => ({
      ip: s.ip, score: Math.min(100, s.score), findings: s.findings,
      tactics: TACTICS.filter(t => s.tactics.has(t.key)).map(t => t.name),
      users: Array.from(s.users), firstTs: s.firstTs, lastTs: s.lastTs,
      events: events.filter(e => e.srcIp === s.ip || e.viaIp === s.ip).length
    })).sort((a, b) => b.score - a.score);

    // ATT&CK coverage
    const techniques = {};
    for (const f of findings) for (const t of f.techniques) {
      if (!techniques[t]) techniques[t] = { id: t, name: (TECHNIQUES[t] || {}).name || t, tactics: (TECHNIQUES[t] || {}).tactics || [], url: techniqueUrl(t), findings: [], worst: f.severity };
      techniques[t].findings.push(f.id);
      if (SEV_ORDER[f.severity] < SEV_ORDER[techniques[t].worst]) techniques[t].worst = f.severity;
    }

    const timed = events.filter(e => e.ts != null);
    const count = (key) => events.reduce((m, e) => { m[e[key]] = (m[e[key]] || 0) + 1; return m; }, {});
    return {
      version: VERSION,
      events, findings, sources, techniques,
      stats: {
        events: events.length,
        flagged: events.filter(e => e.flags.length).length,
        bySource: count('source'),
        bySeverity: findings.reduce((m, f) => { m[f.severity]++; return m; }, { critical: 0, high: 0, medium: 0, low: 0 }),
        hosts: uniq(events.map(e => e.host)),
        firstTs: timed.length ? timed[0].ts : null,
        lastTs: timed.length ? timed[timed.length - 1].ts : null
      }
    };
  }

  /* ------------------------------------------------------------------ */
  /* Export                                                             */
  /* ------------------------------------------------------------------ */

  function toCsvCell(v) {
    let s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;   // stop spreadsheet formula injection from log text
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }

  function findingsToCsv(result) {
    const head = ['severity', 'rule', 'title', 'detail', 'ip', 'user', 'hosts', 'events', 'first_seen_utc', 'last_seen_utc', 'mitre_attack'];
    const rows = result.findings.map(f => [f.severity, f.ruleName, f.title, f.detail, f.ip, f.user, f.hosts.join(' '), f.count,
      f.firstTs != null ? new Date(f.firstTs).toISOString() : '', f.lastTs != null ? new Date(f.lastTs).toISOString() : '', f.techniques.join(' ')]);
    return [head].concat(rows).map(r => r.map(toCsvCell).join(',')).join('\r\n') + '\r\n';
  }

  function findingsToJson(result) {
    return JSON.stringify({
      tool: 'SENTINEL', version: VERSION, generated: new Date().toISOString(),
      stats: result.stats, sources: result.sources,
      findings: result.findings.map(f => Object.assign({}, f, {
        evidence: f.eventIds.slice(0, 200).map(id => { const e = result.events[id]; return { ts: e.ts != null ? new Date(e.ts).toISOString() : null, file: e.file, line: e.line, raw: e.raw }; })
      }))
    }, null, 2);
  }

  // The normalized form of an event, as a future collector would send it.
  function normalizedEvent(e) {
    const o = { ts: e.ts != null ? new Date(e.ts).toISOString() : null };
    for (const k of ['host', 'source', 'action', 'outcome', 'user', 'srcIp', 'method', 'path', 'status', 'ua', 'command', 'runAs', 'target', 'group', 'eventId', 'logonType', 'service', 'servicePath', 'actor']) {
      if (e[k] != null && e[k] !== '') o[k] = e[k];
    }
    return o;
  }

  // Runs every rule on the built-in sample logs and checks that each one fires.
  function selfCheck(samples) {
    const checks = [];
    let events = [];
    for (const s of samples || []) {
      const r = parseText(s.text, { name: s.name, tzOffsetMin: 360 });
      checks.push({ name: 'Reads every line of ' + s.name, ok: r.unparsed === 0 && r.events.length > 0, detail: r.events.length + ' events, ' + r.unparsed + ' lines not understood' });
      events = events.concat(r.events);
    }
    const result = analyze(events, { tzOffsetMin: 360 });
    for (const rule of RULES) {
      const n = result.findings.filter(f => f.rule === rule.id).length;
      checks.push({ name: rule.name, ok: n > 0, detail: n + ' finding' + (n === 1 ? '' : 's') });
    }
    return checks;
  }

  return {
    VERSION, TACTICS, TECHNIQUES, RULES, PATTERNS,
    parseText, parseAuthLine, parseWebLine, parseWindowsRecord, parseJsonRecord, parseCsv,
    analyze, ruleSettings, techniqueUrl, decodePowerShell, safeDecode,
    findingsToCsv, findingsToJson, normalizedEvent, toCsvCell, selfCheck
  };
});
