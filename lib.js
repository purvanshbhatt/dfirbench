// Airgap core: pure functions, no DOM, no network. Used by index.html and test.js.
(function (root) {
  const unique = a => [...new Set(a)];

  function domainOf(s) {
    const m = /[\w.+-]+@([\w.-]*\w)/.exec(s || '');
    return m ? m[1].toLowerCase() : '';
  }
  // shortcut: suffix match stands in for DMARC org-domain alignment; add a public suffix list if a.co.uk-style false matches matter
  const aligned = (a, b) => a === b || a.endsWith('.' + b) || b.endsWith('.' + a);

  // ---------- Email header analyzer ----------
  function parseHeaders(raw) {
    const headers = [];
    for (const line of String(raw).replace(/\r\n?/g, '\n').split('\n')) {
      if (line.trim() === '') { if (headers.length) break; continue; } // blank line = start of body
      if (/^[ \t]/.test(line) && headers.length) headers[headers.length - 1][1] += ' ' + line.trim();
      else {
        const i = line.indexOf(':');
        if (i > 0) headers.push([line.slice(0, i).trim(), line.slice(i + 1).trim()]);
      }
    }
    const all = n => headers.filter(h => h[0].toLowerCase() === n).map(h => h[1]);
    const one = n => all(n)[0] || '';

    const authText = all('authentication-results').join(' ');
    const res = k => ((new RegExp('\\b' + k + '=(\\w+)', 'i').exec(authText) || [])[1] || 'none').toLowerCase();
    const auth = { spf: res('spf'), dkim: res('dkim'), dmarc: res('dmarc') };
    if (auth.spf === 'none' && one('received-spf')) auth.spf = one('received-spf').split(/\s/)[0].toLowerCase();
    const dkimDomain = ((/\bd=([\w.-]+)/.exec(one('dkim-signature')) || [])[1] || '').toLowerCase();

    let prev = null;
    const hops = all('received').reverse().map((v, i) => {
      const t = Date.parse(v.slice(v.lastIndexOf(';') + 1).replace(/\(.*?\)/g, '').trim());
      const hop = {
        n: i + 1,
        from: (/\bfrom\s+(\S+)/i.exec(v) || [])[1] || '',
        by: ((/\bby\s+(\S+)/i.exec(v) || [])[1] || '').replace(/;$/, ''),
        ip: (/\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]+:[0-9a-f:]*)\]/i.exec(v) || [])[1] || '',
        time: isNaN(t) ? null : t,
        delay: null,
        raw: v,
      };
      if (hop.time != null && prev != null) hop.delay = Math.round((hop.time - prev) / 1000);
      if (hop.time != null) prev = hop.time;
      return hop;
    });

    const from = one('from'), returnPath = one('return-path'), replyTo = one('reply-to');
    const fd = domainOf(from), rp = domainOf(returnPath), rt = domainOf(replyTo), flags = [];
    if (!fd) flags.push(['warn', 'No From address found']);
    for (const k of ['spf', 'dkim', 'dmarc'])
      if (auth[k] !== 'pass') flags.push([auth[k] === 'none' ? 'warn' : 'bad', `${k.toUpperCase()} result: ${auth[k]}`]);
    if (fd && rp && !aligned(fd, rp)) flags.push(['bad', `Return-Path domain ${rp} does not match From domain ${fd}`]);
    if (fd && rt && !aligned(fd, rt)) flags.push(['bad', `Replies go to ${rt}, not ${fd}`]);
    if (fd && dkimDomain && !aligned(fd, dkimDomain)) flags.push(['warn', `DKIM signed by ${dkimDomain}, not ${fd}`]);
    if (hops.some(h => h.delay < 0)) flags.push(['warn', 'Hop timestamps go backwards: clock skew or a forged Received header']);

    return {
      count: headers.length, from, returnPath, replyTo, auth, dkimDomain, hops, flags,
      subject: one('subject'), date: one('date'), messageId: one('message-id'),
    };
  }

  // ---------- IOC extractor ----------
  const refang = s => String(s)
    .replace(/hxxp/gi, 'http')
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]/gi, '.')
    .replace(/\[:\]/g, ':')
    .replace(/\[@\]|\[at\]/gi, '@');

  const defang = s => s.replace(/^http/i, 'hxxp').replace(/\./g, '[.]').replace(/@/g, '[@]');

  // shortcut: file-extension blocklist instead of the IANA TLD list; switch to the real list if false positives show up
  const NOT_TLD = new Set(('exe dll sys bat cmd ps1 vbs js jar py sh txt log csv json xml html htm php asp aspx zip rar 7z gz tar ' +
    'doc docx xls xlsx xlsm ppt pptx pdf png jpg jpeg gif bmp svg ini cfg conf dat tmp bin lnk msi iso eml evtx pcap db').split(' '));
  const EMAIL = /\b[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b/gi;

  function extractIOCs(text) {
    const t = refang(text);
    const grab = (re, s = t) => unique((s.match(re) || []).map(x => x.toLowerCase()));
    const email = grab(EMAIL);
    // Swap emails for their domain so "john.smith" in the local part is not read as a domain.
    const noMail = t.replace(EMAIL, m => ' ' + m.split('@')[1] + ' ');
    return {
      url: unique((t.match(/\bhttps?:\/\/[^\s"'<>()\]]+/gi) || []).map(u => u.replace(/[.,;:!?]+$/, ''))),
      domain: grab(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b/gi, noMail).filter(d => !NOT_TLD.has(d.split('.').pop())),
      ipv4: grab(/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g),
      email,
      md5: grab(/\b[a-f0-9]{32}\b/gi),
      sha1: grab(/\b[a-f0-9]{40}\b/gi),
      sha256: grab(/\b[a-f0-9]{64}\b/gi),
      cve: unique((t.match(/\bCVE-\d{4}-\d{4,}\b/gi) || []).map(x => x.toUpperCase())),
    };
  }

  // Quote every cell and neutralise leading = + - @ so the CSV is safe to open in Excel.
  const csvRow = cells => cells.map(v => '"' + String(v == null ? '' : v).replace(/^([=+\-@])/, "'$1").replace(/"/g, '""') + '"').join(',');

  function toCSV(iocs, fang = false) {
    const rows = ['type,value'];
    for (const [type, vals] of Object.entries(iocs))
      for (const v of vals) rows.push(csvRow([type, fang && /^(url|domain|ipv4|email)$/.test(type) ? defang(v) : v]));
    return rows.join('\n');
  }

  // ---------- File hasher ----------
  // shortcut: hashes the whole file in memory (fine to ~1 GB); switch to streaming WASM hashing for disk images
  async function hashBuffer(buf) {
    const out = {};
    for (const alg of ['SHA-1', 'SHA-256', 'SHA-512'])
      out[alg] = [...new Uint8Array(await crypto.subtle.digest(alg, buf))].map(b => b.toString(16).padStart(2, '0')).join('');
    return out;
  }

  // ---------- JWT decoder ----------
  function b64url(s) {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    s += '='.repeat((4 - s.length % 4) % 4);
    return new TextDecoder().decode(Uint8Array.from(atob(s), c => c.charCodeAt(0)));
  }

  function decodeJWT(token, now = Date.now()) {
    const parts = String(token).trim().replace(/^Bearer\s+/i, '').split('.');
    if (parts.length < 2 || !parts[0] || !parts[1]) throw new Error('Not a JWT: expected header.payload.signature');
    let header, payload;
    try { header = JSON.parse(b64url(parts[0])); payload = JSON.parse(b64url(parts[1])); }
    catch { throw new Error('Header or payload is not valid base64url JSON'); }
    const s = now / 1000, flags = [], alg = String(header.alg || '');
    if (!alg || alg.toLowerCase() === 'none') flags.push(['bad', 'alg is "none": the token is unsigned and must be rejected']);
    else {
      if (!parts[2]) flags.push(['bad', 'Signature is empty']);
      if (/^HS/i.test(alg)) flags.push(['info', `${alg} uses a shared secret; a weak secret can be cracked offline`]);
    }
    if (header.jku || header.x5u) flags.push(['warn', 'Header names a key URL (jku/x5u): the server must ignore it or allowlist it']);
    if (typeof header.kid === 'string' && /[\/\\'";]|\.\./.test(header.kid)) flags.push(['warn', 'kid contains path or quote characters: check for injection']);
    if (payload.exp == null) flags.push(['warn', 'No exp claim: the token never expires']);
    else if (payload.exp < s) flags.push(['bad', 'Token has expired']);
    if (payload.nbf != null && payload.nbf > s) flags.push(['warn', 'Token is not valid yet (nbf in the future)']);
    if (payload.iat != null && payload.iat > s + 300) flags.push(['warn', 'Issued-at time is in the future']);
    return { header, payload, signature: parts[2] || '', flags };
  }

  // ---------- EVTX: normalise winevtx records, name events, run detections ----------
  const val = v => v && typeof v === 'object' && 'Value' in v ? v.Value : v;
  function flat(o, p = '', out = {}) {
    if (o == null || typeof o !== 'object') { if (p) out[p] = typeof o === 'bigint' ? String(o) : o; return out; }
    for (const [k, v] of Object.entries(o)) if (!k.startsWith('xmlns')) flat(v, p ? p + '.' + k : k, out);
    return out;
  }
  function normalizeEvent(r) {
    const E = (r.event && r.event.Event) || {}, S = E.System || {};
    let d = E.EventData != null ? E.EventData : E.UserData;
    // UserData wraps one named element (e.g. LogFileCleared): unwrap it
    if (d && typeof d === 'object' && !E.EventData && Object.keys(d).length === 1) d = Object.values(d)[0];
    const st = S.TimeCreated && S.TimeCreated.SystemTime;
    return {
      rid: Number(r.recordID != null ? r.recordID : S.EventRecordID),
      time: Math.round((typeof st === 'number' ? st : r.timestamp) * 1000),
      id: Number(val(S.EventID)),
      channel: String(S.Channel || ''),
      provider: String((S.Provider && S.Provider.Name) || ''),
      computer: String(S.Computer || ''),
      data: flat(d || {}),
    };
  }

  const EVENT_NAMES = {
    1100: 'Event logging service shut down', 1102: 'Security log cleared', 4608: 'Windows starting up', 4616: 'System time changed',
    4624: 'Successful logon', 4625: 'Failed logon', 4634: 'Logoff', 4647: 'User-initiated logoff', 4648: 'Logon with explicit credentials',
    4672: 'Special privileges assigned to logon', 4688: 'Process created', 4689: 'Process exited', 4697: 'Service installed',
    4698: 'Scheduled task created', 4699: 'Scheduled task deleted', 4702: 'Scheduled task updated', 4719: 'Audit policy changed',
    4720: 'User account created', 4722: 'User account enabled', 4723: 'Password change attempt', 4724: 'Password reset attempt',
    4725: 'User account disabled', 4726: 'User account deleted', 4728: 'Member added to global security group',
    4732: 'Member added to local security group', 4735: 'Local security group changed', 4738: 'User account changed',
    4740: 'User account locked out', 4756: 'Member added to universal security group', 4768: 'Kerberos TGT requested',
    4769: 'Kerberos service ticket requested', 4771: 'Kerberos pre-authentication failed', 4776: 'NTLM credential validation',
    4781: 'Account name changed', 5140: 'Network share accessed', 5145: 'Network share access checked', 7045: 'Service installed',
    7036: 'Service state changed', 4103: 'PowerShell module logging', 4104: 'PowerShell script block logged',
    4907: 'Object audit settings changed', 5061: 'Cryptographic operation', 4799: 'Local group membership enumerated',
    5058: 'Key file operation', 5059: 'Key migration operation', 4798: "User's local group membership enumerated",
    4902: 'Per-user audit policy table created', 4904: 'Security event source registered', 4905: 'Security event source unregistered',
    4731: 'Local security group created', 4733: 'Member removed from local security group', 4727: 'Global security group created',
    4729: 'Member removed from global security group', 4757: 'Member removed from universal security group',
    5024: 'Windows Firewall service started', 5033: 'Windows Firewall driver started', 4696: 'Primary token assigned to process',
    4826: 'Boot configuration data loaded', 4717: 'System security access granted', 4718: 'System security access removed',
    4739: 'Domain policy changed', 5890: 'Object added to COM+ catalog', 4797: 'Blank password check on account',
    4656: 'Handle to object requested', 4663: 'Object accessed', 4657: 'Registry value modified', 4670: 'Object permissions changed',
    4662: 'Operation performed on directory object', 5136: 'Directory object modified', 4741: 'Computer account created',
    4742: 'Computer account changed', 4743: 'Computer account deleted', 4800: 'Workstation locked', 4801: 'Workstation unlocked',
    6005: 'Event log service started', 6006: 'Event log service stopped', 7034: 'Service crashed', 7040: 'Service start type changed',
  };
  const SYSMON = { 1: 'Process created', 3: 'Network connection', 7: 'Image loaded', 8: 'Remote thread created', 10: 'Process accessed',
    11: 'File created', 12: 'Registry key created or deleted', 13: 'Registry value set', 22: 'DNS query' };
  const LOGON_TYPES = { 2: 'Interactive', 3: 'Network', 4: 'Batch', 5: 'Service', 7: 'Unlock', 8: 'Network cleartext',
    9: 'New credentials', 10: 'Remote interactive (RDP)', 11: 'Cached interactive' };

  function eventName(e) {
    if (/sysmon/i.test(e.provider)) return SYSMON[e.id] || '';
    if (e.id === 104) return /eventlog/i.test(e.provider) ? 'Event log cleared' : '';
    return EVENT_NAMES[e.id] || '';
  }

  // One line of the most useful fields, so the table reads without opening each event.
  function eventSummary(e) {
    const d = e.data, parts = [];
    const user = d.TargetUserName || d.SubjectUserName || d.User;
    if (user && user !== '-') parts.push(((d.TargetDomainName || d.SubjectDomainName) ? (d.TargetDomainName || d.SubjectDomainName) + '\\' : '') + user);
    if (d.LogonType != null) parts.push('type ' + d.LogonType + (LOGON_TYPES[d.LogonType] ? ' ' + LOGON_TYPES[d.LogonType] : ''));
    if (d.IpAddress && !/^(-|::1|127\.0\.0\.1)$/.test(d.IpAddress)) parts.push('from ' + d.IpAddress);
    for (const k of ['ServiceName', 'TaskName', 'NewProcessName', 'Image', 'CommandLine', 'ImagePath', 'ShareName', 'QueryName', 'DestinationIp'])
      if (d[k]) parts.push(String(d[k]));
    return parts.join(' · ');
  }

  const SUSPICIOUS_CMD = /\s-e(nc|ncodedcommand)?\s+[a-z0-9+\/=]{16}|frombase64string|downloadstring|invoke-expression|\biex\s*\(|certutil(\.exe)?\s.*-urlcache|bitsadmin(\.exe)?\s.*\/transfer|mshta(\.exe)?\s+https?:|rundll32(\.exe)?\s.*javascript:|vssadmin(\.exe)?\s.*delete\s+shadows|wevtutil(\.exe)?\s+cl\b|-windowstyle\s+hidden|\bwhoami\s+\/all/i;
  const RULES = [
    { level: 'bad', title: 'Event log cleared', why: 'Attackers clear logs to hide activity (MITRE T1070.001).',
      test: e => e.id === 1102 || (e.id === 104 && /eventlog/i.test(e.provider)) },
    { level: 'bad', title: 'Suspicious command line', why: 'Encoded PowerShell, download cradles, LOLBins or shadow copy deletion (T1059, T1105, T1490).',
      test: e => (e.id === 4688 || (e.id === 1 && /sysmon/i.test(e.provider))) && SUSPICIOUS_CMD.test(' ' + (e.data.CommandLine || '')) },
    { level: 'warn', title: 'Logon type 9 via seclogo: possible pass-the-hash', why: 'Matches mimikatz sekurlsa::pth, but also runas /netonly. Check which (T1550.002).',
      test: e => e.id === 4624 && Number(e.data.LogonType) === 9 && /seclogo/i.test(e.data.LogonProcessName || '') },
    { level: 'warn', title: 'New service installed', why: 'A common way to persist or run code as SYSTEM (T1543.003).', test: e => e.id === 7045 || e.id === 4697 },
    { level: 'warn', title: 'Scheduled task created', why: 'Common persistence (T1053.005).', test: e => e.id === 4698 },
    { level: 'warn', title: 'User account created', why: 'Check it was a planned change (T1136).', test: e => e.id === 4720 },
    { level: 'warn', title: 'Member added to a security group', why: 'Privilege escalation if the group is privileged (T1098).', test: e => [4728, 4732, 4756].includes(e.id) },
    { level: 'warn', title: 'Audit policy changed', why: 'Can be used to stop logging (T1562.002).', test: e => e.id === 4719 },
    { level: 'warn', title: 'Account locked out', why: 'Often follows password guessing.', test: e => e.id === 4740 },
    { level: 'info', title: 'Remote desktop logon', why: 'Confirm each RDP source is expected (T1021.001).', test: e => e.id === 4624 && Number(e.data.LogonType) === 10 },
    { level: 'info', title: 'Logon with explicit credentials', why: 'runas or credential use by a process; check for lateral movement (T1078).', test: e => e.id === 4648 },
  ];

  function detect(events, failThreshold = 10, sprayUsers = 5) {
    const out = [];
    for (const r of RULES) {
      const hits = events.filter(r.test);
      if (hits.length) out.push({ level: r.level, title: r.title, why: r.why, rids: hits.map(e => e.rid) });
    }
    // Failed logons grouped by source IP: many users = spraying, many tries = brute force; a later success is worse.
    const byIp = new Map();
    for (const e of events) if (e.id === 4625) {
      const ip = e.data.IpAddress && e.data.IpAddress !== '-' ? e.data.IpAddress : 'local';
      if (!byIp.has(ip)) byIp.set(ip, []);
      byIp.get(ip).push(e);
    }
    for (const [ip, fails] of byIp) {
      const users = unique(fails.map(e => String(e.data.TargetUserName || '?').toLowerCase()));
      const lastFail = Math.max(...fails.map(e => e.time));
      const rids = fails.map(e => e.rid);
      if (users.length >= sprayUsers) out.push({ level: 'bad', title: `Password spray from ${ip}: ${fails.length} failures across ${users.length} accounts`, why: 'One source trying many accounts (T1110.003).', rids });
      else if (fails.length >= failThreshold) out.push({ level: 'bad', title: `Brute force from ${ip}: ${fails.length} failed logons for ${users.join(', ')}`, why: 'Repeated password guessing (T1110.001).', rids });
      else continue;
      const win = events.filter(e => e.id === 4624 && e.data.IpAddress === ip && e.time >= lastFail - 3600e3);
      if (win.length) out.push({ level: 'bad', title: `Successful logon from ${ip} after the failures`, why: 'The guessing may have worked. Check the account right away.', rids: win.map(e => e.rid) });
    }
    const rank = { bad: 0, warn: 1, info: 2 };
    return out.sort((a, b) => rank[a.level] - rank[b.level]);
  }

  // ---------- Timeline: find a timestamp in any log line ----------
  const MON = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
  const tz = z => !z || /^z$/i.test(z) ? 0 : (z[0] === '-' ? -1 : 1) * (+z.slice(1, 3) * 60 + +z.replace(':', '').slice(3, 5)) * 60e3;
  const utc = (y, mo, d, h, mi, s, frac) => Date.UTC(+y, +mo, +d, +h, +mi, +s, frac ? Math.round(parseFloat(frac) * 1000) : 0);
  // Lines without a zone are read as UTC. shortcut: no per-source zone setting yet; add one if users mix local-time logs
  const TIME_FORMATS = [
    [/(\d{4})[-\/](\d{2})[-\/](\d{2})[T ](\d{2}):(\d{2}):(\d{2})(\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?/i,
      m => utc(m[1], m[2] - 1, m[3], m[4], m[5], m[6], m[7]) - tz(m[8])],
    [/\[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})\s*([+-]\d{4})?\]/,
      m => MON[m[2].toLowerCase()] == null ? NaN : utc(m[3], MON[m[2].toLowerCase()], m[1], m[4], m[5], m[6]) - tz(m[7])],
    // US style as in Windows exports: month first. shortcut: day-first dates are misread; add a toggle if EU users ask
    [/\b(\d{1,2})\/(\d{1,2})\/(\d{4}),?\s+(\d{1,2}):(\d{2}):(\d{2})(\.\d+)?\s*([AP]M)?/i,
      m => utc(m[3], m[1] - 1, m[2], m[8] ? (+m[4] % 12) + (/pm/i.test(m[8]) ? 12 : 0) : +m[4], m[5], m[6], m[7])],
    [/^(?:<\d+>)?\s*([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})/,
      (m, year) => MON[m[1].toLowerCase()] == null ? NaN : utc(year, MON[m[1].toLowerCase()], m[2], m[3], m[4], m[5])],
    [/^\s*"?(1\d{9}(?:\.\d+)?|1\d{12})(?!\d)/, m => m[1].includes('.') || m[1].length === 10 ? Math.round(parseFloat(m[1]) * 1000) : +m[1]],
  ];
  function parseTime(line, year = new Date().getUTCFullYear()) {
    for (const [re, fn] of TIME_FORMATS) {
      const m = re.exec(line);
      if (m) { const t = fn(m, year); if (!isNaN(t)) return t; }
    }
    return null;
  }
  // Text may hold several sources, each starting with "==> name <==" (the header `tail -n +1 a.log b.log` prints).
  function parseTimeline(text, year) {
    const rows = [], skipped = [];
    let src = 'pasted', n = 0;
    for (const line of String(text).replace(/\r\n?/g, '\n').split('\n')) {
      const h = /^==>\s*(.+?)\s*<==$/.exec(line.trim());
      if (h) { src = h[1]; continue; }
      if (!line.trim()) continue;
      const t = parseTime(line, year);
      if (t == null) skipped.push(line); else rows.push({ t, src, line, n: n++ });
    }
    rows.sort((a, b) => a.t - b.t || a.n - b.n);
    return { rows, skipped };
  }

  // Search for every indicator at once in a SIEM. Hashes and CVEs are matched as plain strings too.
  function siemQuery(iocs, flavor) {
    const vals = unique(Object.values(iocs).flat()).map(v => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"');
    if (!vals.length) return '';
    return flavor === 'kql' ? 'search ' + vals.join(' or ') : 'index=* (' + vals.join(' OR ') + ')';
  }

  const AG = { siemQuery, parseHeaders, extractIOCs, refang, defang, toCSV, hashBuffer, decodeJWT, domainOf,
    normalizeEvent, eventName, eventSummary, detect, LOGON_TYPES, parseTime, parseTimeline, csvRow };
  if (typeof module !== 'undefined') module.exports = AG; else root.AG = AG;
})(this);
