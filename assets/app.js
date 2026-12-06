{
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const flagList = f => f.length
  ? '<ul class="flags">' + f.map(([lvl, msg]) => `<li class="${esc(lvl)}">${esc(msg)}</li>`).join('') + '</ul>'
  : '<p class="ok">No red flags found.</p>';
const when = t => t == null ? '' : new Date(t).toLocaleString();
const dur = s => s == null ? '' : (s < 0 ? '−' : '+') + (Math.abs(s) < 60 ? Math.abs(s) + 's' : Math.floor(Math.abs(s) / 60) + 'm ' + Math.abs(s) % 60 + 's');

const utcTime = t => new Date(t).toISOString().replace('T', ' ').slice(0, 19);

async function copy(btn, text) {
  const old = btn.textContent;
  try { await navigator.clipboard.writeText(text); btn.textContent = 'Copied'; }
  catch { btn.textContent = 'Copy blocked: select and copy by hand'; }
  setTimeout(() => btn.textContent = old, 1600);
}


if ($('#h-in')) {
// ---- Email headers ----
function runHeader() {
  const out = $('#h-out'), v = $('#h-in').value;
  if (!v.trim()) { out.innerHTML = '<p class="empty">Paste headers on the left to see the analysis.</p>'; return; }
  const r = AG.parseHeaders(v);
  if (!r.count) { out.innerHTML = '<p class="empty">No headers found. Paste the raw "Name: value" lines.</p>'; return; }
  const pill = k => `<div class="pill ${esc(r.auth[k])}"><small>${k.toUpperCase()}</small><strong>${esc(r.auth[k])}</strong></div>`;
  const kv = [['From', r.from], ['Return-Path', r.returnPath], ['Reply-To', r.replyTo], ['DKIM signer', r.dkimDomain], ['Subject', r.subject], ['Date', r.date], ['Message-ID', r.messageId]]
    .filter(x => x[1]).map(([k, v]) => `<tr><td>${k}</td><td class="mono">${esc(v)}</td></tr>`).join('');
  const hops = r.hops.map(h => `<tr><td class="num">${h.n}</td><td class="mono" data-l="From">${esc(h.from)}${h.ip && !h.from.includes(h.ip) ? ' <span style="color:var(--mute)">[' + esc(h.ip) + ']</span>' : ''}</td><td class="mono" data-l="By">${esc(h.by)}</td><td data-l="Time">${esc(when(h.time))}</td><td class="num ${h.delay < 0 ? 'neg' : ''}" data-l="Delay">${esc(dur(h.delay))}</td></tr>`).join('');
  out.innerHTML = `<h2>Authentication</h2><div class="pills">${pill('spf')}${pill('dkim')}${pill('dmarc')}</div>
    <h2>Findings</h2>${flagList(r.flags)}
    <h2>Sender details</h2><table class="kv">${kv}</table>
    <h2 style="margin-top:16px">Delivery path, first hop at the top (${r.hops.length})</h2>
    ${r.hops.length ? `<table class="stack"><thead><tr><th class="num">#</th><th>From</th><th>By</th><th>Time</th><th class="num">Delay</th></tr></thead><tbody>${hops}</tbody></table>` : '<p class="empty">No Received headers.</p>'}`;
}
$('#h-in').addEventListener('input', runHeader);
async function loadEml(file) {
  if (!file) return;
  // shortcut: reads the first 1 MB only; headers sit at the top, attachments after them are not needed
  $('#h-in').value = await file.slice(0, 1048576).text();
  runHeader();
}
$('#h-file').addEventListener('change', e => { loadEml(e.target.files[0]); e.target.value = ''; });
$('#h-in').addEventListener('dragover', e => e.preventDefault());
$('#h-in').addEventListener('drop', e => { if (e.dataTransfer.files.length) { e.preventDefault(); loadEml(e.dataTransfer.files[0]); } });
$('#h-clear').addEventListener('click', () => { $('#h-in').value = ''; runHeader(); $('#h-in').focus(); });
runHeader();
}

if ($('#i-in')) {
// ---- IOCs ----
const LABEL = { url: 'URLs', domain: 'Domains', ipv4: 'IPv4 addresses', email: 'Email addresses', md5: 'MD5', sha1: 'SHA-1', sha256: 'SHA-256', cve: 'CVEs' };
const FANGABLE = /^(url|domain|ipv4|email)$/;
let iocs = {};
const shown = (type, v) => $('#i-defang').checked && FANGABLE.test(type) ? AG.defang(v) : v;
function runIOC() {
  iocs = AG.extractIOCs($('#i-in').value);
  const groups = Object.entries(iocs).filter(([, v]) => v.length);
  $('#i-out').innerHTML = groups.length
    ? groups.map(([t, v]) => `<div class="group"><h3>${LABEL[t]} <span>${v.length}</span></h3><ul>${v.map(x => `<li>${esc(shown(t, x))}</li>`).join('')}</ul></div>`).join('')
    : '<p class="empty">No indicators found yet.</p>';
}
$('#i-in').addEventListener('input', runIOC);
$('#i-defang').addEventListener('change', runIOC);
$('#i-clear').addEventListener('click', () => { $('#i-in').value = ''; runIOC(); $('#i-in').focus(); });
$('#i-copy').addEventListener('click', e => copy(e.currentTarget, Object.entries(iocs).flatMap(([t, v]) => v.map(x => shown(t, x))).join('\n')));
$('#i-csv').addEventListener('click', e => copy(e.currentTarget, AG.toCSV(iocs, $('#i-defang').checked)));
$('#i-spl').addEventListener('click', e => copy(e.currentTarget, AG.siemQuery(iocs, 'splunk')));
$('#i-kql').addEventListener('click', e => copy(e.currentTarget, AG.siemQuery(iocs, 'kql')));
runIOC();
}

if ($('#f-in')) {
// ---- Evidence hasher ----
const files = [];
const size = b => b < 1024 ? b + ' B' : b < 1048576 ? (b / 1024).toFixed(1) + ' KB' : (b / 1048576).toFixed(1) + ' MB';
function renderFiles() {
  $('#f-list').innerHTML = files.map(f => `<div class="group"><h3>${esc(f.name)} <span>${esc(size(f.size))}</span></h3>
    ${f.hashes ? `<table class="kv">${Object.entries(f.hashes).map(([a, h]) => `<tr><td>${a}</td><td class="mono">${h}</td></tr>`).join('')}</table>`
      : f.error ? `<p class="neg">${esc(f.error)}</p>` : '<p class="empty" style="padding:4px 0">Hashing…</p>'}</div>`).join('');
  const done = files.filter(f => f.hashes);
  $('#f-rec').hidden = !done.length;
  if (!done.length) return;
  const v = id => $(id).value.trim() || '(not given)';
  $('#f-text').textContent = [
    'CHAIN OF CUSTODY RECORD',
    `Case ID:    ${v('#c-case')}`, `Exhibit:    ${v('#c-item')}`, `Examiner:   ${v('#c-who')}`, `Notes:      ${v('#c-note')}`,
    `Hashed at:  ${new Date().toISOString()} (UTC), in-browser with Web Crypto (Airgap)`, '',
    ...done.flatMap((f, i) => [`[${i + 1}] ${f.name}`, `    Size:          ${f.size} bytes`, `    Last modified: ${new Date(f.modified).toISOString()} (UTC)`,
      ...Object.entries(f.hashes).map(([a, h]) => `    ${(a + ':').padEnd(15)}${h}`), '']),
    'Received by: ____________________   Date/time: ______________   Signature: ______________',
  ].join('\n');
}
async function addFiles(list) {
  for (const file of list) {
    const f = { name: file.name, size: file.size, modified: file.lastModified };
    files.push(f); renderFiles();
    try { f.hashes = await AG.hashBuffer(await file.arrayBuffer()); }
    catch { f.error = 'Could not read this file. It may be too large for in-browser hashing.'; }
    renderFiles();
  }
}
$('#f-in').addEventListener('change', e => { addFiles([...e.target.files]); e.target.value = ''; });
const drop = $('#drop');
drop.addEventListener('dragover', e => { e.preventDefault(); drop.style.borderColor = 'var(--acc)'; });
drop.addEventListener('dragleave', () => drop.style.borderColor = '');
drop.addEventListener('drop', e => { e.preventDefault(); drop.style.borderColor = ''; addFiles([...e.dataTransfer.files]); });
for (const el of document.querySelectorAll('.fld')) el.addEventListener('input', renderFiles);
$('#f-copy').addEventListener('click', e => copy(e.currentTarget, $('#f-text').textContent));
}

if ($('#j-in')) {
// ---- JWT ----
function runJWT() {
  const out = $('#j-out'), v = $('#j-in').value.trim();
  if (!v) { out.innerHTML = '<p class="empty">Paste a token on the left.</p>'; return; }
  let r;
  try { r = AG.decodeJWT(v); } catch (err) { out.innerHTML = `<p class="neg">${esc(err.message)}</p>`; return; }
  const times = ['iat', 'nbf', 'exp'].filter(k => typeof r.payload[k] === 'number')
    .map(k => `<tr><td>${{ iat: 'Issued', nbf: 'Not before', exp: 'Expires' }[k]}</td><td>${esc(when(r.payload[k] * 1000))}</td></tr>`).join('');
  out.innerHTML = `<h2>Findings</h2>${flagList(r.flags)}
    ${times ? `<h2>Times (your local time)</h2><table class="kv">${times}</table>` : ''}
    <h2 style="margin-top:16px">Header</h2><pre class="mono">${esc(JSON.stringify(r.header, null, 2))}</pre>
    <h2 style="margin-top:16px">Payload</h2><pre class="mono">${esc(JSON.stringify(r.payload, null, 2))}</pre>`;
}
$('#j-in').addEventListener('input', runJWT);
$('#j-clear').addEventListener('click', () => { $('#j-in').value = ''; runJWT(); $('#j-in').focus(); });
runJWT();
}

if ($('#e-in')) {
// ---- EVTX viewer ----
let events = [], findings = [], evFilter = {}, evShown = 500, evRows = [];
const evText = e => e._h || (e._h = [e.id, AG.eventName(e), e.computer, e.channel, e.src, ...Object.values(e.data)].join(' ').toLowerCase());

function setEvents(list) {
  events = list.sort((a, b) => a.time - b.time);
  events.forEach((e, i) => e.key = i);
  // detect() reports rids; hand it list positions so findings stay unique across several files
  findings = AG.detect(events.map(e => ({ ...e, rid: e.key })));
  setEvFilter({});
}
function setEvFilter(f) { evFilter = { rids: null, id: null, f: null, label: '', ...f }; evShown = 500; renderSide(); renderEvents(); }

function renderSide() {
  $('#e-find').innerHTML = !events.length ? '<p class="empty">Open a log to run the checks.</p>' : findings.length
    ? findings.map((f, i) => `<button type="button" class="find ${f.level}" data-f="${i}" aria-pressed="${evFilter.f === i}">${esc(f.title)} <b>(${f.rids.length})</b><small>${esc(f.why)}</small></button>`).join('')
    : '<p class="ok">No known attack patterns found. That does not prove the host is clean.</p>';
  const count = new Map(), first = new Map();
  for (const e of events) { count.set(e.id, (count.get(e.id) || 0) + 1); if (!first.has(e.id)) first.set(e.id, e); }
  const top = [...count].sort((a, b) => b[1] - a[1]).slice(0, 12), max = top.length ? top[0][1] : 1;
  $('#e-ids').innerHTML = top.map(([id, n]) => `<button type="button" class="idrow" data-id="${id}"><span>${id}</span><span><small style="display:block;font-size:13px">${esc(AG.eventName(first.get(id)) || 'Unnamed event')}</small><i style="width:${Math.max(2, n / max * 100)}%"></i></span><span>${n.toLocaleString()}</span></button>`).join('');
}

function renderEvents() {
  const q = $('#e-q').value.trim().toLowerCase(), t = $('#e-table');
  evRows = events.filter(e => (!evFilter.rids || evFilter.rids.has(e.key)) && (evFilter.id == null || e.id === evFilter.id) && (!q || evText(e).includes(q)));
  $('#e-count').textContent = events.length ? `${evRows.length.toLocaleString()} of ${events.length.toLocaleString()} events${evFilter.label ? ' · ' + evFilter.label : ''}. Select a row for every field.` : '';
  $('#e-more').hidden = evRows.length <= evShown;
  if (!events.length) { t.innerHTML = '<tbody><tr><td class="empty">Open an .evtx file, or load the demo events to see how it works.</td></tr></tbody>'; return; }
  t.innerHTML = '<thead><tr><th>Time (UTC)</th><th class="num">ID</th><th>Event</th><th>Details</th></tr></thead><tbody>' +
    evRows.slice(0, evShown).map((e, i) => `<tr class="r" data-i="${i}" tabindex="0"><td class="tm" data-l="Time">${utcTime(e.time)}</td><td class="num" data-l="ID">${e.id}</td><td data-l="Event">${esc(AG.eventName(e))}</td><td class="mono" data-l="Details">${esc(AG.eventSummary(e))}</td></tr>`).join('') + '</tbody>';
}

function toggleDetail(tr) {
  if (!tr) return;
  const next = tr.nextElementSibling;
  if (next && next.classList.contains('d')) { next.remove(); return; }
  const e = evRows[+tr.dataset.i];
  const kv = [['Record ID', e.rid], ['Computer', e.computer], ['Channel', e.channel], ['Provider', e.provider], ['File', e.src], ...Object.entries(e.data)]
    .filter(x => x[1] !== '' && x[1] != null);
  tr.insertAdjacentHTML('afterend', `<tr class="d"><td class="det" colspan="4"><table class="kv">${kv.map(([k, v]) => `<tr><td>${esc(k)}</td><td class="mono">${esc(v)}</td></tr>`).join('')}</table></td></tr>`);
}

// shortcut: parses on the main thread (about 50k events/s); move to a Web Worker if very large logs freeze the tab
async function loadEvtx(list) {
  const st = $('#e-status'), added = [], notes = [];
  for (const file of list) {
    try {
      if (new TextDecoder().decode(await file.slice(0, 7).arrayBuffer()) !== 'ElfFile') throw new Error('not an EVTX file');
      const src = { size: file.size, readAt: async (o, n) => WinEvtx.Buffer.from(await file.slice(o, o + n).arrayBuffer()) };
      let n = 0;
      for await (const r of WinEvtx.parseEvtxFileAsync(src)) {
        const e = AG.normalizeEvent(r); e.src = file.name; added.push(e);
        if (++n % 2000 === 0) { st.textContent = `Reading ${file.name}: ${n.toLocaleString()} events…`; await new Promise(res => setTimeout(res)); }
      }
      notes.push(`${file.name}: ${n.toLocaleString()} events`);
    } catch (err) { notes.push(`${file.name}: could not read (${err.message})`); }
    st.textContent = notes.join(' · ');
  }
  if (added.length) setEvents(events.filter(e => !e.demo).concat(added));
}

// Made-up attack story so the viewer opens mid-use: spray, success, recon, encoded PowerShell, persistence, log clear.
function demoEvents() {
  const base = Date.UTC(2026, 11, 3, 14, 0, 0), out = [];
  const add = (min, id, data, channel = 'Security', provider = 'Microsoft-Windows-Security-Auditing') =>
    out.push({ rid: 81200 + out.length, time: base + Math.round(min * 60e3), id, channel, provider, computer: 'FIN-WS-0412.corp.example', data, src: 'demo', demo: true });
  add(2, 4624, { TargetDomainName: 'CORP', TargetUserName: 'jdoe', LogonType: 2, IpAddress: '-' });
  add(3, 4688, { SubjectUserName: 'jdoe', NewProcessName: 'C:\\Windows\\System32\\notepad.exe', CommandLine: 'notepad.exe' });
  ['administrator', 'admin', 'svc_backup', 'jdoe', 'finance', 'helpdesk', 'backup', 'test'].forEach((u, k) =>
    add(10 + k / 10, 4625, { TargetUserName: u, LogonType: 3, IpAddress: '203.0.113.50', Status: '0xc000006d' }));
  add(12, 4624, { TargetDomainName: 'CORP', TargetUserName: 'svc_backup', LogonType: 3, IpAddress: '203.0.113.50', LogonProcessName: 'NtLmSsp' });
  add(12.1, 4672, { SubjectDomainName: 'CORP', SubjectUserName: 'svc_backup', PrivilegeList: 'SeDebugPrivilege SeBackupPrivilege' });
  add(14, 4688, { SubjectUserName: 'svc_backup', NewProcessName: 'C:\\Windows\\System32\\whoami.exe', CommandLine: 'whoami /all' });
  add(15, 4688, { SubjectUserName: 'svc_backup', NewProcessName: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', CommandLine: 'powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA' });
  add(16, 4624, { TargetDomainName: 'CORP', TargetUserName: 'svc_backup', LogonType: 9, LogonProcessName: 'seclogo', IpAddress: '::1' });
  add(17, 4720, { SubjectUserName: 'svc_backup', TargetUserName: 'support_tmp' });
  add(17.2, 4732, { SubjectUserName: 'svc_backup', MemberName: 'CN=support_tmp,CN=Users,DC=corp,DC=example', TargetUserName: 'Administrators' });
  add(18, 7045, { ServiceName: 'UpdaterSvc', ImagePath: 'C:\\ProgramData\\upd.exe', StartType: 'auto start', AccountName: 'LocalSystem' }, 'System', 'Service Control Manager');
  add(19, 4698, { SubjectUserName: 'svc_backup', TaskName: '\\Microsoft\\Windows\\UpdateCheck' });
  add(20, 4634, { TargetUserName: 'svc_backup', LogonType: 3 });
  add(21, 1102, { SubjectDomainName: 'CORP', SubjectUserName: 'svc_backup' }, 'Security', 'Microsoft-Windows-Eventlog');
  return out;
}
function loadDemo() { setEvents(demoEvents()); $('#e-status').textContent = 'Showing made-up demo events. Open your own .evtx files to replace them.'; }

$('#e-in').addEventListener('change', e => { loadEvtx([...e.target.files]); e.target.value = ''; });
const eDrop = $('#e-drop');
eDrop.addEventListener('dragover', e => { e.preventDefault(); eDrop.style.borderColor = 'var(--acc)'; });
eDrop.addEventListener('dragleave', () => eDrop.style.borderColor = '');
eDrop.addEventListener('drop', e => { e.preventDefault(); eDrop.style.borderColor = ''; loadEvtx([...e.dataTransfer.files]); });
$('#e-demo').addEventListener('click', loadDemo);
$('#e-find').addEventListener('click', e => {
  const b = e.target.closest('.find'); if (!b) return;
  const i = +b.dataset.f;
  evFilter.f === i ? setEvFilter({}) : setEvFilter({ rids: new Set(findings[i].rids), f: i, label: findings[i].title });
});
$('#e-ids').addEventListener('click', e => { const b = e.target.closest('.idrow'); if (b) setEvFilter({ id: +b.dataset.id, label: 'Event ID ' + b.dataset.id }); });
$('#e-all').addEventListener('click', () => { $('#e-q').value = ''; setEvFilter({}); });
$('#e-q').addEventListener('input', () => { evShown = 500; renderEvents(); });
$('#e-more').addEventListener('click', () => { evShown += 500; renderEvents(); });
$('#e-table').addEventListener('click', e => toggleDetail(e.target.closest('tr.r')));
$('#e-table').addEventListener('keydown', e => { if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('tr.r')) { e.preventDefault(); toggleDetail(e.target); } });
$('#e-csv').addEventListener('click', e => copy(e.currentTarget, [AG.csvRow(['time_utc', 'record_id', 'event_id', 'event', 'computer', 'channel', 'file', 'details']),
  ...evRows.map(x => AG.csvRow([utcTime(x.time), x.rid, x.id, AG.eventName(x), x.computer, x.channel, x.src, AG.eventSummary(x)]))].join('\n')));
$('#e-tl').addEventListener('click', () => {
  // Hand the rows to the timeline page in this tab only; nothing leaves the browser.
  const rows = evRows.map(x => ({ t: x.time, src: x.demo ? 'EVTX demo' : x.src, line: `${x.id} ${AG.eventName(x)} | ${AG.eventSummary(x)}` }));
  try { sessionStorage.setItem('dfirbench-timeline', JSON.stringify(rows)); location.href = '/log-timeline-builder/'; }
  catch { $('#e-status').textContent = 'Too many events to hand over. Filter first, then send to the timeline.'; }
});
loadDemo();
}

if ($('#t-in')) {
// ---- Timeline builder ----
let tlExtra = [], tlRows = [], tlShown = 1000;
try { tlExtra = JSON.parse(sessionStorage.getItem('dfirbench-timeline') || '[]'); sessionStorage.removeItem('dfirbench-timeline'); } catch { tlExtra = []; }
const span = ms => { const m = Math.round(ms / 60e3); return m < 60 ? m + ' min' : m < 1440 ? Math.floor(m / 60) + 'h ' + m % 60 + 'm' : Math.floor(m / 1440) + 'd ' + Math.floor(m % 1440 / 60) + 'h'; };
$('#t-year').value = new Date().getUTCFullYear();
function runTimeline() {
  const y = $('#t-year').value.trim(), year = /^\d{4}$/.test(y) ? +y : new Date().getUTCFullYear();
  const { rows, skipped } = AG.parseTimeline($('#t-in').value, year);
  const all = rows.concat(tlExtra).sort((a, b) => a.t - b.t);
  const q = $('#t-q').value.trim().toLowerCase(), gap = +$('#t-gap').value, t = $('#t-table');
  tlRows = q ? all.filter(r => (r.src + ' ' + r.line).toLowerCase().includes(q)) : all;
  $('#t-count').textContent = all.length ? `${tlRows.length.toLocaleString()} of ${all.length.toLocaleString()} lines` +
    (tlExtra.length ? ` · ${tlExtra.length.toLocaleString()} from the EVTX viewer` : '') +
    (skipped.length ? ` · ${skipped.length.toLocaleString()} without a readable timestamp were left out` : '') : '';
  $('#t-more').hidden = tlRows.length <= tlShown;
  if (!all.length) { t.innerHTML = `<tbody><tr><td class="empty">${skipped.length ? `None of the ${skipped.length} lines has a timestamp this tool reads.` : 'Paste log lines on the left.'}</td></tr></tbody>`; return; }
  let html = '<thead><tr><th>Time (UTC)</th><th>Source</th><th>Line</th></tr></thead><tbody>';
  tlRows.slice(0, tlShown).forEach((r, i) => {
    const prev = tlRows[i - 1];
    if (gap && prev && r.t - prev.t > gap) html += `<tr class="gap"><td colspan="3">${span(r.t - prev.t)} with no events</td></tr>`;
    html += `<tr><td class="tm" data-l="Time">${utcTime(r.t)}</td><td data-l="Source"><span class="src">${esc(r.src)}</span></td><td class="mono" data-l="Line">${esc(r.line)}</td></tr>`;
  });
  t.innerHTML = html + '</tbody>';
}
for (const id of ['#t-in', '#t-q', '#t-year']) $(id).addEventListener('input', () => { tlShown = 1000; runTimeline(); });
$('#t-gap').addEventListener('change', runTimeline);
$('#t-more').addEventListener('click', () => { tlShown += 1000; runTimeline(); });
$('#t-clear').addEventListener('click', () => { $('#t-in').value = ''; tlExtra = []; runTimeline(); $('#t-in').focus(); });
$('#t-csv').addEventListener('click', e => copy(e.currentTarget, [AG.csvRow(['time_utc', 'source', 'line']), ...tlRows.map(r => AG.csvRow([utcTime(r.t), r.src, r.line]))].join('\n')));
runTimeline();
}
}
