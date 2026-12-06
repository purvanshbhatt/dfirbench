// Run: node test.js
const assert = require('node:assert/strict');
const AG = require('./lib.js');

// Email headers: misaligned Return-Path / Reply-To, DMARC fail, folded lines, body ignored
const h = AG.parseHeaders(`Received: from mail.example.org (mail.example.org [198.51.100.7])
\tby mx.example.com; Thu, 3 Dec 2026 10:00:05 +0000 (UTC)
Received: from [203.0.113.9] by mail.example.org; Thu, 3 Dec 2026 10:00:01 +0000
Authentication-Results: mx.example.com; spf=pass smtp.mailfrom=example.net;
 dkim=pass header.d=example.net; dmarc=fail header.from=example.com
DKIM-Signature: v=1; a=rsa-sha256; d=example.net; s=s1; b=abc
From: Billing <billing@example.com>
Return-Path: <bounce@example.net>
Reply-To: pay@example.org
Subject: Invoice

Body-Line: should not count`);
assert.deepEqual(h.auth, { spf: 'pass', dkim: 'pass', dmarc: 'fail' });
assert.equal(h.hops.length, 2);
assert.equal(h.hops[0].ip, '203.0.113.9');
assert.equal(h.hops[1].delay, 4);
assert.equal(h.hops[1].by, 'mx.example.com');
assert.equal(h.dkimDomain, 'example.net');
assert.ok(h.flags.some(f => /Return-Path/.test(f[1])));
assert.ok(h.flags.some(f => /Replies go to example\.org/.test(f[1])));
assert.ok(h.flags.some(f => f[0] === 'bad' && /DMARC/.test(f[1])));
assert.equal(h.subject, 'Invoice');
assert.equal(AG.parseHeaders('From: a@sub.example.com\nReturn-Path: <b@example.com>').flags.filter(f => /Return-Path/.test(f[1])).length, 0);

// IOCs: refang, no file names as domains, no email local parts as domains, hashes split by length
const i = AG.extractIOCs(`beacon to hxxps://evil[.]example[.]net/p.php, then 203.0.113[.]5.
dropped payload.exe and notes.txt; mail from john.smith[@]corp.example
md5 900150983cd24fb0d6963f7d28e17f72 sha1 a9993e364706816aba3e25717850c26c9cd0d89d
sha256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad cve-2024-3400. bad ip 999.1.1.1`);
assert.deepEqual(i.url, ['https://evil.example.net/p.php']);
assert.deepEqual(i.ipv4, ['203.0.113.5']);
assert.deepEqual(i.email, ['john.smith@corp.example']);
assert.ok(i.domain.includes('evil.example.net') && i.domain.includes('corp.example'));
assert.ok(!i.domain.some(d => /payload|notes|john\.smith/.test(d)));
assert.equal(i.md5.length, 1); assert.equal(i.sha1.length, 1); assert.equal(i.sha256.length, 1);
assert.deepEqual(i.cve, ['CVE-2024-3400']);
assert.equal(AG.defang('https://a.b/c'), 'hxxps://a[.]b/c');
assert.match(AG.toCSV({ url: ['=cmd|x'] }), /"'=cmd\|x"/);

assert.equal(AG.siemQuery({ ipv4: ['203.0.113.5'], url: ['https://a.b/"x'] }, 'splunk'), 'index=* ("203.0.113.5" OR "https://a.b/\\"x")');
assert.equal(AG.siemQuery({ ipv4: ['203.0.113.5'], md5: [] }, 'kql'), 'search "203.0.113.5"');
assert.equal(AG.siemQuery({ ipv4: [] }, 'kql'), '');

// JWT
const j = AG.decodeJWT('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbmFseXN0LTQyIiwicm9sZSI6ImFkbWluIiwiaXNzIjoiaHR0cHM6Ly9zc28uZXhhbXBsZS5jb20iLCJpYXQiOjE3NjQ5MDAwMDAsImV4cCI6MTc2NDkwMzYwMH0.MZ-rId1hsL8d4UXg7QBEFZgpfakOuR9qxHdaBcGHYws');
assert.equal(j.payload.sub, 'analyst-42');
assert.ok(j.flags.some(f => /expired/.test(f[1])));
const none = Buffer.from('{"alg":"none"}').toString('base64url') + '.' + Buffer.from('{"a":1}').toString('base64url') + '.';
assert.ok(AG.decodeJWT(none).flags.some(f => f[0] === 'bad' && /none/.test(f[1])));
assert.throws(() => AG.decodeJWT('not-a-token'));

// EVTX: normalise the shape winevtx produces, then run detections
const rec = (rid, id, t, data, extra = {}) => AG.normalizeEvent({ recordID: rid, timestamp: t, event: { Event: {
  System: { Provider: { Name: extra.provider || 'Microsoft-Windows-Security-Auditing' }, EventID: { Value: id }, Channel: 'Security',
    Computer: 'PC01', TimeCreated: { SystemTime: t } }, ...(extra.userData ? { UserData: { LogFileCleared: data } } : { EventData: data }) } } });
const cleared = rec(1, 1102, 1000, { 'xmlns:a': 'x', SubjectUserName: 'user01', SubjectLogonId: 25852021n }, { userData: true });
assert.equal(cleared.data.SubjectUserName, 'user01');
assert.equal(cleared.data.SubjectLogonId, '25852021');
assert.ok(!('xmlns:a' in cleared.data));
assert.equal(cleared.time, 1000000);
assert.equal(AG.eventName(cleared), 'Security log cleared');
assert.equal(AG.eventName(rec(9, 1, 1, {}, { provider: 'Microsoft-Windows-Sysmon' })), 'Process created');
const ev = [cleared,
  rec(2, 4624, 1100, { TargetUserName: 'user01', LogonType: 9, LogonProcessName: 'seclogo' }),
  rec(3, 4688, 1200, { NewProcessName: 'powershell.exe', CommandLine: 'powershell -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA' }),
  rec(4, 4688, 1201, { NewProcessName: 'notepad.exe', CommandLine: 'notepad.exe C:\\notes\\encoder.txt' }),
  ...Array.from({ length: 6 }, (_, k) => rec(10 + k, 4625, 500 + k, { TargetUserName: 'u' + k, IpAddress: '203.0.113.50' })),
  rec(20, 4624, 600, { TargetUserName: 'u3', LogonType: 3, IpAddress: '203.0.113.50' }),
  ...Array.from({ length: 3 }, (_, k) => rec(30 + k, 4625, 700 + k, { TargetUserName: 'bob', IpAddress: '198.51.100.9' })),
];
const found = AG.detect(ev);
const has = re => found.find(f => re.test(f.title));
assert.deepEqual(has(/log cleared/).rids, [1]);
assert.deepEqual(has(/pass-the-hash/).rids, [2]);
assert.deepEqual(has(/command line/).rids, [3]);
assert.match(has(/spray/).title, /6 failures across 6 accounts/);
assert.deepEqual(has(/after the failures/).rids, [20]);
assert.ok(!has(/198\.51\.100\.9/), '3 failures is below the threshold');
assert.equal(found[0].level, 'bad');
assert.match(AG.eventSummary(ev[1]), /user01 · type 9 New credentials/);

// Timeline: every supported timestamp format, zones, sources, sort order
const T = s => new Date(AG.parseTime(s, 2026)).toISOString();
assert.equal(T('2026-12-03T14:20:01Z sshd'), '2026-12-03T14:20:01.000Z');
assert.equal(T('2026-12-03 09:20:01.250-05:00 x'), '2026-12-03T14:20:01.250Z');
assert.equal(T('10.0.0.5 - - [03/Dec/2026:14:20:01 +0100] "GET /"'), '2026-12-03T13:20:01.000Z');
assert.equal(T('Dec  3 14:20:01 web01 sshd[22]: Failed password'), '2026-12-03T14:20:01.000Z');
assert.equal(T('<34>Dec 3 14:20:01 fw01 deny'), '2026-12-03T14:20:01.000Z');
assert.equal(T('12/3/2026 2:20:01 PM,4624'), '2026-12-03T14:20:01.000Z');
assert.equal(T('12/3/2026 12:05:00 AM,x'), '2026-12-03T00:05:00.000Z');
assert.equal(T('12/3/2026 14:20:01,x'), '2026-12-03T14:20:01.000Z');
assert.equal(T('1764771601 conn open'), '2025-12-03T14:20:01.000Z');
assert.equal(T('1764771601123,evt'), '2025-12-03T14:20:01.123Z');
assert.equal(AG.parseTime('no time here 42'), null);
const tl = AG.parseTimeline('==> auth.log <==\nDec  3 14:20:05 b\nnoise\n\n==> web.log <==\n2026-12-03T14:20:01Z a\n2026-12-03T14:20:05Z c', 2026);
assert.deepEqual(tl.rows.map(r => r.line.slice(-1) + '@' + r.src), ['a@web.log', 'b@auth.log', 'c@web.log']);
assert.deepEqual(tl.skipped, ['noise']);

// Hashes ("abc" test vectors)
AG.hashBuffer(new TextEncoder().encode('abc')).then(r => {
  assert.equal(r['SHA-256'], 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(r['SHA-1'], 'a9993e364706816aba3e25717850c26c9cd0d89d');
  console.log('all tests pass');
});
